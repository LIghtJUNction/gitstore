# GitStore

<!-- readmeter:views -->
![README](https://github.com/LIghtJUNction/gh-readmeter/releases/download/portfolio-readmeters/repo-1487656186.gif)![README views (estimated)](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.github.com%2Frepos%2FLIghtJUNction%2Fgh-readmeter%2Freleases%2Fassets%2F872169518&query=%24.download_count&label=README%20%E6%9F%A5%E7%9C%8B%E6%AC%A1%E6%95%B0%EF%BC%88%E4%BC%B0%E7%AE%97%EF%BC%89&style=flat-square&labelColor=24292f&color=087f70)
<!-- /readmeter:views -->

GitStore is a Go backend for shops that deliver text, encrypted files and unique codes. Products, stock ownership, vouchers and orders have one authoritative history in a private bare Git repository. Every successful redemption consumes its voucher and assigns its inventory in the same Git commit.

Merchants compose delivery from three steps: `text`, `file` and `unique_stock`. A workflow can combine these steps, such as instructions, a ZIP file and a distinct activation code. The backend runs the workflow after a valid voucher or a verified payment authorization. Workflow steps are data; they cannot execute shell commands.

## Run

Install Go 1.26 or later and Git, then build or install the CLI:

```sh
go install github.com/LIghtJUNction/gitstore/cmd/gitstore@latest
```

Create a dedicated directory and initialize the data repository explicitly:

```sh
umask 077
mkdir -p "$PWD/shop"
gitstore init --repo "$PWD/shop/data.git" --identity-file "$PWD/shop/fulfillment.agekey"
```

`init` creates a private bare repository and a separate age identity file. It refuses to overwrite existing paths. `serve` opens existing state and never initializes or replaces the repository or its key.

```sh
gitstore serve \
  --repo "$PWD/shop/data.git" \
  --identity-file "$PWD/shop/fulfillment.agekey" \
  --profile-url https://your-host.example/api/user/self \
  --listen 127.0.0.1:8080
```

The configured profile endpoint verifies the incoming Bearer session and returns `{ "success": true, "data": { "id": 42, "age_public_key": "age1..." } }`. The CLI checks that endpoint on every request. Client-provided account IDs and age recipients are rejected. User private keys remain with the host that manages their accounts.

For paid orders, supply the trusted financial host API and its separate private service credential:

```sh
gitstore serve \
  --repo "$PWD/shop/data.git" \
  --identity-file "$PWD/shop/fulfillment.agekey" \
  --profile-url https://your-host.example/api/user/self \
  --payment-url https://your-host.example/internal/gitstore \
  --payment-token-file /absolute/private/gitstore-payment-token \
  --listen 127.0.0.1:8080
```

The financial host supplies available payment methods and authoritative quotes, including the fee and seller proceeds. It owns wallets, spending rules, merchant payment credentials and payment-provider verification. GitStore persists the frozen result and coordinates fulfillment. A service credential never replaces the buyer's session when authorizing a new payment.

The optional HTTP payment adapter posts to `methods`, `quote`, `authorize`, `query` and `complete` beneath `--payment-url`. Its `Authorization` header carries the backend service token; `X-LMM-User-Credential` carries the current user session for methods, quotes and authorization. Query and completion operate on an already recorded command or escrow grant. Each response uses `{ "success": true, "data": ... }` and the structures in [types.go](types.go).

## API

Every route requires the host's current authentication. A host can mount this handler beneath a prefix such as `/api/gitstore`. Successful JSON responses contain `success` and `data`; payment uncertainty returns HTTP 202 with `pending: true` and the existing order. All responses disable caching.

| Method and path | Purpose |
| --- | --- |
| `GET /config?seller_id=42` | Host-approved payment methods, upload limit and workflow step types |
| `GET /products?own=true&after=...&limit=50` | Merchant listings; omit `own` for published products |
| `POST /products` | Create or update a product and its encrypted workflow |
| `POST /files?filename=manual.zip&content_type=application%2Fzip` | Upload a raw file with an `Idempotency-Key` header |
| `POST /products/{id}/stock` | Import distinct encrypted delivery units |
| `POST /products/{id}/vouchers` | Issue one-use, high-entropy redemption vouchers |
| `POST /products/{id}/vouchers/{voucher}/revoke` | Revoke an unused voucher |
| `GET /products/{id}/quote?quantity=1&payment_method=balance` | Obtain a host quote and its signed confirmation token |
| `POST /orders` | Reserve inventory and authorize the confirmed order |
| `POST /orders/{id}/retry` | Resume the same frozen payment or delivery |
| `POST /redeem` | Atomically consume a voucher and deliver its goods |
| `GET /orders` | List the current buyer's orders |
| `GET /orders/lookup?kind=order&request_key=...` | Recover a response-lost request; `kind=redeem` also works |
| `GET /orders/{id}` | Read the buyer's committed delivery |
| `GET /orders/{id}/files/{file}` | Download the buyer's file as an attachment |

A product request contains `title`, `description`, `price`, `payment_methods`, `steps`, `published` and `request_key`. Set `id` to edit an existing product. Each step is one of:

```json
[
  { "type": "text", "text": "Installation instructions" },
  { "type": "file", "file_id": "ID returned by upload" },
  { "type": "unique_stock" }
]
```

Prices use integer amounts and an explicit unit. LMM integration uses `credits`. Available payment methods come from the trusted host's `{id,label,kind}` list; their kind is `balance`, `platform` or `seller`. External payment quotes can additionally expose `provider_amount_minor` and `provider_currency`, so the buyer can review the actual provider charge.

A paid order request supplies `product_id`, `quantity`, `payment_method`, `quote_id` and a stable `request_key`. The signed quote binds the buyer, product revision, amount, method, fee and expiry. A changed listing or expired quote requires a new review before an order is created. Existing orders retain their frozen terms.

Stock import accepts `{ "items": ["unit one", "unit two"], "request_key": "..." }`. A repeated key with the same input returns the original result; changed input conflicts. Duplicate stock content for the same product is rejected even after the original unit has been delivered.

Voucher issuance accepts `quantity`, `count`, optional Unix `expires_at` and `request_key`. Each returned voucher contains `id` and `code`. Redemption accepts `{ "code": "gs1_...", "request_key": "..." }`. An exact retry returns the original delivery. A new key cannot consume the same voucher again. Expired, revoked and out-of-stock attempts leave the voucher unconsumed.

## Embed

```go
service, err := gitstore.Open(ctx, gitstore.Config{
    Path: "/private/shop/data.git",
    Identity: platformIdentityText,
    MaxFileBytes: 16 << 20,
}, gitstore.Options{Payments: financialHost})
if err != nil {
    return err
}
handler := gitstore.NewHandler(service, verifyCurrentAccount)
```

`verifyCurrentAccount` returns `Actor{ID, Recipient, Credential}` from a current account check and its trusted profile. The credential is passed only to trusted payment-method, quote and authorization ports and is never serialized into Git. The host should run bounded `service.Recover(ctx, 20)` batches after it begins serving requests.

A payment adapter implements `PaymentAuthorizer`, `PaymentQuoter` and `PaymentMethodProvider`. `PaymentQuerier` permits automatic recovery of a response-lost authorization without issuing a new charge. The sequence is:

1. Git commits an order and reserves its finite stock.
2. The financial host durably approves escrow under the immutable order command.
3. Git records that receipt, then atomically commits encrypted delivery, stock ownership and the delivery reference.
4. The financial host consumes the original grant to distribute the frozen seller proceeds and fee.

A lost acknowledgment retains the original command, receipt and inventory. Recovery queries that command and repeats only the appropriate idempotent completion. A definitive rejection must be durable and guarantee no later charge; it releases the reservation. An unknown result retains it.

The optional `PaymentCanceler` port and `/orders/{id}/cancel` are available only when a host can permanently reject the exact unpaid command. An external checkout cannot be canceled solely because it is old or a callback is missing. Refunds and account withdrawals belong to the host's separate financial contracts.

## Storage and encryption

GitStore uses `git hash-object`, `git mktree`, `git commit-tree` and a compare-and-swap `git update-ref` on `refs/heads/main`. The old commit ID must still match before a new state becomes visible. Concurrent processes read the winning state and re-evaluate stock and voucher ownership. All serving instances must use the same canonical data repository; independent clones do not coordinate stock.

`store.json` contains the catalog and encrypted business records. Uploaded files and order-specific file deliveries are separate age-encrypted Git blobs referenced by the commit's `files/` tree. File contents are never written to a plaintext staging directory. The default file limit is 16 MiB and can be configured up to 64 MiB. The metadata snapshot has a 16 MiB bound. Before requesting payment, each order reserves a conservative metadata budget for delivery, checkout and settlement. Every later catalog or inventory write preserves these pending budgets. Orders that cannot fit fail before financial authorization.

Vouchers contain 32 random bytes and are indexed by SHA-256. Issuance responses, product delivery instructions and inventory contents are age-encrypted. Delivery envelopes are encrypted to the platform fulfillment identity and the buyer's verified recipient. They bind the buyer, order and product. File envelopes also bind the filename, content type, size and order. Successful redemption returns plaintext only after the relevant Git commit succeeds.

The platform custody identity is kept outside the repository. Startup requires private directory permissions and the original identity for an existing data history. There are no default remote URLs, automatic Git pushes, hidden credential generation or startup migrations. The implementation uses the official [age library](https://github.com/FiloSottile/age/releases/tag/v1.4.0) and Git's [conditional ref update](https://git-scm.com/docs/git-update-ref).

## Verification

Run checks on a cloud host or CI runner:

```sh
go test -race -count=1 ./...
go build -trimpath ./cmd/gitstore
```

The suite uses real bare Git repositories and the HTTP handler. Its payment host is an in-memory escrow fixture; an embedding host must also test its actual financial implementation.

| Behavior | Test evidence |
| --- | --- |
| One assignment for each finite stock item | Twelve concurrent claims through two service instances contend for four units |
| Response-loss recovery | Restarted services query original grants and repeat the original settlement after lost acknowledgments |
| Bound buyer delivery | Buyer age identities decrypt order and binary-file envelopes; other accounts are refused |
| Complete merchant-to-buyer workflow | HTTP upload, product creation, stock import, voucher issue, redemption and binary download |
| Frozen financial consent | Changed product revisions and tampered provider charges fail before authorization |
| Durable rejection | Rejected orders release inventory; unknown cancellation leaves it reserved |
| Delivery capacity | Oversize orders fail before payment; later catalog writes cannot consume pending delivery budgets |
| Private persistence | Git history is inspected for plaintext credentials, vouchers and delivery secrets |
| Explicit installation | CLI rejects key symlinks, unsafe permissions, repository-contained keys and inherited Git initialization settings |

Tags matching `v*` run the tests and publish CLI archives for Linux and macOS on amd64 and arm64. Archives include license notices; each release publishes SHA-256 checksums. Binaries are release assets and are excluded from source control.

Licensed under AGPL-3.0-or-later.
