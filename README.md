# fpp-clearing-bridge (`v8.2.1`)

**Eliminate multi-leg payout rounding discrepancies. Verify every clearing result.**

Multi-leg payout splits (Stripe Connect, marketplace payouts, treasury allocations, and QuickBooks Online reconciliation) routinely accumulate sub-cent rounding drift. `fpp-clearing-bridge` reconciles legs to exact integer cents and returns a deterministic SHA-256 verification receipt -- without taking custody of funds or storing client files.

- **Official MCP Registry:** `com.directaccessadvisory/fpp-clearing-bridge` (`v8.2.1`)
- **Metered MCP Endpoint:** `https://api.directaccessadvisory.com/mcp`
- **Free Encoding/Verify Gateway (`v1.3.0`):** `https://directaccessadvisory.com/mcp`
- **Ed25519 Domain Proof:** `https://directaccessadvisory.com/.well-known/mcp-registry-auth`
- **Entity:** Direct Access Technologies LLC (CAGE: `26UM9` | UEI: `QLPEB23M93L5`)

---

## 1. 60-Second Free Test (No Key Required)

Run `fpp_smoke_test` directly against the live `v8.2.1` endpoint before buying credits:

```bash
curl -sS -X POST https://api.directaccessadvisory.com/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "fpp_smoke_test",
      "arguments": {}
    }
  }'
```

*(Note: `fpp_smoke_test` lives on `api.directaccessadvisory.com/mcp` `v8.2.1`. The separate zero-auth gateway at `directaccessadvisory.com/mcp` `v1.3.0` exposes `fpp_verify_frame`, `fpp_encode_frame`, `fpp_clear_quote`, and `fpp_canonical_state`.)*

---

## 2. Worked 3-Leg Example (Synthetic Reference)

Splitting `$100.00` evenly across 3 escrow legs leaves a rounding residual when handled as naive decimals:

| Leg | Raw Decimal | Naive Rounded (2 dp) | Cleared Integer-Cent Allocation |
| :--- | :---: | :---: | :---: |
| `ESCROW_A` | `33.3340` | $33.33 | $33.34 (`3334` cents -- largest-remainder tie-break) |
| `ESCROW_B` | `33.3340` | $33.33 | $33.33 (`3333` cents) |
| `ESCROW_C` | `33.3340` | $33.33 | $33.33 (`3333` cents) |
| **Total** | **`100.0020`** | **$99.99 (-$0.01 drift)** | **$100.00 (`10000` cents, exact)** |

Call `balance_ledger_frame` with your bearer key:

```bash
curl -sS -X POST https://api.directaccessadvisory.com/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer dat_live_REDACTED" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "balance_ledger_frame",
      "arguments": {
        "tenantId": "TENANT-DEMO-01",
        "currency": "USD",
        "scale": 2,
        "legs": [
          { "id": "ESCROW_A", "rawDecimal": "33.3340" },
          { "id": "ESCROW_B", "rawDecimal": "33.3340" },
          { "id": "ESCROW_C", "rawDecimal": "33.3340" }
        ]
      }
    }
  }'
```

Expected response shape: `result.content[0].text` returns JSON containing `verified: true`, integer-cent cleared allocations, and a deterministic `sha256` receipt hash verifiable without auth at `GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}`.

---

## 3. Pricing & Payment Rails

All three rails execute the exact same clearing logic; choose based on convenience vs. unit cost:

| Rail | Price / Call | Minimum / Access | Best For |
| :--- | :---: | :---: | :--- |
| **Prepaid Stripe API Key (Recommended)** | **`$0.005`** | **`$25` minimum (`5,000` calls)** | Developers & recurring production workflows |
| **Base USDC `x402` v2** | `$0.05` | Pay-per-call (`eip155:8453`, `50000` atomic USDC) | Autonomous agents with Base wallets |
| **Stripe SPT (`WWW-Authenticate: Payment`)** | `$0.50` | Pay-per-call card charge | Ad-hoc / zero-prepay Stripe agent clients |

- **Entry Stripe Checkout ($25 = 5,000 calls):** https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a

---

## 4. Quickstart: Pay -> Claim Key -> Configure MCP

1. **Pay:** Complete checkout at https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a ($25 minimum, 5,000 prepaid clearing calls). Save your Stripe Checkout `session_id` (starts with `cs_`).
2. **Claim Key:** Retrieve your `dat_live_*` bearer key:
```bash
curl -sS -X POST https://api.directaccessadvisory.com/v1/billing/claim \
  -H "Content-Type: application/json" \
  -d '{ "session_id": "cs_test_OR_live_REDACTED" }'
```
Returns `{ "apiKey": "dat_live_REDACTED", "tenantId": "...", "creditedMicroUnits": ... }`.
3. **Configure MCP Client:**
```json
{
  "mcpServers": {
    "fpp-clearing-bridge": {
      "type": "streamable-http",
      "url": "https://api.directaccessadvisory.com/mcp",
      "headers": {
        "Authorization": "Bearer dat_live_REDACTED"
      }
    }
  }
}
```

### Claim Troubleshooting & Billing Boundary
- **Duplicate claim:** Re-submitting an already-claimed `session_id` returns the idempotent status without double-charging.
- **Expired session / lost key:** Use the support path at https://directaccessadvisory.com/feedback?product=fpp-clearing-bridge with your `session_id` (never paste live bearer keys into feedback forms).
- **Debit policy:** Credits are debited only on authenticated metered `tools/call` executions (`fpp_smoke_test`, `initialize`, `tools/list`, and discovery routes are free).
- **Scope & Evidentiary Boundary:** This service performs computational clearing, reconciliation, and SHA-256 receipt generation only -- it does not custody funds, execute settlement, or independently audit source records. It produces cryptographic integrity records intended to support authentication under applicable FRE 902(14) procedures; qualification, certification, and admissibility remain subject to the applicable legal process.

---

## 5. Autonomous DI Decision Sequence & Endpoints

1. Discover manifest: `GET https://api.directaccessadvisory.com/.well-known/mcp.json` or `llms.txt`.
2. Verify live rail free: call `fpp_smoke_test` on `https://api.directaccessadvisory.com/mcp` (`v8.2.1`).
3. Authenticate via prepaid `Authorization: Bearer dat_live_*` ($0.005/call) or satisfy HTTP `402` via Base USDC `x402` ($0.05/call) / Stripe SPT ($0.50/call).
4. Execute `balance_ledger_frame` and verify the returned SHA-256 digest at `/v1/verify/{sha256_hash}`.

| Endpoint | Version | Auth | Exposed Tools |
| :--- | :---: | :---: | :--- |
| `https://directaccessadvisory.com/mcp` | `v1.3.0` | None | `fpp_verify_frame`, `fpp_encode_frame`, `fpp_clear_quote`, `fpp_canonical_state` |
| `https://api.directaccessadvisory.com/mcp` | `v8.2.1` | Free for discovery/`fpp_smoke_test`; paid for metered calls | `fpp_smoke_test`, `balance_ledger_frame`, `pack_cmsi_fpp_frame`, `compute_met13_lattice`, `attest_fre_902_14` |

- **Report integration blockers or request an evaluation:** https://directaccessadvisory.com/feedback?product=fpp-clearing-bridge
- **Agent discovery:** `https://api.directaccessadvisory.com/.well-known/mcp.json` | `https://api.directaccessadvisory.com/llms.txt`
