# CMSI-FPP Autonomous DI Clearing Bridge (`DAT-IP-2026-FPP-08-REV2`)

**Eliminate multi-leg payout rounding drift, sub-cent penny variance, and reconciliation discrepancies** across marketplace payouts, Stripe Connect splits, treasury allocations, and QuickBooks Online ledgers.

Operated by **Direct Access Technologies LLC** (SAM.gov Active | CAGE: `26UM9` | UEI: `QLPEB23M93L5` | Contact: `kyle@directaccessadvisory.com`).

## Quickstart (`mcp.json`)

1. **Provision Prepaid API Credits (`$0.005` / `5,000` micro-units per frame):**
   https://buy.stripe.com/bJe00idyy50I4Tb1FZeEo04
2. **Claim Your Bearer Key (`dat_live_*`):**
   - **Browser Handoff:** `https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}`
   - **Programmatic JSON:** `GET https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}`
3. **Add to Cursor, Windsurf, Cline, or Claude Desktop (`mcp.json`):**

    {
      "mcpServers": {
        "fpp-clearing-bridge": {
          "url": "https://api.directaccessadvisory.com/mcp",
          "headers": {
            "Authorization": "Bearer YOUR_DAT_LIVE_API_KEY"
          }
        }
      }
    }

## Tool: `balance_ledger_frame`

- **Deterministic Zero-Float Math:** Clears arbitrary-precision decimal legs into exact minor units using a persistent per-tenant non-negative micro-unit parity register—zero penny loss, zero floating-point drift.
- **Zero-Custody Architecture:** Client principal funds never touch Direct Access Technologies LLC; mathematical clearing and cryptographic attestation only.
- **FRE 902(14) Evidentiary Proof:** Every cleared frame emits a canonical 32-byte Little-Endian micro-header (`Magic=0x434D5349`, `Ver=0x0008`) and SHA-256 digest verifiable publicly with zero authentication at `GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}`.

## Discovery & Specification Endpoints

- **Official MCP Registry:** `com.directaccessadvisory/fpp-clearing-bridge`
- **Streamable HTTP MCP Endpoint:** `https://api.directaccessadvisory.com/mcp`
- **MCP Server Cards:** `https://directaccessadvisory.com/.well-known/mcp.json` & `https://api.directaccessadvisory.com/.well-known/mcp.json`
- **OpenAPI 3.1 Spec:** `https://api.directaccessadvisory.com/openapi.json`
- **DI Crawler Index:** `https://directaccessadvisory.com/llms.txt`
