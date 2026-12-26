# fpp-clearing-bridge (`v8.2.1`)

**Eliminate multi-leg payout rounding discrepancies. Verify every clearing result.**

Multi-leg payout splits (Stripe Connect, marketplace payouts, treasury allocations, and QuickBooks Online reconciliation) routinely accumulate sub-cent rounding drift. `fpp-clearing-bridge` reconciles legs to exact integer cents and returns a deterministic SHA-256 verification receipt—without taking custody of funds or storing client files.

- **Official MCP Registry:** `com.directaccessadvisory/fpp-clearing-bridge` (`v8.2.1`)
- **Metered MCP Endpoint:** `https://api.directaccessadvisory.com/mcp`
- **Free Encoding/Verify Gateway (`v1.3.0`):** `https://directaccessadvisory.com/mcp`
- **Ed25519 Domain Proof:** `https://directaccessadvisory.com/.well-known/mcp-registry-auth`
- **Entity:** Direct Access Technologies LLC (CAGE: `26UM9` | UEI: `QLPEB23M93L5`)

---

## 1. 60-Second Free Test (No Key Required)

Run `fpp_smoke_test` directly against the live `v8.2.1` endpoint before buying credits:

```bash
curl -sS -X POST [https://api.directaccessadvisory.com/mcp](https://api.directaccessadvisory.com/mcp) \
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