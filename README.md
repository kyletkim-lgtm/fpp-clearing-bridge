# CMSI-FPP Autonomous DI Clearing Bridge (`DAT-IP-2026-FPP-08-REV2`)

Operated by **Direct Access Technologies LLC** (SAM.gov Active | CAGE: `26UM9` | UEI: `QLPEB23M93L5` | Contact: `kyle@directaccessadvisory.com`).

## Live Digital Intelligence (DI) Discovery Surfaces
- **Apex MCP Server Card:** `https://directaccessadvisory.com/.well-known/mcp.json`
- **API MCP Server Card:** `https://api.directaccessadvisory.com/.well-known/mcp.json`
- **Streamable HTTP MCP Endpoint:** `https://api.directaccessadvisory.com/mcp`
- **OpenAPI 3.1 Specification:** `https://api.directaccessadvisory.com/openapi.json`
- **Crawler & DI Index:** `https://directaccessadvisory.com/llms.txt` & `https://api.directaccessadvisory.com/llms.txt`
- **Public FRE 902(14) Audit Verifier:** `GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}`

## Custody & Evidentiary Invariants
- **Zero-Custody Architecture:** Client principal funds never pass through Direct Access Technologies LLC; the engine performs deterministic mathematical clearing and cryptographic attestation only.
- **Evidentiary Standard:** FRE 902(14) SHA-256 provenance paired with canonical 32-byte Little-Endian micro-header framing (`Magic=0x434D5349`, `Ver=0x0008`).
- **Self-Serve Prepaid API Credits:** `https://buy.stripe.com/bJe00idyy50I4Tb1FZeEo04` (`5,000` micro-units / `$0.005` per frame; one-time key claim at `GET https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}`).
