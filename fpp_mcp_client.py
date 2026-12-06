#!/usr/bin/env python3
"""
CMSI-FPP Autonomous DI Clearing Bridge — Python MCP Client & Verifier
Docket: DAT-IP-2026-FPP-08-REV2
Entity: Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Sequence

FPP_MAGIC = 0x434D5349
FPP_VERSION = 0x0008
MODE_MICRO_PARITY_BRIDGE = 0x07
HEADER_STRUCT_FMT = "<IHBBIqqI"
HEADER_SIZE_BYTES = 32


@dataclass(frozen=True)
class UnpackedFppHeader:
    magic: int
    version: int
    mode_code: int
    scale: int
    leg_count: int
    settled_total_minor: int
    next_micro_register: int
    payload_length: int


@dataclass(frozen=True)
class VerificationReport:
    header_valid: bool
    conservation_valid: bool
    non_negative_invariant_valid: bool
    sha256_parity_valid: bool
    remote_d1_verified: bool | None
    unpacked_header: UnpackedFppHeader
    recomputed_sha256: str
    returned_sha256: str


class FppMcpError(RuntimeError):
    """Raised on MCP JSON-RPC, HTTP 401/402, or cryptographic verification failure."""


class FppMcpClient:
    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        payment_proof: str | None = None,
        timeout_sec: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.mcp_url = f"{self.base_url}/mcp"
        self.api_key = api_key.strip() if api_key else None
        self.payment_proof = payment_proof.strip() if payment_proof else None
        self.timeout_sec = timeout_sec
        self._rpc_seq = 0

    def _next_id(self) -> int:
        self._rpc_seq += 1
        return self._rpc_seq

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "DAT-FPP-MCP-Client/8.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.payment_proof:
            headers["X-Payment-Proof"] = self.payment_proof
        return headers

    def _post_rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.mcp_url,
            data=body_bytes,
            headers=self._build_headers(),
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw_text = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            if exc.code == 402:
                challenge = exc.headers.get("WWW-Authenticate", "")
                raise FppMcpError(
                    f"HTTP 402 Payment Required | WWW-Authenticate: {challenge} | Body: {err_body}"
                ) from exc
            raise FppMcpError(f"HTTP {exc.code} from {self.mcp_url}: {err_body}") from exc
        except urllib.error.URLError as exc:
            raise FppMcpError(f"Network error reaching {self.mcp_url}: {exc.reason}") from exc

        rpc_response = json.loads(raw_text)
        if "error" in rpc_response and rpc_response["error"] is not None:
            raise FppMcpError(f"MCP JSON-RPC Error: {json.dumps(rpc_response['error'])}")
        if "result" not in rpc_response:
            raise FppMcpError(f"Malformed MCP response (missing 'result'): {raw_text}")

        return rpc_response["result"]

    def initialize(self) -> dict[str, Any]:
        return self._post_rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "clientInfo": {"name": "dat-fpp-python-client", "version": "8.0.0"},
                "capabilities": {},
            },
        )

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._post_rpc("tools/list")
        tools = result.get("tools", [])
        if not isinstance(tools, list):
            raise FppMcpError("Invalid tools/list payload")
        return tools

    def balance_ledger_frame(
        self,
        tenant_id: str,
        legs: Sequence[dict[str, str]],
        currency: str = "USD",
        scale: int = 2,
        batch_id: str | None = None,
    ) -> dict[str, Any]:
        arguments: dict[str, Any] = {
            "tenantId": tenant_id,
            "currency": currency,
            "scale": scale,
            "legs": [{"id": leg["id"], "rawDecimal": leg["rawDecimal"]} for leg in legs],
        }
        if batch_id:
            arguments["batchId"] = batch_id

        rpc_result = self._post_rpc(
            "tools/call",
            {
                "name": "balance_ledger_frame",
                "arguments": arguments,
            },
        )

        content = rpc_result.get("content", [])
        if not content or content[0].get("type") != "text":
            raise FppMcpError(f"Unexpected tools/call content structure: {rpc_result}")

        return json.loads(content[0]["text"])

    def verify_remote_d1(self, sha256_hash: str) -> dict[str, Any]:
        verify_url = f"{self.base_url}/v1/verify/{sha256_hash.strip().lower()}"
        req = urllib.request.Request(
            verify_url,
            headers={"Accept": "application/json", "User-Agent": "DAT-FPP-MCP-Client/8.0"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise FppMcpError(f"Remote verify HTTP {exc.code}: {err_body}") from exc


def verify_sealed_frame(
    sealed: dict[str, Any],
    remote_record: dict[str, Any] | None = None,
) -> VerificationReport:
    header_hex = sealed["headerHex"]
    header_bytes = bytes.fromhex(header_hex)
    if len(header_bytes) != HEADER_SIZE_BYTES:
        raise FppMcpError(f"Invalid header length: expected 32 bytes, got {len(header_bytes)}")

    (
        magic,
        version,
        mode_code,
        scale,
        leg_count,
        settled_total_minor,
        next_micro_register,
        payload_length,
    ) = struct.unpack(HEADER_STRUCT_FMT, header_bytes)

    unpacked = UnpackedFppHeader(
        magic=magic,
        version=version,
        mode_code=mode_code,
        scale=scale,
        leg_count=leg_count,
        settled_total_minor=settled_total_minor,
        next_micro_register=next_micro_register,
        payload_length=payload_length,
    )

    canonical_legs = [
        {
            "index": int(leg["index"]),
            "id": str(leg["id"]),
            "inputMicroUnits": str(leg["inputMicroUnits"]),
            "baseMinor": str(leg["baseMinor"]),
            "fractionalMicroUnits": str(leg["fractionalMicroUnits"]),
            "carryoverAppliedMinor": str(leg["carryoverAppliedMinor"]),
            "settledMinor": str(leg["settledMinor"]),
            "settledDecimal": str(leg["settledDecimal"]),
        }
        for leg in sealed["legs"]
    ]

    canonical_object = {
        "docket": str(sealed["docket"]),
        "entity": str(sealed["entity"]),
        "tenantId": str(sealed["tenantId"]),
        "batchId": str(sealed["batchId"]),
        "currency": str(sealed["currency"]),
        "scale": int(sealed["scale"]),
        "prevMicroRegister": str(sealed["prevMicroRegister"]),
        "releasedMinor": str(sealed["releasedMinor"]),
        "nextMicroRegister": str(sealed["nextMicroRegister"]),
        "settledTotalMinor": str(sealed["settledTotalMinor"]),
        "legs": canonical_legs,
    }

    canonical_payload = json.dumps(
        canonical_object,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    header_valid = (
        magic == FPP_MAGIC
        and version == FPP_VERSION
        and mode_code == MODE_MICRO_PARITY_BRIDGE
        and scale == int(sealed["scale"])
        and leg_count == len(canonical_legs)
        and settled_total_minor == int(sealed["settledTotalMinor"])
        and next_micro_register == int(sealed["nextMicroRegister"])
        and payload_length == len(canonical_payload)
    )
    if not header_valid:
        raise FppMcpError(f"32-byte micro-header parity mismatch: {unpacked}")

    non_negative_ok = 0 <= next_micro_register < 10000 and 0 <= int(sealed["prevMicroRegister"]) < 10000
    if not non_negative_ok:
        raise FppMcpError(f"Parity register floor invariant violated: {next_micro_register}")

    summed_legs_minor = sum(int(leg["settledMinor"]) for leg in canonical_legs)
    conservation_ok = summed_legs_minor == settled_total_minor
    if not conservation_ok:
        raise FppMcpError(
            f"Conservation mismatch: sum(legs)={summed_legs_minor} != settledTotalMinor={settled_total_minor}"
        )

    recomputed_sha256 = hashlib.sha256(header_bytes + canonical_payload).hexdigest()
    returned_sha256 = str(sealed["sha256Provenance"]).lower()
    sha256_ok = recomputed_sha256 == returned_sha256
    if not sha256_ok:
        raise FppMcpError(
            f"SHA-256 provenance mismatch: recomputed={recomputed_sha256} != returned={returned_sha256}"
        )

    remote_verified: bool | None = None
    if remote_record is not None:
        rec = remote_record.get("record", {})
        remote_verified = (
            remote_record.get("verified") is True
            and rec.get("header_hex") == header_hex
            and rec.get("sha256_provenance") == returned_sha256
            and str(rec.get("settled_total_minor")) == str(settled_total_minor)
        )
        if not remote_verified:
            raise FppMcpError(f"Remote D1 audit record mismatch: {remote_record}")

    return VerificationReport(
        header_valid=header_valid,
        conservation_valid=conservation_ok,
        non_negative_invariant_valid=non_negative_ok,
        sha256_parity_valid=sha256_ok,
        remote_d1_verified=remote_verified,
        unpacked_header=unpacked,
        recomputed_sha256=recomputed_sha256,
        returned_sha256=returned_sha256,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CMSI-FPP MCP Client & Cryptographic Verifier (DAT-IP-2026-FPP-08-REV2)"
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("FPP_WORKER_URL", "https://fpp-clearing-bridge.workers.dev"),
        help="Base URL of deployed fpp-clearing-bridge Worker",
    )
    parser.add_argument(
        "--tenant",
        default=f"PY-MCP-{uuid.uuid4().hex[:8].upper()}",
        help="Tenant identifier for isolated parity register",
    )
    parser.add_argument("--currency", default="USD", help="ISO currency code (default: USD)")
    parser.add_argument("--scale", type=int, default=2, help="Decimal scale (default: 2)")
    parser.add_argument(
        "--api-key",
        default=os.environ.get("FPP_API_KEY"),
        help="Optional Bearer API key",
    )
    parser.add_argument(
        "--payment-proof",
        default=os.environ.get("FPP_PAYMENT_PROOF"),
        help="Optional X-Payment-Proof header for HTTP 402 gate",
    )
    parser.add_argument(
        "--skip-remote-verify",
        action="store_true",
        help="Skip GET /v1/verify/:hash D1 roundtrip check",
    )
    args = parser.parse_args()

    client = FppMcpClient(
        base_url=args.url,
        api_key=args.api_key,
        payment_proof=args.payment_proof,
    )

    init_info = client.initialize()
    tools = client.list_tools()
    tool_names = [t.get("name") for t in tools]
    if "balance_ledger_frame" not in tool_names:
        raise FppMcpError(f"Required tool 'balance_ledger_frame' missing from MCP server: {tool_names}")

    test_legs = [
        {"id": "ESCROW_ALPHA", "rawDecimal": "33.3340"},
        {"id": "ESCROW_BETA", "rawDecimal": "33.3340"},
        {"id": "CLEARING_RESERVE", "rawDecimal": "33.3340"},
    ]
    sealed = client.balance_ledger_frame(
        tenant_id=args.tenant,
        legs=test_legs,
        currency=args.currency,
        scale=args.scale,
    )

    remote_audit = None if args.skip_remote_verify else client.verify_remote_d1(sealed["sha256Provenance"])
    report = verify_sealed_frame(sealed, remote_record=remote_audit)

    summary = {
        "status": "VERIFIED",
        "server": init_info.get("serverInfo"),
        "tenantId": sealed["tenantId"],
        "batchId": sealed["batchId"],
        "settledTotalDecimal": sealed["settledTotalDecimal"],
        "prevMicroRegister": sealed["prevMicroRegister"],
        "releasedMinor": sealed["releasedMinor"],
        "nextMicroRegister": sealed["nextMicroRegister"],
        "headerHex": sealed["headerHex"],
        "unpackedMagicHex": hex(report.unpacked_header.magic),
        "unpackedVersionHex": hex(report.unpacked_header.version),
        "unpackedPayloadBytes": report.unpacked_header.payload_length,
        "sha256Provenance": report.recomputed_sha256,
        "checks": {
            "headerValid": report.header_valid,
            "conservationValid": report.conservation_valid,
            "nonNegativeFloorValid": report.non_negative_invariant_valid,
            "sha256ParityValid": report.sha256_parity_valid,
            "remoteD1Verified": report.remote_d1_verified,
        },
        "settledLegs": sealed["legs"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FppMcpError as exc:
        print(f"[FPP-MCP-ERROR] {exc}", file=sys.stderr)
        sys.exit(1)