#!/usr/bin/env python3
"""
CMSI-FPP Multi-Batch CSV Ingestor & QBOA Journal Exporter
Docket: DAT-IP-2026-FPP-08-REV2
Entity: Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

from fpp_mcp_client import FppMcpClient, FppMcpError, verify_sealed_frame


def load_mcp_config(config_path: Path) -> tuple[str, str | None]:
    if not config_path.exists():
        raise FileNotFoundError(f"MCP config not found: {config_path}")
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    server = raw.get("mcpServers", {}).get("fpp-clearing-bridge", {})
    mcp_url = str(server.get("url", "")).strip()
    if not mcp_url:
        raise ValueError("Missing mcpServers.fpp-clearing-bridge.url in mcp_config.json")
    base_url = mcp_url[:-4] if mcp_url.endswith("/mcp") else mcp_url.rstrip("/")

    headers = server.get("headers", {})
    auth_header = str(headers.get("Authorization", "")).strip()
    api_key = auth_header[7:].strip() if auth_header.startswith("Bearer ") else (auth_header or None)
    return base_url, api_key


def write_sample_csv(sample_path: Path) -> None:
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows = [
        ["tenant_id", "batch_id", "currency", "scale", "leg_id", "raw_decimal"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-001", "USD", "2", "MERCHANT_GROSS", "148.3340"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-001", "USD", "2", "SALES_TAX_PAYABLE", "11.4960"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-001", "USD", "2", "PROCESSOR_FEE_OFFSET", "-4.3240"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-002", "USD", "2", "MERCHANT_GROSS", "212.6670"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-002", "USD", "2", "SALES_TAX_PAYABLE", "16.4830"],
        ["POS-WESTMINSTER-01", f"POS-{run_id}-002", "USD", "2", "PROCESSOR_FEE_OFFSET", "-6.1460"],
    ]
    with sample_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerows(rows)


def group_csv_batches(csv_path: Path) -> list[dict[str, Any]]:
    grouped: OrderedDict[tuple[str, str, str, int], list[dict[str, str]]] = OrderedDict()
    with csv_path.open("r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        required = {"tenant_id", "batch_id", "currency", "scale", "leg_id", "raw_decimal"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError(f"CSV must contain headers: {sorted(required)}")

        for row in reader:
            tenant_id = row["tenant_id"].strip()
            batch_id = row["batch_id"].strip()
            currency = (row["currency"] or "USD").strip().upper()
            scale = int(row["scale"] or 2)
            key = (tenant_id, batch_id, currency, scale)
            grouped.setdefault(key, []).append(
                {
                    "id": row["leg_id"].strip(),
                    "rawDecimal": row["raw_decimal"].strip(),
                }
            )

    return [
        {
            "tenantId": key[0],
            "batchId": key[1],
            "currency": key[2],
            "scale": key[3],
            "legs": legs,
        }
        for key, legs in grouped.items()
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ingest multi-leg CSV batches through FPP MCP Clearing Bridge and emit QBOA CSV."
    )
    parser.add_argument("--config", default="mcp_config.json", help="Path to mcp_config.json")
    parser.add_argument("--input", default="sample_pos_batches.csv", help="Input batch CSV file")
    parser.add_argument(
        "--generate-sample",
        action="store_true",
        help="Generate sample_pos_batches.csv before ingesting",
    )
    parser.add_argument(
        "--out-dir",
        default="out_qboa",
        help="Output directory for QBOA journal CSV and PCAOB AS 1215 manifest",
    )
    args = parser.parse_args()

    config_path = Path(args.config)
    input_path = Path(args.input)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.generate_sample:
        write_sample_csv(input_path)

    base_url, api_key = load_mcp_config(config_path)
    client = FppMcpClient(base_url=base_url, api_key=api_key)
    client.initialize()

    batches = group_csv_batches(input_path)
    if not batches:
        raise ValueError(f"No batches found in {input_path}")

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    journal_date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    qboa_csv_path = out_dir / f"qboa_journal_import_{stamp}.csv"
    manifest_path = out_dir / f"fpp_audit_manifest_{stamp}.json"

    audit_records: list[dict[str, Any]] = []

    with qboa_csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["JournalNo", "JournalDate", "AccountName", "Debits", "Credits", "Description", "Name"]
        )

        for batch in batches:
            sealed = client.balance_ledger_frame(
                tenant_id=batch["tenantId"],
                legs=batch["legs"],
                currency=batch["currency"],
                scale=batch["scale"],
                batch_id=batch["batchId"],
            )
            remote_audit = client.verify_remote_d1(sealed["sha256Provenance"])
            report = verify_sealed_frame(sealed, remote_record=remote_audit)

            # Emit balanced QBOA journal lines (each settled leg + clearing offset)
            for leg in sealed["legs"]:
                val_minor = int(leg["settledMinor"])
                abs_dec = leg["settledDecimal"].lstrip("-")
                debit = abs_dec if val_minor >= 0 else ""
                credit = abs_dec if val_minor < 0 else ""
                desc = (
                    f"{leg['id']} | Carryover={leg['carryoverAppliedMinor']} | "
                    f"FRE902(14) SHA256={report.recomputed_sha256[:16]}..."
                )
                writer.writerow(
                    [
                        sealed["batchId"],
                        journal_date,
                        f"Clearing:{leg['id']}",
                        debit,
                        credit,
                        desc,
                        sealed["tenantId"],
                    ]
                )

            # Balancing clearing control offset line so Debits == Credits per JournalNo
            total_minor = int(sealed["settledTotalMinor"])
            abs_total_dec = sealed["settledTotalDecimal"].lstrip("-")
            ctrl_debit = abs_total_dec if total_minor < 0 else ""
            ctrl_credit = abs_total_dec if total_minor >= 0 else ""
            writer.writerow(
                [
                    sealed["batchId"],
                    journal_date,
                    "FPP Deterministic Clearing Control",
                    ctrl_debit,
                    ctrl_credit,
                    f"Settled Control | NextMicro={sealed['nextMicroRegister']} | SHA256={report.recomputed_sha256}",
                    "Direct Access Technologies LLC",
                ]
            )

            audit_records.append(
                {
                    "tenantId": sealed["tenantId"],
                    "batchId": sealed["batchId"],
                    "currency": sealed["currency"],
                    "settledTotalDecimal": sealed["settledTotalDecimal"],
                    "prevMicroRegister": sealed["prevMicroRegister"],
                    "releasedMinor": sealed["releasedMinor"],
                    "nextMicroRegister": sealed["nextMicroRegister"],
                    "headerHex": sealed["headerHex"],
                    "sha256Provenance": report.recomputed_sha256,
                    "remoteD1Verified": report.remote_d1_verified,
                }
            )

    manifest_payload = {
        "docket": "DAT-IP-2026-FPP-08-REV2",
        "entity": "Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5)",
        "generatedAtUtc": stamp,
        "batchCount": len(audit_records),
        "qboaCsvFile": str(qboa_csv_path),
        "batches": audit_records,
    }
    manifest_path.write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")

    print(f"[QBOA CSV] {qboa_csv_path}")
    print(qboa_csv_path.read_text(encoding="utf-8"))
    print(f"[AUDIT MANIFEST] {manifest_path}")
    print(json.dumps(manifest_payload, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FppMcpError, Exception) as exc:
        print(f"[INGEST-ERROR] {exc}", file=sys.stderr)
        sys.exit(1)