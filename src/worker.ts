import { handlePublicDiscoveryAndWebhook, authorizeTenantOrMaster } from "./discovery_billing";
export interface Env {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY?: string;
  REQUIRE_PAYMENT_GATE?: string;
  UNIT_PRICE_MICRO_USD?: string;
  LIGHTNING_NODE_ENDPOINT?: string;
}

interface RawLegInput {
  id: string;
  rawDecimal: string;
}

interface BalanceRequest {
  tenantId: string;
  batchId?: string;
  currency?: string;
  scale?: number;
  legs: RawLegInput[];
}

interface SettledLeg {
  index: number;
  id: string;
  inputMicroUnits: string;
  baseMinor: string;
  fractionalMicroUnits: string;
  carryoverAppliedMinor: string;
  settledMinor: string;
  settledDecimal: string;
}

interface SealedBridgeResult {
  docket: string;
  entity: string;
  tenantId: string;
  batchId: string;
  currency: string;
  scale: number;
  prevMicroRegister: string;
  releasedMinor: string;
  nextMicroRegister: string;
  settledTotalMinor: string;
  settledTotalDecimal: string;
  legs: SettledLeg[];
  headerHex: string;
  sha256Provenance: string;
  timestampUtc: string;
}

const FPP_MAGIC = 0x434d5349;
const FPP_VERSION = 0x0008;
const MODE_MICRO_PARITY_BRIDGE = 0x07;
const MICRO_FACTOR = 10000n;
const DOCKET_ID = "DAT-IP-2026-FPP-08-REV2";
const ENTITY_ID = "Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5)";

const UNIVERSAL_SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()"
};

function applySecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(UNIVERSAL_SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function absBigInt(x: bigint): bigint {
  return x < 0n ? -x : x;
}

function floorDivMod(num: bigint, den: bigint): [bigint, bigint] {
  if (den <= 0n) throw new RangeError("Denominator must be positive");
  let q = num / den;
  let r = num % den;
  if (r < 0n) {
    q -= 1n;
    r += den;
  }
  return [q, r];
}

function roundHalfEvenRational(num: bigint, den: bigint): bigint {
  const sign = num < 0n ? -1n : 1n;
  const absN = absBigInt(num);
  let q = absN / den;
  const r = absN % den;
  const twiceR = r * 2n;
  if (twiceR > den || (twiceR === den && q % 2n === 1n)) {
    q += 1n;
  }
  const result = sign * q;
  return result === 0n ? 0n : result;
}

function parseDecimalToMicroUnits(raw: string, scale: number): bigint {
  const microScale = scale + 4;
  const trimmed = raw.trim();
  const match = /^([+-])?(\d*)(?:\.(\d*))?$/.exec(trimmed);
  if (!match || (!match[2] && !match[3])) {
    throw new SyntaxError(`Invalid decimal string: "${raw}"`);
  }
  const sign = match[1] === "-" ? -1n : 1n;
  const intPart = match[2] || "0";
  const fracPart = match[3] || "";

  if (fracPart.length <= microScale) {
    const scaled = intPart + fracPart.padEnd(microScale, "0");
    const val = sign * BigInt(scaled);
    return val === 0n ? 0n : val;
  }

  const fullDigits = sign * BigInt(intPart + fracPart);
  const excess = 10n ** BigInt(fracPart.length - microScale);
  return roundHalfEvenRational(fullDigits, excess);
}

function formatMinorToDecimal(minor: bigint, scale: number): string {
  if (scale === 0) return minor.toString();
  const neg = minor < 0n;
  const digits = absBigInt(minor).toString().padStart(scale + 1, "0");
  const splitIdx = digits.length - scale;
  const formatted = `${digits.slice(0, splitIdx)}.${digits.slice(splitIdx)}`;
  return neg ? `-${formatted}` : formatted;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256StringHex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return bytesToHex(new Uint8Array(digest));
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeSha256Hex(header: Uint8Array, payload: Uint8Array): Promise<string> {
  const combined = new Uint8Array(header.length + payload.length);
  combined.set(header, 0);
  combined.set(payload, header.length);
  const digest = await crypto.subtle.digest("SHA-256", combined);
  return bytesToHex(new Uint8Array(digest));
}

async function executeBalanceFrame(
  env: Env,
  req: BalanceRequest
): Promise<SealedBridgeResult> {
  const tenantId = req.tenantId?.trim();
  if (!tenantId) throw new Error("tenantId is required");
  if (!Array.isArray(req.legs) || req.legs.length === 0) {
    throw new Error("legs array must contain at least one item");
  }

  const currency = (req.currency || "USD").trim().toUpperCase();
  const scale = req.scale ?? 2;
  if (!Number.isInteger(scale) || scale < 0 || scale > 8) {
    throw new Error("scale must be an integer between 0 and 8");
  }

  const batchId = req.batchId?.trim() || `FPP-${crypto.randomUUID()}`;
  const nowUtc = new Date().toISOString();
  const billingPeriod = nowUtc.slice(0, 7);

  const existing = await env.FPP_LEDGER.prepare(
    "SELECT micro_units FROM tenant_parity_registers WHERE tenant_id = ?1 AND currency = ?2"
  )
    .bind(tenantId, currency)
    .first<{ micro_units: number }>();

  const prevMicro = BigInt(existing?.micro_units ?? 0);

  const parsedMicros: bigint[] = [];
  const baseMinors: bigint[] = [];
  const fracMicros: bigint[] = [];
  let batchFracSum = 0n;

  for (const leg of req.legs) {
    const microVal = parseDecimalToMicroUnits(leg.rawDecimal, scale);
    const [baseMinor, fracMicro] = floorDivMod(microVal, MICRO_FACTOR);
    parsedMicros.push(microVal);
    baseMinors.push(baseMinor);
    fracMicros.push(fracMicro);
    batchFracSum += fracMicro;
  }

  const totalMicroPool = prevMicro + batchFracSum;
  const [releasedMinor, nextMicro] = floorDivMod(totalMicroPool, MICRO_FACTOR);

  const rankedIndices = req.legs
    .map((_, idx) => idx)
    .sort((a, b) => {
      if (fracMicros[b] !== fracMicros[a]) {
        return fracMicros[b] > fracMicros[a] ? 1 : -1;
      }
      return a - b;
    });

  const adjustments = new Array<bigint>(req.legs.length).fill(0n);
  const legCountBig = BigInt(req.legs.length);
  const fullCycles = releasedMinor / legCountBig;
  const extraUnits = Number(releasedMinor % legCountBig);

  for (let i = 0; i < req.legs.length; i++) {
    adjustments[i] = fullCycles;
  }
  for (let rank = 0; rank < extraUnits; rank++) {
    adjustments[rankedIndices[rank]] += 1n;
  }

  let settledTotalMinor = 0n;
  const settledLegs: SettledLeg[] = req.legs.map((leg, idx) => {
    const settledMinor = baseMinors[idx] + adjustments[idx];
    settledTotalMinor += settledMinor;
    return {
      index: idx,
      id: leg.id,
      inputMicroUnits: parsedMicros[idx].toString(),
      baseMinor: baseMinors[idx].toString(),
      fractionalMicroUnits: fracMicros[idx].toString(),
      carryoverAppliedMinor: adjustments[idx].toString(),
      settledMinor: settledMinor.toString(),
      settledDecimal: formatMinorToDecimal(settledMinor, scale),
    };
  });

  const canonicalPayload = JSON.stringify({
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    tenantId,
    batchId,
    currency,
    scale,
    prevMicroRegister: prevMicro.toString(),
    releasedMinor: releasedMinor.toString(),
    nextMicroRegister: nextMicro.toString(),
    settledTotalMinor: settledTotalMinor.toString(),
    legs: settledLegs,
  });

  const payloadBytes = new TextEncoder().encode(canonicalPayload);
  const headerBuffer = new ArrayBuffer(32);
  const view = new DataView(headerBuffer);
  view.setUint32(0, FPP_MAGIC, true);
  view.setUint16(4, FPP_VERSION, true);
  view.setUint8(6, MODE_MICRO_PARITY_BRIDGE);
  view.setUint8(7, scale);
  view.setUint32(8, settledLegs.length, true);
  view.setBigInt64(12, settledTotalMinor, true);
  view.setBigInt64(20, nextMicro, true);
  view.setUint32(28, payloadBytes.length, true);

  const headerBytes = new Uint8Array(headerBuffer);
  const headerHex = bytesToHex(headerBytes);
  const sha256Provenance = await computeSha256Hex(headerBytes, payloadBytes);

  await env.FPP_LEDGER.batch([
    env.FPP_LEDGER.prepare(
      `INSERT INTO tenant_parity_registers (tenant_id, currency, scale, micro_units, total_batches, updated_at)
       VALUES (?1, ?2, ?3, ?4, 1, ?5)
       ON CONFLICT(tenant_id, currency) DO UPDATE SET
         micro_units = excluded.micro_units,
         total_batches = tenant_parity_registers.total_batches + 1,
         updated_at = excluded.updated_at`
    ).bind(tenantId, currency, scale, Number(nextMicro), nowUtc),

    env.FPP_LEDGER.prepare(
      `INSERT INTO sealed_clearing_batches (
         batch_id, tenant_id, currency, scale, leg_count,
         settled_total_minor, prev_micro_units, released_minor, next_micro_units,
         header_hex, sha256_provenance, created_at
       ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`
    ).bind(
      batchId,
      tenantId,
      currency,
      scale,
      settledLegs.length,
      settledTotalMinor.toString(),
      Number(prevMicro),
      releasedMinor.toString(),
      Number(nextMicro),
      headerHex,
      sha256Provenance,
      nowUtc
    ),

    env.FPP_LEDGER.prepare(
      `INSERT INTO billing_metering_ledger (tenant_id, billing_period, verified_calls, verified_legs, updated_at)
       VALUES (?1, ?2, 1, ?3, ?4)
       ON CONFLICT(tenant_id, billing_period) DO UPDATE SET
         verified_calls = billing_metering_ledger.verified_calls + 1,
         verified_legs = billing_metering_ledger.verified_legs + excluded.verified_legs,
         updated_at = excluded.updated_at`
    ).bind(tenantId, billingPeriod, settledLegs.length, nowUtc),
  ]);

  return {
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    tenantId,
    batchId,
    currency,
    scale,
    prevMicroRegister: prevMicro.toString(),
    releasedMinor: releasedMinor.toString(),
    nextMicroRegister: nextMicro.toString(),
    settledTotalMinor: settledTotalMinor.toString(),
    settledTotalDecimal: formatMinorToDecimal(settledTotalMinor, scale),
    legs: settledLegs,
    headerHex,
    sha256Provenance,
    timestampUtc: nowUtc,
  };
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Payment-Proof, Mcp-Method, Mcp-Name",
      ...extraHeaders,
    },
  });
}

const CONSOLE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>FPP-08-REV2 | Zero-Custody DI Clearing Bridge</title>
<style>
  body{background:#0B0F17;color:#E2E8F0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;margin:0;padding:24px}
  .wrap{max-width:980px;margin:0 auto}
  h1{font-size:18px;color:#38BDF8;margin:0 0 6px}
  .sub{font-size:12px;color:#94A3B8;margin-bottom:20px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
  .card{background:#111827;border:1px solid #1E293B;border-radius:8px;padding:16px}
  label{display:block;font-size:11px;color:#94A3B8;margin:8px 0 4px}
  input,textarea{width:100%;box-sizing:border-box;background:#0B0F17;color:#F8FAFC;border:1px solid #334155;border-radius:4px;padding:8px;font-family:inherit;font-size:12px}
  button{background:#0284C7;color:#FFF;border:none;border-radius:4px;padding:10px 14px;font-family:inherit;font-size:12px;cursor:pointer;margin-top:12px;font-weight:600}
  button:hover{background:#0369A1}
  pre{background:#020617;border:1px solid #1E293B;border-radius:6px;padding:12px;font-size:11px;overflow-x:auto;color:#34D399;white-space:pre-wrap;word-break:break-all}
  @media(max-width:760px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
  <h1>CMSI-FPP AUTONOMOUS DI CLEARING BRIDGE (REV 8)</h1>
  <div class="sub">Docket: DAT-IP-2026-FPP-08-REV2 | Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5) | Zero-Custody Parity Engine</div>
  <div class="grid">
    <div class="card">
      <strong>1. Execute Deterministic Clearing Frame</strong>
      <label>Tenant ID</label>
      <input id="tenantId" value="TENANT-DEMO-01"/>
      <label>Currency & Scale</label>
      <input id="currency" value="USD"/>
      <label>Legs JSON (id, rawDecimal)</label>
      <textarea id="legs" rows="7">[
  {"id": "ESCROW_A", "rawDecimal": "33.3340"},
  {"id": "ESCROW_B", "rawDecimal": "33.3340"},
  {"id": "FEE_POOL", "rawDecimal": "33.3340"}
]</textarea>
      <label>Optional Bearer Key</label>
      <input id="apiKey" type="password" placeholder="Leave blank if open"/>
      <button onclick="runBalance()">Balance & Seal Frame</button>
    </div>
    <div class="card">
      <strong>2. Verify FRE 902(14) Digest / Export Billing</strong>
      <label>SHA-256 Provenance Hash</label>
      <input id="verifyHash" placeholder="Auto-populated after balance run"/>
      <button onclick="runVerify()">Verify Hash on D1</button>
      <button onclick="exportCsv()" style="background:#0F766E;margin-left:8px">Export QBOA Billing CSV</button>
      <label>Sealed Output / Audit Proof</label>
      <pre id="out">Ready. Click "Balance & Seal Frame" to test micro-unit carryover.</pre>
    </div>
  </div>
</div>
<script>
async function runBalance(){
  const headers={'Content-Type':'application/json'};
  const k=document.getElementById('apiKey').value.trim();
  if(k) headers['Authorization']='Bearer '+k;
  const payload={
    tenantId:document.getElementById('tenantId').value.trim(),
    currency:document.getElementById('currency').value.trim(),
    scale:2,
    legs:JSON.parse(document.getElementById('legs').value)
  };
  const r=await fetch('/v1/balance',{method:'POST',headers,body:JSON.stringify(payload)});
  const data=await r.json();
  if(data.sha256Provenance) document.getElementById('verifyHash').value=data.sha256Provenance;
  document.getElementById('out').textContent=JSON.stringify(data,null,2);
}
async function runVerify(){
  const h=document.getElementById('verifyHash').value.trim();
  const r=await fetch('/v1/verify/'+encodeURIComponent(h));
  document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2);
}
async function exportCsv(){
  const headers={};
  const k=document.getElementById('apiKey').value.trim();
  if(k) headers['Authorization']='Bearer '+k;
  const t=encodeURIComponent(document.getElementById('tenantId').value.trim());
  const p=new Date().toISOString().slice(0,7);
  const r=await fetch('/v1/billing/export?tenantId='+t+'&period='+p+'&format=csv',{headers});
  document.getElementById('out').textContent=await r.text();
}
</script>
</body>
</html>`;

async function handleInnerFetch(request: Request, env: Env): Promise<Response> {
  const publicOrAuthGate = await handlePublicDiscoveryAndWebhook(request, env as any);
  if (publicOrAuthGate instanceof Response) return publicOrAuthGate;
  request = publicOrAuthGate;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Payment-Proof, Mcp-Method, Mcp-Name",
      },
    });
  }

  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/") {
    return new Response(CONSOLE_HTML, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"
      },
    });
  }

  if (request.method === "GET" && url.pathname.startsWith("/v1/verify/")) {
    const hash = url.pathname.replace("/v1/verify/", "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      return jsonResponse({ verified: false, error: "Invalid SHA-256 hex digest: expected 64 hexadecimal characters" }, 400);
    }
    const row = await env.FPP_LEDGER.prepare(
      `SELECT batch_id, currency, scale, leg_count, settled_total_minor,
              prev_micro_units, released_minor, next_micro_units,
              header_hex, sha256_provenance, created_at
       FROM sealed_clearing_batches WHERE sha256_provenance = ?1`
    )
      .bind(hash)
      .first();

    if (!row) return jsonResponse({ verified: false, error: "Digest not found" }, 404);
    return jsonResponse({ verified: true, docket: DOCKET_ID, record: row });
  }

  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();
  const paymentProof = request.headers.get("X-Payment-Proof");
  let hasValidBearer = false;
  if (env.API_SHARED_KEY && token) {
    const [tokenDigest, masterDigest] = await Promise.all([
      sha256StringHex(token),
      sha256StringHex(env.API_SHARED_KEY),
    ]);
    hasValidBearer = timingSafeEqualHex(tokenDigest, masterDigest);
  }

  if (!hasValidBearer) {
    if (env.REQUIRE_PAYMENT_GATE === "true" && !paymentProof) {
      const unitMicroUsd = env.UNIT_PRICE_MICRO_USD || "5000";
      return jsonResponse(
        {
          error: "Payment Required",
          docket: DOCKET_ID,
          unitPriceMicroUsd: unitMicroUsd,
          settlementRail: env.LIGHTNING_NODE_ENDPOINT || "https://directaccessadvisory.com",
          instruction: "Provide Bearer token or attach X-Payment-Proof preimage/receipt header.",
        },
        402,
        {
          "WWW-Authenticate": `L402 realm="FPP-08-REV2", price_micro_usd="${unitMicroUsd}"`,
        }
      );
    }
    if (env.API_SHARED_KEY && env.REQUIRE_PAYMENT_GATE !== "true") {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }
  }

  try {
    if (request.method === "GET" && url.pathname === "/v1/billing/export") {
      const tenantId = url.searchParams.get("tenantId")?.trim();
      const period = (url.searchParams.get("period") || new Date().toISOString().slice(0, 7)).trim();
      const format = (url.searchParams.get("format") || "json").trim().toLowerCase();
      const unitMicroUsd = BigInt(env.UNIT_PRICE_MICRO_USD || "5000");

      const query = tenantId
        ? env.FPP_LEDGER.prepare(
            "SELECT tenant_id, billing_period, verified_calls, verified_legs, updated_at FROM billing_metering_ledger WHERE tenant_id = ?1 AND billing_period = ?2"
          ).bind(tenantId, period)
        : env.FPP_LEDGER.prepare(
            "SELECT tenant_id, billing_period, verified_calls, verified_legs, updated_at FROM billing_metering_ledger WHERE billing_period = ?1"
          ).bind(period);

      const rows = await query.all<{
        tenant_id: string;
        billing_period: string;
        verified_calls: number;
        verified_legs: number;
        updated_at: string;
      }>();

      const items = (rows.results || []).map((r) => {
        const feeMicroUsd = BigInt(r.verified_calls) * unitMicroUsd;
        const feeCents = roundHalfEvenRational(feeMicroUsd, 10000n);
        return {
          tenantId: r.tenant_id,
          billingPeriod: r.billing_period,
          verifiedCalls: r.verified_calls,
          verifiedLegs: r.verified_legs,
          feeCents: feeCents.toString(),
          feeUsd: formatMinorToDecimal(feeCents, 2),
          updatedAt: r.updated_at,
        };
      });

      if (format === "csv") {
        const lines = [
          "JournalNo,JournalDate,AccountName,Debits,Credits,Description,Name",
        ];
        const journalDate = `${period}-28`;
        for (const item of items) {
          const jNo = `FPP-${item.billingPeriod}-${item.tenantId}`;
          const desc = `Deterministic Clearing Bridge (${item.verifiedCalls} frames / ${item.verifiedLegs} legs) - ${DOCKET_ID}`;
          lines.push(
            `"${jNo}","${journalDate}","Automated Clearing & Reconciliation Fee","${item.feeUsd}","","${desc}","Direct Access Technologies LLC"`
          );
          lines.push(
            `"${jNo}","${journalDate}","Accounts Payable","","${item.feeUsd}","${desc}","Direct Access Technologies LLC"`
          );
        }
        return new Response(lines.join("\n"), {
          status: 200,
          headers: {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": `attachment; filename="qboa_fpp_billing_${period}.csv"`,
          },
        });
      }

      return jsonResponse({ docket: DOCKET_ID, entity: ENTITY_ID, period, items });
    }

    if (request.method === "POST" && url.pathname === "/v1/balance") {
      const body = (await request.json()) as BalanceRequest;
      const result = await executeBalanceFrame(env, body);
      return jsonResponse(result, 200);
    }

    if (request.method === "POST" && url.pathname === "/mcp") {
      const rpc = (await request.json()) as {
        jsonrpc: "2.0";
        id: string | number | null;
        method: string;
        params?: Record<string, unknown>;
      };

      if (rpc.method === "initialize") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: "2024-11-05",
            serverInfo: { name: "fpp-clearing-bridge", version: "8.0.0" },
            capabilities: { tools: {} },
          },
        });
      }

      if (rpc.method === "tools/list") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: [
              {
                name: "balance_ledger_frame",
                description:
                  "Eliminates multi-leg payout rounding drift and sub-cent penny variance across marketplace splits, Stripe Connect payouts, and QuickBooks Online reconciliation using zero-float integer math, non-negative parity carryover, and FRE 902(14) SHA-256 audit proofs.",
                inputSchema: {
                  type: "object",
                  required: ["tenantId", "legs"],
                  properties: {
                    tenantId: { type: "string" },
                    batchId: { type: "string" },
                    currency: { type: "string", default: "USD" },
                    scale: { type: "integer", default: 2 },
                    legs: {
                      type: "array",
                      items: {
                        type: "object",
                        required: ["id", "rawDecimal"],
                        properties: {
                          id: { type: "string" },
                          rawDecimal: { type: "string" },
                        },
                      },
                    },
                  },
                },
              },
            ],
          },
        });
      }

      if (rpc.method === "tools/call") {
        const params = rpc.params as { name?: string; arguments?: BalanceRequest } | undefined;
        if (params?.name !== "balance_ledger_frame" || !params.arguments) {
          return jsonResponse({
            jsonrpc: "2.0",
            id: rpc.id,
            error: { code: -32602, message: "Unknown tool or missing arguments" },
          });
        }
        const result = await executeBalanceFrame(env, params.arguments);
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(result) }],
          },
        });
      }

      return jsonResponse({
        jsonrpc: "2.0",
        id: rpc.id,
        error: { code: -32601, message: `Method not found: ${rpc.method}` },
      });
    }

    return jsonResponse({ error: "Route not found" }, 404);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Internal clearing error";
    return jsonResponse({ error: message }, 400);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const response = await handleInnerFetch(request, env);
    return applySecurityHeaders(response);
  },
};
