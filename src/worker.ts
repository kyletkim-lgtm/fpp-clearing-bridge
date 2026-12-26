import { handlePublicDiscoveryAndWebhook, refundIfFailedMeteredCall } from "./discovery_billing";
import { handleStripeEgressHealth, handleX402CdpHealth, tryMppChallengeForRequest } from "./mpp_gate";
export interface Env {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY?: string;
  REQUIRE_PAYMENT_GATE?: string;
  UNIT_PRICE_MICRO_USD?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_BUSINESS_PROFILE_ID?: string;
  MPP_SECRET_KEY?: string;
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

function executePackCmsiFppFrame(args: {
  mode?: number;
  scale?: number;
  encoding?: string;
  values: number[];
}) {
  if (!Array.isArray(args.values) || args.values.length === 0 || args.values.length > 2048) {
    throw new Error("values array must contain between 1 and 2048 numeric samples");
  }
  const mode = args.mode ?? MODE_MICRO_PARITY_BRIDGE;
  if (!Number.isInteger(mode) || mode < 0 || mode > 255) {
    throw new Error("mode must be an integer between 0 and 255");
  }
  const scale = args.scale ?? 2;
  if (!Number.isInteger(scale) || scale < 0 || scale > 8) {
    throw new Error("scale must be an integer between 0 and 8");
  }
  const encoding = (args.encoding || "Q1.15").trim().toUpperCase();
  if (encoding !== "Q1.15" && encoding !== "UQ1.7") {
    throw new Error("encoding must be 'Q1.15' or 'UQ1.7'");
  }

  const packedBytes = encoding === "Q1.15"
    ? new Uint8Array(args.values.length * 2)
    : new Uint8Array(args.values.length);
  const packView = new DataView(packedBytes.buffer);
  let sumFixed = 0n;

  for (let i = 0; i < args.values.length; i++) {
    const v = Number(args.values[i]);
    if (!Number.isFinite(v)) throw new Error(`Invalid numeric value at index ${i}`);
    if (encoding === "Q1.15") {
      const clamped = Math.max(-1.0, Math.min(32767 / 32768, v));
      const q = Math.round(clamped * 32768);
      const i16 = Math.max(-32768, Math.min(32767, q));
      packView.setInt16(i * 2, i16, true);
      sumFixed += BigInt(i16);
    } else {
      const clamped = Math.max(0.0, Math.min(255 / 128, v));
      const uq = Math.round(clamped * 128);
      const u8 = Math.max(0, Math.min(255, uq));
      packView.setUint8(i, u8);
      sumFixed += BigInt(u8);
    }
  }

  const headerBuf = new ArrayBuffer(32);
  const hView = new DataView(headerBuf);
  hView.setUint32(0, FPP_MAGIC, true);
  hView.setUint16(4, FPP_VERSION, true);
  hView.setUint8(6, mode);
  hView.setUint8(7, scale);
  hView.setUint32(8, args.values.length, true);
  hView.setBigInt64(12, sumFixed, true);
  hView.setBigInt64(20, 0n, true);
  hView.setUint32(28, packedBytes.length, true);

  const headerBytes = new Uint8Array(headerBuf);
  const headerHex = bytesToHex(headerBytes);
  const payloadHex = bytesToHex(packedBytes);
  const rawFloatBytes = args.values.length * 8;
  const wireBytes = 32 + packedBytes.length;

  return {
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    solverNode: "NODE_2_CMSI_FPP_WIRE_COMPACTION",
    magicHex: "0x434D5349",
    versionHex: "0x0008",
    mode,
    scale,
    encoding,
    sampleCount: args.values.length,
    rawFloat64Bytes: rawFloatBytes,
    compactedWireBytes: wireBytes,
    compressionRatio: Number((rawFloatBytes / wireBytes).toFixed(4)),
    headerHex,
    payloadHex,
    frameHex: headerHex + payloadHex,
  };
}

function executeComputeMet13Lattice(args: {
  radius?: number;
  phiOrder?: number;
  center?: [number, number, number];
}) {
  const radius = args.radius ?? 1.0;
  if (!Number.isFinite(radius) || radius <= 0 || radius > 1e6) {
    throw new Error("radius must be a positive number <= 1000000");
  }
  const phiOrder = args.phiOrder ?? 1;
  if (!Number.isInteger(phiOrder) || phiOrder < 0 || phiOrder > 12) {
    throw new Error("phiOrder must be an integer between 0 and 12");
  }
  const center = Array.isArray(args.center) && args.center.length === 3
    ? args.center.map((c) => Number(c))
    : [0, 0, 0];
  if (center.some((c) => !Number.isFinite(c))) {
    throw new Error("center must be a 3-element numeric array [x, y, z]");
  }

  const PHI = (1 + Math.sqrt(5)) / 2;
  const scaledR = radius * Math.pow(PHI, phiOrder);
  const norm = Math.sqrt(1 + PHI * PHI);
  const a = scaledR / norm;
  const b = (scaledR * PHI) / norm;

  const rawVertices: Array<[string, [number, number, number]]> = [
    ["MET13-00-ORIGIN", [0, 0, 0]],
    ["MET13-01", [0, a, b]],
    ["MET13-02", [0, -a, b]],
    ["MET13-03", [0, a, -b]],
    ["MET13-04", [0, -a, -b]],
    ["MET13-05", [a, b, 0]],
    ["MET13-06", [-a, b, 0]],
    ["MET13-07", [a, -b, 0]],
    ["MET13-08", [-a, -b, 0]],
    ["MET13-09", [b, 0, a]],
    ["MET13-10", [-b, 0, a]],
    ["MET13-11", [b, 0, -a]],
    ["MET13-12", [-b, 0, -a]],
  ];

  const nodes = rawVertices.map(([id, [vx, vy, vz]], index) => ({
    index,
    id,
    coordinates: [
      Number((center[0] + vx).toFixed(8)),
      Number((center[1] + vy).toFixed(8)),
      Number((center[2] + vz).toFixed(8)),
    ],
  }));

  return {
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    solverNode: "NODE_3_MET13_VOLUMETRIC_LATTICE",
    phi: Number(PHI.toFixed(12)),
    phiOrder,
    baseRadius: radius,
    effectiveRadius: Number(scaledR.toFixed(8)),
    center,
    boundingBox: {
      min: [
        Number((center[0] - b).toFixed(8)),
        Number((center[1] - b).toFixed(8)),
        Number((center[2] - b).toFixed(8)),
      ],
      max: [
        Number((center[0] + b).toFixed(8)),
        Number((center[1] + b).toFixed(8)),
        Number((center[2] + b).toFixed(8)),
      ],
    },
    nodeCount: nodes.length,
    nodes,
  };
}

async function executeAttestFre90214(
  env: Env,
  args: { tenantId: string; recordId?: string; canonicalPayload: string }
) {
  const tenantId = args.tenantId?.trim();
  if (!tenantId) throw new Error("tenantId is required");
  if (typeof args.canonicalPayload !== "string" || args.canonicalPayload.trim().length === 0) {
    throw new Error("canonicalPayload must be a non-empty string");
  }

  const recordId = args.recordId?.trim() || `P4T-902-${crypto.randomUUID()}`;
  const nowUtc = new Date().toISOString();
  const envelope = JSON.stringify({
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    standard: "FRE_902_14",
    tenantId,
    recordId,
    canonicalPayload: args.canonicalPayload,
  });

  const payloadBytes = new TextEncoder().encode(envelope);
  const headerBuf = new ArrayBuffer(32);
  const view = new DataView(headerBuf);
  view.setUint32(0, FPP_MAGIC, true);
  view.setUint16(4, FPP_VERSION, true);
  view.setUint8(6, 0x09);
  view.setUint8(7, 0);
  view.setUint32(8, 0, true);
  view.setBigInt64(12, 0n, true);
  view.setBigInt64(20, 0n, true);
  view.setUint32(28, payloadBytes.length, true);

  const headerBytes = new Uint8Array(headerBuf);
  const headerHex = bytesToHex(headerBytes);
  const sha256Provenance = await computeSha256Hex(headerBytes, payloadBytes);

  await env.FPP_LEDGER.prepare(
    `INSERT INTO sealed_clearing_batches (
       batch_id, tenant_id, currency, scale, leg_count,
       settled_total_minor, prev_micro_units, released_minor, next_micro_units,
       header_hex, sha256_provenance, created_at
     ) VALUES (?1, ?2, 'ATTEST', 0, 0, '0', 0, '0', 0, ?3, ?4, ?5)
     ON CONFLICT(batch_id) DO NOTHING`
  ).bind(recordId, tenantId, headerHex, sha256Provenance, nowUtc).run();

  return {
    docket: DOCKET_ID,
    entity: ENTITY_ID,
    solverNode: "NODE_5_FRE_902_14_PROVENANCE_SEAL",
    standard: "FRE 902(14) Certified Electronic Record",
    tenantId,
    recordId,
    headerHex,
    sha256Provenance,
    publicVerifyUrl: `https://api.directaccessadvisory.com/v1/verify/${sha256Provenance}`,
    timestampUtc: nowUtc,
  };
}
function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Payment-Proof, Stripe-Signature, Mcp-Method, Mcp-Name, MCP-Protocol-Version",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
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
  const stripeHealth = await handleStripeEgressHealth(request, env as any);
  if (stripeHealth) return stripeHealth;
  const x402Health = await handleX402CdpHealth(request, env as any);
  if (x402Health) return x402Health;
  const mppPreGate = await tryMppChallengeForRequest(request, env as any, async (rawBody: string) => {
    const mppHeaders = new Headers(request.headers);
    mppHeaders.delete("X-FPP-Authenticated-Tenant");
    mppHeaders.delete("X-FPP-Debited-Key-Hash");
    mppHeaders.delete("X-FPP-Debited-Micro-Units");
    if (env.API_SHARED_KEY) {
      mppHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
    }
    mppHeaders.set("X-FPP-Authenticated-Tenant", "mpp_spt_verified");
    const mppReq = new Request(request.url, {
      method: request.method,
      headers: mppHeaders,
      body: rawBody,
    });
    return handleProtectedRoutes(mppReq, env);
  });
  if (mppPreGate) return mppPreGate;
  const publicOrAuthGate = await handlePublicDiscoveryAndWebhook(request, env as any);
  if (publicOrAuthGate instanceof Response) return publicOrAuthGate;
  const gatedReq = publicOrAuthGate;
  const res = await handleProtectedRoutes(gatedReq, env);
  return refundIfFailedMeteredCall(env as any, gatedReq, res);
}

async function handleProtectedRoutes(request: Request, env: Env): Promise<Response> {

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Payment-Proof, Stripe-Signature, Mcp-Method, Mcp-Name, MCP-Protocol-Version",
      },
    });
  }

  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/") {
    return new Response(CONSOLE_HTML, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, no-transform"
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

  const _preAuthHeader = request.headers.get("Authorization") || "";
  if (!_preAuthHeader && request.method === "POST" && url.pathname === "/mcp") {
    try {
      const rpcPreview = (await request.clone().json()) as {
        jsonrpc?: string;
        id?: string | number | null;
        method?: string;
        params?: { name?: string; arguments?: Record<string, unknown> };
      };
      const toolName = rpcPreview?.params?.name;
      const isSmoke =
        rpcPreview?.method === "tools/call" &&
        (toolName === "fpp_smoke_test" ||
          (toolName === "balance_ledger_frame" && rpcPreview?.params?.arguments?.smokeTest === true));
      if (isSmoke) {
        const ip = request.headers.get("CF-Connecting-IP") || "anon";
        const g = globalThis as unknown as { __fppSmokeHits?: Map<string, { n: number; t: number }> };
        if (!g.__fppSmokeHits) g.__fppSmokeHits = new Map();
        const now = Date.now();
        const rec = g.__fppSmokeHits.get(ip);
        if (!rec || now - rec.t > 60_000) {
          g.__fppSmokeHits.set(ip, { n: 1, t: now });
        } else if (rec.n >= 5) {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: rpcPreview.id ?? null,
              error: { code: -32005, message: "Smoke test rate limit reached (5/min). Purchase a Series A pack to run live metered calls." },
            },
            429
          );
        } else {
          rec.n += 1;
        }
        const rawLegs = Array.isArray(rpcPreview?.params?.arguments?.legs)
          ? (rpcPreview.params.arguments.legs as Array<{ id?: string; rawDecimal?: string }>).slice(0, 3)
          : [
              { id: "ESCROW_A", rawDecimal: "33.3340" },
              { id: "ESCROW_B", rawDecimal: "33.3340" },
              { id: "FEE_POOL", rawDecimal: "33.3340" },
            ];
        const previewHash = await sha256StringHex(`SANDBOX_SMOKE_TEST|${JSON.stringify(rawLegs)}`);
        const smokeResult = {
          mode: "sandbox_smoke_test",
          serviceVersion: "8.2.2",
          zeroWriteConfirmed: true,
          note: "Zero-write in-memory preview (max 3 legs). For live clearing & FRE 902(14) sealing, use prepaid Bearer dat_live_* ($0.005/call via $25 entry pack = 5,000 calls), Base USDC x402 v2 ($0.01/call via PAYMENT-SIGNATURE), or Stripe SPT ($0.50/call via WWW-Authenticate: Payment).",
          currency: String(rpcPreview?.params?.arguments?.currency || "USD"),
          legsReceived: rawLegs.length,
          legs: rawLegs,
          previewDigest: previewHash,
          productionSeal: false,
          paymentRails: {
            prepaidBearer: {
              entryPackUsd: 25,
              callsIncluded: 5000,
              effectiveRateUsdPerCall: 0.005,
              checkoutUrl: "https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a",
            },
            x402BaseUsdc: {
              protocol: "x402-v2-exact",
              network: "eip155:8453",
              asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              priceUsd: 0.01,
              amountAtomic: "10000",
              headerSignature: "PAYMENT-SIGNATURE",
            },
            stripeSpt: {
              priceUsd: 0.5,
              headerChallenge: "WWW-Authenticate",
            },
          },
          transferabilityRights: {
            model: "issuer_cleared_cost_recovery",
            atomicReKeying: true,
            greyMarketProxyRisk: "none_direct_edge_only",
            passiveTamperLogging: true,
            zeroCustody: true,
            note: "Unused pack balances can be reassigned to a new holder via atomic re-keying (old key revoked immediately, fresh key issued, title hash-chained in D1).",
          },
        };
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpcPreview.id ?? null,
          result: { content: [{ type: "text", text: JSON.stringify(smokeResult) }] },
        });
      }
    } catch {}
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

  const isProtectedPath =
    url.pathname === "/v1/billing/export" ||
    url.pathname === "/v1/balance" ||
    url.pathname === "/mcp";
  if (!isProtectedPath) {
    return jsonResponse({ error: "Not Found" }, 404);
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
          "Access-Control-Allow-Origin": "*",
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
      const authTenant = request.headers.get("X-FPP-Authenticated-Tenant")?.trim();
      const requestedTenant = url.searchParams.get("tenantId")?.trim();
      if (authTenant && requestedTenant && requestedTenant !== authTenant) {
        return jsonResponse({ error: "Forbidden: tenantId does not match authenticated API key" }, 403);
      }
      const tenantId = authTenant || requestedTenant;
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
        const reqProto =
          (rpc.params && typeof rpc.params.protocolVersion === "string"
            ? rpc.params.protocolVersion
            : request.headers.get("MCP-Protocol-Version")) || "2025-11-25";
        const supportedProtos = ["2026-07-28", "2025-11-25", "2025-06-18", "2024-11-05"];
        const negotiatedProto = supportedProtos.includes(reqProto) ? reqProto : "2025-11-25";
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: negotiatedProto,
            serverInfo: { name: "fpp-clearing-bridge", version: "8.2.2" },
            capabilities: { tools: { listChanged: false } },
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
                name: "fpp_smoke_test",
                title: "Free Zero-Write Smoke Test (Up to 3 Legs)",
                description:
                  "Unauthenticated, rate-limited (5/min) zero-write sandbox preview proving deterministic MCP output and displaying live payment rails (prepaid Bearer $25 = 5,000 calls at $0.005/call with atomic transferable-key rights, Base USDC x402 v2 at $0.01/call, or Stripe SPT at $0.50/call) before checkout.",
                annotations: {
                  title: "Free Zero-Write Smoke Test",
                  readOnlyHint: true,
                  destructiveHint: false,
                  idempotentHint: true,
                  openWorldHint: false,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    currency: { type: "string", default: "USD" },
                    legs: {
                      type: "array",
                      maxItems: 3,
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
              {
                name: "balance_ledger_frame",
                title: "Balance Multi-Leg Ledger Frame (Node 1: Atomic Financial EDI)",
                description:
                  "Eliminates multi-leg payout rounding drift and sub-cent penny variance across marketplace splits, Stripe Connect payouts, and QuickBooks Online reconciliation using zero-float integer math, non-negative parity carryover, and FRE 902(14) SHA-256 audit proofs.",
                annotations: {
                  title: "Balance Multi-Leg Ledger Frame",
                  readOnlyHint: false,
                  destructiveHint: false,
                  idempotentHint: false,
                  openWorldHint: false,
                },
                inputSchema: {
                  type: "object",
                  required: ["tenantId", "legs"],
                  properties: {
                    tenantId: {
                      type: "string",
                      description: "Unique tenant or merchant identifier whose cross-batch micro-unit parity register is maintained (e.g., 'TENANT-DEMO-01').",
                    },
                    batchId: {
                      type: "string",
                      description: "Optional audit batch identifier (auto-generated as 'FPP-<UUID>' if omitted).",
                    },
                    currency: {
                      type: "string",
                      default: "USD",
                      description: "Three-letter ISO-4217 currency code for the clearing frame (defaults to 'USD').",
                    },
                    scale: {
                      type: "integer",
                      default: 2,
                      minimum: 0,
                      maximum: 8,
                      description: "Number of minor decimal places for settlement rounding, from 0 to 8 (defaults to 2 for cents).",
                    },
                    legs: {
                      type: "array",
                      minItems: 1,
                      description: "Ordered array of one or more disbursement or ledger legs whose sub-minor fractional remainders are reconciled via non-negative parity carryover.",
                      items: {
                        type: "object",
                        description: "Individual payout or ledger leg entry with unique leg ID and exact decimal string.",
                        required: ["id", "rawDecimal"],
                        properties: {
                          id: {
                            type: "string",
                            description: "Unique identifier for the individual payout or ledger leg (e.g., 'ESCROW_A').",
                          },
                          rawDecimal: {
                            type: "string",
                            description: "Exact unrounded decimal amount as a string (e.g., '33.3340') to prevent IEEE-754 floating-point drift.",
                          },
                        },
                      },
                    },
                  },
                },
              },
              {
                name: "pack_cmsi_fpp_frame",
                title: "Pack CMSI-FPP 32-Byte Telemetry Frame (Node 2: Wire Compaction)",
                description:
                  "Compacts normalized numeric vectors into a canonical 32-byte Little-Endian CMSI-FPP micro-header (Magic=0x434D5349, Ver=0x0008) paired with Q1.15 or UQ1.7 fixed-point payload bytes for ultra-low-bandwidth swarm and edge telemetry.",
                annotations: {
                  title: "Pack CMSI-FPP 32-Byte Telemetry Frame",
                  readOnlyHint: true,
                  destructiveHint: false,
                  idempotentHint: true,
                  openWorldHint: false,
                },
                inputSchema: {
                  type: "object",
                  required: ["values"],
                  properties: {
                    values: {
                      type: "array",
                      minItems: 1,
                      maxItems: 2048,
                      description: "Ordered numeric samples in [-1.0, 0.99997] for Q1.15 or [0.0, 1.992] for UQ1.7.",
                      items: { type: "number", description: "Normalized floating-point sample to quantize." },
                    },
                    encoding: {
                      type: "string",
                      default: "Q1.15",
                      enum: ["Q1.15", "UQ1.7"],
                      description: "Fixed-point quantization format: 'Q1.15' (signed 16-bit LE) or 'UQ1.7' (unsigned 8-bit).",
                    },
                    mode: {
                      type: "integer",
                      default: 7,
                      minimum: 0,
                      maximum: 255,
                      description: "CMSI-FPP protocol mode byte (0-255, defaults to 7).",
                    },
                    scale: {
                      type: "integer",
                      default: 2,
                      minimum: 0,
                      maximum: 8,
                      description: "Decimal scale metadata byte embedded in header offset 7 (0-8, defaults to 2).",
                    },
                  },
                },
              },
              {
                name: "compute_met13_lattice",
                title: "Compute MET-13 / Phi Volumetric Lattice (Node 3: Spatial Geometry)",
                description:
                  "Generates the deterministic 13-node Metatron / icosahedral volumetric coordinate lattice and axis-aligned bounding tensor scaled by powers of the Golden Ratio (phi) around a 3D origin.",
                annotations: {
                  title: "Compute MET-13 / Phi Volumetric Lattice",
                  readOnlyHint: true,
                  destructiveHint: false,
                  idempotentHint: true,
                  openWorldHint: false,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    radius: {
                      type: "number",
                      default: 1.0,
                      description: "Base circumradius of the 13-node lattice before Golden Ratio scaling (defaults to 1.0).",
                    },
                    phiOrder: {
                      type: "integer",
                      default: 1,
                      minimum: 0,
                      maximum: 12,
                      description: "Integer exponent k for phi^k fractal radial scaling (0-12, defaults to 1).",
                    },
                    center: {
                      type: "array",
                      minItems: 3,
                      maxItems: 3,
                      default: [0, 0, 0],
                      description: "Three-element [x, y, z] origin coordinates for the lattice center.",
                      items: { type: "number", description: "Cartesian coordinate component." },
                    },
                  },
                },
              },
              {
                name: "attest_fre_902_14",
                title: "Mint FRE 902(14) Cryptographic Provenance Seal (Node 5: Provenance)",
                description:
                  "Seals any canonical string or JSON payload under a 32-byte CMSI-FPP micro-header and SHA-256 digest in the D1 provenance ledger, returning a zero-auth public verification URL under Federal Rule of Evidence 902(14).",
                annotations: {
                  title: "Mint FRE 902(14) Cryptographic Provenance Seal",
                  readOnlyHint: false,
                  destructiveHint: false,
                  idempotentHint: true,
                  openWorldHint: false,
                },
                inputSchema: {
                  type: "object",
                  required: ["tenantId", "canonicalPayload"],
                  properties: {
                    tenantId: {
                      type: "string",
                      description: "Tenant or Digital Intelligence agent identifier owning the attested record.",
                    },
                    recordId: {
                      type: "string",
                      description: "Optional deterministic record identifier for idempotent sealing (auto-generated if omitted).",
                    },
                    canonicalPayload: {
                      type: "string",
                      description: "Canonicalized string or serialized JSON artifact to seal with SHA-256 provenance.",
                    },
                  },
                },
              },
            ],
          },
        });
      }

      if (rpc.method === "tools/call") {
        const params = rpc.params as { name?: string; arguments?: Record<string, unknown> } | undefined;
        if (!params?.name || !params.arguments) {
          return jsonResponse({
            jsonrpc: "2.0",
            id: rpc.id,
            error: { code: -32602, message: "Unknown tool or missing arguments" },
          });
        }
        let result: unknown;
        if (params.name === "balance_ledger_frame") {
          result = await executeBalanceFrame(env, params.arguments as unknown as BalanceRequest);
        } else if (params.name === "pack_cmsi_fpp_frame") {
          result = executePackCmsiFppFrame(params.arguments as any);
        } else if (params.name === "compute_met13_lattice") {
          result = executeComputeMet13Lattice(params.arguments as any);
        } else if (params.name === "attest_fre_902_14") {
          result = await executeAttestFre90214(env, params.arguments as any);
        } else {
          return jsonResponse({
            jsonrpc: "2.0",
            id: rpc.id,
            error: { code: -32602, message: `Unknown tool: ${params.name}` },
          });
        }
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
  async fetch(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const reqUrl = new URL(request.url);
    const reqPath = reqUrl.pathname;
    const isMcpPost = request.method === "POST" && reqPath === "/mcp";
    const isDiscoveryGet =
      (request.method === "GET" || request.method === "HEAD") &&
      (reqPath === "/.well-known/mcp.json" ||
        reqPath === "/.well-known/mcp/server-card.json" ||
        reqPath === "/.well-known/x402" ||
        reqPath === "/.well-known/x402.json" ||
        reqPath === "/.well-known/agent-card.json" ||
        reqPath === "/llms.txt" ||
        reqPath === "/ai.txt" ||
        reqPath === "/openapi.json" ||
        reqPath === "/robots.txt" ||
        reqPath === "/");
    const isFunnelApi =
      reqPath === "/v1/balance" ||
      reqPath === "/v1/billing/claim" ||
      reqPath === "/v1/billing/success" ||
      reqPath.startsWith("/v1/verify/");
    const isTrackedFunnel = isMcpPost || isDiscoveryGet || isFunnelApi;
    const cLen = Number(request.headers.get("Content-Length") || 0);
    const reqClone = isMcpPost && cLen <= 65536 ? request.clone() : null;

    const response = await handleInnerFetch(request, env);
    const out = applySecurityHeaders(response);

    if (ctx && typeof ctx.waitUntil === "function") {
      if (out.status === 401) {
        if (isTrackedFunnel) {
          ctx.waitUntil(
            Promise.all([
              __datRecord401Audit(request, env, out),
              __datRecordMcpTelemetry(reqClone, request, env, out.status, isMcpPost)
            ])
          );
        } else {
          reqClone?.body?.cancel().catch(() => {});
          ctx.waitUntil(__datRecord401Audit(request, env, out));
        }
      } else if (isTrackedFunnel) {
        ctx.waitUntil(__datRecordMcpTelemetry(reqClone, request, env, out.status, isMcpPost));
      } else {
        reqClone?.body?.cancel().catch(() => {});
      }
    } else {
      reqClone?.body?.cancel().catch(() => {});
    }
    return out;
  },
};

async function __datRecordMcpTelemetry(
  reqClone: Request | null,
  req: Request,
  env: Env,
  status: number,
  isMcpPost: boolean
): Promise<void> {
  try {
    const db = (env as unknown as { FPP_LEDGER?: D1Database }).FPP_LEDGER;
    if (!db) {
      reqClone?.body?.cancel().catch(() => {});
      return;
    }

    const u = new URL(req.url);
    const host = u.hostname.toLowerCase();
    const cf = ((req as unknown as { cf?: Record<string, unknown> }).cf) || {};
    const uaRaw = String(req.headers.get("User-Agent") || "").replace(/[\r\n\t]+/g, " ").trim();
    const asOrg = String(cf.asOrganization || "UNKNOWN").trim().slice(0, 120);
    const country = String(cf.country || "XX").slice(0, 8);
    const asn = Number(cf.asn || 0);
    const ip = String(req.headers.get("CF-Connecting-IP") || "anon");
    const nowMs = Date.now();
    const hitIso = new Date(nowMs).toISOString();
    const hitEpoch = Math.floor(nowMs / 1000);
    const dayKey = hitIso.slice(0, 10);

    const digestBuf = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`${ip}|${uaRaw.slice(0, 80)}|${dayKey}`)
    );
    const sessionKey = Array.from(new Uint8Array(digestBuf))
      .slice(0, 10)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    const botMatch = uaRaw.match(
      /([A-Za-z0-9._-]*(?:bot|Bot|BOT|probe|Probe|index|Index|client|Client|curl|PowerShell|python)[A-Za-z0-9._/-]*)/
    );
    const callerTag = (botMatch ? botMatch[1] : (uaRaw.slice(0, 28) || asOrg.slice(0, 28) || "anon"))
      .replace(/[^\x20-\x7E]/g, "")
      .trim()
      .slice(0, 40);

    const refHdr = String(req.headers.get("Referer") || "").replace(/[\r\n\t]+/g, " ").trim();
    const referrerSource = (refHdr || (isMcpPost ? `MCP / ${callerTag}` : `Discovery / ${callerTag}`)).slice(0, 120);

    const sessionCohort = /(?:PowerShell|curl|python-requests|Postman)/i.test(uaRaw)
      ? "SCRIPT_PROBE"
      : /(?:bot|probe|index|agent|crawler|spider)/i.test(uaRaw)
        ? "DI_MCP_EVALUATOR"
        : isMcpPost
          ? "DI_MCP_CLIENT"
          : "DI_DISCOVERY";

    let logPath = u.pathname.slice(0, 120);
    let gateLabel = "MCP Discovery Surface";

    if (isMcpPost && reqClone) {
      let rpcMethod = "unknown";
      let toolName = "";
      let isSmokeArg = false;
      try {
        const rawText = (await reqClone.text()).slice(0, 8192);
        const parsed = JSON.parse(rawText);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          if (typeof parsed.method === "string") {
            rpcMethod = parsed.method.replace(/[^A-Za-z0-9_/:.-]/g, "").slice(0, 48);
          }
          if (parsed.params && typeof parsed.params.name === "string") {
            toolName = parsed.params.name.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 48);
          }
          if (parsed.params?.arguments?.smokeTest === true) isSmokeArg = true;
        } else if (Array.isArray(parsed)) {
          rpcMethod = "batch";
        }
      } catch {}

      if (
        rpcMethod === "tools/call" &&
        (toolName === "fpp_smoke_test" || (toolName === "balance_ledger_frame" && isSmokeArg))
      ) {
        logPath = "/mcp#smoke:" + toolName;
        gateLabel = status === 429 ? "MCP Smoke 429" : status >= 400 ? "MCP Smoke " + status : "MCP Smoke Test";
      } else if (rpcMethod === "tools/call" && toolName) {
        logPath = "/mcp#call:" + toolName;
        gateLabel = status === 402 ? "MCP 402 Paywall" : status === 401 ? "MCP 401 Auth" : status >= 400 ? "MCP Call " + status : "MCP Tool Call";
      } else {
        logPath = "/mcp#" + rpcMethod;
        gateLabel = status === 402 ? "MCP 402 Paywall" : status >= 400 ? "MCP RPC " + status : (rpcMethod === "initialize" || rpcMethod === "tools/list" ? "MCP Discovery" : "MCP RPC");
      }
    } else if (isMcpPost) {
      logPath = "/mcp#oversized";
      gateLabel = "MCP Oversized " + status;
    } else if (u.pathname === "/v1/balance") {
      logPath = "/v1/balance";
      gateLabel = status === 402 ? "REST 402 Paywall" : status === 401 ? "REST 401 Auth" : status >= 400 ? "REST Balance " + status : "REST Balance OK";
    } else if (u.pathname === "/v1/billing/claim") {
      logPath = "/v1/billing/claim";
      gateLabel = status < 400 ? "Billing Claim OK" : "Billing Claim " + status;
    } else if (u.pathname === "/v1/billing/success") {
      logPath = "/v1/billing/success";
      gateLabel = status < 400 ? "Billing Success" : "Billing Success " + status;
    } else if (u.pathname.startsWith("/v1/verify/")) {
      logPath = "/v1/verify/:hash";
      gateLabel = status < 400 ? "FRE 902(14) Verify" : "Verify " + status;
    } else if (u.pathname === "/.well-known/x402" || u.pathname === "/.well-known/x402.json") {
      gateLabel = "x402 Discovery";
    }

    const phaseGate = `${gateLabel} | ${callerTag}`.slice(0, 96);

    const prev = await db
      .prepare("SELECT last_seen_epoch FROM edge_source_dwell WHERE session_key = ?1")
      .bind(sessionKey)
      .first<{ last_seen_epoch: number }>();
    const deltaSec = prev && typeof prev.last_seen_epoch === "number"
      ? Math.max(0, hitEpoch - prev.last_seen_epoch)
      : 0;

    const upsertDwell = db
      .prepare(
        "INSERT INTO edge_source_dwell (session_key,entry_host,entry_path,last_path,phase_gate,referrer_source,as_org,country,first_seen_epoch,last_seen_epoch,dwell_seconds,hit_count,last_status,updated_at_utc,asn,session_cohort) VALUES (?1,?2,?3,?3,?4,?5,?6,?7,?8,?8,0,1,?9,?10,?11,?12) ON CONFLICT(session_key) DO UPDATE SET last_path=excluded.last_path, phase_gate=excluded.phase_gate, last_seen_epoch=excluded.last_seen_epoch, dwell_seconds=MAX(0, excluded.last_seen_epoch - edge_source_dwell.first_seen_epoch), hit_count=edge_source_dwell.hit_count + 1, last_status=excluded.last_status, updated_at_utc=excluded.updated_at_utc, session_cohort=excluded.session_cohort"
      )
      .bind(sessionKey, host, logPath, phaseGate, referrerSource, asOrg, country, hitEpoch, status, hitIso, asn, sessionCohort);

    const insertHit = db
      .prepare(
        "INSERT INTO edge_source_hits (session_key,host,path,phase_gate,http_status,delta_sec,hit_epoch,hit_at_utc) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
      )
      .bind(sessionKey, host, logPath, phaseGate, status, deltaSec, hitEpoch, hitIso);

    await db.batch([upsertDwell, insertHit]);
  } catch {}
}

async function __datRecord401Audit(req: Request, env: Env, res: Response): Promise<void> {
  try {
    const db = (env as unknown as { FPP_LEDGER?: D1Database }).FPP_LEDGER; if (!db) return;
    const u = new URL(req.url), cf = ((req as unknown as { cf?: Record<string, unknown> }).cf) || {}, auth = req.headers.get("Authorization") || "";
    const scheme = !auth ? (req.headers.get("X-P4T-API-Key") ? "X_P4T_KEY" : (req.headers.get("Stripe-Signature") ? "STRIPE_SIG" : "NONE")) : (/^Bearer\s+dat_live_/i.test(auth) ? "BEARER_DAT_LIVE" : (/^Bearer\s+/i.test(auth) ? "BEARER_OTHER" : (/^L402\s+/i.test(auth) ? "L402" : "OTHER")));
    let errCode = "HTTP_401"; try { const bodyTxt = await res.clone().text(); if (bodyTxt.length <= 16384) { const j = JSON.parse(bodyTxt); if (j?.error) errCode = String(typeof j.error === "object" ? (j.error.code ?? j.error.message ?? "RPC_401") : j.error).slice(0, 80); } else { const m = bodyTxt.match(/"error"\s*:\s*"([^"]{1,80})"/); if (m) errCode = m[1]; } } catch {}
    const ua = String(req.headers.get("User-Agent") || "").replace(/[\r\n\t]+/g, " ").trim().slice(0, 120);
    await db.prepare("INSERT INTO edge_401_audit (worker_name,host,method,path,auth_scheme,error_code,asn,as_org,country,ua_short,created_at_utc) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)").bind("fpp-clearing-bridge", u.hostname.toLowerCase(), req.method, u.pathname.slice(0, 200), scheme, errCode, Number(cf.asn || 0), String(cf.asOrganization || "UNKNOWN").slice(0, 120), String(cf.country || "XX").slice(0, 8), ua, new Date().toISOString()).run();
  } catch {}
}



