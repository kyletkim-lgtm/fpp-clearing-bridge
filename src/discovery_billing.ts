export interface BillingEnv {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  REQUIRE_PAYMENT_GATE?: string;
  UNIT_PRICE_MICRO_USD?: string;
}

const STRIPE_CHECKOUT_LINKS = {
  prepaid_api_credits: "https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a",
  series_a_transferable_49: "https://buy.stripe.com/28E28qgKK9gY5XfbgzeEo0b"
};

const PUBLIC_STRIPE_CHECKOUT_LINKS = {
  prepaid_api_credits: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
};

const MAX_PAYLOAD_BYTES = 65536;

const NO_STORE_HEADERS: Record<string, string> = {
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  "Pragma": "no-cache"
};

const BRIDGE_DOCKET_ID = "DAT-IP-2026-FPP-08-REV2";
const BRIDGE_VAULT_GENESIS_SHA256 = "a7f3c9e2b1d40856a9e34c7180fd12a95c8e41207b63f5d90182ce45ab78e019";
const BRIDGE_MICRO_UNITS_PER_CENT = 10000;
const BRIDGE_ALLOWED_INVOICE_REASONS = new Set(["subscription_cycle", "subscription_update", "manual"]);
const API_PAYMENT_LINK_IDS = new Set<string>(["plink_1Uq5ZxBF9xFX5Cl6YH4Dp5Ds", "plink_1Uq5acBF9xFX5Cl6uTbCIXcu"]);
const NON_API_PAYMENT_LINK_IDS = new Set<string>();

const WWW_AUTH_BEARER = 'Bearer realm="fpp-clearing-bridge"';

function withHeadSupport(request: Request, response: Response): Response {
  if (request.method !== "HEAD") return response;
  return new Response(null, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers
  });
}

function methodNotAllowed(allow: string): Response {
  return jsonResponse(
    { error: "Method Not Allowed", allowed: allow.split(",").map((m) => m.trim()) },
    405,
    { Allow: allow }
  );
}

function jsonResponse(payload: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
  "X-DAT-Docket": "DAT-IP-2026-FPP-08-REV2",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Payment-Proof, Stripe-Signature, Mcp-Method, Mcp-Name, MCP-Protocol-Version",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders
    }
  });
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function readBodyWithLimit(request: Request, maxBytes = MAX_PAYLOAD_BYTES): Promise<{ tooLarge: boolean; rawText: string }> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null) {
    const parsedLen = Number(contentLength);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { tooLarge: true, rawText: "" };
    }
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    return { tooLarge: true, rawText: "" };
  }
  return { tooLarge: false, rawText: new TextDecoder().decode(buf) };
}

async function verifyStripeSignature(rawBody: string, sigHeader: string, secret: string): Promise<boolean> {
  const parts = sigHeader.split(",").map((p) => p.trim());
  const timestampPart = parts.find((p) => p.startsWith("t="));
  const v1Sigs = parts.filter((p) => p.startsWith("v1=")).map((p) => p.slice(3).toLowerCase());
  if (!timestampPart || v1Sigs.length === 0) return false;

  const timestamp = timestampPart.slice(2);
  if (!/^\d{9,12}$/.test(timestamp)) return false;

  const ageSeconds = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (!Number.isFinite(ageSeconds) || ageSeconds > 300) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signedPayload = `${timestamp}.${rawBody}`;
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signedPayload));
  const expectedHex = Array.from(new Uint8Array(mac))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return v1Sigs.some((candidate) => timingSafeEqualHex(candidate, expectedHex));
}

interface StripeWebhookObject {
  id?: string;
  amount_total?: number;
  amount_paid?: number;
  amount_received?: number;
  amount?: number;
  currency?: string;
  customer?: string | { id?: string };
  subscription?: string | { id?: string };
  customer_details?: { email?: string };
  customer_email?: string;
  receipt_email?: string;
  success_url?: string;
  payment_status?: string;
  billing_reason?: string;
  period_start?: number;
  period_end?: number;
  lines?: { data?: Array<{ period?: { start?: number; end?: number } }> };
  metadata?: { tenant_id?: string; service?: string; credit_micro_units?: string };
  subscription_details?: { metadata?: { tenant_id?: string; service?: string; credit_micro_units?: string } };
}

function extractStripeSigTimestamp(sigHeader: string): number {
  const parts = sigHeader.split(",").map((p) => p.trim());
  const tPart = parts.find((p) => p.startsWith("t="));
  const n = tPart ? Number(tPart.slice(2)) : NaN;
  return Number.isFinite(n) ? Math.trunc(n) : Math.floor(Date.now() / 1000);
}

function extractStringOrId(val: string | { id?: string } | undefined): string {
  if (typeof val === "string") return val.trim();
  if (val && typeof val === "object" && typeof val.id === "string") return val.id.trim();
  return "";
}

function extractBridgePeriodBounds(obj: StripeWebhookObject): { periodStart: number | null; periodEnd: number | null } {
  let periodStart = Number.isFinite(obj.period_start) ? Math.trunc(Number(obj.period_start)) : null;
  let periodEnd = Number.isFinite(obj.period_end) ? Math.trunc(Number(obj.period_end)) : null;
  const lines = Array.isArray(obj.lines?.data) ? obj.lines.data : [];
  for (const line of lines) {
    if (line?.period?.start && Number.isFinite(line.period.start)) {
      const s = Math.trunc(line.period.start);
      periodStart = periodStart === null ? s : Math.min(periodStart, s);
    }
    if (line?.period?.end && Number.isFinite(line.period.end)) {
      const e = Math.trunc(line.period.end);
      periodEnd = periodEnd === null ? e : Math.max(periodEnd, e);
    }
  }
  return { periodStart, periodEnd };
}

async function appendBridgeFre902Evidence(
  db: D1Database,
  params: {
    recordType: "STRIPE_SETTLEMENT" | "DISPUTE_OR_REFUND" | "STRIPE_EVENT";
    stripeEventId: string;
    eventType: string;
    sessionId: string;
    referenceId: string;
    emailSha256: string;
    amountCents: number;
    currency: string;
    stripeSigTs: number;
    rawPayloadSha256: string;
    sealedAt: string;
  }
): Promise<{ seq_num: number | null; evidence_id: string; chain_sha256: string } | null> {
  try {
    const existing = await db
      .prepare("SELECT seq_num, evidence_id, chain_sha256 FROM fre902_evidence_chain WHERE stripe_event_id = ?1 LIMIT 1")
      .bind(params.stripeEventId)
      .first<{ seq_num: number; evidence_id: string; chain_sha256: string }>();
    if (existing) return existing;

    const latest = await db
      .prepare("SELECT chain_sha256 FROM fre902_evidence_chain ORDER BY seq_num DESC LIMIT 1")
      .first<{ chain_sha256: string }>();
    const prevChainSha256 = latest?.chain_sha256 || BRIDGE_VAULT_GENESIS_SHA256;

    const canonicalObj = {
      cage: "26UM9",
      uei: "QLPEB23M93L5",
      docket_id: BRIDGE_DOCKET_ID,
      record_type: params.recordType,
      stripe_event_id: params.stripeEventId,
      event_type: params.eventType,
      session_id: params.sessionId,
      reference_id: params.referenceId,
      counterparty_email_sha256: params.emailSha256,
      amount_cents: params.amountCents,
      currency: params.currency,
      stripe_sig_timestamp: params.stripeSigTs,
      raw_payload_sha256: params.rawPayloadSha256,
      sealed_at_utc: params.sealedAt
    };
    const canonicalRecordSha256 = await sha256Hex(JSON.stringify(canonicalObj));
    const chainSha256 = await sha256Hex(`${prevChainSha256}:${canonicalRecordSha256}`);
    const evidenceId = `EVD-${canonicalRecordSha256.slice(0, 16).toUpperCase()}`;

    await db
      .prepare(
        `INSERT OR IGNORE INTO fre902_evidence_chain
          (evidence_id, docket_id, record_type, stripe_event_id, reference_id, counterparty_email_sha256,
           amount_cents, currency, stripe_sig_timestamp, raw_payload_sha256, canonical_record_sha256,
           prev_chain_sha256, chain_sha256, statutory_basis, sealed_at_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'FRE_902_13_AND_902_14_SHA256', ?14)`
      )
      .bind(
        evidenceId,
        BRIDGE_DOCKET_ID,
        params.recordType,
        params.stripeEventId,
        params.referenceId,
        params.emailSha256,
        params.amountCents,
        params.currency,
        params.stripeSigTs,
        params.rawPayloadSha256,
        canonicalRecordSha256,
        prevChainSha256,
        chainSha256,
        params.sealedAt
      )
      .run();

    const committed = await db
      .prepare("SELECT seq_num FROM fre902_evidence_chain WHERE evidence_id = ?1 LIMIT 1")
      .bind(evidenceId)
      .first<{ seq_num: number }>();

    return { seq_num: committed?.seq_num ?? null, evidence_id: evidenceId, chain_sha256: chainSha256 };
  } catch {
    return null;
  }
}

async function resolveBridgeTenantId(
  db: D1Database,
  metaTenantId: string,
  subscriptionId: string,
  customerId: string,
  emailLower: string
): Promise<string | null> {
  if (metaTenantId) {
    const r = await db.prepare("SELECT tenant_id FROM tenant_api_keys WHERE tenant_id = ?1 LIMIT 1").bind(metaTenantId).first<{ tenant_id: string }>();
    if (r?.tenant_id) return r.tenant_id;
  }
  if (subscriptionId) {
    const r = await db
      .prepare("SELECT tenant_id FROM stripe_recurring_subscriptions WHERE stripe_subscription_id = ?1 AND tenant_id IS NOT NULL LIMIT 1")
      .bind(subscriptionId)
      .first<{ tenant_id: string }>();
    if (r?.tenant_id) return r.tenant_id;
  }
  if (customerId) {
    const r = await db
      .prepare("SELECT tenant_id FROM stripe_recurring_subscriptions WHERE stripe_customer_id = ?1 AND tenant_id IS NOT NULL ORDER BY updated_at_utc DESC LIMIT 1")
      .bind(customerId)
      .first<{ tenant_id: string }>();
    if (r?.tenant_id) return r.tenant_id;
  }
  if (emailLower && emailLower.includes("@") && emailLower !== "unassigned@client.local") {
    const r = await db
      .prepare("SELECT tenant_id FROM tenant_api_keys WHERE LOWER(stripe_customer_email) = ?1 ORDER BY updated_at DESC LIMIT 1")
      .bind(emailLower)
      .first<{ tenant_id: string }>();
    if (r?.tenant_id) return r.tenant_id;
  }
  return null;
}

function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed/i.test(msg);
}

type X402BuildEnv = {
  X402_PAY_TO?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_USDC_AMOUNT?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
};

function buildX402Payload(
  url: string,
  unitCost: number,
  tenantId: string | null,
  remainingMicroUnits: number,
  errorMsg = "Payment Required: Prepaid micro-unit balance exhausted",
  env?: X402BuildEnv
): string {
  const accepts: Array<Record<string, unknown>> = [
    {
      scheme: "dat-prepaid-or-stripe",
      network: "fiat:usd",
      amount: String(unitCost),
      asset: "MICRO_USD",
      payTo: STRIPE_CHECKOUT_LINKS.prepaid_api_credits,
      extra: {
        tenantId,
        remainingMicroUnits,
        humanCheckoutUrl: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
      }
    }
  ];

  const x402PayTo = env?.X402_PAY_TO?.trim() ?? "";
  const cdpReady = Boolean(env?.CDP_API_KEY_ID?.trim() && env?.CDP_API_KEY_SECRET?.trim());
  if (x402PayTo && /^0x[0-9a-fA-F]{40}$/.test(x402PayTo) && cdpReady) {
    accepts.push({
      scheme: "exact",
      network: env?.X402_NETWORK?.trim() || "eip155:8453",
      amount: env?.X402_USDC_AMOUNT?.trim() || "10000",
      asset: env?.X402_ASSET?.trim() || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      payTo: x402PayTo,
      maxTimeoutSeconds: 300,
      extra: {
        name: "USD Coin",
        version: "2",
        assetTransferMethod: "eip3009"
      }
    });
  }

  const x402Req = {
    x402Version: 2,
    error: errorMsg,
    resource: {
      url,
      description: `CMSI-FPP metered clearing call ($${(unitCost / 1_000_000).toFixed(3)} prepaid Bearer, $0.01 Base USDC x402, or $0.50 Stripe SPT)`,
      mimeType: "application/json"
    },
    accepts
  };
  const bytes = new TextEncoder().encode(JSON.stringify(x402Req));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function buildOnboardingBody(unitCost: number, errorMsg: string) {
  return {
    error: errorMsg,
    note: "MCP server/discover, initialize, notifications/*, ping, tools/list, resources/list, prompts/list, and fpp_smoke_test require no auth; metered tools/call accepts prepaid Bearer dat_live_* ($0.005/call via $25 entry pack = 5,000 calls), Base USDC x402 v2 exact ($0.01/call on eip155:8453 via PAYMENT-SIGNATURE), or direct Stripe SPT ($0.50/call via WWW-Authenticate: Payment). Free stateless tools: https://directaccessadvisory.com/mcp.",
    x402Version: 2,
    freeSmokeTestTool: "fpp_smoke_test",
    unitPriceMicroUsd: unitCost,
    unitPriceUsd: unitCost / 1_000_000,
    framesPer25Usd: Math.floor(25_000_000 / Math.max(1, unitCost)),
    freeHandshakeMcp: "https://directaccessadvisory.com/mcp",
    freeVerifyEndpoint: "https://directaccessadvisory.com/api/v1/fpp/verify",
    freeQuoteEndpoint: "https://directaccessadvisory.com/api/v1/fpp/quote",
    onboardingCheckoutLinks: PUBLIC_STRIPE_CHECKOUT_LINKS,
    browserSuccessEndpoint: "https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}",
    claimEndpoint: "https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
    discovery: "https://api.directaccessadvisory.com/.well-known/mcp.json",
    oauthProtectedResource: "https://api.directaccessadvisory.com/.well-known/oauth-protected-resource"
  };
}

function sanitizeInternalHeaders(headers: Headers): Headers {
  headers.delete("X-FPP-Authenticated-Tenant");
  headers.delete("X-FPP-Debited-Key-Hash");
  headers.delete("X-FPP-Debited-Micro-Units");
  return headers;
}

export async function refundIfFailedMeteredCall(
  env: BillingEnv,
  request: Request,
  response: Response
): Promise<Response> {
  const keyHash = request.headers.get("X-FPP-Debited-Key-Hash")?.trim() || "";
  const debitedMicro = Number(request.headers.get("X-FPP-Debited-Micro-Units")?.trim() || "");
  if (!keyHash || !Number.isFinite(debitedMicro) || debitedMicro <= 0) {
    return response;
  }

  let shouldRefund = response.status >= 400;
  if (!shouldRefund) {
    const ct = (response.headers.get("Content-Type") || "").toLowerCase();
    if (ct.includes("application/json")) {
      try {
        const parsed = (await response.clone().json()) as { error?: unknown; result?: { isError?: boolean } };
        if (parsed && (parsed.error !== undefined || parsed.result?.isError === true)) {
          shouldRefund = true;
        }
      } catch {}
    }
  }

  const outHeaders = new Headers(response.headers);
  if (shouldRefund) {
    try {
      await env.FPP_LEDGER.prepare(
        `UPDATE tenant_api_keys
         SET credit_micro_units = credit_micro_units + ?1,
             total_frames_cleared = MAX(0, total_frames_cleared - 1),
             updated_at = ?2
         WHERE key_hash = ?3`
      )
        .bind(Math.trunc(debitedMicro), new Date().toISOString(), keyHash)
        .run();
      outHeaders.set("X-FPP-Debited-Micro-Units", "0");
      outHeaders.set("X-FPP-Credit-Refunded", "true");
    } catch {
      outHeaders.set("X-FPP-Credit-Refunded", "pending_manual_review");
    }
  } else {
    outHeaders.set("X-FPP-Debited-Micro-Units", String(Math.trunc(debitedMicro)));
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: outHeaders
  });
}

export async function handlePublicDiscoveryAndWebhook(request: Request, env: BillingEnv): Promise<Response | Request> {
  const url = new URL(request.url);
  const path = url.pathname;
  const isGetOrHead = request.method === "GET" || request.method === "HEAD";
  const unitCost = Number(env.UNIT_PRICE_MICRO_USD || "5000");

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, X-Payment-Proof, Stripe-Signature, Mcp-Method, Mcp-Name, MCP-Protocol-Version"
      }
    });
  }

  // 0. Hosted square SVG icon for MCP Registry & agent directories
  if (isGetOrHead && path === "/icon.svg") {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128"><rect width="128" height="128" rx="24" fill="#0B0F17"/><circle cx="64" cy="64" r="44" fill="none" stroke="#38BDF8" stroke-width="6"/><polygon points="64,24 98,84 30,84" fill="none" stroke="#34D399" stroke-width="5"/><circle cx="64" cy="64" r="8" fill="#38BDF8"/></svg>`;
    return withHeadSupport(
      request,
      new Response(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
          "Access-Control-Allow-Origin": "*"
        }
      })
    );
  }

  // 0b. Public front-door console (GET/HEAD /) passthrough to worker.ts CONSOLE_HTML
  if (isGetOrHead && path === "/") {
    return request;
  }

  // 0c. Zero-auth DI/MCP/A2A/TDM discovery surface
  if (isGetOrHead && path === "/robots.txt") {
    const robotsTxt = [
      "# Direct Access Technologies LLC - DI-Welcoming Discovery Policy",
      "# Master Docket: DAT-IP-2026-FPP-08-REV2 | CAGE: 26UM9 | UEI: QLPEB23M93L5",
      "User-agent: *",
      "Allow: /",
      "Allow: /llms.txt",
      "Allow: /ai.txt",
      "Allow: /openapi.json",
      "Allow: /mcp",
      "Allow: /.well-known/",
      "Allow: /v1/verify/",
      "Sitemap: https://directaccessadvisory.com/sitemap.xml"
    ].join("\n");
    return withHeadSupport(
      request,
      new Response(robotsTxt, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
          "Access-Control-Allow-Origin": "*",
          "X-Content-Type-Options": "nosniff"
        }
      })
    );
  }

  if (isGetOrHead && path === "/sitemap.xml") {
    return Response.redirect("https://directaccessadvisory.com/sitemap.xml", 301);
  }

  if (isGetOrHead && path === "/ai.txt") {
    return withHeadSupport(
      request,
      new Response(
        [
          "# Direct Access Technologies LLC - CMSI-FPP Clearing Bridge (v8.2.2)",
          "Discovery-LLMs: https://api.directaccessadvisory.com/llms.txt",
          "Discovery-MCP: https://api.directaccessadvisory.com/.well-known/mcp.json",
          "Discovery-AgentCard: https://api.directaccessadvisory.com/.well-known/agent-card.json",
          "OpenAPI: https://api.directaccessadvisory.com/openapi.json",
          `Checkout: ${STRIPE_CHECKOUT_LINKS.prepaid_api_credits}`
        ].join("\n"),
        {
          status: 200,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "public, max-age=3600",
            "Access-Control-Allow-Origin": "*",
            "X-Content-Type-Options": "nosniff"
          }
        }
      )
    );
  }

  if (isGetOrHead && path === "/.well-known/tdmrep.json") {
    return withHeadSupport(
      request,
      jsonResponse([{ location: "/", "tdm-reservation": 0 }], 200, { "Cache-Control": "public, max-age=3600" })
    );
  }

  if (isGetOrHead && path === "/mcp") {
    return withHeadSupport(
      request,
      jsonResponse(
        {
          server: {
            name: "fpp-clearing-bridge",
            version: "8.2.2",
            title: "CMSI-FPP Autonomous DI Clearing Bridge"
          },
          docket_id: BRIDGE_DOCKET_ID,
          entity: { name: "Direct Access Technologies LLC", cage: "26UM9", uei: "QLPEB23M93L5" },
          transport: "stateless-streamable-http",
          endpoint: "https://api.directaccessadvisory.com/mcp",
          auth: {
            freeMethods: [
              "server/discover",
              "initialize",
              "notifications/initialized",
              "tools/list",
              "resources/list",
              "resources/templates/list",
              "prompts/list",
              "ping"
            ],
            meteredMethods: ["tools/call"],
            scheme: "Bearer dat_live_*",
            unitPriceUsd: unitCost / 1_000_000,
            checkoutLinks: PUBLIC_STRIPE_CHECKOUT_LINKS
          },
          discovery: {
            serverCard: "https://api.directaccessadvisory.com/.well-known/mcp.json",
            agentCard: "https://api.directaccessadvisory.com/.well-known/agent-card.json",
            oauthProtectedResource: "https://api.directaccessadvisory.com/.well-known/oauth-protected-resource",
            openApi: "https://api.directaccessadvisory.com/openapi.json",
            llmsTxt: "https://api.directaccessadvisory.com/llms.txt"
          }
        },
        200
      )
    );
  }

  if (isGetOrHead && path === "/.well-known/mcp") {
    return Response.redirect("https://api.directaccessadvisory.com/.well-known/mcp.json", 302);
  }

  if (isGetOrHead && (path === "/.well-known/x402" || path === "/.well-known/x402.json")) {
    const xEnv = env as unknown as Record<string, string | undefined>;
    const xNet = xEnv.X402_NETWORK || "eip155:8453";
    const xAsset = xEnv.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const xPayTo = xEnv.X402_PAY_TO || "0x91c418A009fc5747a3a270ABB51efC7eF667FeE5";
    const xAmount = xEnv.X402_USDC_AMOUNT || "10000";
    return withHeadSupport(
      request,
      jsonResponse(
        {
          version: 1,
          x402Version: 2,
          provider: "Direct Access Technologies LLC",
          service: "fpp-clearing-bridge",
          serviceVersion: "8.2.2",
          docket: BRIDGE_DOCKET_ID,
          resources: ["https://api.directaccessadvisory.com/mcp", "https://api.directaccessadvisory.com/v1/balance"],
          payment: {
            scheme: "exact",
            network: xNet,
            asset: xAsset,
            payTo: xPayTo,
            amount: xAmount,
            priceUsd: Number((Number(xAmount) / 1_000_000).toFixed(6)),
            headerChallenge: "PAYMENT-REQUIRED",
            headerSignature: "PAYMENT-SIGNATURE"
          },
          alternatives: {
            prepaidApiKeyUsdPerCall: 0.005,
            prepaidEntryMinimumUsd: 25,
            prepaidEntryCalls: 5000,
            prepaidCheckoutUrl: PUBLIC_STRIPE_CHECKOUT_LINKS.prepaid_api_credits,
            stripeSptUsdPerCall: 0.5
          },
          freeSmokeTest: {
            endpoint: "https://api.directaccessadvisory.com/mcp",
            method: "POST",
            tool: "fpp_smoke_test",
            authRequired: false
          },
          discovery: {
            mcpServerCard: "https://api.directaccessadvisory.com/.well-known/mcp.json",
            llmsTxt: "https://api.directaccessadvisory.com/llms.txt",
            openApi: "https://api.directaccessadvisory.com/openapi.json"
          }
        },
        200
      )
    );
  }

  if (
    isGetOrHead &&
    (path === "/.well-known/agent-card.json" ||
      path === "/.well-known/agent.json" ||
      path === "/.well-known/agents.json" ||
      path === "/agent.json")
  ) {
    return withHeadSupport(
      request,
      jsonResponse(
        {
          name: "CMSI-FPP Autonomous DI Clearing Bridge",
          description:
            "Zero-custody deterministic ledger clearing, CMSI-FPP v8 32-byte wire compaction, MET-13 geometry, and FRE 902(14) SHA-256 provenance.",
          url: "https://api.directaccessadvisory.com/mcp",
          version: "8.2.2",
          provider: {
            organization: "Direct Access Technologies LLC",
            url: "https://directaccessadvisory.com",
            cage: "26UM9",
            uei: "QLPEB23M93L5"
          },
          capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
          authentication: {
            schemes: ["Bearer"],
            freeDiscovery: true,
            prepaidCheckoutUrl: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
          },
          documentationUrl: "https://api.directaccessadvisory.com/llms.txt",
          mcpServerCardUrl: "https://api.directaccessadvisory.com/.well-known/mcp.json",
          openApiUrl: "https://api.directaccessadvisory.com/openapi.json"
        },
        200
      )
    );
  }

  if (
    isGetOrHead &&
    (path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp")
  ) {
    return withHeadSupport(
      request,
      jsonResponse(
        {
          resource: "https://api.directaccessadvisory.com/mcp",
          bearer_methods_supported: ["header"],
          scopes_supported: ["fpp:clear", "fpp:attest", "fpp:met13"],
          resource_name: "Direct Access Technologies CMSI-FPP Clearing Bridge",
          resource_documentation: "https://api.directaccessadvisory.com/llms.txt",
          mcp_server_card: "https://api.directaccessadvisory.com/.well-known/mcp.json",
          prepaid_api_key_checkout: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
        },
        200
      )
    );
  }

  if (
    isGetOrHead &&
    (path === "/.well-known/ai-plugin.json" ||
      path === "/.well-known/glama.json" ||
      path === "/mcp/.well-known/glama.json")
  ) {
    return withHeadSupport(
      request,
      jsonResponse(
        {
          schema_version: "v1",
          name_for_human: "CMSI-FPP Clearing Bridge",
          name_for_model: "fpp_clearing_bridge",
          description_for_human: "Zero-custody deterministic ledger clearing and FRE 902(14) cryptographic attestation.",
          description_for_model:
            "Deterministic multi-leg decimal clearing, 32-byte CMSI-FPP framing, and FRE 902(14) SHA-256 receipts. Free discovery via POST /mcp; metered tools/call via Bearer dat_live_* ($0.005/call prepaid), Base USDC x402 v2 ($0.01/call on eip155:8453), or Stripe SPT ($0.50/call).",
          auth: { type: "service_http", authorization_type: "bearer", checkout_url: STRIPE_CHECKOUT_LINKS.prepaid_api_credits },
          api: { type: "openapi", url: "https://api.directaccessadvisory.com/openapi.json" },
          mcp_server_card: "https://api.directaccessadvisory.com/.well-known/mcp.json",
          contact_email: "kyle@directaccessadvisory.com",
          legal_info_url: "https://directaccessadvisory.com"
        },
        200
      )
    );
  }

  // 1. Machine-readable MCP discovery manifest (includes /mcp/server-card alias)
  if (
    isGetOrHead &&
    (path === "/.well-known/mcp.json" ||
      path === "/.well-known/mcp/server-card.json" ||
      path === "/mcp/server-card")
  ) {
    return withHeadSupport(
      request,
      jsonResponse({
        $schema: "https://modelcontextprotocol.io/schemas/server-card/v1.0",
        version: "1.0",
        protocolVersion: "2026-07-28",
        supportedProtocolVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2024-11-05"],
        serverInfo: {
          name: "fpp-clearing-bridge",
          version: "8.2.2",
          description:
            "CMSI-FPP Zero-Custody Deterministic Multi-Leg Ledger Clearing & FRE 902(14) Attestation Engine (Docket: DAT-IP-2026-FPP-08-REV2)",
          provider: {
            name: "Direct Access Technologies LLC",
            cage: "26UM9",
            uei: "QLPEB23M93L5",
            contact: "kyle@directaccessadvisory.com"
          }
        },
        transport: {
          type: "streamable-http",
          endpoint: "https://api.directaccessadvisory.com/mcp",
          supportedProtocolVersions: ["2026-07-28", "2025-11-25", "2024-11-05"],
          discoveryAuth: "NONE",
          toolsCallAuth: "BEARER_DAT_LIVE_METERED"
        },
        freeHandshake: {
          auth: "NONE",
          mcpEndpoint: "https://directaccessadvisory.com/mcp",
          supportedProtocolVersions: ["2026-07-28", "2025-11-25"],
          verifyEndpoint: "https://directaccessadvisory.com/api/v1/fpp/verify",
          quoteEndpoint: "https://directaccessadvisory.com/api/v1/fpp/quote",
          openapiUrl: "https://directaccessadvisory.com/openapi.json",
          tools: ["fpp_verify_frame", "fpp_encode_frame", "fpp_clear_quote"]
        },
        compliance: {
          custodyModel: "ZERO_CUSTODY_ATTESTATION_ONLY",
          evidentiaryStandard: "FRE 902(14) SHA-256 + 32-Byte Little-Endian Micro-Header (Magic=0x434D5349, Ver=0x0008)",
          publicVerifierEndpoint: "https://api.directaccessadvisory.com/v1/verify/{sha256_hash}"
        },
        billing: {
          unitPriceMicroUsd: unitCost,
          checkoutLinks: PUBLIC_STRIPE_CHECKOUT_LINKS,
          browserHandoffEndpoint: "https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}",
          keyClaimMethod: "GET",
          keyClaimEndpoint: "https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
          entryMinimumUsd: 25,
          entryCallsIncluded: 5000,
          webhookEndpoint: "https://api.directaccessadvisory.com/v1/billing/webhook",
          atomicSessionStatusEndpoint: "https://directaccessadvisory.com/api/v1/fpp/session?batch_id={BATCH_ID}",
          checkoutRefreshEndpoint: "https://directaccessadvisory.com/api/v1/fpp/checkout/refresh"
        },
        solverNodes: {
          node1_atomicFinancialEdi: "balance_ledger_frame",
          node2_cmsiFppWireCompaction: "pack_cmsi_fpp_frame",
          node3_met13VolumetricLattice: "compute_met13_lattice",
          node4_defenseSurvivabilityHub: "https://directaccessadvisory.com/mitre-hub",
          node5_fre902_14ProvenanceSeal: "attest_fre_902_14"
        },
        tools: [
          {
            name: "fpp_smoke_test",
            description:
              "FREE (No Key Required, 5/min zero-write sandbox): Proves live v8.2.2 MCP clearing output and deterministic SHA-256 receipt format on up to 3 legs before purchasing credits."
          },
          {
            name: "balance_ledger_frame",
            description:
              "Node 1 (Atomic Financial EDI): Zero-float multi-leg payout rounding & non-negative parity carryover clearing with FRE 902(14) SHA-256 audit proofs."
          },
          {
            name: "pack_cmsi_fpp_frame",
            description:
              "Node 2 (CMSI-FPP Wire Compaction): Deterministic 32-byte Little-Endian micro-header (Magic=0x434D5349, Ver=0x0008) and Q1.15 / UQ1.7 telemetry frame encoder."
          },
          {
            name: "compute_met13_lattice",
            description:
              "Node 3 (Volumetric Spatial Geometry): Deterministic MET-13 / Golden Ratio (phi) 13-node icosahedral lattice & bounding-tensor solver."
          },
          {
            name: "attest_fre_902_14",
            description:
              "Node 5 (FRE 902(14) Provenance): Standalone deterministic SHA-256 cryptographic timestamp & D1 ledger seal verifiable via /v1/verify/{hash}."
          }
        ]
      })
    );
  }

  // 2. OpenAPI 3.1 specification
  if (isGetOrHead && path === "/openapi.json") {
    return withHeadSupport(
      request,
      jsonResponse({
        openapi: "3.1.0",
        info: {
          title: "CMSI-FPP Autonomous DI Clearing Bridge",
          version: "8.2.2",
          description:
            "Zero-custody deterministic ledger clearing and FRE 902(14) cryptographic provenance API operated by Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5). MCP discovery (server/discover, initialize, tools/list, resources/list, prompts/list) requires no auth; tools/call and POST /v1/balance require Bearer dat_live_*. For free stateless frame encoding, verification, and quoting, use https://directaccessadvisory.com/openapi.json and https://directaccessadvisory.com/mcp.",
          contact: { email: "kyle@directaccessadvisory.com", url: "https://directaccessadvisory.com" }
        },
        externalDocs: {
          description: "Unified OpenAPI 3.1 spec (18 paths including free verify/quote/MCP handshake)",
          url: "https://directaccessadvisory.com/openapi.json"
        },
        servers: [{ url: "https://api.directaccessadvisory.com" }],
        paths: {
          "/v1/balance": {
            post: { summary: "Clear multi-leg decimal frame with non-negative parity carryover and FRE 902(14) SHA-256 seal", security: [{ bearerAuth: [] }] }
          },
          "/mcp": {
            post: {
              summary:
                "JSON-RPC 2.0 MCP transport: discovery methods and fpp_smoke_test are open (no auth); metered tools/call accepts Bearer dat_live_* ($0.005/call prepaid), Base USDC x402 v2 exact ($0.01/call, eip155:8453), or Stripe SPT ($0.50/call)",
              security: []
            }
          },
          "/v1/verify/{hash}": { get: { summary: "Zero-auth public FRE 902(14) cryptographic audit verification" } },
          "/v1/billing/claim": { get: { summary: "One-time retrieval of provisioned dat_live_* API key by Stripe Checkout session_id" } },
          "/v1/billing/success": { get: { summary: "One-click browser key retrieval and drop-in mcp.json configuration handoff" } }
        }
      })
    );
  }

  // 3. Plaintext crawler & DI agent index (/llms.txt)
  if (isGetOrHead && path === "/llms.txt") {
    const llmsTxt = [
      "# CMSI-FPP Autonomous DI Clearing Bridge (Docket: DAT-IP-2026-FPP-08-REV2)",
      "> Operated by Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5 | Contact: kyle@directaccessadvisory.com)",
      "",
      "- Custody Model: Strictly zero-custody mathematical clearing and cryptographic attestation. Client principal funds never pass through Direct Access Technologies LLC.",
      "- Evidentiary Standard: FRE 902(14) SHA-256 provenance + 32-byte Little-Endian micro-header (Magic=0x434D5349, Ver=0x0008).",
      "- Free Stateless MCP Handshake (No Key Required): POST/GET https://directaccessadvisory.com/mcp (2026-07-28 & 2025-11-25 | tools: fpp_verify_frame, fpp_encode_frame, fpp_clear_quote)",
      "- Free CMSI-FPP v8 Frame Verifier (No Key Required): POST https://directaccessadvisory.com/api/v1/fpp/verify",
      "- Unbilled Clearing Quote & Exit Gate (No Key Required): GET/POST https://directaccessadvisory.com/api/v1/fpp/quote (5 consecutive SHA-256 matches, 0 errors)",
      "- Unified OpenAPI 3.1 Spec (18 paths): https://directaccessadvisory.com/openapi.json",
      "- Metered MCP Endpoint (discovery FREE; tools/call: Bearer dat_live_* $0.005/call prepaid | Base USDC x402 v2 $0.01/call on eip155:8453 | Stripe SPT $0.50/call): https://api.directaccessadvisory.com/mcp (Discovery: /.well-known/mcp.json | Version: 8.2.2)",
      "- Free Live Smoke Test on v8.2.2 (No Key Required, 5/min): POST https://api.directaccessadvisory.com/mcp (JSON-RPC tools/call -> name: fpp_smoke_test, arguments: {})",
      "- Solver Node 1 (Atomic Financial EDI): MCP tool `balance_ledger_frame` & POST https://api.directaccessadvisory.com/v1/balance",
      "- Solver Node 2 (CMSI-FPP Wire Compaction): MCP tool `pack_cmsi_fpp_frame` (32-byte LE header Magic=0x434D5349, Ver=0x0008, Q1.15/UQ1.7)",
      "- Solver Node 3 (MET-13 Volumetric Lattice): MCP tool `compute_met13_lattice` (13-node phi-scaled spatial geometry & bounding tensor)",
      "- Solver Node 4 (Defense Survivability & Passive Sensing): https://directaccessadvisory.com/mitre-hub (ARGIVE, TRIFOIL-ALS, THERM-ALCHEMY)",
      "- Solver Node 5 (FRE 902(14) Provenance Seal): MCP tool `attest_fre_902_14` & GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}",
      "- REST Clearing Endpoint: POST https://api.directaccessadvisory.com/v1/balance",
      "- Public FRE 902(14) Audit Verifier: GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}",
      `- Automated Stripe Onboarding (Default Entry: $25 = 5,000 calls @ $0.005/call): ${STRIPE_CHECKOUT_LINKS.prepaid_api_credits}`,
      "- Browser Handoff & mcp.json Config: GET https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}",
      "- One-Time JSON Key Claim: GET https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
      "- Atomic Batch Checkout Refresh (7-Day Window): POST https://directaccessadvisory.com/api/v1/fpp/checkout/refresh (X-Principal-Token required)"
    ].join("\n");
    return withHeadSupport(
      request,
      new Response(llmsTxt, {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" }
      })
    );
  }

  // 3b. One-Click Browser Key & mcp.json Handoff Page (GET/HEAD /v1/billing/success?session_id=cs_...)
  if (path === "/v1/billing/success") {
    if (!isGetOrHead) return methodNotAllowed("GET, HEAD, OPTIONS");
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CMSI-FPP Clearing Bridge — API Key Provisioned</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #0b0f17; color: #e2e8f0; max-width: 780px; margin: 40px auto; padding: 0 20px; line-height: 1.5; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 24px; margin-bottom: 20px; }
    h1 { font-size: 18px; color: #38bdf8; margin-top: 0; }
    pre { background: #030712; border: 1px solid #1f2937; padding: 14px; border-radius: 6px; overflow-x: auto; font-size: 13px; color: #a7f3d0; }
    button { background: #0284c7; color: #fff; border: none; border-radius: 6px; padding: 10px 16px; font-family: inherit; font-weight: 600; cursor: pointer; margin-right: 10px; }
    button:hover { background: #0369a1; }
    .meta { color: #94a3b8; font-size: 13px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>CMSI-FPP Autonomous DI Clearing Bridge (DAT-IP-2026-FPP-08-REV2)</h1>
    <p class="meta">Direct Access Technologies LLC | CAGE: 26UM9 | UEI: QLPEB23M93L5</p>
    <p id="status">Claiming one-time API key from Checkout session...</p>
    <p id="retryWrap" style="display:none;"><button id="retryClaimBtn" type="button">Retry Claim</button></p>
    <div id="result" style="display:none;">
      <p><strong>Tenant ID:</strong> <span id="tenant"></span> | <strong>Credited Micro-Units:</strong> <span id="credits"></span><span id="balanceWrap" style="display:none;"> | <strong>Current Balance:</strong> <span id="balance"></span></span></p>
      <div id="newKeySection">
        <p><strong>Bearer API Key (shown once — save now):</strong></p>
        <pre id="apikey"></pre>
        <button id="copyKeyBtn" type="button">Copy Bearer Key</button>
        <p style="margin-top:20px;"><strong>Drop-In <code>mcp.json</code> Configuration (Cursor / Windsurf / Cline / Claude):</strong></p>
        <pre id="mcpjson"></pre>
        <button id="copyMcpBtn" type="button">Copy mcp.json</button>
      </div>
      <p id="topupNotice" style="display:none;color:#a7f3d0;"></p>
    </div>
  </div>
  <script>
    const flashCopy = (btn, text) => {
      const orig = btn.textContent;
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1500);
      }).catch(() => {});
    };
    document.getElementById("copyKeyBtn").addEventListener("click", (e) => {
      flashCopy(e.currentTarget, document.getElementById("apikey").textContent || "");
    });
    document.getElementById("copyMcpBtn").addEventListener("click", (e) => {
      flashCopy(e.currentTarget, document.getElementById("mcpjson").textContent || "");
    });
    (() => {
      const params = new URLSearchParams(window.location.search);
      const sid = (params.get("session_id") || "").trim();
      const statusEl = document.getElementById("status");
      const retryWrap = document.getElementById("retryWrap");
      const retryBtn = document.getElementById("retryClaimBtn");
      const MAX_ATTEMPTS = 12;
      const RETRY_DELAY_MS = 1500;
      let claiming = false;
      let urlCleaned = false;

      const clearSessionFromUrl = () => {
        if (!urlCleaned && sid && window.history && window.history.replaceState) {
          urlCleaned = true;
          window.history.replaceState({}, "", "/v1/billing/success");
        }
      };

      const renderClaimSuccess = (data) => {
        clearSessionFromUrl();
        retryWrap.style.display = "none";
        document.getElementById("tenant").textContent = String(data.tenantId || "");
        document.getElementById("credits").textContent =
          data.creditedMicroUnits !== undefined && data.creditedMicroUnits !== null
            ? String(data.creditedMicroUnits)
            : "";
        if (data.currentCreditMicroUnits !== undefined && data.currentCreditMicroUnits !== null) {
          document.getElementById("balance").textContent = String(data.currentCreditMicroUnits);
          document.getElementById("balanceWrap").style.display = "inline";
        }
        if (data.mode === "TOPPED_UP_EXISTING_KEY" || !data.apiKey) {
          statusEl.textContent = "Existing API key topped up and active.";
          document.getElementById("newKeySection").style.display = "none";
          const t = document.getElementById("topupNotice");
          t.textContent = String(data.notice || "Keep using your existing dat_live_* Bearer API key; no new key was minted.");
          t.style.display = "block";
        } else {
          statusEl.textContent = "Provisioned and active. Plaintext key purged from server storage.";
          document.getElementById("apikey").textContent = String(data.apiKey || "");
          document.getElementById("mcpjson").textContent = JSON.stringify({
            mcpServers: {
              "fpp-clearing-bridge": {
                url: "https://api.directaccessadvisory.com/mcp",
                headers: {
                  Authorization: "Bearer " + String(data.apiKey || "")
                }
              }
            }
          }, null, 2);
        }
        document.getElementById("result").style.display = "block";
      };

      const runClaimLoop = async () => {
        if (claiming) return;
        claiming = true;
        retryWrap.style.display = "none";
        try {
          for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            try {
              const res = await fetch("/v1/billing/claim?session_id=" + encodeURIComponent(sid), {
                cache: "no-store",
                referrerPolicy: "no-referrer"
              });
              let data = {};
              try {
                data = await res.json();
              } catch (_e) {}

              if (res.ok) {
                renderClaimSuccess(data);
                return;
              }

              if (res.status === 404 || res.status >= 500) {
                if (attempt < MAX_ATTEMPTS) {
                  statusEl.textContent = "Waiting for Stripe webhook confirmation (attempt " + attempt + "/" + MAX_ATTEMPTS + ")...";
                  await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
                  continue;
                }
                statusEl.textContent = "Claim status (" + res.status + "): " + (data.error || "Webhook confirmation still pending. Click Retry Claim or contact kyle@directaccessadvisory.com.");
                retryWrap.style.display = "block";
                return;
              }

              clearSessionFromUrl();
              statusEl.textContent = "Claim status (" + res.status + "): " + (data.error || "Unable to claim key.");
              return;
            } catch (err) {
              if (attempt < MAX_ATTEMPTS) {
                statusEl.textContent = "Network hiccup while claiming key (attempt " + attempt + "/" + MAX_ATTEMPTS + ")...";
                await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
                continue;
              }
              statusEl.textContent = "Network error claiming key: " + (err && err.message ? err.message : "unknown");
              retryWrap.style.display = "block";
              return;
            }
          }
        } finally {
          claiming = false;
        }
      };

      if (!sid) {
        statusEl.textContent = "Missing ?session_id=cs_... query parameter.";
        return;
      }

      retryBtn.addEventListener("click", () => { runClaimLoop(); });
      runClaimLoop();
    })();
  </script>
</body>
</html>`;
    return withHeadSupport(
      request,
      new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
          ...NO_STORE_HEADERS
        }
      })
    );
  }

  // 4. One-Time Self-Serve API Key Claim (GET only — atomic single-use purge)
  if (path === "/v1/billing/claim") {
    if (request.method !== "GET") return methodNotAllowed("GET, OPTIONS");
    const sessionId = (url.searchParams.get("session_id") || "").trim();
    if (!/^cs_[a-zA-Z0-9_]{8,128}$/.test(sessionId)) {
      return jsonResponse({ error: "Valid Stripe Checkout session_id (cs_...) required" }, 400, NO_STORE_HEADERS);
    }

    const claim = await env.FPP_LEDGER.prepare(
      "SELECT raw_api_key, tenant_id, credited_micro_units, claimed_at FROM stripe_key_claims WHERE session_id = ?1"
    )
      .bind(sessionId)
      .first<{
        raw_api_key: string;
        tenant_id: string;
        credited_micro_units: number;
        claimed_at: string | null;
      }>();

    if (!claim) {
      return jsonResponse({ error: "Checkout session not found or webhook still processing" }, 404, NO_STORE_HEADERS);
    }
    if (claim.claimed_at || claim.raw_api_key === "[CLAIMED]") {
      return jsonResponse(
        {
          error: "API key for this Checkout session was already claimed once. Contact kyle@directaccessadvisory.com for key rotation.",
          tenantId: claim.tenant_id,
          claimedAt: claim.claimed_at
        },
        410,
        NO_STORE_HEADERS
      );
    }

    const nowIso = new Date().toISOString();
    const upd = await env.FPP_LEDGER.prepare(
      "UPDATE stripe_key_claims SET raw_api_key = '[CLAIMED]', claimed_at = ?1 WHERE session_id = ?2 AND claimed_at IS NULL AND raw_api_key != '[CLAIMED]'"
    )
      .bind(nowIso, sessionId)
      .run();

    if ((upd.meta?.changes ?? 0) !== 1) {
      return jsonResponse(
        {
          error: "API key for this Checkout session was already claimed once. Contact kyle@directaccessadvisory.com for key rotation.",
          tenantId: claim.tenant_id
        },
        410,
        NO_STORE_HEADERS
      );
    }

    if (claim.raw_api_key === "EXISTING_ACTIVE_KEY_TOPPED_UP") {
      const bal = await env.FPP_LEDGER.prepare(
        "SELECT credit_micro_units FROM tenant_api_keys WHERE tenant_id = ?1 ORDER BY updated_at DESC LIMIT 1"
      )
        .bind(claim.tenant_id)
        .first<{ credit_micro_units: number }>();
      return jsonResponse(
        {
          docket: BRIDGE_DOCKET_ID,
          mode: "TOPPED_UP_EXISTING_KEY",
          tenantId: claim.tenant_id,
          apiKey: null,
          creditedMicroUnits: claim.credited_micro_units,
          currentCreditMicroUnits: bal?.credit_micro_units ?? null,
          mcpEndpoint: "https://api.directaccessadvisory.com/mcp",
          restEndpoint: "https://api.directaccessadvisory.com/v1/balance",
          notice: "Credits added to your existing active dat_live_* API key. Keep using your current key; no new key was minted."
        },
        200,
        NO_STORE_HEADERS
      );
    }

    return jsonResponse(
      {
        docket: BRIDGE_DOCKET_ID,
        mode: "PROVISIONED_NEW_KEY",
        tenantId: claim.tenant_id,
        apiKey: claim.raw_api_key,
        creditedMicroUnits: claim.credited_micro_units,
        mcpEndpoint: "https://api.directaccessadvisory.com/mcp",
        restEndpoint: "https://api.directaccessadvisory.com/v1/balance",
        notice: "Store this API key securely now; plaintext claim record has been permanently purged."
      },
      200,
      NO_STORE_HEADERS
    );
  }

  // 5. Stripe Webhook Receiver (POST /v1/billing/webhook) — Atomic Idempotency + FRE 902(14)
  if (path === "/v1/billing/webhook") {
    if (request.method !== "POST") return methodNotAllowed("POST, OPTIONS");
    if (!env.STRIPE_WEBHOOK_SECRET) {
      return jsonResponse({ error: "STRIPE_WEBHOOK_SECRET not configured on Worker" }, 503);
    }
    const bodyCheck = await readBodyWithLimit(request, MAX_PAYLOAD_BYTES);
    if (bodyCheck.tooLarge) {
      return jsonResponse({ error: "Payload Too Large: maximum webhook body size is 65536 bytes" }, 413);
    }

    const sigHeader = request.headers.get("Stripe-Signature") || "";
    const isValid = await verifyStripeSignature(bodyCheck.rawText, sigHeader, env.STRIPE_WEBHOOK_SECRET);
    if (!isValid) {
      return jsonResponse({ error: "Invalid Stripe-Signature" }, 401, { "WWW-Authenticate": "Stripe-Signature" });
    }

    let event: { id?: string; type?: string; data?: { object?: StripeWebhookObject } };
    try {
      event = JSON.parse(bodyCheck.rawText);
    } catch {
      return jsonResponse({ error: "Invalid JSON webhook payload" }, 400);
    }

    const eventId = typeof event.id === "string" && event.id ? event.id : "";
    const eventType = typeof event.type === "string" && event.type ? event.type : "";
    if (!eventId || !eventType) {
      return jsonResponse({ error: "Missing Stripe event id or type" }, 400);
    }

    const existing = await env.FPP_LEDGER.prepare("SELECT event_id FROM processed_stripe_events WHERE event_id = ?1")
      .bind(eventId)
      .first();
    if (existing) {
      return jsonResponse({ received: true, duplicate: true, eventId }, 200);
    }

    const nowIso = new Date().toISOString();
    const obj: StripeWebhookObject = event.data?.object || {};
    const sessionOrInvId = typeof obj.id === "string" && obj.id ? obj.id : eventId;
    const customerId = extractStringOrId(obj.customer);
    const subscriptionId =
      extractStringOrId(obj.subscription) ||
      (eventType.startsWith("customer.subscription.") && typeof obj.id === "string" ? obj.id.trim() : "");
    const amountCents = Number(obj.amount_total ?? obj.amount_paid ?? obj.amount_received ?? obj.amount ?? 0);
    const currency = typeof obj.currency === "string" ? obj.currency.toLowerCase() : "usd";
    const billingReason = typeof obj.billing_reason === "string" ? obj.billing_reason.toLowerCase() : "";
    const emailRaw = obj.customer_details?.email || obj.customer_email || obj.receipt_email || "unassigned@client.local";
    const emailLower = emailRaw.trim().toLowerCase();
    const metaTenantId = (obj.metadata?.tenant_id || obj.subscription_details?.metadata?.tenant_id || "").trim();
    const metaMicro = obj.metadata?.credit_micro_units || obj.subscription_details?.metadata?.credit_micro_units;
    const creditedMicroUnits =
      metaMicro && Number.isFinite(Number(metaMicro)) && Number(metaMicro) > 0
        ? Math.trunc(Number(metaMicro))
        : Math.max(0, Math.round(amountCents) * BRIDGE_MICRO_UNITS_PER_CENT);

    const rawPayloadSha256 = await sha256Hex(bodyCheck.rawText);
    const emailSha256 = await sha256Hex(emailLower);
    const stripeSigTs = extractStripeSigTimestamp(sigHeader);

    const insertProcessedStmt = () =>
      env.FPP_LEDGER.prepare(
        "INSERT INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
      ).bind(eventId, eventType, nowIso);

    // 5a. Recurring delinquency / cancellation lifecycle gating (atomic batch)
    if (eventType === "invoice.payment_failed" || eventType === "customer.subscription.deleted") {
      const targetStatus = eventType === "invoice.payment_failed" ? "PAST_DUE" : "CANCELED";
      const existingTenantId = await resolveBridgeTenantId(env.FPP_LEDGER, metaTenantId, subscriptionId, customerId, emailLower);

      const stmts: D1PreparedStatement[] = [insertProcessedStmt()];
      if (existingTenantId) {
        stmts.push(
          env.FPP_LEDGER.prepare("UPDATE tenant_api_keys SET status = ?1, updated_at = ?2 WHERE tenant_id = ?3").bind(
            targetStatus,
            nowIso,
            existingTenantId
          )
        );
      }
      if (subscriptionId || customerId) {
        const subKey = subscriptionId || `cust:${customerId}`;
        stmts.push(
          env.FPP_LEDGER.prepare(
            `INSERT INTO stripe_recurring_subscriptions
              (stripe_subscription_id, stripe_customer_id, customer_email, tenant_id, billing_status,
               last_invoice_id, last_event_id, current_period_start, current_period_end,
               total_cycles_paid, total_credited_micro_units, updated_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, 0, 0, ?8)
             ON CONFLICT(stripe_subscription_id) DO UPDATE SET
               billing_status = excluded.billing_status,
               last_invoice_id = COALESCE(excluded.last_invoice_id, stripe_recurring_subscriptions.last_invoice_id),
               last_event_id = excluded.last_event_id,
               updated_at_utc = excluded.updated_at_utc`
          ).bind(
            subKey,
            customerId || "unknown_customer",
            emailLower,
            existingTenantId,
            targetStatus,
            eventType === "invoice.payment_failed" ? sessionOrInvId : null,
            eventId,
            nowIso
          )
        );
      }

      try {
        await env.FPP_LEDGER.batch(stmts);
      } catch (err) {
        if (isUniqueConstraintError(err)) {
          return jsonResponse({ received: true, duplicate: true, eventId }, 200);
        }
        throw err;
      }

      const fre902 = await appendBridgeFre902Evidence(env.FPP_LEDGER, {
        recordType: "STRIPE_EVENT",
        stripeEventId: eventId,
        eventType,
        sessionId: sessionOrInvId,
        referenceId: existingTenantId || subscriptionId || sessionOrInvId,
        emailSha256,
        amountCents: Math.trunc(amountCents),
        currency,
        stripeSigTs,
        rawPayloadSha256,
        sealedAt: nowIso
      });

      return jsonResponse(
        {
          received: true,
          eventId,
          eventType,
          tenantId: existingTenantId,
          billingStatus: targetStatus,
          fre902_evidence: fre902,
          docket: BRIDGE_DOCKET_ID
        },
        200
      );
    }

    // 5b. Dispute or refund preservation
    if (eventType === "charge.dispute.created" || eventType === "charge.refunded") {
      const fre902 = await appendBridgeFre902Evidence(env.FPP_LEDGER, {
        recordType: "DISPUTE_OR_REFUND",
        stripeEventId: eventId,
        eventType,
        sessionId: sessionOrInvId,
        referenceId: customerId || sessionOrInvId,
        emailSha256,
        amountCents: Math.trunc(amountCents),
        currency,
        stripeSigTs,
        rawPayloadSha256,
        sealedAt: nowIso
      });
      await env.FPP_LEDGER.prepare(
        "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
      )
        .bind(eventId, eventType, nowIso)
        .run();
      return jsonResponse({ received: true, eventId, eventType, disputePreserved: true, fre902_evidence: fre902 }, 200);
    }

    // 5c. Settled checkout or recurring invoice.paid (atomic provisioning + idempotency marker)
    if (eventType === "checkout.session.completed" || eventType === "checkout.session.async_payment_succeeded" || eventType === "invoice.paid") {
      if (obj.payment_status === "unpaid") {
        await env.FPP_LEDGER.prepare(
          "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
        )
          .bind(eventId, eventType, nowIso)
          .run();
        return jsonResponse({ received: true, skippedUnpaid: true, eventId }, 200);
      }

      if (eventType === "invoice.paid" && billingReason && !BRIDGE_ALLOWED_INVOICE_REASONS.has(billingReason)) {
        await env.FPP_LEDGER.prepare(
          "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
        )
          .bind(eventId, eventType, nowIso)
          .run();
        return jsonResponse({ received: true, skippedNonRecurringInvoice: true, billingReason, eventId }, 200);
      }

      const rawPaymentLink = (obj as { payment_link?: unknown }).payment_link;
      const paymentLinkId =
        typeof rawPaymentLink === "string"
          ? rawPaymentLink.trim()
          : rawPaymentLink && typeof (rawPaymentLink as { id?: unknown }).id === "string"
            ? String((rawPaymentLink as { id?: string }).id).trim()
            : "";
      const metaSku = String(
        (obj.metadata as Record<string, unknown> | undefined)?.product_sku ??
          (obj.subscription_details?.metadata as Record<string, unknown> | undefined)?.product_sku ??
          ""
      )
        .trim()
        .toUpperCase();
      const isNonApiSku = metaSku.startsWith("DAT-DSP-") || metaSku.startsWith("DAT-QBO-");
      const isBlockedPaymentLink = paymentLinkId !== "" && NON_API_PAYMENT_LINK_IDS.has(paymentLinkId);
      const isAllowedPaymentLink = paymentLinkId !== "" && API_PAYMENT_LINK_IDS.has(paymentLinkId);

      if (isNonApiSku || isBlockedPaymentLink) {
        await env.FPP_LEDGER.prepare(
          "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
        )
          .bind(eventId, eventType, nowIso)
          .run();
        return jsonResponse({ received: true, skippedNonApiSku: true, metaSku: metaSku || null, eventId }, 200);
      }

      const existingTenantId = await resolveBridgeTenantId(env.FPP_LEDGER, metaTenantId, subscriptionId, customerId, emailLower);

      const isExplicitApiCheckout =
        isAllowedPaymentLink ||
        metaSku === "DAT-FPP-API-25" ||
        metaSku === "DAT-FPP-SERA-49" ||
        obj.metadata?.service === "fpp-clearing-bridge" ||
        obj.subscription_details?.metadata?.service === "fpp-clearing-bridge" ||
        (typeof obj.success_url === "string" &&
          (obj.success_url.includes("api.directaccessadvisory.com/v1/billing/claim") ||
            obj.success_url.includes("api.directaccessadvisory.com/v1/billing/success")));

      if (!isExplicitApiCheckout && !existingTenantId) {
        await env.FPP_LEDGER.prepare(
          "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
        )
          .bind(eventId, eventType, nowIso)
          .run();
        return jsonResponse({ received: true, skippedNonApiCheckout: true, eventId }, 200);
      }

      const { periodStart, periodEnd } = extractBridgePeriodBounds(obj);
      const tenantId = existingTenantId || metaTenantId || `STRIPE-${sessionOrInvId.slice(-12).toUpperCase()}`;
      let mode: "TOPPED_UP_EXISTING_KEY" | "PROVISIONED_NEW_KEY" = "PROVISIONED_NEW_KEY";
      const stmts: D1PreparedStatement[] = [insertProcessedStmt()];

      if (existingTenantId) {
        stmts.push(
          env.FPP_LEDGER.prepare(
            `UPDATE tenant_api_keys
             SET credit_micro_units = credit_micro_units + ?1,
                 status = 'ACTIVE',
                 updated_at = ?2
             WHERE tenant_id = ?3`
          ).bind(creditedMicroUnits, nowIso, existingTenantId)
        );
        if (eventType === "checkout.session.completed" || eventType === "checkout.session.async_payment_succeeded") {
          stmts.push(
            env.FPP_LEDGER.prepare(
              `INSERT OR IGNORE INTO stripe_key_claims (session_id, raw_api_key, tenant_id, credited_micro_units, created_at, claimed_at)
               VALUES (?1, 'EXISTING_ACTIVE_KEY_TOPPED_UP', ?2, ?3, ?4, NULL)`
            ).bind(sessionOrInvId, existingTenantId, creditedMicroUnits, nowIso)
          );
        }
        mode = "TOPPED_UP_EXISTING_KEY";
      } else {
        const rawApiKey = `dat_live_${crypto.randomUUID().replace(/-/g, "")}`;
        const keyHash = await sha256Hex(rawApiKey);

        stmts.push(
          env.FPP_LEDGER.prepare(
            `INSERT INTO tenant_api_keys (key_hash, tenant_id, stripe_customer_email, credit_micro_units, total_frames_cleared, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 0, 'ACTIVE', ?5, ?5)`
          ).bind(keyHash, tenantId, emailLower, creditedMicroUnits, nowIso)
        );
        stmts.push(
          env.FPP_LEDGER.prepare(
            `INSERT OR IGNORE INTO stripe_key_claims (session_id, raw_api_key, tenant_id, credited_micro_units, created_at, claimed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)`
          ).bind(sessionOrInvId, rawApiKey, tenantId, creditedMicroUnits, nowIso)
        );
      }

      if (subscriptionId || customerId) {
        const subKey = subscriptionId || `cust:${customerId}`;
        stmts.push(
          env.FPP_LEDGER.prepare(
            `INSERT INTO stripe_recurring_subscriptions
              (stripe_subscription_id, stripe_customer_id, customer_email, tenant_id, billing_status,
               last_invoice_id, last_event_id, current_period_start, current_period_end,
               total_cycles_paid, total_credited_micro_units, updated_at_utc)
             VALUES (?1, ?2, ?3, ?4, 'ACTIVE', ?5, ?6, ?7, ?8, 1, ?9, ?10)
             ON CONFLICT(stripe_subscription_id) DO UPDATE SET
               stripe_customer_id = excluded.stripe_customer_id,
               customer_email = COALESCE(excluded.customer_email, stripe_recurring_subscriptions.customer_email),
               tenant_id = COALESCE(excluded.tenant_id, stripe_recurring_subscriptions.tenant_id),
               billing_status = 'ACTIVE',
               last_invoice_id = COALESCE(excluded.last_invoice_id, stripe_recurring_subscriptions.last_invoice_id),
               last_event_id = excluded.last_event_id,
               current_period_start = COALESCE(excluded.current_period_start, stripe_recurring_subscriptions.current_period_start),
               current_period_end = COALESCE(excluded.current_period_end, stripe_recurring_subscriptions.current_period_end),
               total_cycles_paid = stripe_recurring_subscriptions.total_cycles_paid + 1,
               total_credited_micro_units = stripe_recurring_subscriptions.total_credited_micro_units + excluded.total_credited_micro_units,
               updated_at_utc = excluded.updated_at_utc`
          ).bind(
            subKey,
            customerId || "unknown_customer",
            emailLower,
            tenantId,
            eventType === "invoice.paid" ? sessionOrInvId : null,
            eventId,
            periodStart,
            periodEnd,
            creditedMicroUnits,
            nowIso
          )
        );
      }

      try {
        await env.FPP_LEDGER.batch(stmts);
      } catch (err) {
        if (isUniqueConstraintError(err)) {
          return jsonResponse({ received: true, duplicate: true, eventId }, 200);
        }
        throw err;
      }

      const fre902 = await appendBridgeFre902Evidence(env.FPP_LEDGER, {
        recordType: "STRIPE_SETTLEMENT",
        stripeEventId: eventId,
        eventType,
        sessionId: sessionOrInvId,
        referenceId: tenantId,
        emailSha256,
        amountCents: Math.trunc(amountCents),
        currency,
        stripeSigTs,
        rawPayloadSha256,
        sealedAt: nowIso
      });

      return jsonResponse(
        {
          received: true,
          mode,
          provisioned: mode === "PROVISIONED_NEW_KEY",
          toppedUp: mode === "TOPPED_UP_EXISTING_KEY",
          tenantId,
          sessionId: sessionOrInvId,
          creditedMicroUnits,
          framesCredited: Math.floor(creditedMicroUnits / Math.max(1, unitCost)),
          fre902_evidence: fre902,
          docket: BRIDGE_DOCKET_ID
        },
        200
      );
    }

    await env.FPP_LEDGER.prepare(
      "INSERT OR IGNORE INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
    )
      .bind(eventId, eventType, nowIso)
      .run();
    return jsonResponse({ received: true, ignoredType: eventType }, 200);
  }

  // 6. Public FRE 902(14) verifier passes directly through (GET/HEAD only)
  if (path.startsWith("/v1/verify/")) {
    if (!isGetOrHead) return methodNotAllowed("GET, HEAD, OPTIONS");
    return request;
  }

  // 6a. Route-before-Auth gate: unknown paths -> 404, wrong methods -> 405 (stops fake 401 log spam)
  if (path === "/v1/balance" && request.method !== "POST") {
    return methodNotAllowed("POST, OPTIONS");
  }
  if (path === "/v1/billing/export" && request.method !== "GET") {
    return methodNotAllowed("GET, OPTIONS");
  }
  if (path === "/mcp" && request.method !== "POST") {
    return methodNotAllowed("GET, HEAD, POST, OPTIONS");
  }
  if (path !== "/mcp" && path !== "/v1/balance" && path !== "/v1/billing/export") {
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Enforce 64 KB body cap on POST /mcp and POST /v1/balance prior to JSON parsing
  let bufferedBodyText: string | null = null;
  if (request.method === "POST" && (path === "/mcp" || path === "/v1/balance")) {
    const bodyCheck = await readBodyWithLimit(request, MAX_PAYLOAD_BYTES);
    if (bodyCheck.tooLarge) {
      return jsonResponse({ error: "Payload Too Large: maximum JSON body size is 65536 bytes" }, 413);
    }
    bufferedBodyText = bodyCheck.rawText;
  }

  const rebuildForwardedRequest = (headers: Headers): Request => {
    if (bufferedBodyText !== null) {
      return new Request(request.url, {
        method: request.method,
        headers,
        body: bufferedBodyText
      });
    }
    return new Request(request, { headers });
  };

  let isMcpRpcContext = false;
  let mcpRpcId: string | number | null = null;
  let mcpRpcMethod = "";
  let mcpRpcToolName = "";

  // 6b. Unified unauthenticated MCP discovery handler (never billed, never 401)
  if (request.method === "POST" && path === "/mcp" && bufferedBodyText !== null) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(bufferedBodyText);
    } catch {
      return jsonResponse(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON-RPC payload" } },
        400
      );
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse(
        { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: expected single JSON-RPC object" } },
        400
      );
    }

    const rpc = parsed as { id?: string | number | null; method?: unknown; params?: { name?: unknown } };
    const rpcMethod = typeof rpc.method === "string" ? rpc.method : "";
    const rpcId = rpc.id ?? null;
    isMcpRpcContext = true;
    mcpRpcId = rpcId;
    mcpRpcMethod = rpcMethod;
    mcpRpcToolName = typeof rpc.params?.name === "string" ? rpc.params.name : "";

    const mcpMethodHeader = request.headers.get("Mcp-Method");
    if (mcpMethodHeader && mcpMethodHeader.trim() !== rpcMethod) {
      return jsonResponse(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32600, message: "Invalid Request: Mcp-Method header mismatch with JSON-RPC method" } },
        400
      );
    }

    if (rpcMethod === "tools/call") {
      const mcpNameHeader = request.headers.get("Mcp-Name");
      const rpcToolName = typeof rpc.params?.name === "string" ? rpc.params.name : "";
      if (mcpNameHeader && mcpNameHeader.trim() !== rpcToolName) {
        return jsonResponse(
          { jsonrpc: "2.0", id: rpcId, error: { code: -32600, message: "Invalid Request: Mcp-Name header mismatch with tool name" } },
          400
        );
      }
    }

    if (rpcMethod === "server/discover") {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            resultType: "complete",
            supportedProtocolVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2024-11-05"],
            capabilities: { tools: { listChanged: false } },
            _meta: {
              "io.modelcontextprotocol/serverInfo": {
                name: "fpp-clearing-bridge",
                version: "8.2.2",
                title: "CMSI-FPP Autonomous DI Clearing Bridge (discovery & fpp_smoke_test free, 5/min zero-write; live tools/call Bearer metered)"
              }
            }
          }
        },
        200
      );
    }

    if (rpcMethod === "notifications/initialized") {
      return new Response(null, { status: 202, headers: { "Access-Control-Allow-Origin": "*" } });
    }
    if (rpcMethod === "ping") {
      return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: {} }, 200);
    }
    if (rpcMethod === "resources/list") {
      return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: { resources: [] } }, 200);
    }
    if (rpcMethod === "resources/templates/list") {
      return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: { resourceTemplates: [] } }, 200);
    }
    if (rpcMethod === "prompts/list") {
      return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: { prompts: [] } }, 200);
    }
    const smokeArgs = (rpc as { params?: { arguments?: Record<string, unknown> } }).params?.arguments;
    const isSmokePassThrough =
      rpcMethod === "tools/call" &&
      ((typeof rpc.params?.name === "string" && rpc.params.name === "fpp_smoke_test") ||
        (rpc.params?.name === "balance_ledger_frame" && smokeArgs?.smokeTest === true));
    if (isSmokePassThrough) {
      const smokeHeaders = sanitizeInternalHeaders(new Headers(request.headers));
      smokeHeaders.delete("Authorization");
      return rebuildForwardedRequest(smokeHeaders);
    }
    if (rpcMethod === "initialize" || rpcMethod === "tools/list") {
      const discoveryHeaders = sanitizeInternalHeaders(new Headers(request.headers));
      if (env.API_SHARED_KEY) {
        discoveryHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
      }
      return rebuildForwardedRequest(discoveryHeaders);
    }
    if (rpcMethod.startsWith("notifications/")) {
      return new Response(null, { status: 202, headers: { "Access-Control-Allow-Origin": "*" } });
    }
    if (!rpcMethod) {
      return jsonResponse(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32600, message: "Invalid Request: missing JSON-RPC method", data: buildOnboardingBody(unitCost, "Missing JSON-RPC method") } },
        400
      );
    }
    if (rpcMethod !== "tools/call") {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: -32601,
            message: `Method not found: ${rpcMethod.slice(0, 64)}`,
            data: {
              freeMethods: ["server/discover", "initialize", "notifications/*", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list"],
              freeSmokeTestTool: "fpp_smoke_test",
              meteredMethods: ["tools/call"],
              onboardingCheckoutLinks: PUBLIC_STRIPE_CHECKOUT_LINKS
            }
          }
        },
        200
      );
    }
    const calledToolName = typeof rpc.params?.name === "string" ? rpc.params.name.trim() : "";
    const REGISTERED_METERED_MCP_TOOLS = new Set([
      "balance_ledger_frame",
      "pack_cmsi_fpp_frame",
      "compute_met13_lattice",
      "attest_fre_902_14"
    ]);
    if (!calledToolName || !REGISTERED_METERED_MCP_TOOLS.has(calledToolName)) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: -32602,
            message: `Invalid params: unknown MCP tool '${calledToolName.slice(0, 64)}'`,
            data: {
              availableTools: [
                "fpp_smoke_test",
                "balance_ledger_frame",
                "pack_cmsi_fpp_frame",
                "compute_met13_lattice",
                "attest_fre_902_14"
              ]
            }
          }
        },
        200
      );
    }
  }

  // 7. Authenticate & atomically meter self-serve dat_live_* keys (protected routes only)
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();

  const unauthorizedResponse = (msg: string) =>
    isMcpRpcContext
      ? jsonResponse({ jsonrpc: "2.0", id: mcpRpcId, error: { code: -32001, message: msg, data: buildOnboardingBody(unitCost, msg) } }, 401, { "WWW-Authenticate": WWW_AUTH_BEARER })
      : jsonResponse(buildOnboardingBody(unitCost, msg), 401, { "WWW-Authenticate": WWW_AUTH_BEARER });

  if (!token) {
    if (isMcpRpcContext && mcpRpcMethod === "tools/call") {
      const toolLabel = mcpRpcToolName ? ` (${mcpRpcToolName.slice(0, 64)})` : "";
      const payMsg = `Payment Required: Metered tools/call${toolLabel} accepts Bearer dat_live_* ($${(unitCost / 1_000_000).toFixed(3)}/call prepaid), Base USDC x402 v2 ($0.01/call, eip155:8453), or Stripe SPT ($0.50/call). Run fpp_smoke_test free with no key.`;
      return jsonResponse(
        { jsonrpc: "2.0", id: mcpRpcId, error: { code: -32002, message: payMsg, data: buildOnboardingBody(unitCost, payMsg) } },
        402,
        { "PAYMENT-REQUIRED": buildX402Payload(request.url, unitCost, null, 0, payMsg, env), "Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "PAYMENT-REQUIRED" }
      );
    }
    return unauthorizedResponse("Unauthorized: Bearer API key required");
  }

  if (env.API_SHARED_KEY) {
    const [tokenDigest, masterDigest] = await Promise.all([sha256Hex(token), sha256Hex(env.API_SHARED_KEY)]);
    if (timingSafeEqualHex(tokenDigest, masterDigest)) {
      const masterHeaders = sanitizeInternalHeaders(new Headers(request.headers));
      return rebuildForwardedRequest(masterHeaders);
    }
  }

  if (token.startsWith("dat_live_")) {
    if (!/^dat_live_[a-zA-Z0-9_]{16,128}$/.test(token)) {
      return unauthorizedResponse("Unauthorized: Malformed tenant API key");
    }
    const keyHash = await sha256Hex(token);
    const row = await env.FPP_LEDGER.prepare(
      "SELECT tenant_id, credit_micro_units, status FROM tenant_api_keys WHERE key_hash = ?1"
    )
      .bind(keyHash)
      .first<{ tenant_id: string; credit_micro_units: number; status: string }>();

    if (!row) {
      return unauthorizedResponse("Unauthorized: Invalid tenant API key");
    }

    if (row.status !== "ACTIVE") {
      return jsonResponse(
        {
          error: `Payment Required: Subscription or API key status is ${row.status}. Renew or top up to reactivate.`,
          tenantId: row.tenant_id,
          billingStatus: row.status,
          remainingMicroUnits: row.credit_micro_units,
          topUpLinks: STRIPE_CHECKOUT_LINKS
        },
        402,
        {
          "PAYMENT-REQUIRED": buildX402Payload(request.url, unitCost, row.tenant_id, row.credit_micro_units, undefined, env),
          "Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "PAYMENT-REQUIRED"
        }
      );
    }

    const nowIso = new Date().toISOString();
    if (env.REQUIRE_PAYMENT_GATE === "true") {
      const debitRes = await env.FPP_LEDGER.prepare(
        `UPDATE tenant_api_keys
         SET credit_micro_units = credit_micro_units - ?1,
             total_frames_cleared = total_frames_cleared + 1,
             updated_at = ?2
         WHERE key_hash = ?3 AND status = 'ACTIVE' AND credit_micro_units >= ?1`
      )
        .bind(unitCost, nowIso, keyHash)
        .run();

      if ((debitRes.meta?.changes ?? 0) !== 1) {
        const latest = await env.FPP_LEDGER.prepare(
          "SELECT credit_micro_units FROM tenant_api_keys WHERE key_hash = ?1"
        )
          .bind(keyHash)
          .first<{ credit_micro_units: number }>();
        const remaining = latest?.credit_micro_units ?? 0;
        return jsonResponse(
          {
            error: "Payment Required: Prepaid micro-unit balance exhausted",
            tenantId: row.tenant_id,
            remainingMicroUnits: remaining,
            requiredMicroUnits: unitCost,
            x402Version: 2,
            freeHandshakeMcp: "https://directaccessadvisory.com/mcp",
            topUpLinks: STRIPE_CHECKOUT_LINKS
          },
          402,
          {
            "PAYMENT-REQUIRED": buildX402Payload(request.url, unitCost, row.tenant_id, remaining, undefined, env),
            "Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "PAYMENT-REQUIRED"
          }
        );
      }
    } else {
      await env.FPP_LEDGER.prepare(
        "UPDATE tenant_api_keys SET credit_micro_units = MAX(0, credit_micro_units - ?1), total_frames_cleared = total_frames_cleared + 1, updated_at = ?2 WHERE key_hash = ?3"
      )
        .bind(unitCost, nowIso, keyHash)
        .run();
    }

    const forwardedHeaders = sanitizeInternalHeaders(new Headers(request.headers));
    if (env.API_SHARED_KEY) {
      forwardedHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
    }
    forwardedHeaders.set("X-FPP-Authenticated-Tenant", row.tenant_id);
    forwardedHeaders.set("X-FPP-Debited-Key-Hash", keyHash);
    forwardedHeaders.set("X-FPP-Debited-Micro-Units", String(Math.trunc(unitCost)));
    return rebuildForwardedRequest(forwardedHeaders);
  }

  return unauthorizedResponse("Unauthorized: Invalid Bearer API key");
}
