export interface BillingEnv {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY: string;
  STRIPE_WEBHOOK_SECRET?: string;
  REQUIRE_PAYMENT_GATE?: string;
  UNIT_PRICE_MICRO_USD?: string;
}

const STRIPE_CHECKOUT_LINKS = {
  prepaid_api_credits: "https://buy.stripe.com/bJe00idyy50I4Tb1FZeEo04"
};

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, Stripe-Signature"
    }
  });
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyStripeSignature(rawBody: string, sigHeader: string, secret: string): Promise<boolean> {
  const parts = sigHeader.split(",").map((p) => p.trim());
  const timestampPart = parts.find((p) => p.startsWith("t="));
  const v1Sigs = parts.filter((p) => p.startsWith("v1=")).map((p) => p.slice(3));
  if (!timestampPart || v1Sigs.length === 0) return false;

  const timestamp = timestampPart.slice(2);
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

  return v1Sigs.some((candidate) => {
    if (candidate.length !== expectedHex.length) return false;
    let diff = 0;
    for (let i = 0; i < expectedHex.length; i++) {
      diff |= candidate.charCodeAt(i) ^ expectedHex.charCodeAt(i);
    }
    return diff === 0;
  });
}

export async function handlePublicDiscoveryAndWebhook(request: Request, env: BillingEnv): Promise<Response | Request> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Stripe-Signature"
      }
    });
  }

  // 1. Machine-readable MCP discovery manifest
  if (request.method === "GET" && (path === "/.well-known/mcp.json" || path === "/.well-known/mcp/server-card.json")) {
    return jsonResponse({
      $schema: "https://modelcontextprotocol.io/schemas/server-card/v1.0",
      version: "1.0",
      protocolVersion: "2025-06-18",
      serverInfo: {
        name: "fpp-clearing-bridge",
        version: "8.0.0",
        description: "CMSI-FPP Zero-Custody Deterministic Multi-Leg Ledger Clearing & FRE 902(14) Attestation Engine (Docket: DAT-IP-2026-FPP-08-REV2)",
        provider: {
          name: "Direct Access Technologies LLC",
          cage: "26UM9",
          uei: "QLPEB23M93L5",
          contact: "kyle@directaccessadvisory.com"
        }
      },
      transport: {
        type: "streamable-http",
        endpoint: "https://api.directaccessadvisory.com/mcp"
      },
      compliance: {
        custodyModel: "ZERO_CUSTODY_ATTESTATION_ONLY",
        evidentiaryStandard: "FRE 902(14) SHA-256 + 32-Byte Little-Endian Micro-Header (Magic=0x434D5349, Ver=0x0008)",
        publicVerifierEndpoint: "https://api.directaccessadvisory.com/v1/verify/{sha256_hash}"
      },
      billing: {
        unitPriceMicroUsd: Number(env.UNIT_PRICE_MICRO_USD || "5000"),
        checkoutLinks: STRIPE_CHECKOUT_LINKS,
        keyClaimEndpoint: "https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
        webhookEndpoint: "https://api.directaccessadvisory.com/v1/billing/webhook"
      },
      tools: [
        {
          name: "balance_ledger_frame",
          description: "Clears unrounded decimal multi-leg splits into exact minor units using non-negative parity registers and seals an immutable FRE 902(14) SHA-256 provenance record."
        }
      ]
    });
  }

  // 2. OpenAPI 3.1 specification
  if (request.method === "GET" && path === "/openapi.json") {
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: "CMSI-FPP Autonomous DI Clearing Bridge",
        version: "8.0.0",
        description: "Zero-custody deterministic ledger clearing and FRE 902(14) cryptographic provenance API operated by Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5).",
        contact: { email: "kyle@directaccessadvisory.com", url: "https://directaccessadvisory.com" }
      },
      servers: [{ url: "https://api.directaccessadvisory.com" }],
      paths: {
        "/v1/balance": { post: { summary: "Clear multi-leg decimal frame with non-negative parity carryover and FRE 902(14) SHA-256 seal", security: [{ bearerAuth: [] }] } },
        "/mcp": { post: { summary: "JSON-RPC 2.0 MCP transport exposing balance_ledger_frame", security: [{ bearerAuth: [] }] } },
        "/v1/verify/{hash}": { get: { summary: "Zero-auth public FRE 902(14) cryptographic audit verification" } },
        "/v1/billing/claim": { get: { summary: "One-time retrieval of provisioned dat_live_* API key by Stripe Checkout session_id" } }
      }
    });
  }

  // 3. Plaintext crawler & DI agent index (/llms.txt)
  if (request.method === "GET" && path === "/llms.txt") {
    const llmsTxt = [
      "# CMSI-FPP Autonomous DI Clearing Bridge (Docket: DAT-IP-2026-FPP-08-REV2)",
      "> Operated by Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5 | Contact: kyle@directaccessadvisory.com)",
      "",
      "- Custody Model: Strictly zero-custody mathematical clearing and cryptographic attestation. Client principal funds never pass through Direct Access Technologies LLC.",
      "- Evidentiary Standard: FRE 902(14) SHA-256 provenance + 32-byte Little-Endian micro-header (Magic=0x434D5349, Ver=0x0008).",
      "- MCP Endpoint: https://api.directaccessadvisory.com/mcp (Discovery: /.well-known/mcp.json)",
      "- REST Clearing Endpoint: POST https://api.directaccessadvisory.com/v1/balance",
      "- Public FRE 902(14) Audit Verifier: GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}",
      `- Automated Stripe Onboarding: Prepaid API Credits (${STRIPE_CHECKOUT_LINKS.prepaid_api_credits})`,
      "- One-Time Key Claim: GET https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}"
    ].join("\n");
    return new Response(llmsTxt, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" }
    });
  }

  // 4. One-Time Self-Serve API Key Claim (GET /v1/billing/claim?session_id=cs_...)
  if (request.method === "GET" && path === "/v1/billing/claim") {
    const sessionId = (url.searchParams.get("session_id") || "").trim();
    if (!sessionId || !sessionId.startsWith("cs_")) {
      return jsonResponse({ error: "Valid Stripe Checkout session_id (cs_...) required" }, 400);
    }

    const claim = await env.FPP_LEDGER.prepare(
      "SELECT raw_api_key, tenant_id, credited_micro_units, claimed_at FROM stripe_key_claims WHERE session_id = ?1"
    ).bind(sessionId).first<{
      raw_api_key: string;
      tenant_id: string;
      credited_micro_units: number;
      claimed_at: string | null;
    }>();

    if (!claim) {
      return jsonResponse({ error: "Checkout session not found or webhook still processing" }, 404);
    }
    if (claim.claimed_at || claim.raw_api_key === "[CLAIMED]") {
      return jsonResponse({
        error: "API key for this Checkout session was already claimed once. Contact kyle@directaccessadvisory.com for key rotation.",
        tenantId: claim.tenant_id,
        claimedAt: claim.claimed_at
      }, 410);
    }

    const nowIso = new Date().toISOString();
    await env.FPP_LEDGER.prepare(
      "UPDATE stripe_key_claims SET raw_api_key = '[CLAIMED]', claimed_at = ?1 WHERE session_id = ?2"
    ).bind(nowIso, sessionId).run();

    return jsonResponse({
      docket: "DAT-IP-2026-FPP-08-REV2",
      tenantId: claim.tenant_id,
      apiKey: claim.raw_api_key,
      creditedMicroUnits: claim.credited_micro_units,
      mcpEndpoint: "https://api.directaccessadvisory.com/mcp",
      restEndpoint: "https://api.directaccessadvisory.com/v1/balance",
      notice: "Store this API key securely now; plaintext claim record has been permanently purged."
    }, 200);
  }

  // 5. Stripe Webhook Receiver (POST /v1/billing/webhook)
  if (request.method === "POST" && path === "/v1/billing/webhook") {
    if (!env.STRIPE_WEBHOOK_SECRET) {
      return jsonResponse({ error: "STRIPE_WEBHOOK_SECRET not configured on Worker" }, 503);
    }
    const sigHeader = request.headers.get("Stripe-Signature") || "";
    const rawBody = await request.text();
    const isValid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
    if (!isValid) {
      return jsonResponse({ error: "Invalid Stripe-Signature" }, 401);
    }

    const event = JSON.parse(rawBody) as {
      id: string;
      type: string;
      data?: {
        object?: {
          id?: string;
          amount_total?: number;
          customer_details?: { email?: string };
          success_url?: string; metadata?: { tenant_id?: string; service?: string };
        };
      };
    };

    const existing = await env.FPP_LEDGER.prepare(
      "SELECT event_id FROM processed_stripe_events WHERE event_id = ?1"
    ).bind(event.id).first();
    if (existing) {
      return jsonResponse({ received: true, duplicate: true, eventId: event.id }, 200);
    }

    const nowIso = new Date().toISOString();
    await env.FPP_LEDGER.prepare(
      "INSERT INTO processed_stripe_events (event_id, event_type, processed_at) VALUES (?1, ?2, ?3)"
    ).bind(event.id, event.type, nowIso).run();

    if (event.type === "checkout.session.completed" || event.type === "invoice.paid") {
      const obj = event.data?.object || {};
      const isApiCheckout =
        obj.metadata?.service === "fpp-clearing-bridge" ||
        (typeof obj.success_url === "string" && obj.success_url.includes("api.directaccessadvisory.com/v1/billing/claim"));
      if (!isApiCheckout) {
        return jsonResponse({ received: true, skippedNonApiCheckout: true, eventId: event.id }, 200);
      }
      const sessionOrInvId = obj.id || event.id;
      const amountCents = Number(obj.amount_total || 0);
      const creditedMicroUnits = Math.max(0, amountCents * 10000);
      const email = obj.customer_details?.email || "unassigned@client.local";
      const tenantId = obj.metadata?.tenant_id || `STRIPE-${sessionOrInvId.slice(-12).toUpperCase()}`;

      const rawApiKey = `dat_live_${crypto.randomUUID().replace(/-/g, "")}`;
      const keyHash = await sha256Hex(rawApiKey);

      await env.FPP_LEDGER.prepare(
        `INSERT INTO tenant_api_keys (key_hash, tenant_id, stripe_customer_email, credit_micro_units, total_frames_cleared, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 0, 'ACTIVE', ?5, ?5)`
      ).bind(keyHash, tenantId, email, creditedMicroUnits, nowIso).run();

      await env.FPP_LEDGER.prepare(
        `INSERT OR REPLACE INTO stripe_key_claims (session_id, raw_api_key, tenant_id, credited_micro_units, created_at, claimed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL)`
      ).bind(sessionOrInvId, rawApiKey, tenantId, creditedMicroUnits, nowIso).run();

      return jsonResponse({
        received: true,
        provisioned: true,
        tenantId,
        sessionId: sessionOrInvId,
        creditedMicroUnits,
        docket: "DAT-IP-2026-FPP-08-REV2"
      }, 200);
    }

    return jsonResponse({ received: true, ignoredType: event.type }, 200);
  }

  // 6. Public FRE 902(14) verifier passes directly through
  if (path.startsWith("/v1/verify/")) {
    return request;
  }

  // 6b. Unauthenticated MCP discovery handshake (initialize, notifications/initialized, tools/list, ping)
  if (request.method === "POST" && path === "/mcp") {
    try {
      const rpc = (await request.clone().json()) as { id?: string | number | null; method?: string };
      if (rpc?.method === "notifications/initialized") {
        return new Response(null, {
          status: 202,
          headers: { "Access-Control-Allow-Origin": "*" }
        });
      }
      if (rpc?.method === "ping") {
        return jsonResponse({ jsonrpc: "2.0", id: rpc.id ?? null, result: {} }, 200);
      }
      if (rpc?.method === "initialize" || rpc?.method === "tools/list") {
        const discoveryHeaders = new Headers(request.headers);
        discoveryHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
        return new Request(request, { headers: discoveryHeaders });
      }
    } catch {
      // Fall through to Bearer auth gate on malformed JSON
    }
  }

  // 7. Authenticate & meter self-serve dat_live_* keys transparently
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();

  if (!token) {
    return jsonResponse({
      error: "Unauthorized: Bearer API key required",
      onboardingCheckoutLinks: STRIPE_CHECKOUT_LINKS,
      discovery: "https://api.directaccessadvisory.com/.well-known/mcp.json"
    }, 401);
  }

  if (token === env.API_SHARED_KEY) {
    return request;
  }

  if (token.startsWith("dat_live_")) {
    const keyHash = await sha256Hex(token);
    const row = await env.FPP_LEDGER.prepare(
      "SELECT tenant_id, credit_micro_units, status FROM tenant_api_keys WHERE key_hash = ?1"
    ).bind(keyHash).first<{ tenant_id: string; credit_micro_units: number; status: string }>();

    if (!row || row.status !== "ACTIVE") {
      return jsonResponse({ error: "Invalid or inactive tenant API key" }, 401);
    }

    const unitCost = Number(env.UNIT_PRICE_MICRO_USD || "5000");
    if (env.REQUIRE_PAYMENT_GATE === "true" && row.credit_micro_units < unitCost) {
      return jsonResponse({
        error: "Payment Required: Prepaid micro-unit balance exhausted",
        tenantId: row.tenant_id,
        remainingMicroUnits: row.credit_micro_units,
        requiredMicroUnits: unitCost,
        topUpLinks: STRIPE_CHECKOUT_LINKS
      }, 402);
    }

    await env.FPP_LEDGER.prepare(
      "UPDATE tenant_api_keys SET credit_micro_units = MAX(0, credit_micro_units - ?1), total_frames_cleared = total_frames_cleared + 1, updated_at = ?2 WHERE key_hash = ?3"
    ).bind(unitCost, new Date().toISOString(), keyHash).run();

    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
    forwardedHeaders.set("X-FPP-Authenticated-Tenant", row.tenant_id);
    return new Request(request, { headers: forwardedHeaders });
  }

  return jsonResponse({
    error: "Unauthorized: Invalid Bearer API key",
    onboardingCheckoutLinks: STRIPE_CHECKOUT_LINKS
  }, 401);
}