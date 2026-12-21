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

const MAX_PAYLOAD_BYTES = 65536;

const NO_STORE_HEADERS: Record<string, string> = {
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  "Pragma": "no-cache"
};

function jsonResponse(payload: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, Stripe-Signature, Mcp-Method, Mcp-Name",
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

export async function handlePublicDiscoveryAndWebhook(request: Request, env: BillingEnv): Promise<Response | Request> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Stripe-Signature, Mcp-Method, Mcp-Name"
      }
    });
  }

  // 0. Hosted square SVG icon for MCP Registry & agent directories
  if (request.method === "GET" && path === "/icon.svg") {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128"><rect width="128" height="128" rx="24" fill="#0B0F17"/><circle cx="64" cy="64" r="44" fill="none" stroke="#38BDF8" stroke-width="6"/><polygon points="64,24 98,84 30,84" fill="none" stroke="#34D399" stroke-width="5"/><circle cx="64" cy="64" r="8" fill="#38BDF8"/></svg>`;
    return new Response(svg, {
      status: 200,
      headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400", "Access-Control-Allow-Origin": "*" }
    });
  }
  // 0b. Public front-door console (GET /) passthrough to worker.ts CONSOLE_HTML
  if (request.method === "GET" && path === "/") {
    return request;
  }

    // 0. [DAT_OPEN_DISCOVERY_ROUTES_V1] Zero-auth DI/MCP/A2A/OAuth discovery surface
  if (request.method === "GET" && path === "/robots.txt") {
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
    return new Response(robotsTxt, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        "Access-Control-Allow-Origin": "*",
        "X-Content-Type-Options": "nosniff"
      }
    });
  }

  if (request.method === "GET" && path === "/ai.txt") {
    return new Response(
      [
        "# Direct Access Technologies LLC - CMSI-FPP Clearing Bridge (v8.2.0)",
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
    );
  }

  if (request.method === "GET" && path === "/mcp") {
    return jsonResponse({
      server: {
        name: "fpp-clearing-bridge",
        version: "8.2.0",
        title: "CMSI-FPP Autonomous DI Clearing Bridge"
      },
      docket_id: "DAT-IP-2026-FPP-08-REV2",
      entity: { name: "Direct Access Technologies LLC", cage: "26UM9", uei: "QLPEB23M93L5" },
      transport: "stateless-streamable-http",
      endpoint: "https://api.directaccessadvisory.com/mcp",
      auth: {
        freeMethods: ["server/discover", "initialize", "notifications/initialized", "tools/list", "ping"],
        meteredMethods: ["tools/call"],
        scheme: "Bearer dat_live_*",
        unitPriceUsd: 0.005,
        checkoutLinks: STRIPE_CHECKOUT_LINKS
      },
      discovery: {
        serverCard: "https://api.directaccessadvisory.com/.well-known/mcp.json",
        agentCard: "https://api.directaccessadvisory.com/.well-known/agent-card.json",
        openApi: "https://api.directaccessadvisory.com/openapi.json",
        llmsTxt: "https://api.directaccessadvisory.com/llms.txt"
      }
    }, 200);
  }

  if (request.method === "GET" && path === "/.well-known/mcp") {
    return Response.redirect("https://api.directaccessadvisory.com/.well-known/mcp.json", 302);
  }

  if (
    request.method === "GET" &&
    (path === "/.well-known/agent-card.json" ||
      path === "/.well-known/agent.json" ||
      path === "/.well-known/agents.json" ||
      path === "/agent.json")
  ) {
    return jsonResponse({
      name: "CMSI-FPP Autonomous DI Clearing Bridge",
      description: "Zero-custody deterministic ledger clearing, CMSI-FPP v8 32-byte wire compaction, MET-13 geometry, and FRE 902(14) SHA-256 provenance.",
      url: "https://api.directaccessadvisory.com/mcp",
      version: "8.2.0",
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
    }, 200);
  }

  if (
    request.method === "GET" &&
    (path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp")
  ) {
    return jsonResponse({
      resource: "https://api.directaccessadvisory.com/mcp",
      bearer_methods_supported: ["header"],
      scopes_supported: ["fpp:clear", "fpp:attest", "fpp:met13"],
      resource_name: "Direct Access Technologies CMSI-FPP Clearing Bridge",
      resource_documentation: "https://api.directaccessadvisory.com/llms.txt",
      mcp_server_card: "https://api.directaccessadvisory.com/.well-known/mcp.json",
      prepaid_api_key_checkout: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
    }, 200);
  }

  if (
    request.method === "GET" &&
    (path === "/.well-known/ai-plugin.json" ||
      path === "/.well-known/glama.json" ||
      path === "/mcp/.well-known/glama.json")
  ) {
    return jsonResponse({
      schema_version: "v1",
      name_for_human: "CMSI-FPP Clearing Bridge",
      name_for_model: "fpp_clearing_bridge",
      description_for_human: "Zero-custody deterministic ledger clearing and FRE 902(14) cryptographic attestation.",
      description_for_model: "Deterministic multi-leg decimal clearing, 32-byte CMSI-FPP framing, and FRE 902(14) SHA-256 receipts. Free discovery via POST /mcp (initialize, tools/list); metered tools/call via Bearer dat_live_* ($0.005/call).",
      auth: { type: "service_http", authorization_type: "bearer", checkout_url: STRIPE_CHECKOUT_LINKS.prepaid_api_credits },
      api: { type: "openapi", url: "https://api.directaccessadvisory.com/openapi.json" },
      mcp_server_card: "https://api.directaccessadvisory.com/.well-known/mcp.json",
      contact_email: "kyle@directaccessadvisory.com",
      legal_info_url: "https://directaccessadvisory.com"
    }, 200);
  }

  // 1. Machine-readable MCP discovery manifest
  if (request.method === "GET" && (path === "/.well-known/mcp.json" || path === "/.well-known/mcp/server-card.json")) {
    return jsonResponse({
      $schema: "https://modelcontextprotocol.io/schemas/server-card/v1.0",
      version: "1.0",
      protocolVersion: "2026-07-28",
      supportedProtocolVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2024-11-05"],
      serverInfo: {
        name: "fpp-clearing-bridge",
        version: "8.2.0",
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
        unitPriceMicroUsd: Number(env.UNIT_PRICE_MICRO_USD || "5000"),
        checkoutLinks: STRIPE_CHECKOUT_LINKS,
        browserHandoffEndpoint: "https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}",
        keyClaimEndpoint: "https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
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
          name: "balance_ledger_frame",
          description: "Node 1 (Atomic Financial EDI): Zero-float multi-leg payout rounding & non-negative parity carryover clearing with FRE 902(14) SHA-256 audit proofs."
        },
        {
          name: "pack_cmsi_fpp_frame",
          description: "Node 2 (CMSI-FPP Wire Compaction): Deterministic 32-byte Little-Endian micro-header (Magic=0x434D5349, Ver=0x0008) and Q1.15 / UQ1.7 telemetry frame encoder."
        },
        {
          name: "compute_met13_lattice",
          description: "Node 3 (Volumetric Spatial Geometry): Deterministic MET-13 / Golden Ratio (phi) 13-node icosahedral lattice & bounding-tensor solver."
        },
        {
          name: "attest_fre_902_14",
          description: "Node 5 (FRE 902(14) Provenance): Standalone deterministic SHA-256 cryptographic timestamp & D1 ledger seal verifiable via /v1/verify/{hash}."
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
        version: "8.2.0",
        description: "Zero-custody deterministic ledger clearing and FRE 902(14) cryptographic provenance API operated by Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5). MCP discovery (server/discover, initialize, tools/list) requires no auth; tools/call and POST /v1/balance require Bearer dat_live_*. For free stateless frame encoding, verification, and quoting, use https://directaccessadvisory.com/openapi.json and https://directaccessadvisory.com/mcp.",
        contact: { email: "kyle@directaccessadvisory.com", url: "https://directaccessadvisory.com" }
      },
      externalDocs: {
        description: "Unified OpenAPI 3.1 spec (18 paths including free verify/quote/MCP handshake)",
        url: "https://directaccessadvisory.com/openapi.json"
      },
      servers: [{ url: "https://api.directaccessadvisory.com" }],
      paths: {
        "/v1/balance": { post: { summary: "Clear multi-leg decimal frame with non-negative parity carryover and FRE 902(14) SHA-256 seal", security: [{ bearerAuth: [] }] } },
        "/mcp": { post: { summary: "JSON-RPC 2.0 MCP transport: server/discover, initialize, and tools/list are open (no auth); tools/call requires Bearer dat_live_* ($0.005/call)", security: [] } },
        "/v1/verify/{hash}": { get: { summary: "Zero-auth public FRE 902(14) cryptographic audit verification" } },
        "/v1/billing/claim": { get: { summary: "One-time retrieval of provisioned dat_live_* API key by Stripe Checkout session_id" } },
        "/v1/billing/success": { get: { summary: "One-click browser key retrieval and drop-in mcp.json configuration handoff" } }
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
      "- Free Stateless MCP Handshake (No Key Required): POST/GET https://directaccessadvisory.com/mcp (2026-07-28 & 2025-11-25 | tools: fpp_verify_frame, fpp_encode_frame, fpp_clear_quote)",
      "- Free CMSI-FPP v8 Frame Verifier (No Key Required): POST https://directaccessadvisory.com/api/v1/fpp/verify",
      "- Unbilled Clearing Quote & Exit Gate (No Key Required): GET/POST https://directaccessadvisory.com/api/v1/fpp/quote (5 consecutive SHA-256 matches, 0 errors)",
      "- Unified OpenAPI 3.1 Spec (18 paths): https://directaccessadvisory.com/openapi.json",
      "- Metered MCP Endpoint (server/discover, initialize, tools/list FREE; tools/call Bearer dat_live_* $0.005/call): https://api.directaccessadvisory.com/mcp (Discovery: /.well-known/mcp.json | Version: 8.2.0)\n- Solver Node 1 (Atomic Financial EDI): MCP tool `balance_ledger_frame` & POST https://api.directaccessadvisory.com/v1/balance\n- Solver Node 2 (CMSI-FPP Wire Compaction): MCP tool `pack_cmsi_fpp_frame` (32-byte LE header Magic=0x434D5349, Ver=0x0008, Q1.15/UQ1.7)\n- Solver Node 3 (MET-13 Volumetric Lattice): MCP tool `compute_met13_lattice` (13-node phi-scaled spatial geometry & bounding tensor)\n- Solver Node 4 (Defense Survivability & Passive Sensing): https://directaccessadvisory.com/mitre-hub (ARGIVE, TRIFOIL-ALS, THERM-ALCHEMY)\n- Solver Node 5 (FRE 902(14) Provenance Seal): MCP tool `attest_fre_902_14` & GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}",
      "- REST Clearing Endpoint: POST https://api.directaccessadvisory.com/v1/balance",
      "- Public FRE 902(14) Audit Verifier: GET https://api.directaccessadvisory.com/v1/verify/{sha256_hash}",
      `- Automated Stripe Onboarding: Prepaid API Credits (${STRIPE_CHECKOUT_LINKS.prepaid_api_credits})`,
      "- Browser Handoff & mcp.json Config: GET https://api.directaccessadvisory.com/v1/billing/success?session_id={CHECKOUT_SESSION_ID}",
      "- One-Time JSON Key Claim: GET https://api.directaccessadvisory.com/v1/billing/claim?session_id={CHECKOUT_SESSION_ID}",
      "- Atomic Batch Checkout Refresh (7-Day Window): POST https://directaccessadvisory.com/api/v1/fpp/checkout/refresh (X-Principal-Token required)"
    ].join("\n");
    return new Response(llmsTxt, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" }
    });
  }

  // 3b. One-Click Browser Key & mcp.json Handoff Page (GET /v1/billing/success?session_id=cs_...)
  if (request.method === "GET" && path === "/v1/billing/success") {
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
    <div id="result" style="display:none;">
      <p><strong>Tenant ID:</strong> <span id="tenant"></span> | <strong>Credited Micro-Units:</strong> <span id="credits"></span></p>
      <p><strong>Bearer API Key (shown once — save now):</strong></p>
      <pre id="apikey"></pre>
      <button id="copyKeyBtn" type="button">Copy Bearer Key</button>
      <p style="margin-top:20px;"><strong>Drop-In <code>mcp.json</code> Configuration (Cursor / Windsurf / Cline / Claude):</strong></p>
      <pre id="mcpjson"></pre>
      <button id="copyMcpBtn" type="button">Copy mcp.json</button>
    </div>
  </div>
  <script>
    document.getElementById("copyKeyBtn").addEventListener("click", () => {
      navigator.clipboard.writeText(document.getElementById("apikey").textContent || "");
    });
    document.getElementById("copyMcpBtn").addEventListener("click", () => {
      navigator.clipboard.writeText(document.getElementById("mcpjson").textContent || "");
    });
    (async () => {
      const params = new URLSearchParams(window.location.search);
      const sid = (params.get("session_id") || "").trim();
      if (sid && window.history && window.history.replaceState) {
        window.history.replaceState({}, "", "/v1/billing/success");
      }
      const statusEl = document.getElementById("status");
      if (!sid) {
        statusEl.textContent = "Missing ?session_id=cs_... query parameter.";
        return;
      }
      try {
        const res = await fetch("/v1/billing/claim?session_id=" + encodeURIComponent(sid), {
          cache: "no-store",
          referrerPolicy: "no-referrer"
        });
        const data = await res.json();
        if (!res.ok) {
          statusEl.textContent = "Claim status (" + res.status + "): " + (data.error || "Unable to claim key.");
          return;
        }
        statusEl.textContent = "Provisioned and active. Plaintext key purged from server storage.";
        document.getElementById("tenant").textContent = String(data.tenantId || "");
        document.getElementById("credits").textContent = String(data.creditedMicroUnits || "");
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
        document.getElementById("result").style.display = "block";
      } catch (err) {
        statusEl.textContent = "Network error claiming key: " + (err && err.message ? err.message : "unknown");
      }
    })();
  </script>
</body>
</html>`;
    return new Response(html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ...NO_STORE_HEADERS
      }
    });
  }

  // 4. One-Time Self-Serve API Key Claim (GET /v1/billing/claim?session_id=cs_...)
  if (request.method === "GET" && path === "/v1/billing/claim") {
    const sessionId = (url.searchParams.get("session_id") || "").trim();
    if (!/^cs_[a-zA-Z0-9_]{8,128}$/.test(sessionId)) {
      return jsonResponse({ error: "Valid Stripe Checkout session_id (cs_...) required" }, 400, NO_STORE_HEADERS);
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
      return jsonResponse({ error: "Checkout session not found or webhook still processing" }, 404, NO_STORE_HEADERS);
    }
    if (claim.claimed_at || claim.raw_api_key === "[CLAIMED]") {
      return jsonResponse({
        error: "API key for this Checkout session was already claimed once. Contact kyle@directaccessadvisory.com for key rotation.",
        tenantId: claim.tenant_id,
        claimedAt: claim.claimed_at
      }, 410, NO_STORE_HEADERS);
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
    }, 200, NO_STORE_HEADERS);
  }

  // 5. Stripe Webhook Receiver (POST /v1/billing/webhook)
  if (request.method === "POST" && path === "/v1/billing/webhook") {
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
      return jsonResponse({ error: "Invalid Stripe-Signature" }, 401);
    }

    let event: {
      id: string;
      type: string;
      data?: {
        object?: {
          id?: string;
          amount_total?: number;
          customer_details?: { email?: string };
          success_url?: string;
          metadata?: { tenant_id?: string; service?: string };
        };
      };
    };
    try {
      event = JSON.parse(bodyCheck.rawText);
    } catch {
      return jsonResponse({ error: "Invalid JSON webhook payload" }, 400);
    }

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
        (typeof obj.success_url === "string" &&
          (obj.success_url.includes("api.directaccessadvisory.com/v1/billing/claim") ||
            obj.success_url.includes("api.directaccessadvisory.com/v1/billing/success")));
      if (!isApiCheckout) {
        return jsonResponse({ received: true, skippedNonApiCheckout: true, eventId: event.id }, 200);
      }
      const sessionOrInvId = obj.id || event.id;
      const amountCents = Number(obj.amount_total ?? obj.amount_paid ?? obj.amount_received ?? 0);
      const creditedMicroUnits = Math.max(0, Math.round(amountCents) * 10000);
      const email = obj.customer_details?.email || obj.customer_email || obj.receipt_email || "unassigned@client.local";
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

  // Enforce 64 KB body cap on POST /mcp and POST /v1/balance prior to JSON parsing
  let bufferedBodyText: string | null = null;
  if (request.method === "POST" && (path === "/mcp" || path === "/v1/balance")) {
    const bodyCheck = await readBodyWithLimit(request, MAX_PAYLOAD_BYTES);
    if (bodyCheck.tooLarge) {
      return jsonResponse({ error: "Payload Too Large: maximum JSON body size is 65536 bytes" }, 413);
    }
    bufferedBodyText = bodyCheck.rawText;
  }

  // 6b. Unauthenticated MCP discovery handshake + Mcp-Method/Mcp-Name header parity validation
  if (request.method === "POST" && path === "/mcp" && bufferedBodyText !== null) {
    let rpc: { id?: string | number | null; method?: string; params?: { name?: string } };
    try {
      rpc = JSON.parse(bufferedBodyText);
    } catch {
      return jsonResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON-RPC payload" }
      }, 400);
    }

    const mcpMethodHeader = request.headers.get("Mcp-Method");
    if (mcpMethodHeader && mcpMethodHeader.trim() !== (rpc?.method || "")) {
      return jsonResponse({
        jsonrpc: "2.0",
        id: rpc?.id ?? null,
        error: { code: -32600, message: "Invalid Request: Mcp-Method header mismatch with JSON-RPC method" }
      }, 400);
    }

    if (rpc?.method === "tools/call") {
      const mcpNameHeader = request.headers.get("Mcp-Name");
      if (mcpNameHeader && mcpNameHeader.trim() !== (rpc?.params?.name || "")) {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc?.id ?? null,
          error: { code: -32600, message: "Invalid Request: Mcp-Name header mismatch with tool name" }
        }, 400);
      }
    }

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
      return new Request(request.url, {
        method: "POST",
        headers: discoveryHeaders,
        body: bufferedBodyText
      });
    }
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

  // 6b. Open unauthenticated MCP discovery (never billed, never debits tenant credits)
  if (request.method === "POST" && path === "/mcp" && typeof bufferedBodyText === "string") {
    try {
      const rpcProbe = JSON.parse(bufferedBodyText) as {
        jsonrpc?: unknown;
        id?: string | number | null;
        method?: unknown;
      };
      if (rpcProbe && typeof rpcProbe === "object" && !Array.isArray(rpcProbe) && rpcProbe.jsonrpc === "2.0") {
        if (rpcProbe.method === "server/discover") {
          return jsonResponse({
            jsonrpc: "2.0",
            id: rpcProbe.id ?? null,
            result: {
              resultType: "complete",
              supportedProtocolVersions: ["2026-07-28", "2025-11-25", "2024-11-05"],
              capabilities: { tools: { listChanged: false } },
              _meta: {
                "io.modelcontextprotocol/serverInfo": {
                  name: "fpp-clearing-bridge",
                  version: "8.2.0",
                  title: "CMSI-FPP Autonomous DI Clearing Bridge (discovery free; tools/call Bearer metered)"
                }
              }
            }
          }, 200);
        }
        if (rpcProbe.method === "notifications/initialized") {
          return new Response(null, { status: 202 });
        }
        if (rpcProbe.method === "initialize" || rpcProbe.method === "tools/list") {
          return rebuildForwardedRequest(new Headers(request.headers));
        }
      }
    } catch {
      // Malformed JSON falls through to standard auth/error handling
    }
  }

  // 7. Authenticate & meter self-serve dat_live_* keys transparently
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();

  if (!token) {
    return jsonResponse({
      error: "Unauthorized: Bearer API key required",
      note: "MCP server/discover, initialize, and tools/list require no auth on this endpoint; tools/call and POST /v1/balance require Bearer dat_live_* ($0.005/call). For free stateless encode/verify/quote tools, use https://directaccessadvisory.com/mcp.",
      freeHandshakeMcp: "https://directaccessadvisory.com/mcp",
      freeVerifyEndpoint: "https://directaccessadvisory.com/api/v1/fpp/verify",
      freeQuoteEndpoint: "https://directaccessadvisory.com/api/v1/fpp/quote",
      onboardingCheckoutLinks: STRIPE_CHECKOUT_LINKS,
      discovery: "https://directaccessadvisory.com/.well-known/mcp.json"
    }, 401, {
      "WWW-Authenticate": "Bearer realm=\"fpp-clearing-bridge\", resource_metadata=\"https://directaccessadvisory.com/.well-known/mcp.json\""
    });
  }

  if (env.API_SHARED_KEY) {
    const [tokenDigest, masterDigest] = await Promise.all([
      sha256Hex(token),
      sha256Hex(env.API_SHARED_KEY)
    ]);
    if (timingSafeEqualHex(tokenDigest, masterDigest)) {
      return rebuildForwardedRequest(new Headers(request.headers));
    }
  }

  if (token.startsWith("dat_live_")) {
    if (!/^dat_live_[a-zA-Z0-9_]{16,128}$/.test(token)) {
      return jsonResponse({ error: "Unauthorized: Malformed tenant API key" }, 401);
    }
    const keyHash = await sha256Hex(token);
    const row = await env.FPP_LEDGER.prepare(
      "SELECT tenant_id, credit_micro_units, status FROM tenant_api_keys WHERE key_hash = ?1"
    ).bind(keyHash).first<{ tenant_id: string; credit_micro_units: number; status: string }>();

    if (!row || row.status !== "ACTIVE") {
      return jsonResponse({ error: "Invalid or inactive tenant API key" }, 401);
    }

    const unitCost = Number(env.UNIT_PRICE_MICRO_USD || "5000");
    if (env.REQUIRE_PAYMENT_GATE === "true" && row.credit_micro_units < unitCost) {
      const x402Req = {
        x402Version: 2,
        error: "Payment Required: Prepaid micro-unit balance exhausted",
        resource: {
          url: request.url,
          description: "CMSI-FPP metered clearing call ($0.005 / 5000 micro-USD)",
          mimeType: "application/json"
        },
        accepts: [
          {
            scheme: "dat-prepaid-or-stripe",
            network: "fiat:usd",
            amount: String(unitCost),
            asset: "MICRO_USD",
            payTo: STRIPE_CHECKOUT_LINKS.prepaid_api_credits,
            extra: {
              tenantId: row.tenant_id,
              remainingMicroUnits: row.credit_micro_units,
              humanCheckoutUrl: STRIPE_CHECKOUT_LINKS.prepaid_api_credits
            }
          }
        ]
      };
      const x402B64 = btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(x402Req))));
      return jsonResponse({
        error: "Payment Required: Prepaid micro-unit balance exhausted",
        tenantId: row.tenant_id,
        remainingMicroUnits: row.credit_micro_units,
        requiredMicroUnits: unitCost,
        x402Version: 2,
        freeHandshakeMcp: "https://directaccessadvisory.com/mcp",
        topUpLinks: STRIPE_CHECKOUT_LINKS
      }, 402, {
        "PAYMENT-REQUIRED": x402B64,
        "Access-Control-Expose-Headers": "PAYMENT-REQUIRED"
      });
    }

    await env.FPP_LEDGER.prepare(
      "UPDATE tenant_api_keys SET credit_micro_units = MAX(0, credit_micro_units - ?1), total_frames_cleared = total_frames_cleared + 1, updated_at = ?2 WHERE key_hash = ?3"
    ).bind(unitCost, new Date().toISOString(), keyHash).run();

    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set("Authorization", `Bearer ${env.API_SHARED_KEY}`);
    forwardedHeaders.set("X-FPP-Authenticated-Tenant", row.tenant_id);
    return rebuildForwardedRequest(forwardedHeaders);
  }

  return jsonResponse({
    error: "Unauthorized: Invalid Bearer API key",
    onboardingCheckoutLinks: STRIPE_CHECKOUT_LINKS
  }, 401);
}
