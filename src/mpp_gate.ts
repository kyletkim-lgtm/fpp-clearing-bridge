import Stripe from 'stripe';
import { Mppx, stripe } from 'mppx/server';

export interface MppEnv {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_BUSINESS_PROFILE_ID?: string;
  MPP_SECRET_KEY?: string;
}

export interface MppRoutePrice {
  amountUsd: string;
  amountCents: number;
  decimals: number;
  description: string;
}

// mppx@0.24.0 stripe/charge enforces minimumChargeAmountByCurrency.usd = 50n ($0.50).
// High-frequency $0.005/call metering stays on prepaid Bearer dat_live_* keys.
export const MPP_ROUTE_PRICES: Record<string, MppRoutePrice> = {
  '/api/v1/fpp/dispute-packet': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'FRE 902(14) Chargeback / Dispute Verification Packet',
  },
  '/api/v1/fpp/qbo-preflight': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'QuickBooks Integer-Cent Equilibrium & SHA-256 Receipt',
  },
  '/mcp#tools/call': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'fpp-clearing-bridge Metered MCP Tool Execution',
  },
};

const MAX_MCP_BODY_BYTES = 65536;

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function redactSecrets(text: string): string {
  return text.replace(/(sk_live_|rk_live_|whsec_)[A-Za-z0-9_]+/g, '$1[REDACTED]');
}

function createStripeClient(secretKey: string): Stripe {
  const opts =
    typeof Stripe.createFetchHttpClient === 'function'
      ? { httpClient: Stripe.createFetchHttpClient() }
      : undefined;
  return new Stripe(secretKey, opts);
}

async function isMasterApiKey(request: Request, env: MppEnv): Promise<boolean> {
  if (!env.API_SHARED_KEY) return false;
  const auth = (request.headers.get('Authorization') ?? '').trim();
  const match = /^Bearer\s+(\S+)$/i.exec(auth);
  if (!match) return false;
  const [providedDigest, masterDigest] = await Promise.all([
    sha256Hex(match[1]),
    sha256Hex(env.API_SHARED_KEY),
  ]);
  return timingSafeEqualHex(providedDigest, masterDigest);
}

export function hasBearerApiKey(request: Request): boolean {
  const auth = request.headers.get('Authorization') ?? '';
  return /^Bearer\s+dat_live_[A-Za-z0-9_-]+$/i.test(auth.trim());
}

function hasAnyBearerToken(request: Request): boolean {
  const auth = request.headers.get('Authorization') ?? '';
  return /^Bearer\s+\S+/i.test(auth.trim());
}

function extractChallengeId(authHeader: string | null): string | null {
  if (!authHeader) return null;
  const match = /\bid="([^"]{1,128})"/.exec(authHeader);
  return match ? match[1] : null;
}

export function createMppServer(env: MppEnv) {
  if (!env.STRIPE_SECRET_KEY || !env.STRIPE_BUSINESS_PROFILE_ID || !env.MPP_SECRET_KEY) {
    return null;
  }
  const stripeClient = createStripeClient(env.STRIPE_SECRET_KEY);
  return Mppx.create({
    secretKey: env.MPP_SECRET_KEY,
    requireHttps: true,
    methods: [
      stripe.spt({
        client: stripeClient,
        networkId: env.STRIPE_BUSINESS_PROFILE_ID,
        paymentMethodTypes: ['card'],
      }),
    ],
  });
}

function attachMppCredentialFromBody(request: Request, rawBody: string): Request {
  if (request.headers.get('Authorization') || !rawBody) {
    return request;
  }
  try {
    const parsed = JSON.parse(rawBody) as { params?: { _meta?: Record<string, unknown> } };
    const cred = parsed?.params?._meta?.['org.paymentauth/credential'];
    if (typeof cred === 'string' && cred.length > 0) {
      const headers = new Headers(request.headers);
      headers.set('Authorization', cred.startsWith('Payment ') ? cred : `Payment ${cred}`);
      return new Request(request.url, {
        method: request.method,
        headers,
        body: rawBody,
      });
    }
  } catch {}
  return request;
}

function buildMcp402Response(
  rpcId: string | number | null,
  wwwAuth: string,
  price: MppRoutePrice,
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      error: {
        code: -32042,
        message: 'Payment Required',
        data: {
          protocol: 'mpp',
          wwwAuthenticate: wwwAuth,
          amountUsd: price.amountUsd,
          currency: 'usd',
          description: price.description,
          prepaidPortal: 'https://directaccessadvisory.com/disputes',
        },
      },
    }),
    {
      status: 402,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'WWW-Authenticate': wwwAuth,
        'Cache-Control': 'no-store',
      },
    },
  );
}

function mppUnavailableResponse(jsonRpcId?: string | number | null): Response {
  const payload =
    jsonRpcId !== undefined
      ? {
          jsonrpc: '2.0',
          id: jsonRpcId,
          error: { code: -32603, message: 'MPP payment gate unavailable' },
        }
      : { error: 'MPP payment gate unavailable' };
  return new Response(JSON.stringify(payload), {
    status: 503,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function runMppCharge(
  env: MppEnv,
  gatedRequest: Request,
  price: MppRoutePrice,
) {
  const mppx = createMppServer(env);
  if (!mppx) {
    return { disabled: true as const };
  }
  const chargeResult = await mppx.charge({
    amount: price.amountUsd,
    currency: 'usd',
    decimals: price.decimals,
    description: price.description,
  })(gatedRequest);
  return { disabled: false as const, chargeResult };
}

async function logMppSettlement(
  db: D1Database,
  route: string,
  protocol: 'http-402' | 'mcp-32042',
  price: MppRoutePrice,
  receiptRef: string,
  requestSha256: string,
  challengeId: string | null = null,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO mpp_settlements (settled_at_utc, route, protocol, amount_cents, currency, receipt_ref, challenge_id, request_sha256) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)',
    )
    .bind(
      new Date().toISOString(),
      route,
      protocol,
      price.amountCents,
      'usd',
      receiptRef,
      challengeId,
      requestSha256,
    )
    .run();
}

export async function handleStripeEgressHealth(
  request: Request,
  env: MppEnv,
): Promise<Response | null> {
  if (request.method !== 'GET') return null;
  const u = new URL(request.url);
  if (u.pathname !== '/v1/health/stripe-egress') return null;

  if (!(await isMasterApiKey(request, env))) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'WWW-Authenticate': 'Bearer realm="api.directaccessadvisory.com"',
        'Cache-Control': 'no-store',
      },
    });
  }

  const cfColo = ((request as unknown as { cf?: { colo?: string } }).cf?.colo) ?? null;
  if (!env.STRIPE_SECRET_KEY) {
    return new Response(
      JSON.stringify({
        ok: false,
        error: 'STRIPE_SECRET_KEY missing',
        workerColo: cfColo,
        timestampUtc: new Date().toISOString(),
      }),
      {
        status: 503,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      },
    );
  }

  try {
    const stripeClient = createStripeClient(env.STRIPE_SECRET_KEY);
    const bal = await stripeClient.balance.retrieve();
    const requestId =
      (bal as unknown as { lastResponse?: { requestId?: string } }).lastResponse?.requestId ?? null;
    return new Response(
      JSON.stringify({
        ok: true,
        policyTest: 'stripe.balance.retrieve',
        livemode: bal.livemode,
        httpStatus: 200,
        requestId,
        apiKeyConfigured: true,
        profileConfigured: Boolean(env.STRIPE_BUSINESS_PROFILE_ID),
        workerColo: cfColo,
        timestampUtc: new Date().toISOString(),
      }),
      {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      },
    );
  } catch (err) {
    const e = err as {
      type?: string;
      name?: string;
      code?: string;
      statusCode?: number;
      requestId?: string;
      message?: string;
    };
    return new Response(
      JSON.stringify({
        ok: false,
        policyTest: 'stripe.balance.retrieve',
        errorType: e?.type ?? e?.name ?? 'StripeError',
        errorCode: e?.code ?? null,
        statusCode: e?.statusCode ?? null,
        requestId: e?.requestId ?? null,
        message: redactSecrets(String(e?.message ?? err)).slice(0, 240),
        workerColo: cfColo,
        timestampUtc: new Date().toISOString(),
      }),
      {
        status: 502,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      },
    );
  }
}

export async function enforceMppOrBearer(
  request: Request,
  env: MppEnv,
  routeKey: string,
  executePaidHandler: () => Promise<Response>,
  jsonRpcId?: string | number | null,
): Promise<Response | null> {
  if (hasAnyBearerToken(request)) {
    return null;
  }

  const price = MPP_ROUTE_PRICES[routeKey] ?? MPP_ROUTE_PRICES['/mcp#tools/call'];
  const bodyText = request.method === 'POST' ? await request.clone().text() : '';
  const gatedRequest =
    request.method === 'POST' ? attachMppCredentialFromBody(request, bodyText) : request;

  let outcome;
  try {
    outcome = await runMppCharge(env, gatedRequest, price);
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate enforceMppOrBearer error:', routeKey, detail);
    return mppUnavailableResponse(jsonRpcId);
  }
  if (outcome.disabled) {
    return null;
  }

  const { chargeResult } = outcome;
  if (chargeResult.status === 402) {
    const challengeResp = chargeResult.challenge;
    if (jsonRpcId !== undefined) {
      const wwwAuth = challengeResp.headers.get('WWW-Authenticate') ?? '';
      return buildMcp402Response(jsonRpcId, wwwAuth, price);
    }
    return challengeResp;
  }

  const upstreamResponse = await executePaidHandler();
  let receiptWrapped: Response;
  try {
    receiptWrapped = chargeResult.withReceipt(upstreamResponse);
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate withReceipt error:', detail);
    receiptWrapped = upstreamResponse;
  }
  const receiptHeader = receiptWrapped.headers.get('Payment-Receipt') ?? 'settled';
  const reqHash = await sha256Hex(`${request.method}|${routeKey}|${bodyText}`);
  const challengeId = extractChallengeId(gatedRequest.headers.get('Authorization'));

  try {
    await logMppSettlement(
      env.FPP_LEDGER,
      routeKey,
      jsonRpcId !== undefined ? 'mcp-32042' : 'http-402',
      price,
      receiptHeader,
      reqHash,
      challengeId,
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate logMppSettlement error:', detail);
  }

  return receiptWrapped;
}

export async function tryMppChallengeForRequest(
  request: Request,
  env: MppEnv,
  executePaidHandler?: (rawBody: string) => Promise<Response>,
): Promise<Response | null> {
  if (request.method !== 'POST') return null;
  const u = new URL(request.url);
  if (u.pathname !== '/mcp') return null;
  if (hasAnyBearerToken(request)) return null;

  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_MCP_BODY_BYTES) return null;

  const rawBody = await request.clone().text();
  if (rawBody.length > MAX_MCP_BODY_BYTES) return null;

  let rpc: {
    id?: string | number | null;
    method?: string;
    params?: { name?: string; arguments?: Record<string, unknown> };
  } | null = null;
  try {
    rpc = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (rpc?.method !== 'tools/call') return null;

  const toolName = rpc?.params?.name;
  if (
    toolName === 'fpp_smoke_test' ||
    (toolName === 'balance_ledger_frame' && rpc?.params?.arguments?.smokeTest === true)
  ) {
    return null;
  }

  const routeKey = '/mcp#tools/call';
  const price = MPP_ROUTE_PRICES[routeKey];
  const gatedRequest = attachMppCredentialFromBody(request, rawBody);

  let outcome;
  try {
    outcome = await runMppCharge(env, gatedRequest, price);
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate tryMppChallengeForRequest error:', detail);
    return mppUnavailableResponse(rpc.id ?? null);
  }
  if (outcome.disabled) return null;

  const { chargeResult } = outcome;
  if (chargeResult.status === 402) {
    const wwwAuth = chargeResult.challenge.headers.get('WWW-Authenticate') ?? '';
    return buildMcp402Response(rpc.id ?? null, wwwAuth, price);
  }

  if (!executePaidHandler) {
    return null;
  }

  const upstreamResponse = await executePaidHandler(rawBody);
  let receiptWrapped: Response;
  try {
    receiptWrapped = chargeResult.withReceipt(upstreamResponse);
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate withReceipt error:', detail);
    receiptWrapped = upstreamResponse;
  }
  const receiptHeader = receiptWrapped.headers.get('Payment-Receipt') ?? 'settled';
  const reqHash = await sha256Hex(`${request.method}|${routeKey}|${rawBody}`);
  const challengeId = extractChallengeId(gatedRequest.headers.get('Authorization'));

  try {
    await logMppSettlement(
      env.FPP_LEDGER,
      routeKey,
      'mcp-32042',
      price,
      receiptHeader,
      reqHash,
      challengeId,
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate logMppSettlement error:', detail);
  }

  return receiptWrapped;
}