import Stripe from 'stripe';
import { Mppx, stripe } from 'mppx/server';
import {
  buildCdpEndpointAuthHeaders,
  isCdpAuthConfigured,
} from './x402_cdp_auth';
import {
  claimX402Replay,
  markX402ReplaySettled,
  releaseX402ReplayClaim,
  type D1DatabaseLike,
} from './mppx_d1_replay';

export interface MppEnv {
  FPP_LEDGER: D1Database;
  API_SHARED_KEY?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_BUSINESS_PROFILE_ID?: string;
  MPP_SECRET_KEY?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_PAY_TO?: string;
  X402_USDC_AMOUNT?: string;
  X402_FACILITATOR_URL?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
}

export interface MppRoutePrice {
  amountUsd: string;
  amountCents: number;
  decimals: number;
  description: string;
}

interface X402Config {
  network: string;
  asset: string;
  payTo: string;
  amountAtomic: string;
  amountUsd: string;
  amountCents: number;
  facilitatorUrl: string;
  maxTimeoutSeconds: number;
}

interface X402PaymentAuthorization {
  from: string;
  to: string;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: string;
}

interface X402PaymentPayload {
  x402Version: number;
  resource?: Record<string, unknown>;
  accepted?: {
    scheme?: string;
    network?: string;
    amount?: string;
    asset?: string;
    payTo?: string;
  };
  payload?: {
    signature?: string;
    authorization?: Partial<X402PaymentAuthorization>;
  };
  extensions?: Record<string, unknown>;
}

interface X402VerifyResponse {
  isValid: boolean;
  invalidReason?: string;
  invalidMessage?: string;
  payer?: string;
}

interface X402SettleResponse {
  success?: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
  errorMessage?: string;
  extensions?: Record<string, unknown>;
}

// mppx@0.24.0 stripe/charge enforces minimumChargeAmountByCurrency.usd = 50n ($0.50).
// Base USDC x402 v2 exact rail clears per-call at $0.01 (10000 atomic units, 6 decimals).
// High-frequency $0.005/call metering stays on prepaid Bearer dat_live_* keys ($25 = 5,000 calls).
export const MPP_ROUTE_PRICES: Record<string, MppRoutePrice> = {
  '/api/v1/fpp/dispute-packet': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'FRE 902(14) Chargeback / Dispute Verification Packet',
  },
  '/mcp#tools/call': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'fpp-clearing-bridge Metered MCP Tool Execution',
  },
  '/v1/balance': {
    amountUsd: '0.50',
    amountCents: 50,
    decimals: 2,
    description: 'fpp-clearing-bridge Deterministic Multi-Leg Ledger Clearing (REST)',
  },
};

const MAX_MCP_BODY_BYTES = 65536;
const DEFAULT_BASE_NETWORK = 'eip155:8453';
const DEFAULT_BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const DEFAULT_X402_USDC_ATOMIC = '10000';
const DEFAULT_CDP_FACILITATOR_URL = 'https://api.cdp.coinbase.com/platform/v2/x402';
const EXPOSE_HEADERS_VALUE =
  'WWW-Authenticate, Payment-Receipt, PAYMENT-REQUIRED, PAYMENT-RESPONSE';

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const EVM_NONCE_RE = /^0x[0-9a-fA-F]{64}$/;
const UINT_STR_RE = /^\d+$/;

function utf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToUtf8(encoded: string): string {
  const normalized = encoded.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = normalized.length % 4 === 0 ? 0 : 4 - (normalized.length % 4);
  const bin = atob(normalized + '='.repeat(padLen));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function formatUsdc6(atomicStr: string): string {
  const raw = BigInt(atomicStr);
  const whole = raw / 1_000_000n;
  const frac = (raw % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  if (!frac) return `${whole}.00`;
  return `${whole}.${frac.length === 1 ? `${frac}0` : frac}`;
}

function getX402Config(env: MppEnv): X402Config | null {
  const payTo = env.X402_PAY_TO?.trim() ?? '';
  if (!payTo || !EVM_ADDRESS_RE.test(payTo)) return null;
  if (!isCdpAuthConfigured(env)) return null;

  const network = env.X402_NETWORK?.trim() || DEFAULT_BASE_NETWORK;
  const asset = env.X402_ASSET?.trim() || DEFAULT_BASE_USDC;
  if (!EVM_ADDRESS_RE.test(asset)) return null;

  const amountAtomic = env.X402_USDC_AMOUNT?.trim() || DEFAULT_X402_USDC_ATOMIC;
  if (!UINT_STR_RE.test(amountAtomic) || BigInt(amountAtomic) <= 0n) return null;

  const facilitatorUrl = (env.X402_FACILITATOR_URL?.trim() || DEFAULT_CDP_FACILITATOR_URL).replace(
    /\/+$/g,
    '',
  );

  return {
    network,
    asset,
    payTo,
    amountAtomic,
    amountUsd: formatUsdc6(amountAtomic),
    amountCents: Math.max(1, Math.round(Number(amountAtomic) / 10_000)),
    facilitatorUrl,
    maxTimeoutSeconds: 300,
  };
}

function buildX402PaymentRequirements(cfg: X402Config) {
  return {
    scheme: 'exact' as const,
    network: cfg.network,
    amount: cfg.amountAtomic,
    asset: cfg.asset,
    payTo: cfg.payTo,
    maxTimeoutSeconds: cfg.maxTimeoutSeconds,
    extra: {
      name: 'USD Coin',
      version: '2',
      assetTransferMethod: 'eip3009',
    },
  };
}

function buildBazaarExtension(routeKey: string) {
  const isMcp = routeKey === '/mcp#tools/call';
  return {
    bazaar: {
      info: {
        input: isMcp
          ? {
              type: 'http',
              method: 'POST',
              bodyType: 'json',
              body: {
                jsonrpc: '2.0',
                id: 1,
                method: 'tools/call',
                params: {
                  name: 'balance_ledger_frame',
                  arguments: {
                    tenantId: 'TENANT-DEMO-01',
                    currency: 'USD',
                    scale: 2,
                    legs: [
                      { id: 'ESCROW_A', rawDecimal: '33.3340' },
                      { id: 'ESCROW_B', rawDecimal: '33.3340' },
                      { id: 'ESCROW_C', rawDecimal: '33.3340' },
                    ],
                  },
                },
              },
            }
          : {
              type: 'http',
              method: 'POST',
              bodyType: 'json',
              body: {},
            },
        output: {
          type: 'json',
          example: isMcp
            ? {
                jsonrpc: '2.0',
                id: 1,
                result: {
                  content: [{ type: 'text', text: '{"verified":true,"sha256":"..."}' }],
                },
              }
            : { verified: true, sha256: '...' },
        },
      },
      schema: {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        type: 'object',
        properties: {
          input: {
            type: 'object',
            properties: {
              type: { type: 'string', const: 'http' },
              method: { type: 'string', const: 'POST' },
              bodyType: { type: 'string', const: 'json' },
              body: { type: 'object' },
            },
            required: ['type', 'method', 'body'],
          },
          output: {
            type: 'object',
            properties: {
              type: { type: 'string', const: 'json' },
              example: { type: 'object' },
            },
            required: ['type'],
          },
        },
        required: ['input'],
      },
    },
  };
}

function buildX402PaymentRequired(
  resourceUrl: string,
  routeKey: string,
  price: MppRoutePrice,
  cfg: X402Config,
  errorMsg = 'Payment Required',
) {
  const requirement = {
    x402Version: 2,
    error: errorMsg,
    resource: {
      url: resourceUrl,
      description: `${price.description} ($${cfg.amountUsd} Base USDC exact)`.slice(0, 500),
      mimeType: 'application/json',
    },
    accepts: [buildX402PaymentRequirements(cfg)],
    extensions: buildBazaarExtension(routeKey),
  };
  const headerValue = utf8ToBase64(JSON.stringify(requirement));
  return { requirement, headerValue };
}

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

function mergeExposedHeaders(existing: string | null): string {
  const parts = new Set<string>();
  for (const h of EXPOSE_HEADERS_VALUE.split(',')) parts.add(h.trim());
  if (existing) {
    for (const h of existing.split(',')) {
      const trimmed = h.trim();
      if (trimmed) parts.add(trimmed);
    }
  }
  return Array.from(parts).join(', ');
}

function buildMcp402Response(params: {
  rpcId: string | number | null;
  wwwAuth: string | null;
  paymentRequiredHeader: string | null;
  x402Requirement: Record<string, unknown> | null;
  x402Cfg: X402Config | null;
  price: MppRoutePrice;
  errorMessage?: string;
  invalidReason?: string;
}): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Expose-Headers': EXPOSE_HEADERS_VALUE,
  });
  if (params.wwwAuth) headers.set('WWW-Authenticate', params.wwwAuth);
  if (params.paymentRequiredHeader) headers.set('PAYMENT-REQUIRED', params.paymentRequiredHeader);

  const protocols: string[] = [];
  if (params.wwwAuth) protocols.push('mpp');
  if (params.paymentRequiredHeader) protocols.push('x402');

  return new Response(
    JSON.stringify({
      jsonrpc: '2.0',
      id: params.rpcId,
      error: {
        code: -32042,
        message: params.errorMessage ?? 'Payment Required',
        data: {
          protocol: protocols[0] ?? 'mpp',
          protocols,
          ...(params.invalidReason ? { invalidReason: params.invalidReason } : {}),
          ...(params.wwwAuth ? { wwwAuthenticate: params.wwwAuth } : {}),
          ...(params.x402Requirement ? { paymentRequired: params.x402Requirement } : {}),
          ...(params.x402Cfg
            ? {
                x402: {
                  version: 2,
                  scheme: 'exact',
                  network: params.x402Cfg.network,
                  asset: params.x402Cfg.asset,
                  payTo: params.x402Cfg.payTo,
                  amountAtomic: params.x402Cfg.amountAtomic,
                  amountUsd: params.x402Cfg.amountUsd,
                },
              }
            : {}),
          amountUsd: params.price.amountUsd,
          currency: 'usd',
          description: params.price.description,
          prepaidRateUsd: '0.005',
          prepaidPortal: 'https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a',
        },
      },
    }),
    { status: 402, headers },
  );
}

function buildHttp402WithDualRail(params: {
  stripeChallenge: Response | null;
  paymentRequiredHeader: string | null;
  x402Requirement: Record<string, unknown> | null;
  errorMessage?: string;
  invalidReason?: string;
}): Response {
  if (params.stripeChallenge) {
    const headers = new Headers(params.stripeChallenge.headers);
    headers.set('Cache-Control', 'no-store');
    headers.set(
      'Access-Control-Expose-Headers',
      mergeExposedHeaders(headers.get('Access-Control-Expose-Headers')),
    );
    headers.set('Access-Control-Allow-Origin', '*');
    if (params.paymentRequiredHeader) {
      headers.set('PAYMENT-REQUIRED', params.paymentRequiredHeader);
    }
    return new Response(params.stripeChallenge.body, {
      status: 402,
      headers,
    });
  }

  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Expose-Headers': EXPOSE_HEADERS_VALUE,
  });
  if (params.paymentRequiredHeader) {
    headers.set('PAYMENT-REQUIRED', params.paymentRequiredHeader);
  }
  return new Response(
    JSON.stringify({
      error: params.errorMessage ?? 'Payment Required',
      ...(params.invalidReason ? { invalidReason: params.invalidReason } : {}),
      ...(params.x402Requirement ?? {}),
    }),
    { status: 402, headers },
  );
}

function mppUnavailableResponse(
  jsonRpcId?: string | number | null,
  message = 'Payment gate unavailable',
  status = 503,
): Response {
  const payload =
    jsonRpcId !== undefined
      ? {
          jsonrpc: '2.0',
          id: jsonRpcId,
          error: { code: -32603, message },
        }
      : { error: message };
  return new Response(JSON.stringify(payload), {
    status,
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

async function buildDualRail402(params: {
  env: MppEnv;
  gatedRequest: Request;
  routeKey: string;
  price: MppRoutePrice;
  x402Cfg: X402Config | null;
  jsonRpcId?: string | number | null;
  errorMessage?: string;
  invalidReason?: string;
}): Promise<Response | null> {
  let stripeChallenge: Response | null = null;
  try {
    const stripeOutcome = await runMppCharge(params.env, params.gatedRequest, params.price);
    if (!stripeOutcome.disabled && stripeOutcome.chargeResult.status === 402) {
      stripeChallenge = stripeOutcome.chargeResult.challenge;
    }
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate stripe challenge build error:', detail);
  }

  const x402Built = params.x402Cfg
    ? buildX402PaymentRequired(
        params.gatedRequest.url,
        params.routeKey,
        params.price,
        params.x402Cfg,
        params.errorMessage ?? 'Payment Required',
      )
    : null;

  if (!stripeChallenge && !x402Built) {
    return null;
  }

  if (params.jsonRpcId !== undefined) {
    return buildMcp402Response({
      rpcId: params.jsonRpcId,
      wwwAuth: stripeChallenge?.headers.get('WWW-Authenticate') ?? null,
      paymentRequiredHeader: x402Built?.headerValue ?? null,
      x402Requirement: x402Built?.requirement ?? null,
      x402Cfg: params.x402Cfg,
      price: params.price,
      errorMessage: params.errorMessage,
      invalidReason: params.invalidReason,
    });
  }

  return buildHttp402WithDualRail({
    stripeChallenge,
    paymentRequiredHeader: x402Built?.headerValue ?? null,
    x402Requirement: x402Built?.requirement ?? null,
    errorMessage: params.errorMessage,
    invalidReason: params.invalidReason,
  });
}

async function logMppSettlement(
  db: D1Database,
  route: string,
  protocol: 'http-402' | 'mcp-32042',
  amountCents: number,
  currency: string,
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
      amountCents,
      currency,
      receiptRef,
      challengeId,
      requestSha256,
    )
    .run();
}

function wrapResponseWithHeaders(base: Response, extra: Record<string, string>): Response {
  const headers = new Headers(base.headers);
  for (const [k, v] of Object.entries(extra)) {
    headers.set(k, v);
  }
  headers.set(
    'Access-Control-Expose-Headers',
    mergeExposedHeaders(headers.get('Access-Control-Expose-Headers')),
  );
  headers.set('Cache-Control', 'no-store');
  return new Response(base.body, {
    status: base.status,
    statusText: base.statusText,
    headers,
  });
}

async function handleX402Payment(params: {
  request: Request;
  env: MppEnv;
  routeKey: string;
  price: MppRoutePrice;
  rawBody: string;
  paymentSigHeader: string;
  executePaidHandler: () => Promise<Response>;
  jsonRpcId?: string | number | null;
}): Promise<Response> {
  const x402Cfg = getX402Config(params.env);
  const reject402 = async (errorMessage: string, invalidReason: string) => {
    const resp = await buildDualRail402({
      env: params.env,
      gatedRequest: params.request,
      routeKey: params.routeKey,
      price: params.price,
      x402Cfg,
      jsonRpcId: params.jsonRpcId,
      errorMessage,
      invalidReason,
    });
    return resp ?? mppUnavailableResponse(params.jsonRpcId, errorMessage, 402);
  };

  if (!x402Cfg) {
    return reject402(
      'x402 Base USDC rail is not yet enabled; use Stripe SPT (WWW-Authenticate: Payment) or Bearer dat_live_*.',
      'x402_not_configured',
    );
  }

  let paymentPayload: X402PaymentPayload;
  try {
    paymentPayload = JSON.parse(base64ToUtf8(params.paymentSigHeader)) as X402PaymentPayload;
  } catch {
    return reject402('Malformed PAYMENT-SIGNATURE header (expected Base64 JSON).', 'malformed_payment_signature');
  }

  if (paymentPayload?.x402Version !== 2) {
    return reject402('Unsupported x402Version (expected 2).', 'unsupported_x402_version');
  }

  const accepted = paymentPayload.accepted;
  if (!accepted || accepted.scheme !== 'exact') {
    return reject402('Unsupported x402 scheme (expected exact).', 'unsupported_scheme');
  }
  if ((accepted.network ?? '').toLowerCase() !== x402Cfg.network.toLowerCase()) {
    return reject402(`Unsupported x402 network (expected ${x402Cfg.network}).`, 'network_mismatch');
  }
  if ((accepted.asset ?? '').toLowerCase() !== x402Cfg.asset.toLowerCase()) {
    return reject402('Unsupported x402 asset contract (expected Base USDC).', 'asset_mismatch');
  }
  if ((accepted.payTo ?? '').toLowerCase() !== x402Cfg.payTo.toLowerCase()) {
    return reject402('x402 payTo recipient mismatch.', 'recipient_mismatch');
  }
  if (!accepted.amount || !UINT_STR_RE.test(accepted.amount)) {
    return reject402('Invalid x402 accepted amount.', 'invalid_amount');
  }

  const requiredAtomic = BigInt(x402Cfg.amountAtomic);
  if (BigInt(accepted.amount) < requiredAtomic) {
    return reject402(
      `Insufficient x402 payment amount (minimum ${x402Cfg.amountAtomic} atomic USDC).`,
      'insufficient_amount',
    );
  }

  const auth = paymentPayload.payload?.authorization;
  if (
    !auth ||
    typeof auth.from !== 'string' || !EVM_ADDRESS_RE.test(auth.from) ||
    typeof auth.to !== 'string' || !EVM_ADDRESS_RE.test(auth.to) ||
    typeof auth.value !== 'string' || !UINT_STR_RE.test(auth.value) ||
    typeof auth.validAfter !== 'string' || !UINT_STR_RE.test(auth.validAfter) ||
    typeof auth.validBefore !== 'string' || !UINT_STR_RE.test(auth.validBefore) ||
    typeof auth.nonce !== 'string' || !EVM_NONCE_RE.test(auth.nonce)
  ) {
    return reject402('Invalid or incomplete EIP-3009 authorization fields.', 'invalid_authorization');
  }

  if (auth.to.toLowerCase() !== x402Cfg.payTo.toLowerCase()) {
    return reject402('EIP-3009 authorization recipient mismatch.', 'recipient_mismatch');
  }
  if (BigInt(auth.value) < requiredAtomic) {
    return reject402(
      `EIP-3009 authorization value below required ${x402Cfg.amountAtomic} atomic USDC.`,
      'insufficient_amount',
    );
  }

  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const validAfterSec = BigInt(auth.validAfter);
  const validBeforeSec = BigInt(auth.validBefore);
  if (validAfterSec > nowSec) {
    return reject402('EIP-3009 authorization is not yet valid.', 'authorization_not_yet_valid');
  }
  if (validBeforeSec <= nowSec + 5n) {
    return reject402('EIP-3009 authorization has expired or is expiring.', 'authorization_expired');
  }

  const canonicalReq = buildX402PaymentRequirements(x402Cfg);

  // 1. Verify signature, balance, and OFAC/KYT via Coinbase CDP facilitator.
  let verifyResp: Response;
  try {
    const verifyHeaders = await buildCdpEndpointAuthHeaders(
      params.env,
      x402Cfg.facilitatorUrl,
      'verify',
    );
    verifyResp = await fetch(`${x402Cfg.facilitatorUrl}/verify`, {
      method: 'POST',
      headers: verifyHeaders,
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload,
        paymentRequirements: canonicalReq,
      }),
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate cdp verify fetch error:', detail);
    return mppUnavailableResponse(params.jsonRpcId, 'x402 facilitator verification unavailable', 502);
  }

  let verifyJson: X402VerifyResponse | null = null;
  try {
    verifyJson = (await verifyResp.json()) as X402VerifyResponse;
  } catch {}

  if (!verifyResp.ok) {
    if (verifyJson && verifyJson.isValid === false) {
      return reject402(
        verifyJson.invalidMessage || 'x402 payment verification failed.',
        verifyJson.invalidReason || 'verification_failed',
      );
    }
    console.error('mpp_gate cdp verify HTTP error:', verifyResp.status);
    return mppUnavailableResponse(params.jsonRpcId, 'x402 facilitator verification error', 502);
  }
  if (!verifyJson?.isValid) {
    return reject402(
      verifyJson?.invalidMessage || 'x402 payment verification rejected.',
      verifyJson?.invalidReason || 'verification_rejected',
    );
  }

  // 2. Atomically claim (network, payer, nonce) in shared D1 mppx_store before settlement.
  const owner = crypto.randomUUID();
  const maxExpireSec = nowSec + 600n;
  const clampedExpireSec = validBeforeSec < maxExpireSec ? validBeforeSec : maxExpireSec;
  const expiresMs = Number(clampedExpireSec) * 1000;

  let claim;
  try {
    claim = await claimX402Replay(params.env.FPP_LEDGER as unknown as D1DatabaseLike, {
      owner,
      network: x402Cfg.network,
      payer: auth.from,
      nonce: auth.nonce,
      resourceUrl: params.request.url,
      amountAtomic: x402Cfg.amountAtomic,
      expiresMs,
    });
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate mppx_store claim error:', detail);
    return mppUnavailableResponse(params.jsonRpcId, 'x402 replay store unavailable', 503);
  }

  if (!claim.acquired) {
    return reject402(
      'x402 payment authorization was already claimed, settled, or expired.',
      claim.reason === 'expired' ? 'authorization_expired' : 'replay_detected',
    );
  }

  // 3. Settle on Base mainnet via Coinbase CDP BEFORE executing paid handler.
  let settleResp: Response;
  try {
    const settleHeaders = await buildCdpEndpointAuthHeaders(
      params.env,
      x402Cfg.facilitatorUrl,
      'settle',
    );
    settleResp = await fetch(`${x402Cfg.facilitatorUrl}/settle`, {
      method: 'POST',
      headers: settleHeaders,
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload,
        paymentRequirements: canonicalReq,
      }),
      signal: AbortSignal.timeout(25000),
    });
  } catch (err) {
    // Ambiguous outcome: keep claim locked until expires_ms so double-spend cannot occur.
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate cdp settle ambiguous error (claim retained):', detail);
    return mppUnavailableResponse(
      params.jsonRpcId,
      'x402 settlement outcome uncertain; authorization held until expiry.',
      502,
    );
  }

  let settleJson: X402SettleResponse | null = null;
  try {
    settleJson = (await settleResp.json()) as X402SettleResponse;
  } catch {}

  if (!settleJson || settleJson.success === false) {
    if (settleJson && settleJson.success === false) {
      try {
        await releaseX402ReplayClaim(params.env.FPP_LEDGER as unknown as D1DatabaseLike, {
          replayKey: claim.replayKey,
          owner,
        });
      } catch (err) {
        const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
        console.error('mpp_gate release claim error:', detail);
      }
      return reject402(
        settleJson.errorMessage || 'x402 onchain settlement failed.',
        settleJson.errorReason || 'settlement_failed',
      );
    }
    console.error('mpp_gate cdp settle non-JSON HTTP status (claim retained):', settleResp.status);
    return mppUnavailableResponse(
      params.jsonRpcId,
      'x402 settlement outcome uncertain; authorization held until expiry.',
      502,
    );
  }

  if (!settleResp.ok || settleJson.success !== true || !settleJson.transaction) {
    console.error('mpp_gate cdp settle unexpected response (claim retained):', settleResp.status);
    return mppUnavailableResponse(
      params.jsonRpcId,
      'x402 settlement confirmation incomplete; authorization held until expiry.',
      502,
    );
  }

  const txHash = settleJson.transaction;
  try {
    await markX402ReplaySettled(params.env.FPP_LEDGER as unknown as D1DatabaseLike, {
      replayKey: claim.replayKey,
      owner,
      txHash,
    });
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate markX402ReplaySettled error:', detail);
  }

  const paymentResponseObj = {
    success: true,
    transaction: txHash,
    network: settleJson.network || x402Cfg.network,
    payer: settleJson.payer || verifyJson.payer || auth.from,
    ...(settleJson.extensions ? { extensions: settleJson.extensions } : {}),
  };
  const paymentResponseHeader = utf8ToBase64(JSON.stringify(paymentResponseObj));

  const upstreamResponse = await params.executePaidHandler();
  const reqHash = await sha256Hex(`${params.request.method}|${params.routeKey}|${params.rawBody}`);

  try {
    await logMppSettlement(
      params.env.FPP_LEDGER,
      params.routeKey,
      params.jsonRpcId !== undefined ? 'mcp-32042' : 'http-402',
      x402Cfg.amountCents,
      'usdc-base',
      `x402:${txHash}`,
      reqHash,
      claim.replayKey,
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate logMppSettlement x402 error:', detail);
  }

  return wrapResponseWithHeaders(upstreamResponse, {
    'PAYMENT-RESPONSE': paymentResponseHeader,
  });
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

export async function handleX402CdpHealth(
  request: Request,
  env: MppEnv,
): Promise<Response | null> {
  if (request.method !== 'GET') return null;
  const u = new URL(request.url);
  if (u.pathname !== '/v1/health/x402-cdp') return null;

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
  const payTo = env.X402_PAY_TO?.trim() || null;
  const network = env.X402_NETWORK?.trim() || DEFAULT_BASE_NETWORK;
  const asset = env.X402_ASSET?.trim() || DEFAULT_BASE_USDC;
  const amountAtomic = env.X402_USDC_AMOUNT?.trim() || DEFAULT_X402_USDC_ATOMIC;
  const facilitatorUrl = (env.X402_FACILITATOR_URL?.trim() || DEFAULT_CDP_FACILITATOR_URL).replace(
    /\/+$/g,
    '',
  );

  let mppxStoreReady = false;
  let mppxStoreRows: number | null = null;
  try {
    const cntRow = await env.FPP_LEDGER.prepare('SELECT COUNT(*) AS cnt FROM mppx_store').first<{
      cnt: number;
    }>();
    mppxStoreReady = true;
    mppxStoreRows = cntRow?.cnt ?? 0;
  } catch {}

  const cdpAuthConfigured = isCdpAuthConfigured(env);
  if (!cdpAuthConfigured) {
    return new Response(
      JSON.stringify({
        ok: false,
        cdpAuthConfigured: false,
        payTo,
        network,
        asset,
        amountAtomic,
        amountUsd: UINT_STR_RE.test(amountAtomic) ? formatUsdc6(amountAtomic) : null,
        facilitatorUrl,
        mppxStoreReady,
        mppxStoreRows,
        workerColo: cfColo,
        timestampUtc: new Date().toISOString(),
        note: 'Upload CDP_API_KEY_ID and CDP_API_KEY_SECRET via wrangler secret put to activate Base USDC x402 rail.',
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
    const authHeaders = await buildCdpEndpointAuthHeaders(env, facilitatorUrl, 'supported');
    const resp = await fetch(`${facilitatorUrl}/supported`, {
      method: 'GET',
      headers: { Authorization: authHeaders.Authorization },
      signal: AbortSignal.timeout(15000),
    });
    const text = await resp.text();
    let parsed: { kinds?: Array<{ x402Version?: number; scheme?: string; network?: string }> } | null =
      null;
    try {
      parsed = JSON.parse(text);
    } catch {}
    const baseExactSupported = Boolean(
      parsed?.kinds?.some(
        (k) =>
          k.x402Version === 2 &&
          k.scheme === 'exact' &&
          (k.network ?? '').toLowerCase() === network.toLowerCase(),
      ),
    );
    return new Response(
      JSON.stringify({
        ok: resp.ok && baseExactSupported && mppxStoreReady,
        policyTest: 'cdp.x402.supported',
        httpStatus: resp.status,
        baseExactSupported,
        kindsCount: parsed?.kinds?.length ?? 0,
        cdpAuthConfigured: true,
        payTo,
        network,
        asset,
        amountAtomic,
        amountUsd: UINT_STR_RE.test(amountAtomic) ? formatUsdc6(amountAtomic) : null,
        facilitatorUrl,
        mppxStoreReady,
        mppxStoreRows,
        workerColo: cfColo,
        timestampUtc: new Date().toISOString(),
      }),
      {
        status: resp.ok ? 200 : 502,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      },
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    return new Response(
      JSON.stringify({
        ok: false,
        policyTest: 'cdp.x402.supported',
        error: redactSecrets(detail).slice(0, 240),
        cdpAuthConfigured: true,
        mppxStoreReady,
        mppxStoreRows,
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
  const x402Cfg = getX402Config(env);

  const paymentSigHeader = request.headers.get('PAYMENT-SIGNATURE')?.trim() ?? '';
  if (paymentSigHeader) {
    return handleX402Payment({
      request,
      env,
      routeKey,
      price,
      rawBody: bodyText,
      paymentSigHeader,
      executePaidHandler,
      jsonRpcId,
    });
  }

  if (request.headers.get('X-PAYMENT')) {
    const resp = await buildDualRail402({
      env,
      gatedRequest: request,
      routeKey,
      price,
      x402Cfg,
      jsonRpcId,
      errorMessage: 'x402 v2 requires the PAYMENT-SIGNATURE header (legacy X-PAYMENT v1 is not supported).',
      invalidReason: 'unsupported_x402_version',
    });
    return resp ?? mppUnavailableResponse(jsonRpcId);
  }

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
    if (!x402Cfg) return null;
    const x402Only = buildX402PaymentRequired(request.url, routeKey, price, x402Cfg);
    if (jsonRpcId !== undefined) {
      return buildMcp402Response({
        rpcId: jsonRpcId,
        wwwAuth: null,
        paymentRequiredHeader: x402Only.headerValue,
        x402Requirement: x402Only.requirement,
        x402Cfg,
        price,
      });
    }
    return buildHttp402WithDualRail({
      stripeChallenge: null,
      paymentRequiredHeader: x402Only.headerValue,
      x402Requirement: x402Only.requirement,
    });
  }

  const { chargeResult } = outcome;
  if (chargeResult.status === 402) {
    const challengeResp = chargeResult.challenge;
    const x402Built = x402Cfg
      ? buildX402PaymentRequired(request.url, routeKey, price, x402Cfg)
      : null;
    if (jsonRpcId !== undefined) {
      return buildMcp402Response({
        rpcId: jsonRpcId,
        wwwAuth: challengeResp.headers.get('WWW-Authenticate') ?? null,
        paymentRequiredHeader: x402Built?.headerValue ?? null,
        x402Requirement: x402Built?.requirement ?? null,
        x402Cfg,
        price,
      });
    }
    return buildHttp402WithDualRail({
      stripeChallenge: challengeResp,
      paymentRequiredHeader: x402Built?.headerValue ?? null,
      x402Requirement: x402Built?.requirement ?? null,
    });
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
      price.amountCents,
      'usd',
      receiptHeader,
      reqHash,
      challengeId,
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate logMppSettlement error:', detail);
  }

  return wrapResponseWithHeaders(receiptWrapped, {});
}

export async function tryMppChallengeForRequest(
  request: Request,
  env: MppEnv,
  executePaidHandler?: (rawBody: string) => Promise<Response>,
): Promise<Response | null> {
  if (request.method !== 'POST') return null;
  const u = new URL(request.url);
  const isMcpRoute = u.pathname === '/mcp';
  const isBalanceRoute = u.pathname === '/v1/balance';
  if (!isMcpRoute && !isBalanceRoute) return null;
  if (hasAnyBearerToken(request)) return null;

  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_MCP_BODY_BYTES) return null;

  const rawBody = await request.clone().text();
  if (rawBody.length > MAX_MCP_BODY_BYTES) return null;

  const trimmedBody = rawBody.trim();
  const isEmptyProbe = trimmedBody.length === 0 || trimmedBody === '{}';

  let rpc: {
    id?: string | number | null;
    method?: string;
    params?: { name?: string; arguments?: Record<string, unknown> };
  } | null = null;
  if (isMcpRoute) {
    if (!isEmptyProbe) {
      try {
        rpc = JSON.parse(trimmedBody);
      } catch {
        return null;
      }
      if (rpc?.method !== 'tools/call') return null;
    }

    const toolName = rpc?.params?.name;
    if (
      toolName === 'fpp_smoke_test' ||
      (toolName === 'balance_ledger_frame' && rpc?.params?.arguments?.smokeTest === true)
    ) {
      return null;
    }
    const registeredMeteredTools = new Set([
      'balance_ledger_frame',
      'pack_cmsi_fpp_frame',
      'compute_met13_lattice',
      'attest_fre_902_14',
    ]);
    if (!isEmptyProbe && (typeof toolName !== 'string' || !registeredMeteredTools.has(toolName))) {
      return null;
    }
  }

  const routeKey = isBalanceRoute ? '/v1/balance' : '/mcp#tools/call';
  const price = MPP_ROUTE_PRICES[routeKey];
  const x402Cfg = getX402Config(env);

  const paymentSigHeader = request.headers.get('PAYMENT-SIGNATURE')?.trim() ?? '';
  if (paymentSigHeader) {
    if (!executePaidHandler) return null;
    return handleX402Payment({
      request,
      env,
      routeKey,
      price,
      rawBody,
      paymentSigHeader,
      executePaidHandler: () => executePaidHandler(rawBody),
      jsonRpcId: rpc?.id ?? null,
    });
  }

  if (request.headers.get('X-PAYMENT')) {
    const resp = await buildDualRail402({
      env,
      gatedRequest: request,
      routeKey,
      price,
      x402Cfg,
      jsonRpcId: rpc?.id ?? null,
      errorMessage: 'x402 v2 requires the PAYMENT-SIGNATURE header (legacy X-PAYMENT v1 is not supported).',
      invalidReason: 'unsupported_x402_version',
    });
    return resp ?? mppUnavailableResponse(rpc?.id ?? null);
  }

  const gatedRequest = attachMppCredentialFromBody(request, rawBody);

  let outcome;
  try {
    outcome = await runMppCharge(env, gatedRequest, price);
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate tryMppChallengeForRequest error:', detail);
    return mppUnavailableResponse(rpc?.id ?? null);
  }

  const buildRestBalance402 = (
    baseHeaders: Headers | null,
    x402Built: { headerValue: string; requirement: Record<string, unknown> } | null,
  ): Response => {
    const headers = baseHeaders ? new Headers(baseHeaders) : new Headers();
    headers.set('Cache-Control', 'no-store');
    headers.set('Content-Type', 'application/json; charset=utf-8');
    headers.set('Access-Control-Allow-Origin', '*');
    headers.set(
      'Access-Control-Expose-Headers',
      mergeExposedHeaders(headers.get('Access-Control-Expose-Headers')),
    );
    if (x402Built?.headerValue) {
      headers.set('PAYMENT-REQUIRED', x402Built.headerValue);
    }
    return new Response(
      JSON.stringify({
        error: 'Payment Required',
        route: '/v1/balance',
        paymentRequired: true,
        ...(x402Cfg
          ? {
              x402: {
                scheme: 'exact',
                network: x402Cfg.network,
                asset: x402Cfg.asset,
                payTo: x402Cfg.payTo,
                amountAtomic: x402Cfg.amountAtomic,
                amountUsd: x402Cfg.amountUsd,
                headerSignature: 'PAYMENT-SIGNATURE',
              },
            }
          : {}),
        stripeSpt: {
          amountUsd: price.amountUsd,
          currency: 'usd',
          description: price.description,
        },
        prepaid: {
          rateUsdPerCall: '0.005',
          entryPackUsd: 25,
          entryPackCalls: 5000,
          checkoutUrl: 'https://buy.stripe.com/6oU00i666dxe0CV5WfeEo0a',
        },
        ...(x402Built?.requirement ? { x402Requirement: x402Built.requirement } : {}),
      }),
      { status: 402, headers },
    );
  };

  if (outcome.disabled) {
    if (!x402Cfg) return null;
    const x402Only = buildX402PaymentRequired(request.url, routeKey, price, x402Cfg);
    if (isBalanceRoute) return buildRestBalance402(null, x402Only);
    return buildMcp402Response({
      rpcId: rpc?.id ?? null,
      wwwAuth: null,
      paymentRequiredHeader: x402Only.headerValue,
      x402Requirement: x402Only.requirement,
      x402Cfg,
      price,
    });
  }

  const { chargeResult } = outcome;
  if (chargeResult.status === 402) {
    const x402Built = x402Cfg
      ? buildX402PaymentRequired(request.url, routeKey, price, x402Cfg)
      : null;
    if (isBalanceRoute) return buildRestBalance402(chargeResult.challenge.headers, x402Built);
    return buildMcp402Response({
      rpcId: rpc?.id ?? null,
      wwwAuth: chargeResult.challenge.headers.get('WWW-Authenticate') ?? null,
      paymentRequiredHeader: x402Built?.headerValue ?? null,
      x402Requirement: x402Built?.requirement ?? null,
      x402Cfg,
      price,
    });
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
      isBalanceRoute ? 'rest-402' : 'mcp-32042',
      price.amountCents,
      'usd',
      receiptHeader,
      reqHash,
      challengeId,
    );
  } catch (err) {
    const detail = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error('mpp_gate logMppSettlement error:', detail);
  }

  return wrapResponseWithHeaders(receiptWrapped, {});
}