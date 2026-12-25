export interface CdpAuthEnv {
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
}

export interface CdpJwtTarget {
  method: "GET" | "POST";
  url: string;
}

type CdpAlg = "EdDSA" | "ES256";

interface CachedSigningKey {
  rawSecret: string;
  alg: CdpAlg;
  key: CryptoKey;
}

// RFC 8410 Section 7 PKCS#8 prefix wrapping a 32-byte raw Ed25519 private seed.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const OID_ED25519 = new Uint8Array([0x06, 0x03, 0x2b, 0x65, 0x70]);
const OID_P256 = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);

let cachedKey: CachedSigningKey | null = null;

export function isCdpAuthConfigured(env: CdpAuthEnv): boolean {
  return Boolean(env.CDP_API_KEY_ID?.trim() && env.CDP_API_KEY_SECRET?.trim());
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function derLength(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function utf8ToBase64Url(text: string): string {
  return bytesToBase64Url(new TextEncoder().encode(text));
}

function base64ToBytes(input: string): Uint8Array {
  const normalized = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padLen = normalized.length % 4 === 0 ? 0 : 4 - (normalized.length % 4);
  const bin = atob(normalized + "=".repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function parsePem(text: string): { label: string; der: Uint8Array } | null {
  const match = text.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) return null;
  return { label: match[1].trim(), der: base64ToBytes(match[2]) };
}

function wrapSec1P256ToPkcs8(sec1Der: Uint8Array): Uint8Array {
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const algId = new Uint8Array([
    0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
  ]);
  const privateKeyOctet = concatBytes(new Uint8Array([0x04]), derLength(sec1Der.length), sec1Der);
  const body = concatBytes(version, algId, privateKeyOctet);
  return concatBytes(new Uint8Array([0x30]), derLength(body.length), body);
}

async function importCdpSigningKey(rawSecret: string): Promise<{ alg: CdpAlg; key: CryptoKey }> {
  const normalized = rawSecret.replace(/\\n/g, "\n").trim();
  if (cachedKey && cachedKey.rawSecret === normalized) {
    return { alg: cachedKey.alg, key: cachedKey.key };
  }

  const pem = parsePem(normalized);
  let alg: CdpAlg;
  let key: CryptoKey;

  if (pem) {
    if (pem.label === "EC PRIVATE KEY") {
      const pkcs8 = wrapSec1P256ToPkcs8(pem.der);
      alg = "ES256";
      key = await crypto.subtle.importKey(
        "pkcs8",
        toArrayBuffer(pkcs8),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
    } else if (pem.label === "PRIVATE KEY") {
      if (containsBytes(pem.der, OID_ED25519)) {
        alg = "EdDSA";
        key = await crypto.subtle.importKey(
          "pkcs8",
          toArrayBuffer(pem.der),
          { name: "Ed25519" },
          false,
          ["sign"]
        );
      } else if (containsBytes(pem.der, OID_P256)) {
        alg = "ES256";
        key = await crypto.subtle.importKey(
          "pkcs8",
          toArrayBuffer(pem.der),
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["sign"]
        );
      } else {
        throw new Error("Unsupported CDP PKCS#8 private key algorithm (expected Ed25519 or P-256).");
      }
    } else {
      throw new Error(`Unsupported CDP PEM block type: ${pem.label}`);
    }
  } else {
    const raw = base64ToBytes(normalized);
    if (raw.length !== 64 && raw.length !== 32) {
      throw new Error(`Invalid raw CDP Ed25519 key length: ${raw.length} (expected 32 or 64 bytes).`);
    }
    const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, raw.slice(0, 32));
    alg = "EdDSA";
    key = await crypto.subtle.importKey(
      "pkcs8",
      toArrayBuffer(pkcs8),
      { name: "Ed25519" },
      false,
      ["sign"]
    );
  }

  cachedKey = { rawSecret: normalized, alg, key };
  return { alg, key };
}

export async function generateCdpJwt(env: CdpAuthEnv, target: CdpJwtTarget): Promise<string> {
  const apiKeyId = env.CDP_API_KEY_ID?.trim();
  const apiKeySecret = env.CDP_API_KEY_SECRET?.trim();
  if (!apiKeyId || !apiKeySecret) {
    throw new Error("Missing CDP_API_KEY_ID or CDP_API_KEY_SECRET.");
  }

  const { alg, key } = await importCdpSigningKey(apiKeySecret);
  const parsed = new URL(target.url);
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));

  const header = { alg, kid: apiKeyId, typ: "JWT", nonce };
  const payload = {
    sub: apiKeyId,
    iss: "cdp",
    nbf: nowSec,
    exp: nowSec + 120,
    uris: [`${target.method} ${parsed.host}${parsed.pathname}`],
  };

  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
  const signingBytes = toArrayBuffer(new TextEncoder().encode(signingInput));
  const signature =
    alg === "EdDSA"
      ? await crypto.subtle.sign("Ed25519", key, signingBytes)
      : await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, signingBytes);

  return `${signingInput}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export async function buildCdpEndpointAuthHeaders(
  env: CdpAuthEnv,
  facilitatorBaseUrl: string,
  endpoint: "verify" | "settle" | "supported"
): Promise<Record<string, string>> {
  const base = facilitatorBaseUrl.replace(/\/+$/g, "");
  const method: "GET" | "POST" = endpoint === "supported" ? "GET" : "POST";
  const jwt = await generateCdpJwt(env, { method, url: `${base}/${endpoint}` });
  return {
    Authorization: `Bearer ${jwt}`,
    "Content-Type": "application/json",
  };
}