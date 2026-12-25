export interface D1PreparedLike {
  bind(...values: unknown[]): D1PreparedLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<{ meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedLike;
}

export interface X402ReplayClaimInput {
  owner: string;
  network: string;
  payer: string;
  nonce: string;
  resourceUrl: string;
  amountAtomic: string;
  expiresMs: number;
  nowMs?: number;
}

export interface X402ReplayClaimResult {
  acquired: boolean;
  replayKey: string;
  reason?: "expired" | "already_claimed_or_settled";
}

export interface X402ReplayRecord {
  replay_key: string;
  owner: string;
  network: string;
  payer: string;
  nonce: string;
  resource_url: string;
  amount_atomic: string;
  status: "claimed" | "settled";
  tx_hash: string | null;
  expires_ms: number;
  created_at_utc: string;
  settled_at_utc: string | null;
}

export function buildX402ReplayKey(network: string, payer: string, nonce: string): string {
  return `x402:${network.trim().toLowerCase()}:${payer.trim().toLowerCase()}:${nonce.trim().toLowerCase()}`;
}

export async function claimX402Replay(
  db: D1DatabaseLike,
  input: X402ReplayClaimInput
): Promise<X402ReplayClaimResult> {
  const nowMs = input.nowMs ?? Date.now();
  const replayKey = buildX402ReplayKey(input.network, input.payer, input.nonce);
  if (!Number.isFinite(input.expiresMs) || input.expiresMs <= nowMs) {
    return { acquired: false, replayKey, reason: "expired" };
  }

  const createdAtUtc = new Date(nowMs).toISOString();
  const row = await db
    .prepare(
      `INSERT INTO mppx_store (
         replay_key, owner, network, payer, nonce, resource_url,
         amount_atomic, status, tx_hash, expires_ms, created_at_utc, settled_at_utc
       )
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'claimed', NULL, ?8, ?9, NULL)
       ON CONFLICT(replay_key) DO UPDATE SET
         owner = excluded.owner,
         resource_url = excluded.resource_url,
         amount_atomic = excluded.amount_atomic,
         status = 'claimed',
         expires_ms = excluded.expires_ms,
         created_at_utc = excluded.created_at_utc
       WHERE mppx_store.status = 'claimed'
         AND mppx_store.expires_ms <= ?10
       RETURNING owner`
    )
    .bind(
      replayKey,
      input.owner,
      input.network.trim().toLowerCase(),
      input.payer.trim().toLowerCase(),
      input.nonce.trim().toLowerCase(),
      input.resourceUrl,
      input.amountAtomic,
      Math.floor(input.expiresMs),
      createdAtUtc,
      Math.floor(nowMs)
    )
    .first<{ owner: string }>();

  if (row && row.owner === input.owner) {
    return { acquired: true, replayKey };
  }
  return { acquired: false, replayKey, reason: "already_claimed_or_settled" };
}

export async function markX402ReplaySettled(
  db: D1DatabaseLike,
  params: {
    replayKey: string;
    owner: string;
    txHash: string;
    settledAtUtc?: string;
  }
): Promise<boolean> {
  const settledAtUtc = params.settledAtUtc ?? new Date().toISOString();
  const row = await db
    .prepare(
      `UPDATE mppx_store
       SET status = 'settled',
           tx_hash = ?1,
           settled_at_utc = ?2
       WHERE replay_key = ?3
         AND owner = ?4
       RETURNING replay_key`
    )
    .bind(params.txHash, settledAtUtc, params.replayKey, params.owner)
    .first<{ replay_key: string }>();
  return row !== null;
}

export async function releaseX402ReplayClaim(
  db: D1DatabaseLike,
  params: { replayKey: string; owner: string }
): Promise<void> {
  await db
    .prepare(
      `DELETE FROM mppx_store
       WHERE replay_key = ?1
         AND owner = ?2
         AND status = 'claimed'`
    )
    .bind(params.replayKey, params.owner)
    .run();
}

export async function getX402ReplayRecord(
  db: D1DatabaseLike,
  replayKey: string
): Promise<X402ReplayRecord | null> {
  return db
    .prepare(
      `SELECT replay_key, owner, network, payer, nonce, resource_url,
              amount_atomic, status, tx_hash, expires_ms, created_at_utc, settled_at_utc
       FROM mppx_store
       WHERE replay_key = ?1`
    )
    .bind(replayKey)
    .first<X402ReplayRecord>();
}

export async function sweepExpiredX402Claims(
  db: D1DatabaseLike,
  nowMs = Date.now()
): Promise<number> {
  const res = await db
    .prepare(
      `DELETE FROM mppx_store
       WHERE status = 'claimed'
         AND expires_ms <= ?1`
    )
    .bind(Math.floor(nowMs))
    .run();
  return res.meta?.changes ?? 0;
}