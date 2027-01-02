WITH hits AS MATERIALIZED (
 SELECT rowid rid,session_key k,path p,http_status s,hit_epoch t,hit_at_utc utc,phase_gate gate
 FROM edge_source_hits
 WHERE host='api.directaccessadvisory.com' AND hit_epoch BETWEEN unixepoch('now')-__SECONDS__ AND unixepoch('now')
 AND session_key IS NOT NULL AND session_key<>'' AND (__FILTER__)
), walls AS (
 SELECT *,row_number() OVER(PARTITION BY k ORDER BY utc,rid) rn
 FROM hits WHERE p LIKE '/mcp#call:%' AND s=402
), actions AS (
 SELECT w.k,w.p tool,w.utc first_utc,w.gate,w.t start,h.t-w.t delay,h.s,h.p,
 row_number() OVER(PARTITION BY w.k ORDER BY h.utc,h.rid) pos,
 CASE WHEN h.rid IS NULL THEN 'NONE'
 WHEN h.p='/v1/billing/claim' AND h.s=200 THEN 'E'
 WHEN h.p IN ('/v1/billing/claim','/v1/billing/success','/v1/balance') AND h.s>=400 THEN 'D'
 WHEN h.p IN ('/v1/billing/claim','/v1/billing/success','/v1/balance','/.well-known/x402','/.well-known/x402.json') THEN 'C'
 WHEN h.p=w.p AND h.s=402 THEN 'B'
 WHEN h.p LIKE '/mcp#call:%' AND h.s=200 THEN 'RAW200'
 ELSE 'OTHER' END kind
 FROM walls w LEFT JOIN hits h ON h.k=w.k AND (h.utc,h.rid)>(w.utc,w.rid)
 WHERE w.rn=1
), per_session AS (
 SELECT k,substr(tool,11) tool,first_utc,gate,
 max(CASE WHEN pos=1 THEN kind END) next_action,
 max(CASE WHEN pos=1 THEN s END) next_status,
 min(delay) delay_s,sum(kind='B') repeats,
 sum(kind='RAW200') raw200,sum(kind='D') failures,
 max(CASE WHEN kind IN ('B','C','D','E') THEN kind WHEN kind='NONE' THEN 'A' ELSE '-' END) stage,
 CASE WHEN unixepoch('now')-start<3600 OR date(start,'unixepoch')<>date(start+3600,'unixepoch') THEN 1 ELSE 0 END censored
 FROM actions GROUP BY k
)
SELECT k cohort_id,tool,first_utc,gate,next_action,next_status,delay_s,repeats,raw200,failures,
 CASE WHEN stage='-' THEN 'OTHER' ELSE stage END stage,censored
FROM per_session ORDER BY first_utc,k