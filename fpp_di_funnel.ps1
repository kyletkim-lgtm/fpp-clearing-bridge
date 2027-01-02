param(
    [ValidateRange(1,8760)][int]$Hours = 168,
    [switch]$CohortOnly, [switch]$IncludeTrace
)
$ErrorActionPreference = 'Continue'
$crlf = [Environment]::NewLine
$out  = @("=== FPP-CLEARING-BRIDGE PLANE C CONTROL MONITOR (LAST ${Hours}H) ===")
$out += "UTC : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"

$proberFilter = "COALESCE(phase_gate,'') NOT LIKE '%uptime-probe%' AND COALESCE(phase_gate,'') NOT LIKE '%ExocoreProbe%' AND COALESCE(phase_gate,'') NOT LIKE '%lumiere-paycheck-prober%' AND COALESCE(phase_gate,'') NOT LIKE '%alalanet-prober%' AND COALESCE(phase_gate,'') NOT LIKE '%BotsRated-probe%' AND COALESCE(phase_gate,'') NOT LIKE '%x402-census-probe%' AND COALESCE(phase_gate,'') NOT LIKE '%x402-router-crawler%' AND COALESCE(phase_gate,'') NOT LIKE '%CarbonMonitor%' AND COALESCE(phase_gate,'') NOT LIKE '%x402-trust-probe%' AND COALESCE(phase_gate,'') NOT LIKE '%LogicNodes-Observatory%' AND COALESCE(phase_gate,'') NOT LIKE '%x402-observer%' AND COALESCE(phase_gate,'') NOT LIKE '%x402-watch%' AND COALESCE(phase_gate,'') NOT LIKE '%MCPCheckup-Probe%' AND COALESCE(phase_gate,'') NOT LIKE '%mcp-index%' AND COALESCE(phase_gate,'') NOT LIKE '%Paywall _ probe' AND COALESCE(phase_gate,'') NOT LIKE '%Paywall _ bot' AND COALESCE(phase_gate,'') NOT LIKE '%DAT-PlaneC-Canary%'"

function Invoke-D1Table([string]$Title, [string]$Sql) {
    $raw = (& npx wrangler d1 execute fpp-ledger --remote --json --command $Sql 2>$null | Out-String).Trim()
    $lines = @("[$Title]")
    $sIdx = $raw.IndexOf('[')
    $eIdx = $raw.LastIndexOf(']')
    if ($sIdx -ge 0 -and $eIdx -gt $sIdx) {
        try {
            $parsed = ($raw.Substring($sIdx, $eIdx - $sIdx + 1)) | ConvertFrom-Json
            $rows = $parsed[0].results
            if (-not $rows -or $rows.Count -eq 0) {
                $lines += '(0 rows)'
            } else {
                $lines += ($rows | Format-Table -AutoSize | Out-String).Trim()
            }
            return ($lines -join $crlf)
        } catch {}
    }
    $lines += "RAW: $($raw.Substring(0, [Math]::Min(320, $raw.Length)))"
    return ($lines -join $crlf)
}

function Get-OrderedCohorts {
    $sql = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'cohort.sql')).Replace('__SECONDS__', [string]($Hours*3600)).Replace('__FILTER__',$proberFilter)
    # Avoid cmd.exe expansion of percent-delimited LIKE patterns.
    $sql = $sql.Replace('%', "'||char(37)||'")
    $sql = $sql -replace '\s+', ' '
    if ($sql.Length -gt 7600) { throw 'Query exceeds Windows command budget' }
    $json = & npx.cmd --no-install wrangler d1 execute fpp-ledger --remote --json --command $sql | Out-String
    if ($LASTEXITCODE -ne 0) { throw 'D1 cohort read failed. Results unavailable.' }
    $r = @(ConvertFrom-Json -InputObject $json -ErrorAction Stop)
    if ($r.Count -ne 1 -or !$r[0].success -or $null -eq $r[0].results) { throw 'Incomplete D1 cohort response' }
    $rows = @($r[0].results)
    "[5. Ordered MCP 402 cohorts / $Hours hours / $($rows.Count) daily identifiers]"
    'First action and highest observed stage across the window. Equal UTC timestamps use insertion order.'
    'A none | B same-tool retry | C billing inquiry | D billing error | E claim HTTP 200 | OTHER unclassified'
    'F verified paid usage and G external settlement unavailable without a transaction link. Raw 200 is not proof.'
    foreach ($stage in 'A','B','C','D','E','OTHER') {
        "$stage = $(@($rows | Where-Object stage -eq $stage).Count)"
    }
    foreach ($seconds in 60,600,3600) {
        $mature = @($rows | Where-Object censored -eq 0)
        $n = @($mature | Where-Object { $null -ne $_.delay_s -and $_.delay_s -le $seconds }).Count
        "Next action within ${seconds}s = $n / $($mature.Count) fully observable 1h windows"
    }
    "Incomplete 1h windows (UTC rollover or recent) = $($rows.Count - $mature.Count)"
    $rows | Group-Object next_action,next_status | Select-Object Count,Name | Format-Table | Out-String -Width 240
    "Same-tool repeated challenges = $(($rows | Measure-Object -Property repeats -Sum).Sum)"
    "Raw MCP 200 after challenge = $(($rows | Measure-Object -Property raw200 -Sum).Sum)"
    $rows | Group-Object tool,stage | Select-Object Count,Name | Format-Table | Out-String -Width 240
    if ($IncludeTrace) { $rows | ConvertTo-Csv -NoTypeInformation }
}
Push-Location $PSScriptRoot
try {
    if (-not $CohortOnly) {
    # BUCKET A: HARD FAULTS & CONVERSION BARRIERS (CRITICAL PINNED FIRST)
    $qBarriers = "SELECT alert_type, path, st, hits, detail, last_utc FROM (SELECT 0 AS sev, 'CRITICAL_STRIPE_401' AS alert_type, path, 401 AS st, COUNT(*) AS hits, SUBSTR(ua_short,1,36) AS detail, MAX(created_at_utc) AS last_utc FROM edge_401_audit WHERE created_at_utc >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-${Hours} hours') AND ua_short LIKE 'Stripe/%' GROUP BY path, detail UNION ALL SELECT CASE WHEN http_status >= 500 THEN 0 ELSE 1 END AS sev, CASE WHEN http_status >= 500 THEN 'CRITICAL_5XX_EDGE' WHEN path LIKE '/v1/billing/%' AND http_status >= 400 THEN 'BARRIER_BILLING_ERR' WHEN path = '/v1/balance' AND http_status IN (400,405) THEN 'BARRIER_BALANCE_ERR' ELSE 'OTHER_BARRIER' END AS alert_type, path, http_status AS st, COUNT(*) AS hits, SUBSTR(phase_gate,1,36) AS detail, MAX(hit_at_utc) AS last_utc FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) AND (http_status >= 500 OR (path LIKE '/v1/billing/%' AND http_status >= 400) OR (path = '/v1/balance' AND http_status IN (400,405))) AND $proberFilter GROUP BY sev, alert_type, path, http_status, detail) ORDER BY sev ASC, hits DESC LIMIT 20;"
    $out += Invoke-D1Table "0. BUCKET A — ${Hours}H HARD FAULTS & BARRIERS (CRITICAL FIRST)" $qBarriers

    # BUCKET B: LEDGER TRUTH (SOLE REVENUE AUTHORITY)
    $qCounts = "SELECT (SELECT COUNT(*) FROM edge_source_hits) AS edge_hits, (SELECT COUNT(*) FROM edge_source_dwell) AS sessions, (SELECT COUNT(*) FROM billing_metering_ledger) AS metered_rows, (SELECT COALESCE(SUM(verified_calls),0) FROM billing_metering_ledger) AS verified_calls, (SELECT COUNT(*) FROM stripe_key_claims) AS key_claims, (SELECT COUNT(*) FROM atomic_clearing_sessions) AS atomic_sess, (SELECT COUNT(*) FROM mpp_settlements) AS mpp_settle;"
    $out += Invoke-D1Table '1A. BUCKET B — ALL-TIME LEDGER & EDGE TOTALS' $qCounts

    $qLedger = "SELECT tenant_id, billing_period, verified_calls, verified_legs, updated_at FROM billing_metering_ledger ORDER BY updated_at DESC LIMIT 10;"
    $out += Invoke-D1Table '1B. BUCKET B — RECENT VERIFIED METERED LEDGER' $qLedger

    $qEvd = "SELECT seq_num, evidence_id, record_type, amount_cents, currency, sealed_at_utc FROM fre902_evidence_chain WHERE record_type IN ('STRIPE_SETTLEMENT','DISPUTE_OR_REFUND') ORDER BY seq_num DESC LIMIT 10;"
    $out += Invoke-D1Table '1C. BUCKET B — RECENT FRE902 STRIPE SETTLEMENTS' $qEvd

    # BUCKET C: CLEAN DI FUNNEL & FRICTION (PROBERS EXCLUDED)
    $qFunnel = "SELECT CASE WHEN path IN ('/.well-known/mcp.json','/.well-known/mcp/server-card.json','/llms.txt','/openapi.json','/.well-known/agent-card.json','/ai.txt') THEN '0A_DISCOVER' WHEN path IN ('/.well-known/x402','/.well-known/x402.json') THEN '0B_X402_DISCOVER' WHEN path IN ('/mcp#server/discover','/mcp#initialize','/mcp#notifications/initialized') THEN '1_HANDSHAKE' WHEN path = '/mcp#tools/list' THEN '2_TOOLS_LIST' WHEN path LIKE '/mcp#smoke:%' THEN '3_SMOKE_TEST' WHEN path LIKE '/mcp#call:%' AND http_status = 402 THEN '4A_MCP_402_WALL' WHEN path = '/v1/balance' THEN '4B_REST_BALANCE' WHEN path LIKE '/v1/billing/%' THEN '5_BILLING_CLAIM' WHEN path LIKE '/mcp#call:%' AND http_status = 200 THEN '6_MCP_CALL_200_RAW' WHEN path LIKE '/v1/verify%' THEN '7_PUBLIC_VERIFY' ELSE '9_OTHER' END AS stage, COUNT(*) AS hits, COUNT(DISTINCT session_key) AS sess, SUM(CASE WHEN http_status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS ok_2xx, SUM(CASE WHEN http_status = 401 THEN 1 ELSE 0 END) AS s401, SUM(CASE WHEN http_status = 402 THEN 1 ELSE 0 END) AS s402, SUM(CASE WHEN http_status = 429 THEN 1 ELSE 0 END) AS s429, SUM(CASE WHEN http_status NOT IN (200,202,204,301,302,401,402,429) THEN 1 ELSE 0 END) AS other_err FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) AND $proberFilter GROUP BY stage ORDER BY stage;"
    $out += Invoke-D1Table "2. BUCKET C — ${Hours}H CLEAN DI FUNNEL (PROBERS EXCLUDED)" $qFunnel

    $qDrop = "SELECT session_key, SUM(CASE WHEN path LIKE '/.well-known/%' THEN 1 ELSE 0 END) AS disc, SUM(CASE WHEN http_status = 402 THEN 1 ELSE 0 END) AS h402, SUM(CASE WHEN path LIKE '/v1/billing/%' AND http_status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS clm_ok, SUM(CASE WHEN path LIKE '/v1/billing/%' AND http_status >= 400 THEN 1 ELSE 0 END) AS clm_err, SUM(CASE WHEN path LIKE '/mcp#call:%' AND http_status = 200 THEN 1 ELSE 0 END) AS call200, SUBSTR(MAX(phase_gate),1,34) AS gate, MAX(hit_at_utc) AS last_utc FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) AND $proberFilter GROUP BY session_key HAVING h402 > 0 OR clm_ok > 0 OR clm_err > 0 OR call200 > 0 ORDER BY call200 DESC, clm_err DESC, MAX(hit_epoch) DESC LIMIT 20;"
    $out += Invoke-D1Table "3. BUCKET C — ${Hours}H DI SESSION TRACE (PROBERS EXCLUDED)" $qDrop

    $q401 = "SELECT host, method, path, COUNT(*) AS hits, SUBSTR(ua_short,1,40) AS ua, MAX(created_at_utc) AS last_utc FROM edge_401_audit WHERE created_at_utc >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-${Hours} hours') AND path NOT IN ('/.env','/appsettings.json','/docker-compose.yml','/env.js','/wp-login.php') GROUP BY host, method, path, ua ORDER BY hits DESC LIMIT 15;"
    $out += Invoke-D1Table "4. ${Hours}H REAL API 401 REJECTIONS (SCANNER NOISE FILTERED)" $q401
    }
    $out += Get-OrderedCohorts
} finally {
    Pop-Location
}

$report = $out -join ($crlf + $crlf)
if (-not $CohortOnly) { $report | Set-Clipboard }
Write-Output $report
