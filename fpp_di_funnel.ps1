param(
    [int]$Hours = 168
)
$ErrorActionPreference = 'Continue'
$crlf = [Environment]::NewLine
$out  = @("=== FPP-CLEARING-BRIDGE DI FUNNEL & FRICTION MONITOR (LAST ${Hours}H) ===")
$out += "UTC : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"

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

Push-Location $PSScriptRoot
try {
    $qCounts = "SELECT (SELECT COUNT(*) FROM edge_source_hits) AS edge_hits, (SELECT COUNT(*) FROM edge_source_dwell) AS sessions, (SELECT COUNT(*) FROM billing_metering_ledger) AS metered_calls, (SELECT COUNT(*) FROM stripe_key_claims) AS key_claims, (SELECT COUNT(*) FROM atomic_clearing_sessions) AS atomic_sess, (SELECT COUNT(*) FROM mpp_settlements) AS mpp_settle;"
    $out += Invoke-D1Table '1. ALL-TIME BILLING & EDGE TOTALS' $qCounts

    $qFunnel = "SELECT CASE WHEN path IN ('/.well-known/mcp.json','/.well-known/mcp/server-card.json','/llms.txt','/openapi.json','/.well-known/agent-card.json','/ai.txt') THEN '0A_DISCOVER' WHEN path IN ('/.well-known/x402','/.well-known/x402.json') THEN '0B_X402_DISCOVER' WHEN path IN ('/mcp#server/discover','/mcp#initialize','/mcp#notifications/initialized') THEN '1_HANDSHAKE' WHEN path = '/mcp#tools/list' THEN '2_TOOLS_LIST' WHEN path LIKE '/mcp#smoke:%' THEN '3_SMOKE_TEST' WHEN path LIKE '/mcp#call:%' AND http_status = 402 THEN '4A_MCP_402_WALL' WHEN path = '/v1/balance' THEN '4B_REST_BALANCE' WHEN path LIKE '/v1/billing/%' THEN '5_BILLING_CLAIM' WHEN path LIKE '/mcp#call:%' AND http_status = 200 THEN '6_MCP_PAID_OK' WHEN path LIKE '/v1/verify%' THEN '7_PUBLIC_VERIFY' ELSE '9_OTHER' END AS stage, COUNT(*) AS hits, COUNT(DISTINCT session_key) AS sess, SUM(CASE WHEN http_status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS ok_2xx, SUM(CASE WHEN http_status = 401 THEN 1 ELSE 0 END) AS s401, SUM(CASE WHEN http_status = 402 THEN 1 ELSE 0 END) AS s402, SUM(CASE WHEN http_status = 429 THEN 1 ELSE 0 END) AS s429, SUM(CASE WHEN http_status NOT IN (200,202,204,301,302,401,402,429) THEN 1 ELSE 0 END) AS other_err FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) GROUP BY stage ORDER BY stage;"
    $out += Invoke-D1Table "2. ${Hours}H CONVERSION FUNNEL (api.directaccessadvisory.com)" $qFunnel

    $qFric = "SELECT path, http_status AS st, COUNT(*) AS hits, COUNT(DISTINCT session_key) AS sess, SUBSTR(phase_gate,1,46) AS gate, MAX(hit_at_utc) AS last_utc FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) AND http_status NOT IN (200,202,204,301,302) GROUP BY path, http_status, gate ORDER BY hits DESC LIMIT 25;"
    $out += Invoke-D1Table "3. ${Hours}H NON-2XX FRICTION & PAYWALL HITS" $qFric

    $qHigh = "SELECT hit_at_utc, session_key, path, http_status AS st, SUBSTR(phase_gate,1,44) AS gate FROM edge_source_hits WHERE host = 'api.directaccessadvisory.com' AND hit_epoch >= CAST(strftime('%s','now','-${Hours} hours') AS INTEGER) AND (path LIKE '/mcp#smoke:%' OR path LIKE '/mcp#call:%' OR path = '/v1/balance' OR path LIKE '/v1/billing/%' OR path LIKE '/v1/verify%' OR path LIKE '/.well-known/x402%' OR http_status = 402) ORDER BY hit_epoch DESC LIMIT 25;"
    $out += Invoke-D1Table "4. ${Hours}H HIGH-INTENT & X402 TRACES" $qHigh

    $q401 = "SELECT host, method, path, COUNT(*) AS hits, SUBSTR(ua_short,1,40) AS ua, MAX(created_at_utc) AS last_utc FROM edge_401_audit WHERE created_at_utc >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-${Hours} hours') AND path NOT IN ('/.env','/appsettings.json','/docker-compose.yml','/env.js','/wp-login.php') GROUP BY host, method, path, ua ORDER BY hits DESC LIMIT 15;"
    $out += Invoke-D1Table "5. ${Hours}H REAL API 401 REJECTIONS (SCANNER NOISE FILTERED)" $q401
} finally {
    Pop-Location
}

$report = $out -join ($crlf + $crlf)
$report | Set-Clipboard
Write-Output $report
