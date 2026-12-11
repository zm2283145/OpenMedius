# PORT-ONLY (checkpoint 132on2h, research/ONLINE_DEPLOY.md §12): omega_server's load test and anti-abuse check.
# 1. Starts omega_server hidden on 127.0.0.1 (free TCP / relay ports, online_server_common.ps1) with the per-address
#    limits off (every simulated client shares 127.0.0.1) and runs `omega_server load` with 64, then 128 concurrent
#    headless clients: connect, hello (every 8th client none: an original-kind session), session begin, the policy
#    pages, the announcements, account creation, login, the player list, chat, the game list, create / join (games of
#    4), in-level datagrams through the relay (each joiner 30/s for 10 s, echoed by its host), leave, logout. While it
#    runs, the server process is sampled (CPU time, working set, handles); the load client prints each request's
#    latency, and the server's `status` its loop work per iteration (the tick latency) and its own CPU / memory.
# 2. Starts a second server with the default limits and runs `omega_server load --abuse`: a login hammer is refused,
#    a chat flood is dropped then disconnected, repeated frame floods get the address blocked; the server log must
#    show the "abuse:" lines.
# Both servers are stopped at the end and the run checks that they are gone. Windows PowerShell 5.1; paths with
# spaces.
param(
    [string]$Out = (Join-Path $PSScriptRoot '..\local\online_load'),
    [int[]]$Clients = @(64, 128),
    [int]$RelaySeconds = 10,
    [int]$RelayRate = 30,
    [string]$Exe = (Join-Path $PSScriptRoot '..\local\build-native\Release\omega_server.exe')
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'online_server_common.ps1')
$Exe = (Resolve-Path $Exe).Path
if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
New-Item -ItemType Directory $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$transcript = Join-Path $Out 'transcript.txt'
$failures = 0
function Say([string]$text) { $text | Tee-Object -FilePath $transcript -Append | Out-Host }

# Runs `omega_server load ...` hidden, sampling $ServerProcess every 250 ms; returns the client's output and the samples.
function Invoke-Load([string[]]$arguments, $ServerProcess, [string]$name) {
    $stdout = Join-Path $Out "$($name)_stdout.txt"
    $stderr = Join-Path $Out "$($name)_stderr.txt"
    $p = Start-Process -FilePath $Exe -WindowStyle Hidden -PassThru -WorkingDirectory $Out `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
        -ArgumentList (($arguments | ForEach-Object { Format-OmegaArgument $_ }) -join ' ')
    $null = $p.Handle
    $ServerProcess.Refresh()
    $cpu0 = $ServerProcess.TotalProcessorTime.TotalSeconds
    $t0 = Get-Date
    $peakWs = 0; $peakHandles = 0; $peakThreads = 0; $peakCpu = 0.0
    $lastCpu = $cpu0; $lastT = $t0
    while (-not $p.HasExited) {
        Start-Sleep -Milliseconds 250
        $ServerProcess.Refresh()
        if ($ServerProcess.HasExited) { break }
        $peakWs = [Math]::Max($peakWs, $ServerProcess.WorkingSet64)
        $peakHandles = [Math]::Max($peakHandles, $ServerProcess.HandleCount)
        $peakThreads = [Math]::Max($peakThreads, $ServerProcess.Threads.Count)
        $now = Get-Date
        $cpu = $ServerProcess.TotalProcessorTime.TotalSeconds
        $dt = ($now - $lastT).TotalSeconds
        if ($dt -gt 0.2) { $peakCpu = [Math]::Max($peakCpu, 100.0 * ($cpu - $lastCpu) / $dt); $lastCpu = $cpu; $lastT = $now }
        if (($now - $t0).TotalSeconds -gt 300) { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue; break }
    }
    $p.WaitForExit(10000) | Out-Null
    $ServerProcess.Refresh()
    $wall = ((Get-Date) - $t0).TotalSeconds
    $cpuUsed = $ServerProcess.TotalProcessorTime.TotalSeconds - $cpu0
    return [pscustomobject]@{
        Code = $(if ($p.HasExited) { $p.ExitCode } else { -1 }); Text = (Read-OmegaShared $stdout) + (Read-OmegaShared $stderr)
        Wall = $wall; CpuSeconds = $cpuUsed; AvgCpuPercent = $(if ($wall -gt 0) { 100.0 * $cpuUsed / $wall } else { 0 })
        PeakCpuPercent = $peakCpu; PeakWorkingSetMB = $peakWs / 1MB; PeakHandles = $peakHandles; PeakThreads = $peakThreads
    }
}

$token = 'load-token'
@"
# omega_server config for the load test (port-only). Every simulated client is on 127.0.0.1, so the per-address
# limits are off here; the per-connection message_rate stays on.
server_name=omega_server load test
admin_token=$token
max_conns_per_ip=0
registrations_per_hour=0
login_attempts_per_ip=0
login_attempts_per_account=0
chat_per_minute_ip=0
flood_block_after=0
relay_max_endpoints=1000
"@ | Set-Content -Encoding ascii (Join-Path $Out 'load.cfg')
@"
# omega_server config for the anti-abuse check (port-only): the default limits, a short block.
server_name=omega_server abuse test
admin_token=$token
flood_block=2m
"@ | Set-Content -Encoding ascii (Join-Path $Out 'abuse.cfg')

$server = $null; $abuseServer = $null
$results = @()
try {
    $server = Start-OmegaServer -Exe $Exe -WorkDir $Out -Name 'load_server' -Relay -Arguments @('--config', (Join-Path $Out 'load.cfg'),
        '--bind', '127.0.0.1', '--accounts', (Join-Path $Out 'load_accounts.txt'), '--policy', (Join-Path $Out 'load_policy.txt'),
        '--stats', (Join-Path $Out 'load_stats.txt'), '--social', (Join-Path $Out 'load_social.txt'),
        '--log', (Join-Path $Out 'load_server.log'), '--no-console', '--run-seconds', '900')
    Say "omega_server (load) on $($server.Address), relay UDP $($server.RelayPort), pid $($server.Process.Id)"
    $server.Process.Refresh()
    Say ("  idle: working set {0:N1} MB, {1} handles, {2} threads" -f ($server.Process.WorkingSet64 / 1MB), $server.Process.HandleCount, $server.Process.Threads.Count)
    $round = 0
    foreach ($n in $Clients) {
        $round++
        Say "`n>>> $n concurrent clients"
        $r = Invoke-Load @('load', $server.Address, '--clients', "$n", '--group', '4', '--chat', '3', '--relay-seconds', "$RelaySeconds",
            '--relay-rate', "$RelayRate", '--original-every', '8', '--prefix', "L$($round)x", '--token', $token) $server.Process "load_$n"
        Say $r.Text.TrimEnd()
        Say ("  server process during the run: CPU {0:N2} s in {1:N1} s (average {2:N1}% of one core, peak {3:N1}%), peak working set {4:N1} MB, peak {5} handles, {6} threads" -f `
                $r.CpuSeconds, $r.Wall, $r.AvgCpuPercent, $r.PeakCpuPercent, $r.PeakWorkingSetMB, $r.PeakHandles, $r.PeakThreads)
        $ok = ($r.Code -eq 0) -and ($r.Text -match '== load passed') -and ($r.Text -match 'extension frames received 0 \(must be 0\)')
        Say "  load $n $(if ($ok) { 'ok' } else { "FAIL (exit $($r.Code))" })"
        if (-not $ok) { $failures++ }
        $results += [pscustomobject]@{ Clients = $n; Result = $r }
    }
    $log = Read-OmegaShared (Join-Path $Out 'load_server.log')
    $closes = ([regex]::Matches($log, 'limit: conn')).Count
    Say "`n  load server log: $(([regex]::Matches($log, 'login: ')).Count) login lines, $closes message_rate closes"
    if ($closes) { $failures++; Say '  FAIL: the load clients tripped message_rate' }
} finally {
    if (-not (Stop-OmegaServer $server -Token $token -Exe $Exe)) { $failures++ }
}

try {
    $abuseServer = Start-OmegaServer -Exe $Exe -WorkDir $Out -Name 'abuse_server' -Arguments @('--config', (Join-Path $Out 'abuse.cfg'),
        '--bind', '127.0.0.1', '--accounts', (Join-Path $Out 'abuse_accounts.txt'), '--policy', (Join-Path $Out 'abuse_policy.txt'),
        '--stats', (Join-Path $Out 'abuse_stats.txt'), '--social', (Join-Path $Out 'abuse_social.txt'),
        '--log', (Join-Path $Out 'abuse_server.log'), '--no-console', '--run-seconds', '300')
    Say "`n>>> anti-abuse check against the default limits: omega_server on $($abuseServer.Address), pid $($abuseServer.Process.Id)"
    $r = Invoke-Load @('load', $abuseServer.Address, '--abuse', '--prefix', 'Ab') $abuseServer.Process 'abuse'
    Say $r.Text.TrimEnd()
    $ok = ($r.Code -eq 0) -and ($r.Text -match '== abuse passed')
    if (-not $ok) { $failures++ }
    $log = Read-OmegaShared (Join-Path $Out 'abuse_server.log')
    foreach ($k in @("abuse: login 'AbVictim' from 127\.0\.0\.1 refused, over login_attempts_per_account=10/min",
                     'abuse: chat from AbFlooder \(127\.0\.0\.1\) dropped, over chat_per_minute=30 \(burst 10\)',
                     'abuse: AbFlooder \(127\.0\.0\.1\) disconnected for chat flooding \(chat_flood_kick=5\)',
                     'abuse: 127\.0\.0\.1 blocked for 120 s after 3 flood disconnects within 600 s',
                     'abuse: conn \d+ closed, 127\.0\.0\.1 is blocked for')) {
        $hit = $log -match $k
        Say "  abuse server log /$k/ $(if ($hit) { 'ok' } else { 'FAIL' })"
        if (-not $hit) { $failures++ }
    }
} finally {
    if (-not (Stop-OmegaServer $abuseServer)) { $failures++ }
}

foreach ($s in @($server, $abuseServer)) {
    if ($s -and -not $s.Process.HasExited) { Say "  FAIL: omega_server $($s.Process.Id) still running"; $failures++ }
}
Say "`n  summary:"
foreach ($x in $results) {
    $text = $x.Result.Text
    $tick = if ($text -match 'tick: ([^\r\n]+)') { $Matches[1] } else { '?' }
    $proc = if ($text -match 'process: ([^\r\n]+)') { $Matches[1] } else { '?' }
    Say ("  {0,4} clients: {1:N1} s; server CPU average {2:N1}% / peak {3:N1}% of one core, peak working set {4:N1} MB; {5}; {6}" -f `
            $x.Clients, $x.Result.Wall, $x.Result.AvgCpuPercent, $x.Result.PeakCpuPercent, $x.Result.PeakWorkingSetMB, $tick, $proc)
}
Say "`nLOAD RESULT $(if ($failures) { "FAIL ($failures)" } else { 'ok' })"
if ($failures) { exit 1 }
