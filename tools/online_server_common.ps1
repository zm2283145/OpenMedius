# PORT-ONLY (checkpoint 132on2g, research/ONLINE_DEPLOY.md §11): the omega_server start / stop the online test
# scripts share (dot-source it). The server takes a system-picked TCP port (--port 0) and, when asked, a
# system-picked relay UDP port (--relay-port any); the ports are read back from its "listening on" / "relay: UDP port"
# lines, so runs never collide with another server (another clone's, a player's) on a fixed port. --parent-pid makes
# the server stop on its own when the calling PowerShell ends (a killed or interrupted run), and Stop-OmegaServer in
# the scripts' finally blocks stops it otherwise and verifies that it is gone.
# Windows PowerShell 5.1 and paths with spaces: every argument is quoted for Start-Process.

function Format-OmegaArgument([string]$s) {
    if ($s -eq '') { return '""' }
    if ($s -notmatch '[\s"]') { return $s }
    return '"' + ($s -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

function Read-OmegaShared([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try { $r = New-Object IO.StreamReader($fs); return $r.ReadToEnd() } finally { $fs.Dispose() }
}

# Starts omega_server hidden in $WorkDir with $Arguments (without --port / --relay-port / --parent-pid) and waits
# until it listens. -Relay opens the relay on a free UDP port. Returns an object: Process, Port, RelayPort (0: none),
# Address ("127.0.0.1:<port>"), Stdout, Stderr. Throws (with the server's output) when it does not start.
function Start-OmegaServer {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string]$WorkDir,
        [string[]]$Arguments = @(),
        [switch]$Relay,
        [int]$Port = 0,
        [int]$TimeoutSec = 20,
        [string]$Name = 'server'
    )
    $stdout = Join-Path $WorkDir "$($Name)_stdout.txt"
    $stderr = Join-Path $WorkDir "$($Name)_stderr.txt"
    $all = @($Arguments) + @('--port', "$Port", '--parent-pid', "$PID")
    if ($Relay) { $all += @('--relay-port', 'any') }
    $p = Start-Process -FilePath $Exe -WindowStyle Hidden -PassThru -WorkingDirectory $WorkDir `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
        -ArgumentList (($all | ForEach-Object { Format-OmegaArgument $_ }) -join ' ')
    $null = $p.Handle  # keeps the handle, so ExitCode is readable after the exit (Windows PowerShell 5.1)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $listen = 0; $relayPort = 0; $ip = '127.0.0.1'
    while ((Get-Date) -lt $deadline) {
        $text = Read-OmegaShared $stdout
        if ($text -match 'listening on ([0-9.]+):(\d+);') { $listen = [int]$Matches[2]; $ip = $Matches[1] }
        if ($text -match 'relay: UDP port [0-9.]+:(\d+) ') { $relayPort = [int]$Matches[1] }
        if ($listen -and (-not $Relay -or $relayPort)) { break }
        if ($p.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if (-not $listen -or ($Relay -and -not $relayPort)) {
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue; $p.WaitForExit(5000) | Out-Null }
        throw "omega_server did not start (exit $(if ($p.HasExited) { $p.ExitCode } else { '?' })): $((Read-OmegaShared $stdout).Trim()) $((Read-OmegaShared $stderr).Trim())"
    }
    return [pscustomobject]@{
        Process = $p; Port = $listen; RelayPort = $relayPort; Address = "$($ip):$listen"; Stdout = $stdout; Stderr = $stderr
    }
}

# Stops a server Start-OmegaServer started: waits up to $WaitMs for it to end by itself (--run-seconds, a console
# `quit`); then, with -Token (the config's admin_token), asks for a graceful `shutdown now` (the games closed with
# their results, the stores saved) and waits up to 15 s; else (or if it is still running) ends the process. Returns
# $true when it is gone.
function Stop-OmegaServer {
    param($Server, [int]$WaitMs = 0, [string]$Token = '', [string]$Exe = '')
    if ($null -eq $Server) { return $true }
    $p = $Server.Process
    if (-not $p.HasExited -and $WaitMs -gt 0) { $p.WaitForExit($WaitMs) | Out-Null }
    if (-not $p.HasExited -and $Token -and $Exe) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $reply = & $Exe admin $Server.Address --token $Token shutdown now 'end of the test run' 2>&1 | Out-String
        $ErrorActionPreference = $prev
        "  omega_server: shutdown now -> $($reply.Trim())" | Out-Host
        $p.WaitForExit(15000) | Out-Null
    }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue }
    $p.WaitForExit(10000) | Out-Null
    if (-not $p.HasExited) { Write-Warning "omega_server $($p.Id) is still running"; return $false }
    return $true
}
