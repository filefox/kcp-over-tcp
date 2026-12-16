#Requires -Version 5.1
<#
.SYNOPSIS
    One-click Windows installer & Clash integration helper for kcp-over-tcp (no Linux / soft-router required).

.DESCRIPTION
    1. Auto-elevates to Administrator (UAC).
    2. Checks Windows Defender Firewall (required for kernel RST suppression) and installs Npcap if missing.
    3. Installs or builds (zero-CGO) kcp-over-tcp.exe into C:\ProgramData\kcp-over-tcp\.
    4. Generates multi-endpoint client.yaml (VLESS 127.0.0.1:10811+ & Clash HTTP 127.0.0.1:18080).
    5. Registers a background Windows Scheduled Task (SYSTEM, auto-start on boot, no console popup).
    6. Exposes ready-to-import Clash URLs (/clash.yaml, /proxies.yaml, /merge.yaml) and optional clash:// one-click import.

.EXAMPLE
    .\scripts\install-windows.ps1
.EXAMPLE
    .\scripts\install-windows.ps1 -ServerAddr "203.0.113.10:40443" -PSK "your-psk" -Name "jp-faketcp" -OpenClash
.EXAMPLE
    .\scripts\install-windows.ps1 -Status
.EXAMPLE
    .\scripts\install-windows.ps1 -Uninstall
#>

[CmdletBinding()]
param(
    [Alias("Hosts", "Servers", "Endpoints")]
    [string[]]$ServerAddr = @(),
    [string]$PSK = "",
    [string]$UUID = "",
    [string]$SNI = "www.microsoft.com",
    [string]$Name = "faketcp-vless",
    [int]$BasePort = 10811,
    [int]$HTTPBasePort = 10821,
    [int]$ClashPort = 18080,
    [Alias("Bandwidth")]
    [int]$BandwidthMbps = 250,
    [int]$ConnNum = 0,
    [Alias("Stripe")]
    [int]$StripeConns = 3,
    [string]$ConfigFile = "",
    [string]$BinaryPath = "",
    [string]$DownloadUrl = "",
    [switch]$OpenClash,
    [switch]$NoPrompt,
    [switch]$Status,
    [switch]$Uninstall
)

# Capture script-level bound parameters BEFORE entering any function (inside functions,
# $PSBoundParameters refers to the function's own parameters, not the script's!).
$ScriptBoundParams = @{}
foreach ($kv in $PSBoundParameters.GetEnumerator()) {
    $ScriptBoundParams[$kv.Key] = $kv.Value
}

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:ProgramData "kcp-over-tcp"
$BinDst     = Join-Path $InstallDir "kcp-over-tcp.exe"
$CfgDst     = Join-Path $InstallDir "client.yaml"
$LogFile    = Join-Path $InstallDir "client.log"
$RunnerCmd  = Join-Path $InstallDir "run-client.cmd"
$TaskName   = "kcp-over-tcp-client"
$NpcapDll   = Join-Path $env:SystemRoot "System32\Npcap\wpcap.dll"

function Write-Info([string]$msg) { Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err([string]$msg)  { Write-Host "[ERR ] $msg" -ForegroundColor Red }

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Ensure-Admin {
    if (Test-IsAdmin) { return }
    Write-Info "Requesting Administrator privileges (UAC)..."
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    foreach ($kv in $ScriptBoundParams.GetEnumerator()) {
        if ($kv.Value -is [switch]) {
            if ($kv.Value.IsPresent) { $argList += "-$($kv.Key)" }
        } else {
            $rawVal = if ($kv.Value -is [System.Array]) { $kv.Value -join "," } else { [string]$kv.Value }
            $escaped = $rawVal -replace '"', '\"'
            $argList += "-$($kv.Key)"
            $argList += "`"$escaped`""
        }
    }
    Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs
    exit 0
}

function Show-Status {
    Write-Host "================ kcp-over-tcp Windows Status ================" -ForegroundColor Cyan
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        Write-Host ("Task       : {0} (State={1}, LastResult={2})" -f $TaskName, $task.State, $info.LastTaskResult)
    } else {
        Write-Warn "Scheduled Task '$TaskName' is not installed."
    }
    $proc = Get-Process -Name "kcp-over-tcp" -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Ok ("Process    : Running (PID={0}, Mem={1:N1} MB)" -f $proc[0].Id, ($proc[0].WorkingSet64 / 1MB))
    } else {
        Write-Warn "Process    : Not running"
    }
    if (Test-Path $NpcapDll) {
        Write-Ok "Npcap      : Installed ($NpcapDll)"
    } else {
        Write-Warn "Npcap      : Missing ($NpcapDll)"
    }
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$ClashPort/proxies.yaml" -TimeoutSec 3
        Write-Ok "Clash HTTP : http://127.0.0.1:$ClashPort/clash.yaml (HTTP $($resp.StatusCode))"
        Write-Host "`n--- Active Proxies ---" -ForegroundColor DarkGray
        Write-Host $resp.Content
    } catch {
        Write-Warn "Clash HTTP : Not reachable on http://127.0.0.1:$ClashPort/proxies.yaml"
    }
    if (Test-Path $LogFile) {
        Write-Host "`n--- Recent Log ($LogFile) ---" -ForegroundColor DarkGray
        Get-Content $LogFile -Tail 15
    }
}

function Do-Uninstall {
    Ensure-Admin
    Write-Info "Stopping and removing kcp-over-tcp..."
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Ok "Removed Scheduled Task '$TaskName'."
    }
    Get-Process -Name "kcp-over-tcp" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    # Clean up any kcp-over-tcp-* Windows Firewall RST-suppression rules
    Get-NetFirewallRule -DisplayName "kcp-over-tcp*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    & netsh advfirewall firewall delete rule name="kcp-over-tcp-in" 2>$null | Out-Null
    & netsh advfirewall firewall delete rule name="kcp-over-tcp-out" 2>$null | Out-Null
    Write-Ok "Cleaned up Windows Firewall RST-suppression rules."

    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Ok "Removed $InstallDir."
    }
    Write-Ok "Uninstall complete."
    exit 0
}

function Ensure-Firewall {
    $svc = Get-Service -Name "mpssvc" -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne "Running") {
        Write-Warn "Windows Defender Firewall service (mpssvc) is NOT running."
        Write-Warn "FakeTCP relies on Windows Firewall to block kernel TCP RST packets."
        $ans = Read-Host "Start Windows Defender Firewall service now? [Y/n]"
        if ($ans -eq "" -or $ans -match "^[Yy]") {
            Set-Service -Name "mpssvc" -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name "mpssvc"
            Write-Ok "Windows Defender Firewall service started."
        }
    } else {
        Write-Ok "Windows Defender Firewall service is running."
    }
}

function Ensure-Npcap {
    if (Test-Path $NpcapDll) {
        Write-Ok "Npcap detected ($NpcapDll)."
        return
    }
    Write-Warn "Npcap is not installed (required for raw Ethernet FakeTCP packets on Windows)."
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $localNpcap = Get-ChildItem -Path $scriptDir -Filter "npcap-*.exe" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($localNpcap) {
        Write-Info "Launching bundled Npcap installer ($($localNpcap.Name))... Please complete the Npcap setup wizard."
        Start-Process -FilePath $localNpcap.FullName -Wait
    }
    if (-not (Test-Path $NpcapDll)) {
        $winget = Get-Command "winget" -ErrorAction SilentlyContinue
        if ($winget) {
            Write-Info "Attempting to install Npcap via winget (please click Next/Install in the Npcap GUI)..."
            & winget install -e --id Insecure.Npcap --accept-source-agreements --accept-package-agreements
        }
    }
    if (-not (Test-Path $NpcapDll)) {
        Write-Info "Opening https://npcap.com/#download in your browser..."
        Start-Process "https://npcap.com/#download"
        Write-Host ""
        Write-Host "Please download and install Npcap (default options are fine; WinPcap-compatible mode is optional)." -ForegroundColor Yellow
        Read-Host "Press Enter AFTER Npcap installation finishes"
    }
    if (-not (Test-Path $NpcapDll)) {
        Write-Err "Npcap still not found at $NpcapDll. Install Npcap and re-run this script."
        exit 1
    }
    Write-Ok "Npcap verified ($NpcapDll)."
}

function Install-Binary {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    # Stop existing process before replacing binary
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }
    Get-Process -Name "kcp-over-tcp" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500

    # 1. Explicit -BinaryPath
    if ($BinaryPath -ne "") {
        if (-not (Test-Path $BinaryPath)) { throw "Binary not found: $BinaryPath" }
        Copy-Item -Path $BinaryPath -Destination $BinDst -Force
        Write-Ok "Copied binary from $BinaryPath -> $BinDst"
        return
    }

    # 2. Prebuilt binary next to script or in current directory
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $repoRoot  = Split-Path -Parent $scriptDir
    foreach ($cand in @(
        (Join-Path $scriptDir "kcp-over-tcp.exe"),
        (Join-Path $scriptDir "kcp-over-tcp-windows-amd64.exe"),
        (Join-Path $repoRoot  "kcp-over-tcp.exe"),
        (Join-Path (Get-Location).Path "kcp-over-tcp.exe")
    )) {
        if (Test-Path $cand) {
            Copy-Item -Path $cand -Destination $BinDst -Force
            Write-Ok "Installed prebuilt binary from $cand -> $BinDst"
            return
        }
    }

    # 3. Build directly from local Go source (zero CGO required on Windows!)
    $goCmd = Get-Command "go" -ErrorAction SilentlyContinue
    if ($goCmd -and (Test-Path (Join-Path $repoRoot "go.mod")) -and (Test-Path (Join-Path $repoRoot "cmd\kcp-over-tcp"))) {
        Write-Info "Building kcp-over-tcp.exe from local Go source (CGO_ENABLED=0, dynamic wpcap.dll)..."
        Push-Location $repoRoot
        try {
            $env:CGO_ENABLED = "0"
            $env:GOOS = "windows"
            $env:GOARCH = "amd64"
            & go build -trimpath -ldflags="-s -w" -o $BinDst ./cmd/kcp-over-tcp
            if ($LASTEXITCODE -ne 0) { throw "go build failed with exit code $LASTEXITCODE" }
            Write-Ok "Built $BinDst successfully."
            return
        } finally {
            Pop-Location
        }
    }

    # 4. Download from -DownloadUrl
    if ($DownloadUrl -ne "") {
        Write-Info "Downloading kcp-over-tcp.exe from $DownloadUrl ..."
        Invoke-WebRequest -UseBasicParsing -Uri $DownloadUrl -OutFile $BinDst
        Write-Ok "Downloaded $BinDst."
        return
    }

    Write-Err "Could not locate kcp-over-tcp.exe."
    Write-Host "Provide one of:" -ForegroundColor Yellow
    Write-Host "  1) Place kcp-over-tcp.exe in the same folder as this script"
    Write-Host "  2) Pass -BinaryPath C:\path\to\kcp-over-tcp.exe"
    Write-Host "  3) Pass -DownloadUrl https://.../kcp-over-tcp-windows-amd64.exe"
    Write-Host "  4) Run inside the cloned repository with Go installed (no mingw/CGO needed)"
    exit 1
}

function Write-ClientConfig {
    if ($ConfigFile -ne "") {
        if (-not (Test-Path $ConfigFile)) { throw "Config file not found: $ConfigFile" }
        Copy-Item -Path $ConfigFile -Destination $CfgDst -Force
        Write-Ok "Copied config $ConfigFile -> $CfgDst"
        return
    }

    if ($UUID -eq "") {
        $UUID = [guid]::NewGuid().ToString()
    }

    $endpoints = @()
    $serverAddrJoined = ($ServerAddr -join ",").Trim()
    if ($serverAddrJoined -ne "") {
        if ($PSK -eq "") {
            $PSK = Read-Host "Enter Pre-Shared Key (PSK, must match server)"
        }
        $idx = 0
        foreach ($entry in ($serverAddrJoined -split "[,;\s]+")) {
            $e = $entry.Trim()
            if ($e -eq "") { continue }
            if ($e -match "^([^=]+)=(.+)$") {
                $epName = $Matches[1].Trim()
                $epAddr = $Matches[2].Trim()
            } else {
                $epName = if ($idx -eq 0) { $Name } else { "$Name-$($idx+1)" }
                $epAddr = $e
            }
            $endpoints += [PSCustomObject]@{
                Name     = $epName
                Addr     = $epAddr
                Port     = $BasePort + $idx
                HTTPPort = if ($HTTPBasePort -gt 0) { $HTTPBasePort + $idx } else { 0 }
            }
            $idx++
        }
    } else {
        Write-Host ""
        Write-Host "=== Configure FakeTCP Server Endpoint(s) ===" -ForegroundColor Cyan
        $PSK = Read-Host "Pre-Shared Key (PSK, must match server)"
        if ($PSK -eq "") { throw "PSK cannot be empty." }
        $sniIn = Read-Host "TLS 1.3 Camouflage SNI (Enter for default: $SNI)"
        if ($sniIn -ne "") { $SNI = $sniIn }
        $bwIn = Read-Host "Brutal target bandwidth Mbps (optional, Enter for default: $BandwidthMbps)"
        if ($bwIn -match "^\d+$") { $BandwidthMbps = [int]$bwIn }
        $stIn = Read-Host "Single-stream stripe pipes 3=high-loss / 1=low-loss (optional, Enter for default: $StripeConns)"
        if ($stIn -match "^\d+$") { $StripeConns = [int]$stIn }

        $idx = 0
        while ($true) {
            $addr = Read-Host "Server IP:Port (e.g. 203.0.113.10:40443; leave blank to finish)"
            if ($addr -eq "") {
                if ($endpoints.Count -eq 0) { Write-Warn "At least one server endpoint is required."; continue }
                break
            }
            $defName = if ($idx -eq 0) { "faketcp-vless" } else { "faketcp-vless-$($idx+1)" }
            $epName = Read-Host "Clash Node Name [default: $defName]"
            if ($epName -eq "") { $epName = $defName }
            $endpoints += [PSCustomObject]@{
                Name     = $epName
                Addr     = $addr.Trim()
                Port     = $BasePort + $idx
                HTTPPort = if ($HTTPBasePort -gt 0) { $HTTPBasePort + $idx } else { 0 }
            }
            $idx++
            $more = Read-Host "Add another server endpoint? [y/N]"
            if ($more -notmatch "^[Yy]") { break }
        }
    }

    $effConnNum = $ConnNum
    if ($effConnNum -le 0) {
        $effConnNum = if ($StripeConns -gt 1) { $StripeConns } else { 1 }
    } elseif ($StripeConns -gt $effConnNum) {
        $effConnNum = $StripeConns
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("mode: client")
    [void]$sb.AppendLine("psk: `"$PSK`"")
    [void]$sb.AppendLine("cipher: aes-256-gcm")
    [void]$sb.AppendLine("verify_checksum: true")
    [void]$sb.AppendLine("keepalive_interval: 20s")
    [void]$sb.AppendLine("conn_num: $effConnNum")
    if ($StripeConns -gt 1) {
        [void]$sb.AppendLine("stripe_conns: $StripeConns")
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("tls:")
    [void]$sb.AppendLine("  enabled: true")
    [void]$sb.AppendLine("  sni: `"$SNI`"")
    [void]$sb.AppendLine("  alpn: [`"h2`", `"http/1.1`"]")
    [void]$sb.AppendLine("  fingerprint: chrome")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("kcp:")
    [void]$sb.AppendLine("  mode: brutal")
    [void]$sb.AppendLine("  mtu: 1350")
    [void]$sb.AppendLine("  sndwnd: 4096")
    [void]$sb.AppendLine("  rcvwnd: 4096")
    [void]$sb.AppendLine("  data_shards: 10")
    [void]$sb.AppendLine("  parity_shards: 3")
    [void]$sb.AppendLine("  bandwidth_mbps: $BandwidthMbps")
    [void]$sb.AppendLine("  brutal_max_loss: 0.50")
    [void]$sb.AppendLine("  brutal_burst_kb: 48")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("clash_provider:")
    [void]$sb.AppendLine("  listen: `"127.0.0.1:$ClashPort`"")
    [void]$sb.AppendLine("  public_host: `"127.0.0.1`"")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("endpoints:")
    foreach ($ep in $endpoints) {
        [void]$sb.AppendLine("  - name: `"$($ep.Name)`"")
        [void]$sb.AppendLine("    server_addr: `"$($ep.Addr)`"")
        [void]$sb.AppendLine("    vless:")
        [void]$sb.AppendLine("      listen: `"127.0.0.1:$($ep.Port)`"")
        [void]$sb.AppendLine("      uuid: `"$UUID`"")
        if ($ep.HTTPPort -gt 0) {
            [void]$sb.AppendLine("    http:")
            [void]$sb.AppendLine("      listen: `"127.0.0.1:$($ep.HTTPPort)`"")
        }
        [void]$sb.AppendLine("")
    }

    $script:GeneratedEndpoints = $endpoints
    [System.IO.File]::WriteAllText($CfgDst, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok "Generated $CfgDst ($($endpoints.Count) endpoint(s))."
}

function Register-BackgroundTask {
    $cmdBody = "@echo off`r`n`"$BinDst`" client -c `"$CfgDst`" --auto-firewall --firewall-backend netsh --stats-interval 60s >> `"$LogFile`" 2>&1`r`n"
    [System.IO.File]::WriteAllText($RunnerCmd, $cmdBody, [System.Text.Encoding]::ASCII)

    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }

    $action    = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$RunnerCmd`"" -WorkingDirectory $InstallDir
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -Hidden

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "KCP-over-FakeTCP TLS Client & Local Clash Subscription Server" | Out-Null
    Write-Ok "Registered auto-start background task '$TaskName' (runs as SYSTEM, no console window)."

    Start-ScheduledTask -TaskName $TaskName
    Write-Info "Starting kcp-over-tcp-client and waiting for local Clash HTTP endpoint..."

    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$ClashPort/clash.yaml" -TimeoutSec 2
            if ($r.StatusCode -eq 200) {
                $ready = $true
                break
            }
        } catch {}
    }

    if ($ready) {
        Write-Ok "kcp-over-tcp-client is running and serving Clash profiles!"
    } else {
        Write-Warn "Clash HTTP endpoint did not respond within 10s. Check $LogFile for details:"
        if (Test-Path $LogFile) { Get-Content $LogFile -Tail 20 }
    }
}

# ---------------- Main ----------------
if ($Status)    { Show-Status; exit 0 }
if ($Uninstall) { Do-Uninstall }

Ensure-Admin
Ensure-Firewall
Ensure-Npcap
Install-Binary
Write-ClientConfig
Register-BackgroundTask

$profileUrl  = "http://127.0.0.1:$ClashPort/clash.yaml"
$providerUrl = "http://127.0.0.1:$ClashPort/proxies.yaml"
$mergeUrl    = "http://127.0.0.1:$ClashPort/merge.yaml"
$deepLink    = "clash://install-config?url=$([uri]::EscapeDataString($profileUrl))&name=kcp-over-tcp"

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  kcp-over-tcp Windows Client Ready! (Clash Verge / Mihomo Party)" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  1) Full Clash Profile (Direct Import, with anti-loop DIRECT rules):"
Write-Host "     $profileUrl" -ForegroundColor Yellow
Write-Host "  2) Merge into Existing Subscription (Clash Verge Merge / Override):"
Write-Host "     $mergeUrl" -ForegroundColor Yellow
Write-Host "  3) Pure Proxy-Provider URL:"
Write-Host "     $providerUrl" -ForegroundColor Yellow
if ($script:GeneratedEndpoints -and ($script:GeneratedEndpoints | Where-Object { $_.HTTPPort -gt 0 })) {
    Write-Host "  4) Per-Node Local HTTP Proxies:"
    foreach ($ep in $script:GeneratedEndpoints) {
        if ($ep.HTTPPort -gt 0) {
            Write-Host ("     {0,-24} -> http://127.0.0.1:{1}" -f $ep.Name, $ep.HTTPPort) -ForegroundColor Yellow
        }
    }
}
Write-Host ""
Write-Host "  Config : $CfgDst"
Write-Host "  Log    : $LogFile"
Write-Host "  Manage : .\install-windows.ps1 -Status  |  .\install-windows.ps1 -Uninstall"
Write-Host "=================================================================" -ForegroundColor Green

if ($OpenClash) {
    Write-Info "Launching Clash one-click import ($deepLink)..."
    Start-Process $deepLink
} elseif (-not $NoPrompt) {
    $ans = Read-Host "Trigger Clash Verge Rev / Mihomo Party one-click import now? [Y/n]"
    if ($ans -eq "" -or $ans -match "^[Yy]") {
        Start-Process $deepLink
    }
}
