#Requires -Version 5.1
<#
.SYNOPSIS
    One-click Windows installer & Clash integration helper for kot (no Linux / soft-router required).

.DESCRIPTION
    Auto-adapts to current privilege level (no need to distinguish Admin vs non-Admin):
    1. Admin (or -RequireFakeTCP / -Elevate): installs to C:\ProgramData\kot\, uses WinDivert/Npcap if available (skips missing Fake-TCP dependencies in auto mode), registers SYSTEM task.
    2. Non-Admin (default -Transport auto, or -Unprivileged / -Transport udp|xhttp): installs to %LOCALAPPDATA%\kot\, skips UAC/firewall/Npcap, registers user logon task (Tier-2 udp-h3masq -> Tier-3 xhttp).
    3. Generates multi-endpoint client.yaml (VLESS 127.0.0.1:10811+ & Clash HTTP 127.0.0.1:18080) and exposes /clash.yaml, /proxies.yaml, /merge.yaml.

.EXAMPLE
    .\scripts\install-windows.ps1
.EXAMPLE
    .\scripts\install-windows.ps1 -ServerAddr "203.0.113.10:443" -ServerPorts "40443" -PSK "your-psk" -Name "jp-faketcp" -OpenClash
.EXAMPLE
    .\scripts\install-windows.ps1 -Append -ServerAddr "hk=[2001:db8::20]:443" -ServerPorts "40443" -PSK "second-psk"
.EXAMPLE
    .\scripts\install-windows.ps1 -Status
.EXAMPLE
    .\scripts\install-windows.ps1 -Uninstall
#>

[CmdletBinding()]
param(
    [Alias("Hosts", "Servers", "Endpoints")]
    [string[]]$ServerAddr = @(),
    [Alias("ExtraPorts")]
    [string[]]$ServerPorts = @(),
    [string]$PSK = "",
    [string]$Cipher = "auto",
    [string]$Transport = "auto",
    [switch]$RequireFakeTCP,
    [switch]$Unprivileged,
    [switch]$Elevate,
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
    [string]$StripeConns = "auto",
    [string]$Interface = "",
    [string]$ConfigFile = "",
    [string]$BinaryPath = "",
    [string]$DownloadUrl = "",
    [Alias("Add")]
    [switch]$Append,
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

$Transport = $Transport.Trim().ToLower()
if ($Transport -eq "") { $Transport = "auto" }
if ($RequireFakeTCP.IsPresent) { $Transport = "faketcp" }
if ($Transport -notin @("auto", "faketcp", "udp", "xhttp")) {
    throw "Invalid -Transport '$Transport' (must be auto, faketcp, udp, or xhttp)."
}
$script:SkipHostFirewall = $false
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$AdminInstallDir = Join-Path $env:ProgramData "kot"
$UserInstallDir  = Join-Path $env:LOCALAPPDATA "kot"
if ($Transport -eq "faketcp" -or $Elevate.IsPresent) {
    $UseUnprivilegedMode = $false
} elseif ($Unprivileged.IsPresent -or ($Transport -in @("udp", "xhttp"))) {
    $UseUnprivilegedMode = $true
} else {
    $UseUnprivilegedMode = -not (Test-IsAdmin)
}

function Set-InstallPaths([string]$dir) {
    $script:InstallDir   = $dir
    $script:BinDst       = Join-Path $dir "kot.exe"
    $script:CfgDst       = Join-Path $dir "client.yaml"
    $script:LogFile      = Join-Path $dir "client.log"
    $script:RunnerCmd    = Join-Path $dir "run-client.cmd"
    $script:WinDivertDll = Join-Path $dir "WinDivert.dll"
}

$TaskName = "kot-client"
$NpcapDll = Join-Path $env:SystemRoot "System32\Npcap\wpcap.dll"
if ($UseUnprivilegedMode) {
    Set-InstallPaths $UserInstallDir
} else {
    Set-InstallPaths $AdminInstallDir
}

function Resolve-ExistingInstallPaths {
    if ((Test-Path $CfgDst) -or (Test-Path $BinDst)) { return }
    $altDir = if ($InstallDir -eq $UserInstallDir) { $AdminInstallDir } else { $UserInstallDir }
    if ((Test-Path (Join-Path $altDir "client.yaml")) -or (Test-Path (Join-Path $altDir "kot.exe"))) {
        Set-InstallPaths $altDir
        $script:UseUnprivilegedMode = ($altDir -eq $UserInstallDir)
    }
}

function Test-WinDivertBundled {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    return (Test-Path $WinDivertDll) -or
        (Test-Path (Join-Path $scriptDir "WinDivert.dll")) -or
        (Test-Path (Join-Path (Get-Location).Path "WinDivert.dll")) -or
        ([bool]($BinaryPath -and (Test-Path (Join-Path (Split-Path -Parent $BinaryPath) "WinDivert.dll"))))
}

function Write-Info([string]$msg) { Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err([string]$msg)  { Write-Host "[ERR ] $msg" -ForegroundColor Red }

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
    Resolve-ExistingInstallPaths
    Write-Host "================ kot Windows Status ================" -ForegroundColor Cyan
    if (Test-Path $BinDst) {
        $ver = (& $BinDst --version 2>$null | Out-String).Trim()
        if ($ver -ne "") {
            Write-Host ("Version    : {0}" -f $ver)
        }
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        Write-Host ("Task       : {0} (State={1}, LastResult={2})" -f $TaskName, $task.State, $info.LastTaskResult)
    } elseif (-not (Test-IsAdmin)) {
        Write-Warn "Scheduled Task '$TaskName' requires Administrator privileges to inspect (re-run in Admin PowerShell)."
    } else {
        Write-Warn "Scheduled Task '$TaskName' is not installed."
    }
    $proc = Get-Process -Name "kot" -ErrorAction SilentlyContinue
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
    Resolve-ExistingInstallPaths
    if (-not $UseUnprivilegedMode) {
        Ensure-Admin
    }
    Write-Info "Stopping and removing kot..."
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Ok "Removed Scheduled Task '$TaskName'."
    }
    Get-Process -Name "kot" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    if (-not $UseUnprivilegedMode) {
        # Clean up any kot-* Windows Firewall RST-suppression rules
        Get-NetFirewallRule -DisplayName "kot*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        & netsh advfirewall firewall delete rule name="kot-in" 2>$null | Out-Null
        & netsh advfirewall firewall delete rule name="kot-out" 2>$null | Out-Null
        Write-Ok "Cleaned up Windows Firewall RST-suppression rules."
    }

    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Ok "Removed $InstallDir."
    }
    Write-Ok "Uninstall complete."
    exit 0
}

function Ensure-Firewall {
    if (Test-WinDivertBundled) {
        Write-Ok "WinDivert.dll detected; skipping Windows Defender Firewall (mpssvc) check."
        return
    }
    $svc = Get-Service -Name "mpssvc" -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne "Running") {
        if ($Transport -ne "faketcp") {
            Write-Warn "Windows Defender Firewall service (mpssvc) is NOT running; skipping Fake-TCP firewall setup (auto-fallback to udp-h3masq/xhttp). Pass -RequireFakeTCP to require Fake-TCP."
            $script:SkipHostFirewall = $true
            return
        }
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
    if (Test-WinDivertBundled) {
        Write-Ok "WinDivert.dll detected; skipping Npcap installation."
        return
    }
    if (Test-Path $NpcapDll) {
        Write-Ok "Npcap detected ($NpcapDll)."
        return
    }
    if ($Transport -ne "faketcp") {
        Write-Warn "Neither WinDivert.dll nor Npcap found; skipping Fake-TCP driver setup (auto-fallback to udp-h3masq/xhttp). Pass -RequireFakeTCP to require Fake-TCP."
        $script:SkipHostFirewall = $true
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

$script:UseAppend = [bool]$Append.IsPresent

function Resolve-AppendMode {
    if ($ConfigFile -ne "") {
        if ($script:UseAppend) {
            throw "-Append cannot be combined with -ConfigFile."
        }
        return
    }
    if (-not $script:UseAppend -and (Test-Path $CfgDst) -and (-not $NoPrompt)) {
        $ans = Read-Host "Existing client config found at $CfgDst. Append new server(s) instead of overwriting? [Y/n]"
        if ($ans -eq "" -or $ans -match "^[Yy]") {
            $script:UseAppend = $true
        }
    }
    if ($script:UseAppend -and (-not (Test-Path $CfgDst))) {
        Write-Info "No existing $CfgDst found; creating a new client config."
        $script:UseAppend = $false
    }
}

function ConvertTo-YamlString([string]$s) {
    if ($null -eq $s) { return "" }
    return ($s -replace '\\', '\\' -replace '"', '\"')
}

function Get-YamlUsedPorts([string]$content) {
    $set = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($rawLine in ($content -split "`r?`n")) {
        $line = $rawLine -replace '#.*$', ''
        if ($line -match '^\s*listen:\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val -match ':(\d+)$') {
                [void]$set.Add([int]$Matches[1])
            }
        }
    }
    return ,$set
}

function Get-NextFreePort([int]$startPort, [System.Collections.Generic.HashSet[int]]$usedPorts) {
    $p = $startPort
    while ($usedPorts.Contains($p)) {
        $p++
        if ($p -gt 65535) {
            throw "No free TCP port available above $startPort."
        }
    }
    [void]$usedPorts.Add($p)
    return $p
}

function Get-YamlEndpointNames([string]$content) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $inEp = $false
    foreach ($rawLine in ($content -split "`r?`n")) {
        $line = $rawLine -replace '#.*$', ''
        if ($inEp -and ($line -match '^[^\s]')) {
            $inEp = $false
        }
        if ((-not $inEp) -and ($line -match '^endpoints:\s*$')) {
            $inEp = $true
            continue
        }
        if ($inEp -and ($line -match '^\s*(?:-\s*)?name:\s*(.+)$')) {
            $val = $Matches[1].Trim()
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
            if ($val -ne "") {
                [void]$set.Add($val)
            }
        }
    }
    return ,$set
}

function Test-YamlTopLevelPSK([string]$content) {
    foreach ($rawLine in ($content -split "`r?`n")) {
        $line = $rawLine -replace '#.*$', ''
        if ($line -match '^psk:\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val -ne "") { return $true }
        }
    }
    return $false
}

function Test-YamlHasEndpoints([string]$content) {
    foreach ($rawLine in ($content -split "`r?`n")) {
        $line = $rawLine -replace '#.*$', ''
        if ($line -match '^endpoints:\s*(\[\])?\s*$') {
            return $true
        }
    }
    return $false
}

function Get-YamlClashPort([string]$content) {
    $inCp = $false
    foreach ($rawLine in ($content -split "`r?`n")) {
        $line = $rawLine -replace '#.*$', ''
        if ($inCp -and ($line -match '^[^\s]')) {
            $inCp = $false
        }
        if ((-not $inCp) -and ($line -match '^clash_provider:\s*$')) {
            $inCp = $true
            continue
        }
        if ($inCp -and ($line -match '^\s+listen:\s*(.+)$')) {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val -match ':(\d+)$') {
                return [int]$Matches[1]
            }
        }
    }
    return 0
}

function Insert-EndpointsIntoYaml([string]$existingYaml, [string]$snippet) {
    $lines = $existingYaml.TrimEnd("`r", "`n") -split "`r?`n"
    $out = New-Object System.Text.StringBuilder
    $inEp = $false
    $inserted = $false
    foreach ($line in $lines) {
        if ($inEp -and ($line -match '^[^\s#]')) {
            [void]$out.AppendLine("")
            [void]$out.Append($snippet)
            $inserted = $true
            $inEp = $false
        }
        if ((-not $inEp) -and (-not $inserted) -and ($line -match '^endpoints:\s*(\[\])?\s*(#.*)?$')) {
            $inEp = $true
            if ($line -match '^endpoints:\s*\[\]') {
                [void]$out.AppendLine("endpoints:")
                continue
            }
        }
        [void]$out.AppendLine($line)
    }
    if (-not $inserted) {
        [void]$out.AppendLine("")
        [void]$out.Append($snippet)
    }
    return $out.ToString()
}

function Install-Binary {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    if ($script:UseAppend -and ($BinaryPath -eq "") -and ($DownloadUrl -eq "") -and (Test-Path $BinDst)) {
        Write-Ok "Using existing binary at $BinDst"
        return
    }

    # Stop existing process before replacing binary
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }
    Get-Process -Name "kot" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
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
        (Join-Path $scriptDir "kot.exe"),
        (Join-Path $scriptDir "kot-windows-amd64.exe"),
        (Join-Path $repoRoot  "kot.exe"),
        (Join-Path (Get-Location).Path "kot.exe")
    )) {
        if (Test-Path $cand) {
            Copy-Item -Path $cand -Destination $BinDst -Force
            Write-Ok "Installed prebuilt binary from $cand -> $BinDst"
            return
        }
    }

    # 3. Build directly from local Go source (zero CGO required on Windows!)
    $goCmd = Get-Command "go" -ErrorAction SilentlyContinue
    if ($goCmd -and (Test-Path (Join-Path $repoRoot "go.mod")) -and (Test-Path (Join-Path $repoRoot "cmd\kot"))) {
        Write-Info "Building kot.exe from local Go source (CGO_ENABLED=0, dynamic wpcap.dll)..."
        Push-Location $repoRoot
        try {
            $env:CGO_ENABLED = "0"
            $env:GOOS = "windows"
            $env:GOARCH = "amd64"
            & go build -trimpath -ldflags="-s -w" -o $BinDst ./cmd/kot
            if ($LASTEXITCODE -ne 0) { throw "go build failed with exit code $LASTEXITCODE" }
            Write-Ok "Built $BinDst successfully."
            return
        } finally {
            Pop-Location
        }
    }

    # 4. Download from -DownloadUrl
    if ($DownloadUrl -ne "") {
        Write-Info "Downloading kot.exe from $DownloadUrl ..."
        Invoke-WebRequest -UseBasicParsing -Uri $DownloadUrl -OutFile $BinDst
        Write-Ok "Downloaded $BinDst."
        return
    }

    Write-Err "Could not locate kot.exe."
    Write-Host "Provide one of:" -ForegroundColor Yellow
    Write-Host "  1) Place kot.exe in the same folder as this script"
    Write-Host "  2) Pass -BinaryPath C:\path\to\kot.exe"
    Write-Host "  3) Pass -DownloadUrl https://.../kot-windows-amd64.exe"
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

    $existingYaml = ""
    $usedPorts = New-Object 'System.Collections.Generic.HashSet[int]'
    $usedNames = New-Object 'System.Collections.Generic.HashSet[string]'
    $hasTopPSK = $false

    if ($script:UseAppend) {
        $existingYaml = [System.IO.File]::ReadAllText($CfgDst, (New-Object System.Text.UTF8Encoding($false)))
        if (-not (Test-YamlHasEndpoints $existingYaml)) {
            throw "Existing $CfgDst has no 'endpoints:' section; migrate it to endpoints list format first or run without -Append to overwrite."
        }
        $usedPorts = Get-YamlUsedPorts $existingYaml
        $usedNames = Get-YamlEndpointNames $existingYaml
        $hasTopPSK = Test-YamlTopLevelPSK $existingYaml

        $existingClashPort = Get-YamlClashPort $existingYaml
        if ($existingClashPort -gt 0) {
            $script:ClashPort = $existingClashPort
        }
    }

    $pskExplicit    = $ScriptBoundParams.ContainsKey("PSK")
    $cipherExplicit = $ScriptBoundParams.ContainsKey("Cipher")
    $sniExplicit    = $ScriptBoundParams.ContainsKey("SNI")
    $nameExplicit   = $ScriptBoundParams.ContainsKey("Name")
    $bwExplicit     = $ScriptBoundParams.ContainsKey("BandwidthMbps")
    $stripeExplicit = $ScriptBoundParams.ContainsKey("StripeConns") -or $ScriptBoundParams.ContainsKey("ConnNum")
    $basePortExplicit     = $ScriptBoundParams.ContainsKey("BasePort")
    $httpBasePortExplicit = $ScriptBoundParams.ContainsKey("HTTPBasePort")
    $serverPortsExplicit  = $ScriptBoundParams.ContainsKey("ServerPorts")

    $Cipher = $Cipher.Trim().ToLower()
    if ($Cipher -eq "") { $Cipher = "auto" }
    if ($Cipher -notin @("auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")) {
        throw "Invalid -Cipher '$Cipher' (must be auto, aes-128-gcm, aes-256-gcm, or chacha20-poly1305)."
    }

    $rawEndpoints = @()
    $serverAddrJoined = ($ServerAddr -join ",").Trim()
    if ($serverAddrJoined -ne "") {
        if ($PSK -eq "") {
            if ($script:UseAppend -and $hasTopPSK) {
                Write-Info "No -PSK provided; new endpoint(s) will inherit top-level PSK from $CfgDst."
            } elseif ($NoPrompt) {
                throw "-PSK is required."
            } else {
                $PSK = Read-Host "Enter Pre-Shared Key (PSK, must match server)"
                if ($PSK -ne "") { $pskExplicit = $true }
            }
        }
        if ((-not $script:UseAppend -or (-not $hasTopPSK)) -and ($PSK -eq "")) {
            throw "PSK cannot be empty."
        }
        $idx = 0
        foreach ($entry in ($serverAddrJoined -split "[,;\s]+")) {
            $e = $entry.Trim()
            if ($e -eq "") { continue }
            if ($e -match "^([^=]+)=(.+)$") {
                $rawEndpoints += [PSCustomObject]@{
                    Name        = $Matches[1].Trim()
                    Addr        = $Matches[2].Trim()
                    ExplicitName = $true
                }
            } else {
                $autoName = if ($idx -eq 0) { $Name } else { "$Name-$($idx+1)" }
                $rawEndpoints += [PSCustomObject]@{
                    Name        = $autoName
                    Addr        = $e
                    ExplicitName = ($nameExplicit -and ($idx -eq 0))
                }
            }
            $idx++
        }
    } else {
        Write-Host ""
        if ($script:UseAppend) {
            Write-Host "=== Append FakeTCP Server Endpoint(s) ===" -ForegroundColor Cyan
            if ($hasTopPSK) {
                $PSK = Read-Host "Pre-Shared Key (PSK, Enter to inherit existing top-level PSK)"
                if ($PSK -ne "") { $pskExplicit = $true }
            } else {
                $PSK = Read-Host "Pre-Shared Key (PSK, must match server)"
                if ($PSK -eq "") { throw "PSK cannot be empty." }
                $pskExplicit = $true
            }
            $sniIn = Read-Host "TLS 1.3 Camouflage SNI (Enter to inherit existing)"
            if ($sniIn -ne "") { $SNI = $sniIn; $sniExplicit = $true }
            $cipherIn = Read-Host "AEAD cipher [auto|aes-128-gcm|aes-256-gcm|chacha20-poly1305] (Enter to inherit existing)"
            if ($cipherIn -ne "") {
                $Cipher = $cipherIn.Trim().ToLower()
                if ($Cipher -notin @("auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")) {
                    throw "Invalid cipher '$Cipher' (must be auto, aes-128-gcm, aes-256-gcm, or chacha20-poly1305)."
                }
                $cipherExplicit = $true
            }
            $bwIn = Read-Host "Brutal target bandwidth Mbps (Enter to inherit existing)"
            if ($bwIn -match "^\d+$") { $BandwidthMbps = [int]$bwIn; $bwExplicit = $true }
            $stIn = Read-Host "Single-stream stripe pipes [auto|1..8] (Enter to inherit existing)"
            if ($stIn -ne "") { $StripeConns = $stIn.Trim().ToLower(); $stripeExplicit = $true }
            $spIn = Read-Host "Extra server ports/ranges for multi-port ECMP hunting (e.g. 40443; Enter to inherit existing)"
            if ($spIn -ne "") { $ServerPorts = @($spIn.Trim()); $serverPortsExplicit = $true }
        } else {
            Write-Host "=== Configure FakeTCP Server Endpoint(s) ===" -ForegroundColor Cyan
            $PSK = Read-Host "Pre-Shared Key (PSK, must match server)"
            if ($PSK -eq "") { throw "PSK cannot be empty." }
            $cipherIn = Read-Host "AEAD cipher [auto|aes-128-gcm|aes-256-gcm|chacha20-poly1305] (Enter for default: $Cipher)"
            if ($cipherIn -ne "") { $Cipher = $cipherIn.Trim().ToLower() }
            if ($Cipher -notin @("auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")) {
                throw "Invalid cipher '$Cipher' (must be auto, aes-128-gcm, aes-256-gcm, or chacha20-poly1305)."
            }
            $sniIn = Read-Host "TLS 1.3 Camouflage SNI (Enter for default: $SNI)"
            if ($sniIn -ne "") { $SNI = $sniIn }
            $bwIn = Read-Host "Brutal target bandwidth Mbps (optional, Enter for default: $BandwidthMbps)"
            if ($bwIn -match "^\d+$") { $BandwidthMbps = [int]$bwIn }
            $stIn = Read-Host "Single-stream stripe pipes [auto|1..8] (optional, Enter for default: auto)"
            if ($stIn -ne "") { $StripeConns = $stIn.Trim().ToLower(); $stripeExplicit = $true }
            $spIn = Read-Host "Extra server ports/ranges for multi-port ECMP hunting (e.g. 40443; Enter to skip)"
            if ($spIn -ne "") { $ServerPorts = @($spIn.Trim()); $serverPortsExplicit = $true }
        }

        $idx = 0
        while ($true) {
            $addr = Read-Host "Server IP:Port (e.g. 203.0.113.10:40443 or [2001:db8::10]:40443; leave blank to finish)"
            if ($addr -eq "") {
                if ($rawEndpoints.Count -eq 0) { Write-Warn "At least one server endpoint is required."; continue }
                break
            }
            $defName = if ($idx -eq 0) { "faketcp-vless" } else { "faketcp-vless-$($idx+1)" }
            if ($script:UseAppend) {
                $nIdx = 2
                while ($usedNames.Contains($defName) -or ($rawEndpoints | Where-Object { $_.Name -eq $defName })) {
                    $defName = "faketcp-vless-$nIdx"
                    $nIdx++
                }
            }
            $epName = Read-Host "Clash Node Name [default: $defName]"
            $isExplicit = ($epName -ne "")
            if ($epName -eq "") { $epName = $defName }
            $rawEndpoints += [PSCustomObject]@{
                Name         = $epName.Trim()
                Addr         = $addr.Trim()
                ExplicitName = $isExplicit
            }
            $idx++
            $more = Read-Host "Add another server endpoint? [y/N]"
            if ($more -notmatch "^[Yy]") { break }
        }
    }

    if ($rawEndpoints.Count -eq 0) {
        throw "At least one server endpoint is required."
    }

    $endpoints = @()
    $idx = 0
    foreach ($raw in $rawEndpoints) {
        $epName = $raw.Name
        if ($usedNames.Contains($epName)) {
            if ($raw.ExplicitName) {
                throw "Endpoint name '$epName' already exists in $CfgDst; specify a unique name."
            }
            $base = $epName
            $suffix = 2
            while ($usedNames.Contains("$base-$suffix")) { $suffix++ }
            $epName = "$base-$suffix"
            Write-Info "Auto-assigned unique node name: $epName"
        }
        [void]$usedNames.Add($epName)

        if ($script:UseAppend) {
            if ($basePortExplicit) {
                $vlessPort = $BasePort + $idx
                if ($usedPorts.Contains($vlessPort)) {
                    throw "VLESS port $vlessPort is already in use in $CfgDst; specify another -BasePort or omit it to auto-assign."
                }
                [void]$usedPorts.Add($vlessPort)
            } else {
                $vlessPort = Get-NextFreePort $BasePort $usedPorts
            }

            $httpPort = 0
            if ($HTTPBasePort -gt 0) {
                if ($httpBasePortExplicit) {
                    $httpPort = $HTTPBasePort + $idx
                    if ($usedPorts.Contains($httpPort)) {
                        throw "HTTP port $httpPort is already in use in $CfgDst; specify another -HTTPBasePort or omit it to auto-assign."
                    }
                    [void]$usedPorts.Add($httpPort)
                } else {
                    $httpPort = Get-NextFreePort $HTTPBasePort $usedPorts
                }
            }
        } else {
            $vlessPort = $BasePort + $idx
            $httpPort = if ($HTTPBasePort -gt 0) { $HTTPBasePort + $idx } else { 0 }
        }

        $endpoints += [PSCustomObject]@{
            Name     = $epName
            Addr     = $raw.Addr
            Port     = $vlessPort
            HTTPPort = $httpPort
        }
        $idx++
    }

    $stripeVal = $StripeConns.Trim().ToLower()
    if ($stripeVal -eq "" -or $stripeVal -eq "0") { $stripeVal = "auto" }
    $stripeNum = 0
    if ($stripeVal -ne "auto") {
        if (-not ($stripeVal -match "^[1-8]$")) {
            throw "Invalid -StripeConns '$StripeConns' (expected 'auto' or 0..8)."
        }
        $stripeNum = [int]$stripeVal
    }

    $effConnNum = $ConnNum
    if ($effConnNum -le 0) {
        $effConnNum = if ($stripeNum -gt 1) { $stripeNum } else { 1 }
    } elseif ($stripeNum -gt $effConnNum) {
        $effConnNum = $stripeNum
    }

    $escPSK = ConvertTo-YamlString $PSK
    $escSNI = ConvertTo-YamlString $SNI

    $serverPortsList = @()
    $spJoined = ($ServerPorts -join ",").Trim()
    if ($spJoined -ne "") {
        foreach ($spEntry in ($spJoined -split "[,;\s]+")) {
            $spItem = $spEntry.Trim()
            if ($spItem -ne "") { $serverPortsList += $spItem }
        }
    }
    $serverPortsYaml = ""
    if ($serverPortsList.Count -gt 0) {
        $quotedPorts = @()
        foreach ($spItem in $serverPortsList) {
            $quotedPorts += "`"$(ConvertTo-YamlString $spItem)`""
        }
        $serverPortsYaml = "[" + ($quotedPorts -join ", ") + "]"
    }

    $epSnippet = New-Object System.Text.StringBuilder
    foreach ($ep in $endpoints) {
        $escName = ConvertTo-YamlString $ep.Name
        $escAddr = ConvertTo-YamlString $ep.Addr
        [void]$epSnippet.AppendLine("  - name: `"$escName`"")
        [void]$epSnippet.AppendLine("    server_addr: `"$escAddr`"")
        if ($script:UseAppend) {
            if ($serverPortsExplicit -and ($serverPortsYaml -ne "")) {
                [void]$epSnippet.AppendLine("    server_ports: $serverPortsYaml")
            }
            if ($pskExplicit -and ($PSK -ne "")) {
                [void]$epSnippet.AppendLine("    psk: `"$escPSK`"")
            }
            if ($cipherExplicit -and ($Cipher -ne "")) {
                [void]$epSnippet.AppendLine("    cipher: $Cipher")
            }
            if ($stripeExplicit) {
                if ($stripeVal -eq "auto") {
                    [void]$epSnippet.AppendLine("    stripe_conns: auto")
                } else {
                    [void]$epSnippet.AppendLine("    conn_num: $effConnNum")
                    [void]$epSnippet.AppendLine("    stripe_conns: $stripeNum")
                }
            }
            if ($sniExplicit) {
                [void]$epSnippet.AppendLine("    tls:")
                [void]$epSnippet.AppendLine("      enabled: true")
                [void]$epSnippet.AppendLine("      sni: `"$escSNI`"")
            }
            if ($bwExplicit) {
                [void]$epSnippet.AppendLine("    kcp:")
                [void]$epSnippet.AppendLine("      bandwidth_mbps: $BandwidthMbps")
            }
        }
        [void]$epSnippet.AppendLine("    vless:")
        [void]$epSnippet.AppendLine("      listen: `"127.0.0.1:$($ep.Port)`"")
        [void]$epSnippet.AppendLine("      uuid: `"$UUID`"")
        if ($ep.HTTPPort -gt 0) {
            [void]$epSnippet.AppendLine("    http:")
            [void]$epSnippet.AppendLine("      listen: `"127.0.0.1:$($ep.HTTPPort)`"")
        }
        [void]$epSnippet.AppendLine("")
    }

    $finalYaml = ""
    $ifaceVal = $Interface.Trim()
    if ($script:UseAppend) {
        if ($ifaceVal -ne "") {
            Write-Warn "-Interface is a top-level setting in client.yaml and is not modified during -Append."
        }
        $finalYaml = Insert-EndpointsIntoYaml $existingYaml $epSnippet.ToString()
    } else {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine("mode: client")
        [void]$sb.AppendLine("psk: `"$escPSK`"")
        [void]$sb.AppendLine("cipher: $Cipher")
        [void]$sb.AppendLine("transport: $Transport")
        if ($serverPortsYaml -ne "") {
            [void]$sb.AppendLine("server_ports: $serverPortsYaml")
        }
        if ($ifaceVal -ne "") {
            $escIface = ConvertTo-YamlString $ifaceVal
            [void]$sb.AppendLine("interface: `"$escIface`"")
        }
        [void]$sb.AppendLine("verify_checksum: true")
        [void]$sb.AppendLine("keepalive_interval: 20s")
        [void]$sb.AppendLine("conn_num: $effConnNum")
        if ($stripeExplicit -and $stripeVal -ne "auto") {
            [void]$sb.AppendLine("stripe_conns: $stripeNum")
        }
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("tls:")
        [void]$sb.AppendLine("  enabled: true")
        [void]$sb.AppendLine("  sni: `"$escSNI`"")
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
        [void]$sb.AppendLine("  auto_fec: true")
        [void]$sb.AppendLine("  bandwidth_mbps: $BandwidthMbps")
        [void]$sb.AppendLine("  brutal_max_loss: 0.50")
        [void]$sb.AppendLine("  brutal_burst_kb: 48")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("clash_provider:")
        [void]$sb.AppendLine("  listen: `"127.0.0.1:$ClashPort`"")
        [void]$sb.AppendLine("  public_host: `"127.0.0.1`"")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("endpoints:")
        [void]$sb.Append($epSnippet.ToString())
        $finalYaml = $sb.ToString()
    }

    $tmpCfg = "$CfgDst.tmp.$PID"
    [System.IO.File]::WriteAllText($tmpCfg, $finalYaml, (New-Object System.Text.UTF8Encoding($false)))
    try {
        $valOut = & $BinDst firewall-rules -c $tmpCfg --mode client --os windows --backend netsh 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Generated client config failed validation (existing config untouched): $($valOut -join ' ')"
        }
        if (Test-Path $CfgDst) {
            $bakPath = "$CfgDst.bak.$(Get-Date -Format 'yyyyMMddHHmmss')"
            Copy-Item -Path $CfgDst -Destination $bakPath -Force
        }
        Move-Item -Path $tmpCfg -Destination $CfgDst -Force
    } catch {
        if (Test-Path $tmpCfg) { Remove-Item -Path $tmpCfg -Force -ErrorAction SilentlyContinue }
        throw
    }

    $script:GeneratedEndpoints = $endpoints
    if ($script:UseAppend) {
        Write-Ok "Appended $($endpoints.Count) endpoint(s) to $CfgDst."
    } else {
        Write-Ok "Generated $CfgDst ($($endpoints.Count) endpoint(s))."
    }
}

function Register-BackgroundTask {
    $fwArgs = if ($UseUnprivilegedMode -or $script:SkipHostFirewall) { "--auto-firewall=false" } else { "--auto-firewall --firewall-backend netsh" }
    $cmdBody = "@echo off`r`n`"$BinDst`" client -c `"$CfgDst`" $fwArgs --stats-interval 60s >> `"$LogFile`" 2>&1`r`n"
    [System.IO.File]::WriteAllText($RunnerCmd, $cmdBody, [System.Text.Encoding]::ASCII)

    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Get-Process -Name "kot" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    if (-not $UseUnprivilegedMode) {
        Get-NetFirewallRule -DisplayName "kot*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }

    $action    = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$RunnerCmd`"" -WorkingDirectory $InstallDir
    if ($UseUnprivilegedMode) {
        $trigger   = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    } else {
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    }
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
    Write-Info "Starting kot-client and waiting for local Clash HTTP endpoint..."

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
        Write-Ok "kot-client is running and serving Clash profiles!"
    } else {
        Write-Warn "Clash HTTP endpoint did not respond within 10s. Check $LogFile for details:"
        if (Test-Path $LogFile) { Get-Content $LogFile -Tail 20 }
    }
}

# ---------------- Main ----------------
if ($Status)    { Show-Status; exit 0 }
if ($Uninstall) { Do-Uninstall }

if ($UseUnprivilegedMode) {
    if (-not $Unprivileged.IsPresent -and $Transport -eq "auto") {
        Write-Info "Non-Admin detected: auto-adapting to zero-privilege user mode (transport=auto -> udp-h3masq/xhttp, %LOCALAPPDATA%). Pass -Elevate or run as Admin to unlock Fake-TCP."
    } else {
        Write-Info "Running in zero-privilege mode (transport=$Transport): skipping UAC, Windows Firewall, and Npcap."
    }
} else {
    Ensure-Admin
}
Resolve-AppendMode
if (-not $UseUnprivilegedMode) {
    Ensure-Firewall
    Ensure-Npcap
}
Install-Binary
Write-ClientConfig
Register-BackgroundTask

$profileUrl  = "http://127.0.0.1:$ClashPort/clash.yaml"
$providerUrl = "http://127.0.0.1:$ClashPort/proxies.yaml"
$mergeUrl    = "http://127.0.0.1:$ClashPort/merge.yaml"
$deepLink    = "clash://install-config?url=$([uri]::EscapeDataString($profileUrl))&name=kot"

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  kot Windows Client Ready! (Clash Verge / Mihomo Party)" -ForegroundColor Green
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
