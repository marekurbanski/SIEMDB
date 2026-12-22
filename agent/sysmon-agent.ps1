<#
.SYNOPSIS
  SysMon agent for Windows: collects host inventory and sends it to the SysMon portal.

.DESCRIPTION
  Collects: system and build, CPU, RAM, disks, interfaces and VLANs, routes, neighbours, listening ports with
  processes, running services, installed programs, local accounts, BIOS and mainboard, Hyper-V inventory.
  The report is saved as JSON and sent to the portal (agent.php) with an API token (scope "ingest").
  The same collection code is used by the portal when it scans a Windows host over SSH.

.PARAMETER Url
  Address of agent.php on the portal, e.g. https://sysmon.example.com/agent.php (or env SYS_MON_URL).
.PARAMETER Token
  API token with the "ingest" scope, created in the portal: API -> Tokeny i dziennik (or env SYS_MON_TOKEN).
.PARAMETER Install
  Copies the agent to %ProgramData%\SysMon, stores Url and Token in a config file readable only by
  SYSTEM and Administrators, and registers a scheduled task that runs the agent every IntervalHours as SYSTEM.
.PARAMETER Uninstall
  Removes the scheduled task and the stored configuration.
.PARAMETER IntervalHours
  How often the scheduled task runs (default 12).
.PARAMETER OutFile
  Where to save the report (default %ProgramData%\SysMon\sysmon-agent.json).
.PARAMETER NoUpload
  Only save the report to a file (it can be imported manually in the portal: Agenty skanujace -> Import pliku agenta).
.PARAMETER SkipCertificateCheck
  Do not verify the portal certificate (self-signed certificates only).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url https://sysmon.example.com/agent.php -Token smk_...
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url https://sysmon.example.com/agent.php -Token smk_... -Install
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Url = $env:SYS_MON_URL,
    [string]$Token = $env:SYS_MON_TOKEN,
    [switch]$Install,
    [switch]$Uninstall,
    [int]$IntervalHours = 12,
    [string]$OutFile = '',
    [switch]$NoUpload,
    [switch]$SkipCertificateCheck
)

$SysMonTaskName = 'SysMon Agent'
$SysMonDir = Join-Path $env:ProgramData 'SysMon'
$SysMonConfig = Join-Path $SysMonDir 'agent.config.json'
$SysMonScript = Join-Path $SysMonDir 'sysmon-agent.ps1'

function Write-SysMon([string]$Text) {
    Write-Host ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text)
}

function Test-SysMonAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The collection part. The portal extracts the lines between the two markers and runs exactly the same code
# when it scans a Windows host over SSH - keep the markers and do not indent the code between them.
function Get-SysMonReport {
# >>> SYSMON-COLLECT
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
function H($b) { if ($b -ge 1TB) { '{0:N1}T' -f ($b/1TB) } elseif ($b -ge 1GB) { '{0:N1}G' -f ($b/1GB) } else { '{0:N0}M' -f ($b/1MB) } }
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpu = @(Get-CimInstance Win32_Processor)
$bios = Get-CimInstance Win32_BIOS
$r = [ordered]@{}
$r.hostname = if ($cs.PartOfDomain) { "$($cs.Name).$($cs.Domain)" } else { $cs.Name }
$r.agent_uid = "$((Get-CimInstance Win32_ComputerSystemProduct).UUID)"
$r.os = @{ name = $os.Caption; version = $os.Version }
$r.kernel = "$($os.Caption) $($os.Version) build $($os.BuildNumber) $($os.OSArchitecture)"
$r.cpu = "$(($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum) / $($cpu[0].Name.Trim()) / sockets $($cpu.Count)"
$r.ram_mb = [int]($cs.TotalPhysicalMemory / 1MB)
$bb = Get-CimInstance Win32_BaseBoard
$r.hardware = @{ manufacturer = $cs.Manufacturer; model = $cs.Model; serial = $bios.SerialNumber; sys_vendor = $cs.Manufacturer; product_name = $cs.Model; product_version = "$((Get-CimInstance Win32_ComputerSystemProduct).Version)"; bios_vendor = "$($bios.Manufacturer)"; bios_version = "$($bios.SMBIOSBIOSVersion)"; bios_date = "$(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') })"; board_vendor = "$($bb.Manufacturer)"; board_name = "$($bb.Product)"; board_version = "$($bb.Version)" }
$r.disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { @{ fs = "$($_.DeviceID) $($_.FileSystem) $($_.VolumeName)"; size = (H $_.Size); used = (H ($_.Size - $_.FreeSpace)); used_percent = "$([int](($_.Size - $_.FreeSpace) * 100 / [math]::Max(1, $_.Size)))%"; mount = $_.DeviceID } })
$adapters = @{}
Get-NetAdapter | ForEach-Object { $adapters[$_.ifIndex] = $_ }
$r.interfaces = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $a = $adapters[$_.InterfaceIndex]; @{ name = $_.InterfaceAlias; address = "$($_.IPAddress)/$($_.PrefixLength)"; family = 'inet'; vlan = "$(if ($a -and $a.VlanID) { $a.VlanID })"; mac = "$(if ($a) { $a.MacAddress.Replace('-', ':').ToLower() })" } })
$gw = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
$r.primary_ip = if ($gw) { "$($gw.IPv4Address[0].IPAddress)" } else { "$(@($r.interfaces)[0].address)".Split('/')[0] }
$vl = @()
Get-NetAdapter | Where-Object { $_.VlanID } | ForEach-Object { $vl += @{ interface = $_.Name; id = "$($_.VlanID)"; mode = 'access' } }
if (Get-Command Get-VMNetworkAdapterVlan) { Get-VMNetworkAdapterVlan -ManagementOS | Where-Object { $_.AccessVlanId } | ForEach-Object { $vl += @{ interface = "vEthernet ($($_.ParentAdapter.Name))"; id = "$($_.AccessVlanId)"; mode = 'access' } } }
$r.vlans = @($vl)
$r.routes = @(Get-NetRoute -AddressFamily IPv4 | ForEach-Object { @{ value = "$($_.DestinationPrefix) via $($_.NextHop) dev $($_.InterfaceAlias) metric $($_.RouteMetric)" } })
$r.neighbors = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -ne 'Unreachable' -and $_.LinkLayerAddress -notin '00-00-00-00-00-00', 'FF-FF-FF-FF-FF-FF', '' } | ForEach-Object { @{ ip = $_.IPAddress; mac = "$($_.LinkLayerAddress)".Replace('-', ':').ToLower(); dev = $_.InterfaceAlias; state = "$($_.State)" } })
$procs = @{}
$procPaths = @{}
Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName; $procPaths[$_.Id] = "$($_.Path)" }
# Windows service behind the process (svchost etc.) - the service name says more than the process name.
$svcByPid = @{}
Get-CimInstance Win32_Service -Filter 'ProcessId > 0' -ErrorAction SilentlyContinue | ForEach-Object { if (-not $svcByPid.ContainsKey([int]$_.ProcessId)) { $svcByPid[[int]$_.ProcessId] = $_.Name } }
$ports = @()
Get-NetTCPConnection -State Listen | ForEach-Object { $op = [int]$_.OwningProcess; $ports += @{ protocol = 'tcp'; port = $_.LocalPort; address = $_.LocalAddress; service = "$($procs[$op])"; process = "$($procs[$op])"; unit = "$($svcByPid[$op])"; exe = "$($procPaths[$op])" } }
Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -ne '127.0.0.1' -and $_.LocalAddress -ne '::1' } | ForEach-Object { $op = [int]$_.OwningProcess; $ports += @{ protocol = 'udp'; port = $_.LocalPort; address = $_.LocalAddress; service = "$($procs[$op])"; process = "$($procs[$op])"; unit = "$($svcByPid[$op])"; exe = "$($procPaths[$op])" } }
$r.ports = @($ports | Sort-Object { "$($_.protocol)$($_.address)$($_.port)" } -Unique)
$r.firewall = @{ summary = ((Get-NetFirewallProfile | ForEach-Object { "$($_.Name): enabled=$($_.Enabled) in=$($_.DefaultInboundAction) out=$($_.DefaultOutboundAction)" }) -join "`n") }
$r.services = @(Get-Service | Where-Object Status -eq 'Running' | ForEach-Object { "$($_.Name) ($($_.DisplayName))" })
$pk = @()
foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') { Get-ItemProperty $p | Where-Object { $_.DisplayName } | ForEach-Object { $pk += "$($_.DisplayName) $($_.DisplayVersion)".Trim() } }
$r.packages = @($pk | Sort-Object -Unique)
$admins = @()
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.Name)".Split('\')[-1] }) } catch {}
$r.local_users = @(Get-LocalUser | ForEach-Object { $isAdm = $admins -contains $_.Name; $tech = ($_.SID.Value -match '-(500|501|503|504)$') -or ($_.Name -in 'DefaultAccount', 'WDAGUtilityAccount', 'Guest'); @{ login = $_.Name; uid = $_.SID.Value; gid = ''; gecos = "$($_.FullName) $($_.Description)".Trim(); home = ''; shell = 'windows'; active = [bool]$_.Enabled; is_root = $isAdm; is_technical = $tech; access_level = $(if ($isAdm) { 'admin' } else { 'user' }) } })
$r.host_role = 'linux'
$r.hypervisor_type = ''
if (Get-Command Get-VM) {
  $vms = @(Get-VM)
  if ($vms.Count -gt 0 -or (Get-Service vmms).Status -eq 'Running') {
    $r.host_role = 'hypervisor'
    $r.hypervisor_type = 'hyper-v'
    $inv = [ordered]@{}
    $inv.summary = @{ cpu_usage_percent = [int](($cpu | Measure-Object LoadPercentage -Average).Average); memory_total_mb = [int]($os.TotalVisibleMemorySize / 1KB); memory_used_mb = [int](($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1KB); memory_usage_percent = [int](($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) * 100 / $os.TotalVisibleMemorySize); vm_total = $vms.Count }
    $inv.datastores = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.Size } | ForEach-Object { @{ name = "$($_.DriveLetter):"; type = $_.FileSystemType; size_bytes = $_.Size; free_bytes = $_.SizeRemaining; used_bytes = ($_.Size - $_.SizeRemaining); used_percent = [int](($_.Size - $_.SizeRemaining) * 100 / $_.Size) } })
    $inv.vms = @($vms | ForEach-Object {
      $vm = $_
      $nics = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $v = Get-VMNetworkAdapterVlan -VMNetworkAdapter $_; @{ name = $_.Name; mac = (($_.MacAddress -replace '(..)(?!$)', '$1:').ToLower()); bridge = "$($_.SwitchName)"; vlan = "$(if ($v.AccessVlanId) { $v.AccessVlanId })"; ip = "$(@($_.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0])" } })
      $disk = 0; Get-VMHardDiskDrive -VM $vm | ForEach-Object { $d = Get-VHD -Path $_.Path; if ($d) { $disk += $d.FileSize } }
      @{ id = "$($vm.VMId)"; name = $vm.Name; power_state = $(if ($vm.State -eq 'Running') { 'running' } else { "$($vm.State)".ToLower() }); guest_os = "$($vm.Generation) gen"; ip_address = "$(@($nics | Where-Object { $_.ip } | ForEach-Object { $_.ip })[0])"; cpu_count = $vm.ProcessorCount; memory_mb = [int]([math]::Max($vm.MemoryAssigned, $vm.MemoryStartup) / 1MB); vmx_path = "$($vm.Path)"; committed_bytes = $disk; uncommitted_bytes = 0; uptime_seconds = [int]$vm.Uptime.TotalSeconds; nics = $nics }
    })
    $inv.portgroups = @()
    $r.hypervisor_inventory = $inv
  }
}
$r | ConvertTo-Json -Depth 8 -Compress
# <<< SYSMON-COLLECT
}

# Sends the report. Returns @{ Status = <HTTP code, 0 = no connection>; Body = <reply text>; Error = <text> }.
function Send-SysMonReport([string]$TargetUrl, [string]$ApiToken, [string]$Json, [bool]$SkipCert) {
    $result = @{ Status = 0; Body = ''; Error = '' }
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Json)
        $request = [Net.HttpWebRequest]::Create($TargetUrl)
        $request.Method = 'POST'
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Accept = 'application/json'
        $request.UserAgent = 'sysmon-agent-windows'
        $request.Timeout = 120000
        $request.ReadWriteTimeout = 120000
        $request.Headers.Add('Authorization', 'Bearer ' + $ApiToken)
        if ($SkipCert) {
            if (-not ('SysMonTls' -as [type])) {
                Add-Type -TypeDefinition 'using System.Net.Security; using System.Security.Cryptography.X509Certificates; public static class SysMonTls { public static bool Accept(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) { return true; } public static RemoteCertificateValidationCallback Callback = new RemoteCertificateValidationCallback(Accept); }'
            }
            $request.ServerCertificateValidationCallback = [SysMonTls]::Callback
        }
        $request.ContentLength = $bytes.Length
        $stream = $request.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
        $response = $request.GetResponse()
    } catch {
        $problem = $_.Exception
        while ($problem.InnerException -and -not ($problem -is [Net.WebException])) { $problem = $problem.InnerException }
        if (($problem -is [Net.WebException]) -and $problem.Response) {
            $response = $problem.Response      # the portal answered with an error code (401, 403, 400...)
        } else {
            $result.Error = $problem.Message
            return $result
        }
    }
    try {
        $result.Status = [int]$response.StatusCode
        $reader = New-Object IO.StreamReader($response.GetResponseStream(), [Text.Encoding]::UTF8)
        $result.Body = $reader.ReadToEnd()
        $reader.Close()
        $response.Close()
    } catch {
        $result.Error = $_.Exception.Message
    }
    return $result
}

# ---------------------------------------------------------------- main

if ($Uninstall) {
    if (-not (Test-SysMonAdmin)) { Write-SysMon 'Run this from an elevated (Administrator) PowerShell.'; exit 2 }
    Start-Process -FilePath 'schtasks.exe' -ArgumentList ('/Delete /TN "{0}" /F' -f $SysMonTaskName) -Wait -NoNewWindow | Out-Null
    foreach ($file in @($SysMonConfig, $SysMonScript)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    Write-SysMon ('Scheduled task "{0}" and the stored configuration were removed.' -f $SysMonTaskName)
    exit 0
}

# Settings: parameters, then environment, then the config file written by -Install (used by the scheduled task).
$skipCert = [bool]$SkipCertificateCheck -or ($env:SYS_MON_INSECURE_TLS -eq '1')
if ((-not $Url -or -not $Token) -and (Test-Path -LiteralPath $SysMonConfig)) {
    try {
        $stored = Get-Content -LiteralPath $SysMonConfig -Raw | ConvertFrom-Json
        if (-not $Url) { $Url = [string]$stored.url }
        if (-not $Token) { $Token = [string]$stored.token }
        if ($stored.skip_certificate_check) { $skipCert = $true }
    } catch {
        Write-SysMon ('Cannot read {0}: {1}' -f $SysMonConfig, $_.Exception.Message)
    }
}

if ($Install) {
    if (-not (Test-SysMonAdmin)) { Write-SysMon 'Installation needs an elevated (Administrator) PowerShell.'; exit 2 }
    if (-not $Url -or -not $Token) { Write-SysMon 'Installation needs -Url (address of agent.php) and -Token (API token with the "ingest" scope).'; exit 2 }
    if ($IntervalHours -lt 1 -or $IntervalHours -gt 23) { $IntervalHours = 12 }
    if (-not (Test-Path -LiteralPath $SysMonDir)) { New-Item -ItemType Directory -Path $SysMonDir -Force | Out-Null }
    if ($PSCommandPath -and ($PSCommandPath -ne $SysMonScript)) { Copy-Item -LiteralPath $PSCommandPath -Destination $SysMonScript -Force }
    $config = @{ url = $Url; token = $Token; skip_certificate_check = $skipCert } | ConvertTo-Json
    [IO.File]::WriteAllText($SysMonConfig, $config, (New-Object Text.UTF8Encoding($false)))
    # The config holds the token: readable only by SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544).
    & icacls.exe $SysMonConfig '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    $taskCommand = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{0}\"' -f $SysMonScript
    $taskArgs = '/Create /TN "{0}" /TR "{1}" /SC HOURLY /MO {2} /RU SYSTEM /RL HIGHEST /F' -f $SysMonTaskName, $taskCommand, $IntervalHours
    $created = Start-Process -FilePath 'schtasks.exe' -ArgumentList $taskArgs -Wait -NoNewWindow -PassThru
    if ($created.ExitCode -ne 0) { Write-SysMon 'Could not create the scheduled task (schtasks.exe failed).'; exit 1 }
    Write-SysMon ('Installed: {0}, scheduled task "{1}" every {2} h as SYSTEM.' -f $SysMonScript, $SysMonTaskName, $IntervalHours)
}

# One run at a time on this host; a run started by the scheduled task first asks the portal whether it is its turn
# (Settings -> Device scanning -> Agents on hosts). No answer (older portal, no network) = run as before.
$runMutex = New-Object Threading.Mutex($false, 'Global\SysMonAgentRun')
$haveMutex = $false
try { $haveMutex = $runMutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $haveMutex = $true }
if (-not $haveMutex) { Write-SysMon 'Previous agent run is still working - skipping this one.'; exit 0 }
if (-not $Install -and -not $NoUpload -and $Url -and $Token -and $env:SYS_MON_FORCE -ne '1' -and ([Environment]::GetCommandLineArgs() -contains '-NonInteractive')) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
    try {
        $dueUid = ("$((Get-CimInstance Win32_ComputerSystemProduct).UUID)" -replace '[^A-Za-z0-9._:-]', '')
        $dueHost = ("$env:COMPUTERNAME" -replace '[^A-Za-z0-9._-]', '')
        $dueUrl = $Url + $(if ($Url.Contains('?')) { '&' } else { '?' }) + 'due=' + $dueUid + '&host=' + $dueHost
        $dueReq = [Net.HttpWebRequest]::Create($dueUrl)
        $dueReq.Method = 'GET'
        $dueReq.Timeout = 15000
        $dueReq.UserAgent = 'sysmon-agent-windows'
        $dueReq.Headers.Add('Authorization', 'Bearer ' + $Token)
        if ($skipCert) {
            if (-not ('SysMonTls' -as [type])) {
                Add-Type -TypeDefinition 'using System.Net.Security; using System.Security.Cryptography.X509Certificates; public static class SysMonTls { public static bool Accept(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) { return true; } public static RemoteCertificateValidationCallback Callback = new RemoteCertificateValidationCallback(Accept); }'
            }
            $dueReq.ServerCertificateValidationCallback = [SysMonTls]::Callback
        }
        $dueResp = $dueReq.GetResponse()
        $dueBody = (New-Object IO.StreamReader($dueResp.GetResponseStream())).ReadToEnd()
        $dueResp.Close()
        if ($dueBody -match '"run"\s*:\s*false') {
            $dueWait = if ($dueBody -match '"wait"\s*:\s*(\d+)') { $Matches[1] } else { '?' }
            Write-SysMon ('Too early for a report (portal: next in {0} s) - skipping. Force: SYS_MON_FORCE=1' -f $dueWait)
            exit 0
        }
    } catch { }
}

Write-SysMon 'Collecting host data...'
$json = [string](Get-SysMonReport | Select-Object -Last 1)
if (-not $json -or -not $json.TrimStart().StartsWith('{')) {
    Write-SysMon 'Collection failed: no report was produced.'
    exit 1
}

if (-not $OutFile) {
    $OutFile = Join-Path $SysMonDir 'sysmon-agent.json'
    try {
        if (-not (Test-Path -LiteralPath $SysMonDir)) { New-Item -ItemType Directory -Path $SysMonDir -Force -ErrorAction Stop | Out-Null }
        [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding($false)))
    } catch {
        $OutFile = Join-Path $env:TEMP 'sysmon-agent.json'      # no rights to ProgramData: keep the report in the user's temp folder
        [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding($false)))
    }
} else {
    [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding($false)))
}
Write-SysMon ('Saved report: {0} ({1} bytes)' -f $OutFile, [Text.Encoding]::UTF8.GetByteCount($json))

if ($NoUpload) { exit 0 }
if (-not $Url -or -not $Token) {
    Write-SysMon 'Not sent: set -Url (address of agent.php) and -Token (API token with the "ingest" scope). The report file can be imported in the portal.'
    exit 0
}

$sent = Send-SysMonReport $Url $Token $json $skipCert
if ($sent.Error) {
    Write-SysMon ('Upload failed: {0}. The report stays in {1}.' -f $sent.Error, $OutFile)
    exit 1
}
if ($sent.Body -match '"ok"\s*:\s*true') {
    Write-SysMon 'Report accepted by the portal.'
    exit 0
}
if ($sent.Body -match 'agent_blocked') {
    Write-SysMon 'SysMon: this agent was removed in the portal and is blocked - the report was rejected.'
    Write-SysMon ('Remove the scheduled task (-Uninstall) or unblock the agent in the portal (Agenty skanujace -> Zablokowane agenty).')
    exit 0
}
if ($sent.Status -eq 401 -or $sent.Status -eq 403) {
    Write-SysMon ('SysMon rejected the token (HTTP {0}). Create an API token with the "ingest" scope in the portal (API -> Tokeny i dziennik) and pass it with -Token.' -f $sent.Status)
    exit 1
}
Write-SysMon ('The portal rejected the report (HTTP {0}): {1}' -f $sent.Status, $sent.Body)
exit 1
