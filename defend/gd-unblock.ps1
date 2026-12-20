# Golden Dome active defense: manual controls. Run from WORKSTATION.
#   .\gd-unblock.ps1                  show what is blocked and whether automatic blocking is on
#   .\gd-unblock.ps1 203.0.113.9      unblock one address now
#   .\gd-unblock.ps1 -All             unblock everything now
#   .\gd-unblock.ps1 -Off             turn automatic blocking off (existing blocks still end by themselves)
#   .\gd-unblock.ps1 -On              turn automatic blocking back on
param([string]$Address, [switch]$All, [switch]$Off, [switch]$On)
# Your router and Proxmox host: set GD_ROUTER / GD_PROXMOX_HOST (and GD_ROUTER_KEY) in your environment, or edit these defaults.
$RouterIp = if ($env:GD_ROUTER) { $env:GD_ROUTER } else { '192.168.1.2' }
$VmId = if ($env:GD_MONITOR_VMID) { [int]$env:GD_MONITOR_VMID } else { 100 }
$ProxmoxIp = if ($env:GD_PROXMOX_HOST) { $env:GD_PROXMOX_HOST } else { '192.168.1.101' }
$RouterKey = if ($env:GD_ROUTER_KEY) { $env:GD_ROUTER_KEY } else { "$env:USERPROFILE\.ssh\gd_router" }

function Router([string]$Command) {
  ssh -o BatchMode=yes -o ConnectTimeout=8 -i $RouterKey "root@$RouterIp" "/usr/sbin/gd-block $Command"
}
function Monitor([string]$Command) {
  $r = ssh -o BatchMode=yes -o ConnectTimeout=8 "root@$ProxmoxIp" "qm guest exec $VmId --timeout 30 -- $Command" | Out-String | ConvertFrom-Json
  "$($r.'out-data')".Trim()
}
function Get-Blocked {
  foreach ($line in (Router 'list')) {
    foreach ($item in ($line | ConvertFrom-Json).nftables) {
      foreach ($e in $item.set.elem) { if ($e.elem.val) { [pscustomobject]@{ Address = $e.elem.val; MinutesLeft = [math]::Ceiling($e.elem.expires / 60) } } }
    }
  }
}

if ($Off) { Monitor 'systemctl disable --now gd-defend' | Out-Null }
if ($On) { Monitor 'systemctl enable --now gd-defend' | Out-Null }

$targets = @()
if ($Address) {
  $ip = $null
  if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip)) { Write-Host "'$Address' is not an IP address." -ForegroundColor Red; exit 1 }
  $targets = @($ip.ToString())
}
if ($All) { $targets = @(Get-Blocked | ForEach-Object Address) }
foreach ($t in $targets) { "$t : $(Router "del $t")" }
if ($targets) { 'If the same address sets off another serious alert, it will be blocked again. Use -Off to stop that.' }

$state = Monitor 'systemctl is-active gd-defend'
'Automatic blocking: ' + $(if ($state -eq 'active') { 'ON' } else { "OFF ($state)" })
$now = @(Get-Blocked)
if ($LASTEXITCODE -ne 0) { Write-Host 'The router did not answer.' -ForegroundColor Red; exit 1 }
if ($now) { $now | Format-Table -AutoSize } else { 'Nothing is blocked.' }
