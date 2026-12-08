# wg-cn-tray route helper.
# WireGuard for Windows runs this as Local System from PreUp / PreDown
# when HKLM\Software\WireGuard\DangerousScriptExecution = 1.
# It only adds or removes IP routes. It does not read private keys.
#Requires -Version 5.0

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('up', 'down', 'selftest')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$StatePath = '__WGCN_STATE__'
$LogPath = '__WGCN_LOG__'
$V4Path = '__WGCN_V4__'
$V6Path = '__WGCN_V6__'
$EndpointPath = '__WGCN_ENDPOINTS__'

$script:CSharp = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class WgcnRoute {
    // MIB_IPFORWARD_ROW2 is 104 bytes. Field offsets match the layout used by
    // Tailscale winipcfg and verified by the OSHI JNA mapping:
    // InterfaceIndex 8, DestinationPrefix 12, prefix length 40,
    // NextHop 44, SitePrefixLength 72, Metric 84.
    // IPv4 address bytes sit 4 bytes after the family; IPv6 address bytes sit 8 after it.

    [DllImport("iphlpapi.dll")]
    public static extern void InitializeIpForwardEntry(IntPtr row);

    [DllImport("iphlpapi.dll")]
    public static extern int CreateIpForwardEntry2(IntPtr row);

    [DllImport("iphlpapi.dll")]
    public static extern int DeleteIpForwardEntry2(IntPtr row);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern int GetIpForwardTable(IntPtr table, ref int size, bool order);

    public static string FormatIpv4(uint value) {
        return string.Format("{0}.{1}.{2}.{3}",
            value & 255,
            (value >> 8) & 255,
            (value >> 16) & 255,
            (value >> 24) & 255);
    }

    public static int Apply(bool create, int family, byte[] destination, int prefixLength, byte[] nextHop, int ifIndex, int metric, int scopeId) {
        IntPtr row = Marshal.AllocHGlobal(104);
        try {
            byte[] zeros = new byte[104];
            Marshal.Copy(zeros, 0, row, 104);
            InitializeIpForwardEntry(row);
            Marshal.WriteInt32(row, 8, ifIndex);
            Marshal.WriteInt16(row, 12, (short)family);
            int dstAddr = family == 2 ? 16 : 20;
            Marshal.Copy(destination, 0, IntPtr.Add(row, dstAddr), destination.Length);
            Marshal.WriteByte(row, 40, (byte)prefixLength);
            Marshal.WriteInt16(row, 44, (short)family);
            int hopAddr = family == 2 ? 48 : 52;
            Marshal.Copy(nextHop, 0, IntPtr.Add(row, hopAddr), nextHop.Length);
            if (family == 23 && scopeId != 0) {
                Marshal.WriteInt32(row, 68, scopeId);
            }
            Marshal.WriteInt32(row, 84, metric);
            if (create) {
                return CreateIpForwardEntry2(row);
            }
            return DeleteIpForwardEntry2(row);
        } finally {
            Marshal.FreeHGlobal(row);
        }
    }

    public static string DumpDefaults() {
        int size = 0;
        GetIpForwardTable(IntPtr.Zero, ref size, true);
        if (size < 4) {
            throw new InvalidOperationException("route table size " + size);
        }
        IntPtr buf = Marshal.AllocHGlobal(size);
        try {
            int rc = GetIpForwardTable(buf, ref size, true);
            if (rc != 0) {
                throw new InvalidOperationException("GetIpForwardTable " + rc);
            }
            int count = Marshal.ReadInt32(buf);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < count; i++) {
                IntPtr row = IntPtr.Add(buf, 4 + (i * 56));
                uint dest = (uint)Marshal.ReadInt32(row, 0);
                uint mask = (uint)Marshal.ReadInt32(row, 4);
                if (dest != 0 || mask != 0) {
                    continue;
                }
                uint next = (uint)Marshal.ReadInt32(row, 12);
                uint ifIndex = (uint)Marshal.ReadInt32(row, 16);
                uint metric = (uint)Marshal.ReadInt32(row, 36);
                sb.Append(ifIndex);
                sb.Append(' ');
                sb.Append(metric);
                sb.Append(' ');
                sb.Append(FormatIpv4(next));
                sb.Append('\n');
            }
            return sb.ToString();
        } finally {
            Marshal.FreeHGlobal(buf);
        }
    }
}
'@

function Write-Log([string]$Message) {
    try {
        $dir = Split-Path -Parent $LogPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
        }
        if ((Test-Path -LiteralPath $LogPath) -and ((Get-Item -LiteralPath $LogPath).Length -gt 2MB)) {
            Move-Item -LiteralPath $LogPath -Destination ($LogPath + '.old') -Force
        }
        $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Message + "`r`n"
        [System.IO.File]::AppendAllText($LogPath, $line)
    } catch {
        # Logging must not hide the route error.
    }
}

function Initialize-Api {
    if (-not ('WgcnRoute' -as [type])) {
        Add-Type -TypeDefinition $script:CSharp -Language CSharp
    }
}

function Get-WireGuardIfIndexes {
    $found = New-Object System.Collections.Generic.List[uint32]
    $tunnel = $env:WIREGUARD_TUNNEL_NAME
    try {
        Get-NetAdapter -ErrorAction Stop | ForEach-Object {
            $name = [string]$_.Name
            $desc = [string]$_.InterfaceDescription
            $match = $false
            if ($tunnel -and $name -eq $tunnel) { $match = $true }
            if ($name -match 'WireGuard' -or $desc -match 'WireGuard') { $match = $true }
            if ($match) { $found.Add([uint32]$_.ifIndex) }
        }
    } catch {
        Write-Log ('adapter enum failed: ' + $_.Exception.Message)
    }
    return $found
}

function Get-PhysicalGatewayV4($Skip) {
    $dump = [WgcnRoute]::DumpDefaults()
    $best = $null
    foreach ($line in ($dump -split "`n")) {
        if (-not $line) { continue }
        $parts = $line.Trim().Split(' ')
        if ($parts.Length -lt 3) { continue }
        $ifIndex = [uint32]$parts[0]
        $metric = [uint32]$parts[1]
        $hop = $parts[2]
        $skipThis = $false
        foreach ($item in $Skip) {
            if ([uint32]$item -eq $ifIndex) { $skipThis = $true }
        }
        if ($skipThis) { continue }
        $replace = $false
        if (-not $best) {
            $replace = $true
        } elseif ($metric -lt $best.Metric) {
            $replace = $true
        } elseif ($metric -eq $best.Metric -and $best.Hop -eq '0.0.0.0' -and $hop -ne '0.0.0.0') {
            $replace = $true
        }
        if ($replace) {
            $best = @{ IfIndex = $ifIndex; Metric = $metric; Hop = $hop }
        }
    }
    if (-not $best) {
        throw 'no IPv4 default gateway on a physical adapter'
    }
    return $best
}

function Get-PhysicalGatewayV6($Skip) {
    try {
        $routes = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction Stop)
        $best = $null
        foreach ($route in $routes) {
            $ifIndex = [uint32]$route.InterfaceIndex
            $skipThis = $false
            foreach ($item in $Skip) {
                if ([uint32]$item -eq $ifIndex) { $skipThis = $true }
            }
            if ($skipThis) { continue }
            $hop = [string]$route.NextHop
            if (-not $hop) { $hop = '::' }
            $hop = $hop.Split('%')[0]
            $metric = 0
            if ($null -ne $route.RouteMetric) { $metric += [uint32]$route.RouteMetric }
            if ($null -ne $route.InterfaceMetric) { $metric += [uint32]$route.InterfaceMetric }
            if (-not $best -or $metric -lt $best.Metric) {
                $best = @{ IfIndex = $ifIndex; Metric = $metric; Hop = $hop }
            }
        }
        return $best
    } catch {
        Write-Log ('no ipv6 default route: ' + $_.Exception.Message)
        return $null
    }
}

function Read-PrefixFile([string]$Path) {
    $list = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Path)) { return $list }
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $token = $line.Trim()
        if (-not $token -or $token.StartsWith('#')) { continue }
        if ($token.Contains(' ')) { $token = $token.Split(' ')[0] }
        if ($token.Contains('/')) { $list.Add($token) }
    }
    return $list
}

function Get-EndpointAddresses {
    $result = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $EndpointPath)) { return $result }
    $seen = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($EndpointPath)) {
        $hostName = $line.Trim()
        if (-not $hostName -or $hostName.StartsWith('#')) { continue }
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($hostName, [ref]$parsed)) {
            $text = $parsed.ToString()
            if (-not $seen.ContainsKey($text)) {
                $seen[$text] = $true
                $result.Add($text)
            }
            continue
        }
        try {
            foreach ($addr in [System.Net.Dns]::GetHostAddresses($hostName)) {
                $text = $addr.ToString()
                if (-not $seen.ContainsKey($text)) {
                    $seen[$text] = $true
                    $result.Add($text)
                }
            }
        } catch {
            Write-Log ('dns failed for endpoint')
        }
    }
    return $result
}

function Invoke-RouteChange([bool]$Create, [string]$Cidr, [string]$Gateway, [int]$IfIndex) {
    $parts = $Cidr.Split('/')
    if ($parts.Length -ne 2) { throw "bad prefix $Cidr" }
    $ip = [System.Net.IPAddress]::Parse($parts[0])
    $bits = [int]$parts[1]
    $hopText = $Gateway.Split('%')[0]
    $hop = [System.Net.IPAddress]::Parse($hopText)
    $family = 2
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $family = 23
    }
    $scope = 0
    if ($hop.IsIPv6LinkLocal) { $scope = $IfIndex }
    $rc = [WgcnRoute]::Apply($Create, $family, $ip.GetAddressBytes(), $bits, $hop.GetAddressBytes(), $IfIndex, 5, $scope)
    return [int]$rc
}

function Save-State($Lines) {
    $dir = Split-Path -Parent $StatePath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    [System.IO.File]::WriteAllLines($StatePath, [string[]]$Lines.ToArray())
}

function Invoke-Down {
    if (-not (Test-Path -LiteralPath $StatePath)) {
        Write-Log 'down: no state'
        return
    }
    Initialize-Api
    $remain = New-Object System.Collections.Generic.List[string]
    $ok = 0
    $fail = 0
    foreach ($line in [System.IO.File]::ReadAllLines($StatePath)) {
        if (-not $line.StartsWith('R4 ') -and -not $line.StartsWith('R6 ')) { continue }
        $parts = $line.Split(' ')
        if ($parts.Length -lt 4) { continue }
        try {
            $rc = Invoke-RouteChange $false $parts[1] $parts[2] ([int]$parts[3])
        } catch {
            $remain.Add($line)
            $fail++
            continue
        }
        if ($rc -eq 0 -or $rc -eq 1168) {
            $ok++
        } else {
            $remain.Add($line)
            $fail++
            if ($fail -le 8) { Write-Log ("delete rc=$rc " + $parts[1]) }
        }
    }
    if ($remain.Count -eq 0) {
        Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
    } else {
        Save-State $remain
    }
    Write-Log "down ok=$ok fail=$fail"
}

function Add-FamilyRoutes($Prefixes, [string]$Tag, [string]$Gateway, [int]$IfIndex, $Lines, [int]$SampleLimit) {
    $ok = 0
    $fail = 0
    $samples = 0
    foreach ($cidr in $Prefixes) {
        try {
            $rc = Invoke-RouteChange $true $cidr $Gateway $IfIndex
        } catch {
            $fail++
            if ($samples -lt $SampleLimit) {
                Write-Log ("add exception " + $cidr + " " + $_.Exception.Message)
                $samples++
            }
            continue
        }
        if ($rc -eq 0 -or $rc -eq 5010) {
            $ok++
            $Lines.Add("$Tag $cidr $Gateway $IfIndex")
        } else {
            $fail++
            if ($rc -eq 5) { throw 'access denied while adding routes (administrator or SYSTEM required)' }
            if ($samples -lt $SampleLimit) {
                Write-Log "add rc=$rc $cidr"
                $samples++
            }
        }
    }
    return @{ Ok = $ok; Fail = $fail }
}

function Invoke-Up {
    if (Test-Path -LiteralPath $StatePath) {
        Invoke-Down
    }
    Initialize-Api
    $skip = Get-WireGuardIfIndexes
    $gw4 = Get-PhysicalGatewayV4 $skip
    Write-Log ("gateway4 " + $gw4.Hop + " if=" + $gw4.IfIndex + " metric=" + $gw4.Metric)
    $gw6 = $null
    if ((Test-Path -LiteralPath $V6Path) -and ((Get-Item -LiteralPath $V6Path).Length -gt 0)) {
        $gw6 = Get-PhysicalGatewayV6 $skip
        if ($gw6) {
            Write-Log ("gateway6 " + $gw6.Hop + " if=" + $gw6.IfIndex)
        } else {
            Write-Log 'gateway6 missing; IPv6 China routes skipped'
        }
    }

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('# wgcn-route-state v1')
    try {
        foreach ($addr in (Get-EndpointAddresses)) {
            $parsed = [System.Net.IPAddress]::Parse($addr)
            if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $cidr = $parsed.ToString() + '/32'
                $stat = Add-FamilyRoutes @($cidr) 'R4' $gw4.Hop ([int]$gw4.IfIndex) $lines 4
                Write-Log ("endpoint4 " + $cidr + " ok=$($stat.Ok) fail=$($stat.Fail)")
            } elseif ($gw6) {
                $cidr = $parsed.ToString() + '/128'
                $stat = Add-FamilyRoutes @($cidr) 'R6' $gw6.Hop ([int]$gw6.IfIndex) $lines 4
                Write-Log ("endpoint6 " + $cidr + " ok=$($stat.Ok) fail=$($stat.Fail)")
            }
        }

        $v4 = Read-PrefixFile $V4Path
        $v4stat = Add-FamilyRoutes $v4 'R4' $gw4.Hop ([int]$gw4.IfIndex) $lines 8
        Write-Log ("ipv4 ok=$($v4stat.Ok) fail=$($v4stat.Fail) planned=$($v4.Count)")
        if ($v4.Count -gt 0 -and ($v4stat.Ok / [double]$v4.Count) -lt 0.8) {
            throw "ipv4 route install failed ok=$($v4stat.Ok) planned=$($v4.Count)"
        }

        if ($gw6) {
            $v6 = Read-PrefixFile $V6Path
            $v6stat = Add-FamilyRoutes $v6 'R6' $gw6.Hop ([int]$gw6.IfIndex) $lines 8
            Write-Log ("ipv6 ok=$($v6stat.Ok) fail=$($v6stat.Fail) planned=$($v6.Count)")
        }
    } finally {
        if ($lines.Count -gt 1) {
            Save-State $lines
        }
    }
}

if ($Action -eq 'selftest') {
    try {
        Initialize-Api
    } catch {
        Write-Output ('compile-failed ' + $_.Exception.Message)
        exit 1
    }
    Write-Output 'compiled'
    try {
        Write-Output ([WgcnRoute]::DumpDefaults())
    } catch {
        Write-Output ('gateway-read-failed ' + $_.Exception.Message)
    }
    exit 0
}

try {
    if ($Action -eq 'up') {
        Invoke-Up
    } else {
        Invoke-Down
    }
} catch {
    Write-Log ('ERROR ' + $_.Exception.Message)
    exit 1
}
exit 0
