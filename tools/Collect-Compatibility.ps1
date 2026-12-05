param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PBZCompatReadOnlyProbe {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, UIntPtr size, out UIntPtr read);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr handle);
    public static byte[] Read(IntPtr handle, long address, int size) {
        byte[] bytes = new byte[size];
        UIntPtr read;
        if (!ReadProcessMemory(handle, new IntPtr(address), bytes, new UIntPtr((uint)size), out read) || read.ToUInt64() != (ulong)size)
            throw new InvalidOperationException("ReadProcessMemory failed: " + Marshal.GetLastWin32Error());
        return bytes;
    }
}
'@

if ($SelfTest) {
    $probeProcess = [Diagnostics.Process]::GetCurrentProcess()
    $handle = [PBZCompatReadOnlyProbe]::OpenProcess(0x1010,$false,$probeProcess.Id)
    $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(8)
    try {
        [Runtime.InteropServices.Marshal]::WriteInt64($buffer,0x1122334455667788)
        $read = [PBZCompatReadOnlyProbe]::Read($handle,$buffer.ToInt64(),8)
        if ([BitConverter]::ToInt64($read,0) -ne 0x1122334455667788) { throw 'Self-test mismatch' }
        'Read-only collector self-test passed.'
    } finally {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($buffer)
        if ($handle -ne [IntPtr]::Zero) { [PBZCompatReadOnlyProbe]::CloseHandle($handle) | Out-Null }
        $probeProcess.Dispose()
    }
    return
}

$lines = [Collections.Generic.List[string]]::new()
$lines.Add('PBZ / UE4SS compatibility report (read-only)')
$lines.Add('Time: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
$lines.Add('Collector architecture: ' + $(if ([Environment]::Is64BitProcess) {'x64'} else {'x86'}))
$knownBridgeHashes = @(
    'A4A3E1479D1D74FCC6B686BCFB037767F4ADAA5B2DA0DD6F602845100AB927CC',
    '12686F7DE8DD1E922E6766D3D787D7104BBABD3A193289AC7A32E7214CE02F4D',
    'AA2DDA7BF33CCDE4665CA150A04493B0FA4E27B3BC984F44D0B8DB3E71DDE765'
)
try {
    if (-not [Environment]::Is64BitProcess) { throw 'Run the collector with 64-bit PowerShell.' }
    $games = @(Get-Process -Name 'PBZ' -ErrorAction SilentlyContinue)
    if ($games.Count -eq 0) { throw 'Game process PBZ.exe was not found. Run this in the account running the game.' }
    foreach ($game in $games) {
        $lines.Add('')
        $lines.Add('Game PID: ' + $game.Id)
        try {
            $modules = @($game.Modules)
            $lines.Add('Game path: ' + $game.MainModule.FileName)
            $bridge = $modules | Where-Object { $_.ModuleName -ieq 'PBZBridge.dll' } | Select-Object -First 1
            $ue4ss = $modules | Where-Object { $_.ModuleName -ieq 'UE4SS.dll' } | Select-Object -First 1
            $lines.Add('UE4SS loaded: ' + [bool]$ue4ss)
            if ($ue4ss) {
                $lines.Add('UE4SS path: ' + $ue4ss.FileName)
                $lines.Add('UE4SS SHA256: ' + (Get-FileHash -LiteralPath $ue4ss.FileName -Algorithm SHA256).Hash)
            }
            $lines.Add('Bridge loaded: ' + [bool]$bridge)
            if (-not $bridge) { continue }
            $bridgeHash = (Get-FileHash -LiteralPath $bridge.FileName -Algorithm SHA256).Hash
            $lines.Add('Bridge path: ' + $bridge.FileName)
            $lines.Add('Bridge SHA256: ' + $bridgeHash)
            if ($bridgeHash -notin $knownBridgeHashes) {
                $lines.Add('Different bridge build: fixed-offset probing skipped.')
                continue
            }
            $base = $bridge.BaseAddress.ToInt64()
            $handle = [PBZCompatReadOnlyProbe]::OpenProcess(0x1010,$false,$game.Id)
            if ($handle -eq [IntPtr]::Zero) { throw 'Cannot open game for reading. Run this collector as administrator in the game account.' }
            try {
                foreach ($state in @(
                    @{Name='Frame hook installed';Offset=0x58B4B8;Size=1},
                    @{Name='Frame hook stage';Offset=0x58B4DC;Size=4},
                    @{Name='Frame hook error';Offset=0x58B4E0;Size=4}
                )) {
                    $stateBytes=[PBZCompatReadOnlyProbe]::Read($handle,$base+$state.Offset,$state.Size)
                    $stateValue=if($state.Size -eq 1){[int]$stateBytes[0]}else{[BitConverter]::ToInt32($stateBytes,0)}
                    $lines.Add($state.Name + ': ' + $stateValue)
                }
                foreach ($probe in @(
                    @{Name='Accepted entry'; Offset=0x58A8A8},
                    @{Name='Rejected entry snapshot address'; Offset=0x58AA48}
                )) {
                    $entryAddress = [BitConverter]::ToInt64([PBZCompatReadOnlyProbe]::Read($handle,$base+$probe.Offset,8),0)
                    $lines.Add($probe.Name + ': 0x' + $entryAddress.ToString('X'))
                    if ($entryAddress -ne 0) {
                        try {
                            $entryBytes = [PBZCompatReadOnlyProbe]::Read($handle,$entryAddress,64)
                            $lines.Add('Current entry bytes: ' + [BitConverter]::ToString($entryBytes).Replace('-',' '))
                            $owner = $modules | Where-Object {$entryAddress -ge $_.BaseAddress.ToInt64() -and $entryAddress -lt ($_.BaseAddress.ToInt64()+$_.ModuleMemorySize)} | Select-Object -First 1
                            if ($owner) {$lines.Add('Entry module: ' + $owner.ModuleName)}
                        } catch {$lines.Add('Entry read: ' + $_.Exception.Message)}
                    }
                }
                $snapshot = [PBZCompatReadOnlyProbe]::Read($handle,$base+0x58AA50,64)
                $lines.Add('Recorded failure bytes: ' + [BitConverter]::ToString($snapshot).Replace('-',' '))
            } finally { [PBZCompatReadOnlyProbe]::CloseHandle($handle) | Out-Null }
        } catch { $lines.Add('Process inspection: ' + $_.Exception.Message) }
    }
} catch { $lines.Add('Collector: ' + $_.Exception.Message) }
$destination = Join-Path $PSScriptRoot 'compatibility-report.txt'
[IO.File]::WriteAllLines($destination,$lines,[Text.UTF8Encoding]::new($true))
$lines | ForEach-Object {Write-Output $_}
Write-Output ('Saved: ' + $destination)
