# Read-only: never sets firewall policy or loopback exemptions.
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$base=Join-Path $root '.switchyard-dev/cache/sw086';$env:TEMP=$base;$env:TMP=$base
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw086Policy {
 [DllImport("FirewallAPI.dll")]public static extern uint NetworkIsolationGetAppContainerConfig(out uint count,out IntPtr list);
 [DllImport("fwpuclnt.dll",CharSet=CharSet.Unicode)]public static extern uint FwpmEngineOpen0(string server,uint authn,IntPtr identity,IntPtr session,out IntPtr engine);
 [DllImport("fwpuclnt.dll")]public static extern uint FwpmEngineClose0(IntPtr engine);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern bool ConvertSidToStringSidW(IntPtr sid,out IntPtr text);
 [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
 [DllImport("kernel32.dll")]static extern IntPtr GetProcessHeap();
 [DllImport("kernel32.dll")]static extern bool HeapFree(IntPtr heap,uint flags,IntPtr p);
 public static string[] Exemptions(out uint rc){uint n;IntPtr p;rc=NetworkIsolationGetAppContainerConfig(out n,out p);if(rc!=0)return null;string[] result=new string[n];try{for(int i=0;i<n;i++){IntPtr sid=Marshal.ReadIntPtr(p,i*16),s;if(!ConvertSidToStringSidW(sid,out s))throw new Exception("SID_FAILED");result[i]=Marshal.PtrToStringUni(s);LocalFree(s);}}finally{for(int i=0;i<n;i++)HeapFree(GetProcessHeap(),0,Marshal.ReadIntPtr(p,i*16));HeapFree(GetProcessHeap(),0,p);}return result;}
}
'@
$status=[uint32]0;$exemptions=[Sw086Policy]::Exemptions([ref]$status);$engine=[IntPtr]::Zero;$wfp=[Sw086Policy]::FwpmEngineOpen0($null,10,[IntPtr]::Zero,[IntPtr]::Zero,[ref]$engine);if($engine -ne [IntPtr]::Zero){[void][Sw086Policy]::FwpmEngineClose0($engine)}
$profiles=@();foreach($slot in @('a','b')){$p=Join-Path $base ('identity-'+$slot+'/profile-owned.json');if(Test-Path $p){$o=Get-Content $p -Raw|ConvertFrom-Json;$profiles+=@{slot=$slot;sid=$o.sid;loopbackExempt=($exemptions -contains $o.sid)}}}
@{configApiStatus=$status;exemptionCount=$exemptions.Count;profiles=$profiles;wfpEngineOpenStatus=$wfp;firewallChanged=$false;os=(Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,BuildNumber)}|ConvertTo-Json -Depth 6
