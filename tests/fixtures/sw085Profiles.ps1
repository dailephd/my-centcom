param([ValidateSet('Create','Query','Delete')][string]$Action,[ValidateSet('a','b')][string]$Slot)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$base=Join-Path $root ('.switchyard-dev/cache/sw085/identity-'+$Slot)
if(-not (Test-Path -LiteralPath $base)){throw 'SW085_INTAKE_REQUIRED'}
$env:TEMP=$base;$env:TMP=$base
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw085Profile {
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] public static extern int CreateAppContainerProfile(string n,string d,string x,IntPtr c,uint count,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] public static extern int DeriveAppContainerSidFromAppContainerName(string n,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] public static extern int GetAppContainerFolderPath(string sid,out IntPtr path);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string n);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] public static extern bool ConvertSidToStringSidW(IntPtr sid,out IntPtr text);
 [DllImport("advapi32.dll")] public static extern IntPtr FreeSid(IntPtr sid);
 [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
 [DllImport("ole32.dll")] public static extern void CoTaskMemFree(IntPtr p);
 public static string SidText(IntPtr sid){IntPtr p;if(!ConvertSidToStringSidW(sid,out p))throw new Exception("SID_TEXT_FAILED");try{return Marshal.PtrToStringUni(p);}finally{LocalFree(p);}}
 public static string Folder(string sid,out int hr){IntPtr p;hr=GetAppContainerFolderPath(sid,out p);if(hr!=0)return null;try{return Marshal.PtrToStringUni(p);}finally{CoTaskMemFree(p);}}
}
'@
$reservation=Join-Path $base 'profile-reservation.json'
$ownership=Join-Path $base 'profile-owned.json'
if($Action -eq 'Create'){
 $name=('my-centcom.sw085.'+$Slot+'.')+[Guid]::NewGuid().ToString('N')
 $record=@{name=$name;reservedAt=[DateTime]::UtcNow.ToString('o');authority='SW-085-two-profile';capabilities=0}
 $bytes=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json));$f=[IO.File]::Open($reservation,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 $sid=[IntPtr]::Zero;$hr=[Sw085Profile]::DeriveAppContainerSidFromAppContainerName($name,[ref]$sid);if($hr -ne 0){throw "DERIVE_FAILED:$hr"}
 try{$sidText=[Sw085Profile]::SidText($sid)}finally{[void][Sw085Profile]::FreeSid($sid)}
 $query=0;$folder=[Sw085Profile]::Folder($sidText,[ref]$query)
 $registry='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$sidText
 @{name=$name;sid=$sidText;folderHresult=$query;folder=$folder;mappingExists=(Test-Path -LiteralPath $registry)}|ConvertTo-Json|Set-Content (Join-Path $base 'profile-preflight.json')
 if($query -ne -2147024894 -or (Test-Path -LiteralPath $registry)){throw 'PROFILE_COLLISION_OR_UNCERTAIN_PREFLIGHT'}
 $sid=[IntPtr]::Zero;$hr=[Sw085Profile]::CreateAppContainerProfile($name,$name,'SW-085 disposable synthetic isolation experiment',[IntPtr]::Zero,0,[ref]$sid)
 @{name=$name;hresult=$hr;at=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content (Join-Path $base 'profile-create-result.json')
 if($hr -ne 0){throw "CREATE_FAILED_NO_OWNERSHIP:$hr"}
 try{$createdSid=[Sw085Profile]::SidText($sid)}finally{[void][Sw085Profile]::FreeSid($sid)}
 $record.sid=$createdSid;$record.createdAt=[DateTime]::UtcNow.ToString('o');$record.createHresult=0
 $bytes=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json));$f=[IO.File]::Open($ownership,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 if($createdSid -ne $sidText){throw 'SID_MISMATCH_OWNED_PROFILE_NEEDS_CLEANUP'}
}
$record=Get-Content -LiteralPath $ownership -Raw|ConvertFrom-Json
$reserved=Get-Content -LiteralPath $reservation -Raw|ConvertFrom-Json
if($record.name -ne $reserved.name -or $record.createHresult -ne 0 -or $record.authority -ne 'SW-085-two-profile' -or $record.name -notmatch '^my-centcom\.sw085\.[ab]\.[a-f0-9]{32}$'){throw 'NOT_TASK_OWNED'}
$query=0;$folder=[Sw085Profile]::Folder($record.sid,[ref]$query)
$registry='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$record.sid
if($Action -eq 'Delete'){
 # Caller must close every launch and Job before producing the exclusive completion receipt.
 if(-not (Test-Path -LiteralPath (Join-Path $base 'launches-closed.json'))){throw 'PROCESSES_NOT_CONFIRMED_CLOSED'}
 if(Test-Path -LiteralPath (Join-Path $base 'profile-delete-result.json')){throw 'DELETE_ALREADY_ATTEMPTED_NO_AUTOMATIC_RETRY'}
 $hr=[Sw085Profile]::DeleteAppContainerProfile($record.name)
 $after=0;$remaining=[Sw085Profile]::Folder($record.sid,[ref]$after)
 $package=if($folder){Split-Path $folder -Parent}else{$null}
 $result=@{name=$record.name;sid=$record.sid;deleteHresult=$hr;folderBefore=$folder;folderQueryAfter=$after;folderAfter=$remaining;oldFolderExists=($null -ne $folder -and (Test-Path -LiteralPath $folder));packageRoot=$package;packageRootExists=($null -ne $package -and (Test-Path -LiteralPath $package));mappingExists=(Test-Path -LiteralPath $registry);at=[DateTime]::UtcNow.ToString('o')}
 $result|ConvertTo-Json|Set-Content (Join-Path $base 'profile-delete-result.json')
 $result|ConvertTo-Json
 if($hr -ne 0 -or $after -ne -2147024894 -or $result.oldFolderExists -or $result.packageRootExists -or $result.mappingExists){$result|ConvertTo-Json|Set-Content (Join-Path $base 'quarantined.json');throw 'PROFILE_CLEANUP_NOT_VERIFIED_STOP_EXPERIMENTS'}
}else{
 @{name=$record.name;sid=$record.sid;hresult=$query;folder=$folder;mappingExists=(Test-Path -LiteralPath $registry)}|ConvertTo-Json
}
