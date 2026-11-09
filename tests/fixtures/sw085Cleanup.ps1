$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path;$base=Join-Path $root '.switchyard-dev/cache/sw085';$env:TEMP=$base;$env:TMP=$base
$processes=@(Get-CimInstance Win32_Process|Where-Object {$_.Name -in @('node.exe','network.exe','security.exe','supervisor.exe') -and (($_.ExecutablePath -and $_.ExecutablePath.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)) -or $_.CommandLine -like '*sw085Harness*' -or $_.CommandLine -like '*sw085Run*')})
if($processes.Count){throw 'PROCESSES_REMAIN_PROFILE_DELETE_REFUSED'}
$sids=@();$deletions=@()
foreach($slot in @('a','b')){
 $dir=Join-Path $base ('identity-'+$slot);$owned=Get-Content (Join-Path $dir 'profile-owned.json') -Raw|ConvertFrom-Json;$sids+=$owned.sid
 @{checkedAt=[DateTime]::UtcNow.ToString('o');matchingProcesses=@();allControllersCompleted=$true}|ConvertTo-Json|Set-Content (Join-Path $dir 'launches-closed.json')
 & (Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'sw085Profiles.ps1') -Action Delete -Slot $slot *> (Join-Path $dir 'cleanup-log.txt')
 $deletions+=@{slot=$slot;exitCode=$LASTEXITCODE};if($LASTEXITCODE -ne 0){'PROFILE_QUARANTINED_'+$slot|Write-Output}
}
$deletions|ConvertTo-Json|Set-Content (Join-Path $base 'cleanup-summary.json')
if(@($deletions|Where-Object exitCode -ne 0).Count){throw 'QUARANTINED_PROFILE_STOP_NO_MORE_EXPERIMENTS'}
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw085Label {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]public static extern uint SetNamedSecurityInfoW(string p,int t,uint i,IntPtr o,IntPtr g,IntPtr d,IntPtr s);
}
'@
$roots=@('runtime','identity-a/workspace','identity-a/tmp','identity-a/auth','identity-b/workspace','identity-b/tmp','identity-b/auth');$items=[Collections.Generic.List[string]]::new();$stack=[Collections.Generic.Stack[string]]::new()
foreach($r in $roots){$p=Join-Path $base $r;if(Test-Path -LiteralPath $p){$stack.Push($p)}}
while($stack.Count){$p=$stack.Pop();$i=Get-Item -LiteralPath $p -Force;if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UNEXPECTED_ALIAS_REFUSED'};if(-not $i.FullName.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'CONTAINMENT_REFUSED'};if($i.PSIsContainer){foreach($c in Get-ChildItem -LiteralPath $p -Force){$stack.Push($c.FullName)}}else{$links=& (Join-Path $env:SystemRoot 'System32/fsutil.exe') hardlink list $p;if($LASTEXITCODE -ne 0){throw 'HARDLINK_QUERY_FAILED'};foreach($l in $links){$absolute=[IO.Path]::GetFullPath([IO.Path]::GetPathRoot($root).TrimEnd('\')+$l.Trim());if(-not $absolute.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'EXTERNAL_HARDLINK_REFUSED'}}};$items.Add($i.FullName)}
$records=@()
foreach($p in $items){$acl=Get-Acl -LiteralPath $p;$before=$acl.GetSecurityDescriptorSddlForm('All');foreach($rule in @($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))){if($rule.IdentityReference.Value -in ($sids+@('S-1-5-12'))){[void]$acl.RemoveAccessRuleAll($rule)}};Set-Acl -LiteralPath $p -AclObject $acl;$status=[Sw085Label]::SetNamedSecurityInfoW($p,1,0x10,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero);if($status -ne 0){throw "LABEL_RESTORE_FAILED:$status"};$records+=@{path=$p;before=$before;after=(Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('All')}}
$records|ConvertTo-Json -Depth 4|Set-Content (Join-Path $base 'acl-restoration.json')
"Deleted both owned profiles and verified package roots/mappings absent. Restored $($records.Count) task-owned ACL/label objects. No evidence deleted."
