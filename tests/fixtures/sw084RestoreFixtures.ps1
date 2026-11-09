# Removes only temporary grants/labels from newly created SW-084 fixture objects.
# Never follows junctions/symlinks; verifies every hard-link name is task-contained first.
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$base=Join-Path $root '.switchyard-dev/cache/sw084'
$env:TEMP=$base;$env:TMP=$base
$owned=Get-Content (Join-Path $base 'profile-owned.json') -Raw|ConvertFrom-Json
$deleted=Get-Content (Join-Path $base 'profile-delete-result.json') -Raw|ConvertFrom-Json
if($deleted.deleteHresult -ne 0 -or $deleted.mappingExists -or $deleted.packageRootExists -or $owned.sid -ne $deleted.sid){throw 'PROFILE_CLEANUP_REQUIRED'}
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw084Label {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]public static extern uint SetNamedSecurityInfoW(string p,int t,uint i,IntPtr o,IntPtr g,IntPtr d,IntPtr s);
}
'@
$items=[Collections.Generic.List[string]]::new()
foreach($attempt in Get-ChildItem -LiteralPath $base -Directory){
 if($attempt.Name -notmatch '^attempt-[a-f0-9]{10}$'){continue}
 if(($attempt.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'ATTEMPT_ALIAS_REFUSED'}
 $stack=[Collections.Generic.Stack[string]]::new()
 foreach($n in @('runtime','workspace','tmp','sibling-agent-home','other-run','daemon-private')){$p=Join-Path $attempt.FullName $n;if(Test-Path -LiteralPath $p){$stack.Push($p)}}
 while($stack.Count){$p=$stack.Pop();$i=Get-Item -LiteralPath $p -Force;if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){continue};if(-not $i.FullName.StartsWith($attempt.FullName+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'CONTAINMENT_REFUSED'}
  if($i.PSIsContainer){foreach($c in Get-ChildItem -LiteralPath $p -Force){$stack.Push($c.FullName)}}else{
   $links=& (Join-Path $env:SystemRoot 'System32/fsutil.exe') hardlink list $p
   if($LASTEXITCODE -ne 0){throw 'HARDLINK_QUERY_FAILED'}
   foreach($link in $links){$absolute=[IO.Path]::GetFullPath(([IO.Path]::GetPathRoot($root).TrimEnd('\')+$link.Trim()));if(-not $absolute.StartsWith($attempt.FullName+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'EXTERNAL_HARDLINK_REFUSED'}}
  };$items.Add($i.FullName)
 }
}
$records=@()
foreach($p in $items){$a=Get-Acl -LiteralPath $p;$before=$a.GetSecurityDescriptorSddlForm('All');foreach($r in @($a.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))){if($r.IdentityReference.Value -in @($owned.sid,'S-1-5-12')){[void]$a.RemoveAccessRuleAll($r)}};Set-Acl -LiteralPath $p -AclObject $a
 $status=[Sw084Label]::SetNamedSecurityInfoW($p,1,0x10,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero);if($status -ne 0){throw "LABEL_RESTORE_FAILED:$status"}
 $records+=@{path=$p;before=$before;after=(Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('All')}
}
$records|ConvertTo-Json -Depth 4|Set-Content (Join-Path $base 'restored-acls.json')
"Restored temporary explicit AppContainer/restricted grants and Low labels on $($records.Count) task-owned objects; aliases skipped and all hardlink names contained."
