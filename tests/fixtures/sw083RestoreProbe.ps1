param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference='Stop'
$project=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$resolved=(Resolve-Path -LiteralPath $Root).Path
$prefix=Join-Path $project '.switchyard-dev\cache\sw082'
$networkPrefix=Join-Path $project '.switchyard-dev\cache\sw083'
$sibling=$resolved.StartsWith($prefix+'\',[StringComparison]::OrdinalIgnoreCase) -and (Split-Path $resolved -Leaf) -match '^boundary-[a-f0-9]{10}$'
$network=$resolved.StartsWith($networkPrefix+'\',[StringComparison]::OrdinalIgnoreCase) -and (Split-Path $resolved -Leaf) -match '^network-[a-f0-9]{10}$'
if(-not $sibling -and -not $network){throw 'probe root refused'}
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw083RestoreLabel {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]public static extern uint SetNamedSecurityInfoW(string p,int t,uint i,IntPtr o,IntPtr g,IntPtr d,IntPtr s);
}
'@
$items=[Collections.Generic.List[string]]::new();$stack=[Collections.Generic.Stack[string]]::new()
foreach($name in @('child-tmp','workspace','tmp')){$p=Join-Path $resolved $name;if(Test-Path -LiteralPath $p){$stack.Push($p)}}
while($stack.Count -gt 0){$p=$stack.Pop();$item=Get-Item -LiteralPath $p -Force;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse point refused'};if(-not $item.FullName.StartsWith($resolved+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'containment refused'};$items.Add($item.FullName);if($item.PSIsContainer){foreach($c in Get-ChildItem -LiteralPath $p -Force){$stack.Push($c.FullName)}}}
$out=@()
foreach($p in $items){$acl=Get-Acl -LiteralPath $p;$before=$acl.GetSecurityDescriptorSddlForm('All');foreach($rule in @($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))){if($rule.IdentityReference.Value -eq 'S-1-5-12'){$acl.RemoveAccessRuleAll($rule)}};Set-Acl -LiteralPath $p -AclObject $acl;$status=[Sw083RestoreLabel]::SetNamedSecurityInfoW($p,1,0x10,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]::Zero);if($status -ne 0){throw "label restoration failed: $status"};$out+=@{path=$p;beforeRestoration=$before;restored=(Get-Acl -LiteralPath $p).GetSecurityDescriptorSddlForm('All')}}
$out|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $resolved 'acl-restoration.json')
"Restored $($out.Count) newly created probe objects; removed only the fixture's explicit restricted-SID grants and temporary integrity labels."
