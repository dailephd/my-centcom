# Read-only native discovery; never calls CreateProcessSecurityEnvironment or prepares the host.
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path;$base=Join-Path $root '.switchyard-dev/cache/sw086';$env:TEMP=$base;$env:TMP=$base
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class Sw086Psec {
 [DllImport("kernelbase.dll",CharSet=CharSet.Ansi)]public static extern bool IsApiSetImplemented(string name);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]public static extern IntPtr LoadLibraryExW(string file,IntPtr reserved,uint flags);
 [DllImport("kernel32.dll",CharSet=CharSet.Ansi,ExactSpelling=true)]public static extern IntPtr GetProcAddress(IntPtr module,string name);
 [DllImport("kernel32.dll")]public static extern bool FreeLibrary(IntPtr module);
 [UnmanagedFunctionPointer(CallingConvention.StdCall)]public delegate int Query(out ulong flags);
 [UnmanagedFunctionPointer(CallingConvention.StdCall)]public delegate int Version(uint major,out byte available,out uint minor);
 public static int QuerySupport(IntPtr fn,out ulong flags){return ((Query)Marshal.GetDelegateForFunctionPointer(fn,typeof(Query)))(out flags);}
 public static string VersionSupport(IntPtr fn){byte available;uint minor;int hr=((Version)Marshal.GetDelegateForFunctionPointer(fn,typeof(Version)))(1,out available,out minor);return "hresult="+hr+";available="+available+";major=1;minor="+minor;}
}
'@
$api='api-win-appmodel-processmodel~securityenvironment';$present=[Sw086Psec]::IsApiSetImplemented($api)
$module=[Sw086Psec]::LoadLibraryExW('processmodel.dll',[IntPtr]::Zero,0x800);$loadError=if($module -eq [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::GetLastWin32Error()}else{0}
$exports=@{};$support=$null;$version=$null;$flags=[uint64]0
try{if($module -ne [IntPtr]::Zero){foreach($name in @('CreateProcessSecurityEnvironment','QueryProcessSecurityEnvironmentSupport','IsProcessSecurityEnvironmentVersionSupported','CloseProcessSecurityEnvironment','StartLearningModeTraceWithOptions','StartLearningModeTrace','StopLearningModeTrace','CloseLearningModeTrace')){$exports[$name]=([Sw086Psec]::GetProcAddress($module,$name) -ne [IntPtr]::Zero)}
 if($exports.QueryProcessSecurityEnvironmentSupport){$support=[Sw086Psec]::QuerySupport([Sw086Psec]::GetProcAddress($module,'QueryProcessSecurityEnvironmentSupport'),[ref]$flags)}
 if($exports.IsProcessSecurityEnvironmentVersionSupported){$version=[Sw086Psec]::VersionSupport([Sw086Psec]::GetProcAddress($module,'IsProcessSecurityEnvironmentVersionSupported'))}
}}finally{if($module -ne [IntPtr]::Zero){[void][Sw086Psec]::FreeLibrary($module)}}
$os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$sdk=Join-Path $root 'node_modules/@microsoft/mxc-sdk/package.json';$node=Get-Command node.exe -ErrorAction SilentlyContinue
$result=@{capturedAt=[DateTime]::UtcNow.ToString('o');os=@{edition=$os.EditionID;displayVersion=$os.DisplayVersion;build=$os.CurrentBuildNumber;ubr=$os.UBR};apiSet=$api;apiSetImplemented=$present;dllLoadError=$loadError;exports=$exports;queryHresult=$support;flags=$flags;fileSystemDeny=(($flags -band 1) -ne 0);fileSystemEnumerate=(($flags -band 4) -ne 0);networkIngress=(($flags -band 8) -ne 0);version=$version;projectLocalSdkInstalled=(Test-Path -LiteralPath $sdk);sdkVersion=if(Test-Path -LiteralPath $sdk){(Get-Content $sdk -Raw|ConvertFrom-Json).version}else{$null};nodeVersion=if($node){(Get-Item -LiteralPath $node.Source).VersionInfo.ProductVersion}else{$null};creationApiInvoked=$false;hostPreparationApplied=$false}
$result|ConvertTo-Json -Depth 6
