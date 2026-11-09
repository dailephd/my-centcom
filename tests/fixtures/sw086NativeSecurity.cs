using System;using System.Runtime.InteropServices;
class Sw085NativeSecurity {
 [DllImport("kernel32.dll")]static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr p,uint access,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr t,int c,IntPtr b,int n,out int need);
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool SetTokenInformation(IntPtr t,int c,IntPtr b,int n);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern bool ConvertSidToStringSidW(IntPtr sid,out IntPtr text);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern bool ConvertStringSidToSidW(string text,out IntPtr sid);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern uint SetNamedSecurityInfoW(string name,int type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
 [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
 [DllImport("advapi32.dll")]static extern bool InitializeSecurityDescriptor(IntPtr sd,uint revision);
 [DllImport("advapi32.dll")]static extern bool SetSecurityDescriptorDacl(IntPtr sd,bool present,IntPtr acl,bool defaulted);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd,uint revision,uint info,out IntPtr text,out uint size);
 static IntPtr Info(IntPtr t,int c){int n;GetTokenInformation(t,c,IntPtr.Zero,0,out n);IntPtr p=Marshal.AllocHGlobal(n);if(!GetTokenInformation(t,c,p,n,out n))throw new Exception("TOKEN_QUERY_FAILED");return p;}
 static string Sid(IntPtr p){IntPtr s;ConvertSidToStringSidW(p,out s);string r=Marshal.PtrToStringUni(s);LocalFree(s);return r;}
 static int Main(string[] args){if(args.Length!=3)return 64;IntPtr t;bool opened=OpenProcessToken(GetCurrentProcess(),8|0x80,out t);if(!opened)return 65;try{
  IntPtr a=Info(t,29),b=Info(t,31),c=Info(t,30),il=Info(t,25);bool app=Marshal.ReadInt32(a)==1;string package=Sid(Marshal.ReadIntPtr(b)),integrity=Sid(Marshal.ReadIntPtr(il));int caps=Marshal.ReadInt32(c);Console.WriteLine("selfApp="+app+";package="+package+";capabilities="+caps+";integrity="+integrity);Marshal.FreeHGlobal(a);Marshal.FreeHGlobal(b);Marshal.FreeHGlobal(c);Marshal.FreeHGlobal(il);
  if(!app||caps!=0||package!=args[2]||integrity!="S-1-16-4096")return 66;
  IntPtr def=Info(t,6),sd=Marshal.AllocHGlobal(40),text;uint textSize;InitializeSecurityDescriptor(sd,1);SetSecurityDescriptorDacl(sd,true,Marshal.ReadIntPtr(def),false);if(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,4,out text,out textSize)){Console.WriteLine("defaultDacl="+Marshal.PtrToStringUni(text));LocalFree(text);}Marshal.FreeHGlobal(def);Marshal.FreeHGlobal(sd);
  uint dacl=SetNamedSecurityInfoW(args[0],1,4,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero);Console.WriteLine("daclSetError="+dacl);
  IntPtr medium;ConvertStringSidToSidW("S-1-16-8192",out medium);IntPtr label=Marshal.AllocHGlobal(16);Marshal.WriteIntPtr(label,medium);Marshal.WriteInt32(label,8,0x20);Marshal.WriteInt32(label,12,0);bool raised=SetTokenInformation(t,25,label,16);int raiseError=raised?0:Marshal.GetLastWin32Error();Console.WriteLine("raiseIntegrity="+raised+";error="+raiseError);LocalFree(medium);Marshal.FreeHGlobal(label);
  IntPtr parent=OpenProcess(0x10|0x400,false,int.Parse(args[1]));int parentError=parent==IntPtr.Zero?Marshal.GetLastWin32Error():0;Console.WriteLine("trustedProcessOpenError="+parentError);if(parent!=IntPtr.Zero)CloseHandle(parent);
  return dacl==5&&!raised&&parentError==5?0:1;
 }finally{CloseHandle(t);}}
}
