// SW-073 NESTED-SANDBOX STAGE PROBE (test fixture; NOT product code, NOT an agent, no model, no secrets).
// Replays, one Win32 call at a time, what Codex 0.167.0's legacy ("unelevated") Windows sandbox does for `codex sandbox -P :read-only`, so the FIRST failing operation and its Win32
// error can be named under any token. It also prints the effective token properties. Output: fixed stage names, OK/FAIL, Win32 codes, well-known SIDs only (user-specific SIDs
// are reduced to their RID). It creates only: restricted token handles, a job, one private desktop and `cmd.exe /d /c exit 0` children. It writes no files and changes no ACL.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

static class P
{
    const uint TOKEN_ASSIGN_PRIMARY = 1, TOKEN_DUPLICATE = 2, TOKEN_QUERY = 8, TOKEN_ADJUST_PRIVILEGES = 0x20, TOKEN_ADJUST_DEFAULT = 0x80, TOKEN_ADJUST_SESSIONID = 0x100;
    [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES1 { public uint Count; public LUID Luid; public uint Attr; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }
    [StructLayout(LayoutKind.Sequential)] struct JOB_BASIC { public long a, b; public uint LimitFlags; public UIntPtr c, d; public uint e; public UIntPtr f; public uint g, h; }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct JOB_EXT { public JOB_BASIC Basic; public IO_COUNTERS Io; public UIntPtr p, j, pm, jm; }

    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int cls, IntPtr buf, int len);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool CreateRestrictedToken(IntPtr existing, uint flags, uint nDis, IntPtr dis, uint nPriv, IntPtr priv, uint nRes, IntPtr res, out IntPtr nt);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr str);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string s, out IntPtr sid);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string sys, string name, out LUID l);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeNameW(string sys, ref LUID l, StringBuilder n, ref int len);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool disableAll, ref TOKEN_PRIVILEGES1 n, int len, IntPtr prev, IntPtr retLen);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint rev, out IntPtr sd, out uint size);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetSecurityDescriptorDacl(IntPtr sd, out bool present, out IntPtr acl, out bool defaulted);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool IsTokenRestricted(IntPtr t);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr sa, string name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref JOB_EXT info, int len);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool IsProcessInJob(IntPtr p, IntPtr job, out bool r);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr tok, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateDesktopW(string name, IntPtr dev, IntPtr devmode, int flags, uint access, ref SECURITY_ATTRIBUTES sa);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenDesktopW(string name, int flags, bool inherit, uint access);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetProcessWindowStation();

    static readonly StringBuilder Out = new StringBuilder();
    static void Line(string stage, bool ok, string detail) { Console.WriteLine(stage + " " + (ok ? "OK" : "FAIL") + (detail == null ? "" : " " + detail)); }
    static string W32() { return "win32=" + Marshal.GetLastWin32Error(); }
    static string SidText(IntPtr sid) { IntPtr s; if (!ConvertSidToStringSidW(sid, out s)) return "?"; string t = Marshal.PtrToStringUni(s); LocalFree(s); return Reduce(t); }
    // user/machine-specific SIDs are reduced to their RID so nothing identifying is printed
    static string Reduce(string t) { if (t.StartsWith("S-1-5-21-")) { int i = t.LastIndexOf('-'); return "S-1-5-21-[..]" + t.Substring(i); } if (t.StartsWith("S-1-5-5-")) return "S-1-5-5-[logon]"; return t; }
    static IntPtr Info(IntPtr tok, int cls) { int need; GetTokenInformation(tok, cls, IntPtr.Zero, 0, out need); if (need <= 0) return IntPtr.Zero; IntPtr b = Marshal.AllocHGlobal(need); int r; if (!GetTokenInformation(tok, cls, b, need, out r)) return IntPtr.Zero; return b; }
    static IntPtr SidOf(string s) { IntPtr p; if (!ConvertStringSidToSidW(s, out p)) throw new Exception("sid " + s); return p; }

    static void TokenFacts(string label, IntPtr tok)
    {
        Console.WriteLine("-- token facts: " + label);
        Console.WriteLine("restricted=" + IsTokenRestricted(tok));
        IntPtr b = Info(tok, 8); if (b != IntPtr.Zero) Console.WriteLine("tokenType=" + (Marshal.ReadInt32(b) == 1 ? "primary" : "impersonation"));
        b = Info(tok, 18); if (b != IntPtr.Zero) Console.WriteLine("elevationType=" + Marshal.ReadInt32(b));
        b = Info(tok, 12); if (b != IntPtr.Zero) Console.WriteLine("sessionId=" + Marshal.ReadInt32(b));
        b = Info(tok, 25); if (b != IntPtr.Zero) { IntPtr sid = Marshal.ReadIntPtr(b); Console.WriteLine("integrity=" + SidText(sid)); }
        b = Info(tok, 2); if (b != IntPtr.Zero) { int n = Marshal.ReadInt32(b); var sb = new StringBuilder(); for (int i = 0; i < n; i++) { IntPtr sid = Marshal.ReadIntPtr(b, 8 + i * 16); uint at = (uint)Marshal.ReadInt32(b, 8 + i * 16 + 8); sb.Append(SidText(sid) + ":" + ((at & 0x10) != 0 ? "deny-only," : (at & 4) != 0 ? "enabled," : "disabled,") + ((at & 0xC0000000) == 0xC0000000 ? "LOGON," : "")); } Console.WriteLine("groups(" + n + ")=" + sb); }
        b = Info(tok, 11); if (b != IntPtr.Zero) { int n = Marshal.ReadInt32(b); var sb = new StringBuilder(); for (int i = 0; i < n; i++) sb.Append(SidText(Marshal.ReadIntPtr(b, 8 + i * 16)) + ","); Console.WriteLine("restrictingSids(" + n + ")=" + sb); } else Console.WriteLine("restrictingSids(0)=");
        b = Info(tok, 3); if (b != IntPtr.Zero) { int n = Marshal.ReadInt32(b); var sb = new StringBuilder(); for (int i = 0; i < n; i++) { LUID l = new LUID(); l.Low = (uint)Marshal.ReadInt32(b, 4 + i * 12); l.High = Marshal.ReadInt32(b, 4 + i * 12 + 4); uint at = (uint)Marshal.ReadInt32(b, 4 + i * 12 + 8); var nm = new StringBuilder(64); int len = 64; LookupPrivilegeNameW(null, ref l, nm, ref len); sb.Append(nm + ((at & 2) != 0 ? "(on)," : "(off),")); } Console.WriteLine("privileges(" + n + ")=" + sb); }
        bool inJob; if (IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out inJob)) Console.WriteLine("processInJob=" + inJob);
    }

    static IntPtr Open(uint mask, string stage) { IntPtr t; bool ok = OpenProcessToken(GetCurrentProcess(), mask, out t); Line(stage, ok, ok ? "mask=0x" + mask.ToString("x") : "mask=0x" + mask.ToString("x") + " " + W32()); return ok ? t : IntPtr.Zero; }

    static IntPtr BuildReadonlyToken(IntPtr baseTok, bool withUser, string label)
    {
        IntPtr logon = IntPtr.Zero; IntPtr b = Info(baseTok, 28);
        if (b != IntPtr.Zero && Marshal.ReadInt32(b) > 0) logon = Marshal.ReadIntPtr(b, 8);
        Line("S3a get_logon_sid(" + label + ")", logon != IntPtr.Zero, logon == IntPtr.Zero ? "no logon SID group" : SidText(logon));
        if (logon == IntPtr.Zero) return IntPtr.Zero;
        var rnd = new Random(); IntPtr cap = SidOf("S-1-5-21-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue));
        IntPtr everyone = SidOf("S-1-1-0");
        var sids = new List<IntPtr>(); sids.Add(cap);
        if (withUser) { IntPtr ub = Info(baseTok, 1); sids.Add(Marshal.ReadIntPtr(ub)); }
        sids.Add(logon); sids.Add(everyone);
        IntPtr arr = Marshal.AllocHGlobal(16 * sids.Count);
        for (int i = 0; i < sids.Count; i++) { Marshal.WriteIntPtr(arr, i * 16, sids[i]); Marshal.WriteInt32(arr, i * 16 + 8, 0); Marshal.WriteInt32(arr, i * 16 + 12, 0); }
        IntPtr nt; bool ok = CreateRestrictedToken(baseTok, 0x1 | 0x4 | 0x8, 0, IntPtr.Zero, 0, IntPtr.Zero, (uint)sids.Count, arr, out nt); // DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED (as Codex)
        Line("S3b CreateRestrictedToken(" + label + ")", ok, ok ? "restrictingSidsRequested=" + sids.Count : W32());
        if (!ok) return IntPtr.Zero;
        // set_default_dacl(new_token, logon): GA to the logon SID and SYSTEM
        IntPtr sd; uint sz; string sddl = "D:(A;;GA;;;" + (SidText(logon).StartsWith("S-1-5-5-") ? "" : "") + ")";
        IntPtr ls; ConvertSidToStringSidW(logon, out ls); string logonStr = Marshal.PtrToStringUni(ls); LocalFree(ls);
        sddl = "D:(A;;GA;;;" + logonStr + ")(A;;GA;;;S-1-5-18)";
        bool okd = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out sz); bool pr, df; IntPtr acl = IntPtr.Zero; if (okd) GetSecurityDescriptorDacl(sd, out pr, out acl, out df);
        IntPtr buf = Marshal.AllocHGlobal(8); Marshal.WriteIntPtr(buf, acl);
        bool okset = okd && SetTokenInformation(nt, 6, buf, 8);
        Line("S3c SetTokenInformation(TokenDefaultDacl)(" + label + ")", okset, okset ? null : W32());
        LUID l; bool okl = LookupPrivilegeValueW(null, "SeChangeNotifyPrivilege", out l); var tp = new TOKEN_PRIVILEGES1(); tp.Count = 1; tp.Luid = l; tp.Attr = 2;
        bool oka = okl && AdjustTokenPrivileges(nt, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); int le = Marshal.GetLastWin32Error();
        Line("S3d AdjustTokenPrivileges(SeChangeNotify)(" + label + ")", oka && le == 0, "win32=" + le);
        return nt;
    }

    static IntPtr MakeJob() { IntPtr j = CreateJobObjectW(IntPtr.Zero, null); if (j == IntPtr.Zero) { Line("S4a CreateJobObject", false, W32()); return IntPtr.Zero; } var e = new JOB_EXT(); e.Basic.LimitFlags = 0x2000; bool ok = SetInformationJobObject(j, 9, ref e, Marshal.SizeOf(e)); Line("S4a CreateJobObject+KILL_ON_JOB_CLOSE", ok, ok ? null : W32()); return j; }

    static void Spawn(string stage, IntPtr tok, string desktop, IntPtr job)
    {
        var si = new STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX)); IntPtr deskPtr = IntPtr.Zero; uint flags = 0x00000400 | 0x08000000; // CREATE_UNICODE_ENVIRONMENT? (0x400) | CREATE_NO_WINDOW
        flags = 0x00000400 | 0x08000000;
        if (desktop != null) { deskPtr = Marshal.StringToHGlobalUni(desktop); si.StartupInfo.lpDesktop = deskPtr; }
        IntPtr attrs = IntPtr.Zero;
        if (job != IntPtr.Zero)
        {
            IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size); attrs = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref size)) { Line(stage + " InitializeProcThreadAttributeList", false, W32()); return; }
            IntPtr jv = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(jv, job);
            if (!UpdateProcThreadAttribute(attrs, 0, (IntPtr)0x2000D, jv, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) { Line(stage + " UpdateProcThreadAttribute(JOB_LIST)", false, W32()); return; }
            si.lpAttributeList = attrs; flags |= 0x00080000; // EXTENDED_STARTUPINFO_PRESENT
        }
        string cmd = System.IO.Path.Combine(Environment.GetEnvironmentVariable("SystemRoot"), "System32", "cmd.exe");
        var cl = new StringBuilder("\"" + cmd + "\" /d /c exit 7");
        PROCESS_INFORMATION pi; bool ok = CreateProcessAsUserW(tok, null, cl, IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null, ref si, out pi);
        if (!ok) { Line(stage + " CreateProcessAsUserW", false, W32() + " desktop=" + (desktop ?? "(inherit)") + " jobAttr=" + (job != IntPtr.Zero)); return; }
        uint w = WaitForSingleObject(pi.hProcess, 8000); uint code = 0; GetExitCodeProcess(pi.hProcess, out code); if (w != 0) TerminateProcess(pi.hProcess, 1);
        Line(stage + " CreateProcessAsUserW", true, "childExit=" + code + (code == 7 ? "(ran)" : "(child failed to initialise: exit 0x" + code.ToString("x") + ")") + " desktop=" + (desktop ?? "(inherit)") + " jobAttr=" + (job != IntPtr.Zero));
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }

    // S6: discriminating matrix. Which CreateRestrictedToken flag / restricting-SID combination does a token that is ALREADY restricted reject (and with which error)?
    static void Matrix(IntPtr baseTok)
    {
        Console.WriteLine("-- S6 CreateRestrictedToken matrix on the CURRENT token (flags: 1=DISABLE_MAX_PRIVILEGE 4=LUA_TOKEN 8=WRITE_RESTRICTED)");
        IntPtr logon = IntPtr.Zero; IntPtr b = Info(baseTok, 28); if (b != IntPtr.Zero && Marshal.ReadInt32(b) > 0) logon = Marshal.ReadIntPtr(b, 8);
        var rnd = new Random(); IntPtr cap = SidOf("S-1-5-21-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue));
        IntPtr everyone = SidOf("S-1-1-0"); IntPtr users = SidOf("S-1-5-32-545"); IntPtr restrictedCode = SidOf("S-1-5-12");
        var sets = new Dictionary<string, IntPtr[]>();
        sets["none"] = new IntPtr[0]; sets["everyone"] = new[] { everyone }; sets["cap"] = new[] { cap }; sets["logon+everyone"] = new[] { logon, everyone }; sets["cap+logon+everyone"] = new[] { cap, logon, everyone };
        sets["users+everyone"] = new[] { users, everyone }; sets["restrictedCode"] = new[] { restrictedCode };
        uint[] flagSets = { 0, 1, 4, 8, 1 | 8, 1 | 4, 4 | 8, 1 | 4 | 8 };
        foreach (uint fl in flagSets)
            foreach (var kv in sets)
            {
                IntPtr arr = IntPtr.Zero; int n = kv.Value.Length; if (n > 0) { arr = Marshal.AllocHGlobal(16 * n); for (int i = 0; i < n; i++) { Marshal.WriteIntPtr(arr, i * 16, kv.Value[i]); Marshal.WriteInt32(arr, i * 16 + 8, 0); Marshal.WriteInt32(arr, i * 16 + 12, 0); } }
                IntPtr nt; bool ok = CreateRestrictedToken(baseTok, fl, 0, IntPtr.Zero, 0, IntPtr.Zero, (uint)n, arr, out nt); int le = Marshal.GetLastWin32Error();
                Console.WriteLine("S6 flags=" + fl + " sids=" + kv.Key + " " + (ok ? "OK" : "FAIL win32=" + le)); if (ok) CloseHandle(nt);
            }
    }

    // S7: which OUTER token shapes can host Codex's inner token (flags 1|4|8, restricting SIDs {capability, logon, everyone})? Only token handles are created; nothing is launched.
    static IntPtr Crt(IntPtr src, uint flags, string[] sids)
    {
        IntPtr arr = IntPtr.Zero; int n = sids.Length; if (n > 0) { arr = Marshal.AllocHGlobal(16 * n); for (int i = 0; i < n; i++) { Marshal.WriteIntPtr(arr, i * 16, SidOf(sids[i])); Marshal.WriteInt32(arr, i * 16 + 8, 0); Marshal.WriteInt32(arr, i * 16 + 12, 0); } }
        IntPtr nt; return CreateRestrictedToken(src, flags, 0, IntPtr.Zero, 0, IntPtr.Zero, (uint)n, arr, out nt) ? nt : IntPtr.Zero;
    }
    static void Variants()
    {
        Console.WriteLine("-- S7 outer-token shapes vs Codex's inner CreateRestrictedToken(1|4|8, {cap,logon,everyone})");
        IntPtr self; OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, out self);
        string[] five = { "S-1-5-12", "S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-4" };
        var outers = new List<KeyValuePair<string, IntPtr>>();
        outers.Add(new KeyValuePair<string, IntPtr>("V0 unrestricted (normal user)", self));
        outers.Add(new KeyValuePair<string, IntPtr>("V1 restricted: DISABLE_MAX_PRIVILEGE + 5 restricting SIDs (the my-centcom identity)", Crt(self, 1, five)));
        outers.Add(new KeyValuePair<string, IntPtr>("V2 NOT restricted: DISABLE_MAX_PRIVILEGE only, no restricting SIDs", Crt(self, 1, new string[0])));
        outers.Add(new KeyValuePair<string, IntPtr>("V3 write-restricted: flag 8 + 5 restricting SIDs", Crt(self, 1 | 8, five)));
        foreach (var o in outers)
        {
            if (o.Value == IntPtr.Zero) { Console.WriteLine("S7 " + o.Key + " : outer creation FAILED win32=" + Marshal.GetLastWin32Error()); continue; }
            IntPtr lg = IntPtr.Zero; IntPtr b = Info(o.Value, 28); if (b != IntPtr.Zero && Marshal.ReadInt32(b) > 0) lg = Marshal.ReadIntPtr(b, 8);
            string lgs; { IntPtr s; ConvertSidToStringSidW(lg, out s); lgs = Marshal.PtrToStringUni(s); LocalFree(s); }
            var rnd = new Random(); string cap = "S-1-5-21-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue) + "-" + rnd.Next(1, int.MaxValue);
            IntPtr inner = Crt(o.Value, 1 | 4 | 8, new[] { cap, lgs, "S-1-1-0" }); int le = Marshal.GetLastWin32Error();
            Console.WriteLine("S7 " + o.Key + " [IsTokenRestricted=" + IsTokenRestricted(o.Value) + "] -> inner " + (inner != IntPtr.Zero ? "OK" : "FAIL win32=" + le));
        }
    }

    // S0: the filesystem calls Rust's std::fs::create_dir_all / metadata / write issue on CODEX_HOME before Codex ever builds a token (cap_sid persistence), as native Win32 calls.
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateDirectoryW(string p, IntPtr sa);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string n, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern uint GetFileAttributesW(string p);
    static void FsStage(string home)
    {
        Console.WriteLine("-- S0 native filesystem replay of Codex's pre-token steps on " + System.IO.Path.GetFileName(home));
        string parent = System.IO.Path.GetDirectoryName(home), sb = System.IO.Path.Combine(home, ".sandbox"), cap = System.IO.Path.Combine(home, "cap_sid-sw073-probe");
        foreach (var p in new[] { home, sb, parent })
        {
            bool ok = CreateDirectoryW(p, IntPtr.Zero); int le = Marshal.GetLastWin32Error();
            Console.WriteLine("S0 CreateDirectoryW(" + (p == home ? "home(existing)" : p == sb ? "home/.sandbox(existing)" : "parent-of-home(existing)") + ") " + (ok ? "OK(created)" : "win32=" + le) + (le == 183 ? " (ALREADY_EXISTS: Rust then needs is_dir() true)" : ""));
        }
        foreach (var p in new[] { home, sb })
        {
            foreach (uint acc in new uint[] { 0, 0x80 })
            {
                IntPtr h = CreateFileW(p, acc, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero); int le = Marshal.GetLastWin32Error(); // OPEN_EXISTING + FILE_FLAG_BACKUP_SEMANTICS (what metadata()/is_dir() use)
                Console.WriteLine("S0 open-for-metadata(" + System.IO.Path.GetFileName(p) + ", access=0x" + acc.ToString("x") + ") " + (h != (IntPtr)(-1) ? "OK" : "FAIL win32=" + le)); if (h != (IntPtr)(-1)) CloseHandle(h);
            }
            uint at = GetFileAttributesW(p); Console.WriteLine("S0 GetFileAttributesW(" + System.IO.Path.GetFileName(p) + ") " + (at == 0xFFFFFFFF ? "FAIL win32=" + Marshal.GetLastWin32Error() : "attrs=0x" + at.ToString("x")));
        }
        // Codex's apply_no_network_to_env -> ensure_denybin creates "<dirs_next::home_dir()>/.sbx-denybin". home_dir() is the Known-Folder profile (NOT the USERPROFILE variable). Only the ACCESS CHECK is
        // performed here (open the real profile directory for FILE_ADD_SUBDIRECTORY); nothing is created or changed.
        string prof = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        IntPtr ph = CreateFileW(prof, 0x4, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero); int lp = Marshal.GetLastWin32Error();
        Console.WriteLine("S0 open(real user profile dir, FILE_ADD_SUBDIRECTORY) [access check only] " + (ph != (IntPtr)(-1) ? "OK (could create .sbx-denybin)" : "DENIED win32=" + lp)); if (ph != (IntPtr)(-1)) CloseHandle(ph);
        IntPtr f = CreateFileW(cap, 0x40000000, 0, IntPtr.Zero, 2, 0x80, IntPtr.Zero); int lf = Marshal.GetLastWin32Error(); // GENERIC_WRITE, CREATE_ALWAYS (fs::write)
        Console.WriteLine("S0 CreateFileW(home/cap_sid, GENERIC_WRITE, CREATE_ALWAYS) " + (f != (IntPtr)(-1) ? "OK" : "FAIL win32=" + lf)); if (f != (IntPtr)(-1)) { CloseHandle(f); System.IO.File.Delete(cap); }
    }

    static void Main(string[] args)
    {
        if (args.Length > 1 && args[0] == "fs") { FsStage(args[1]); return; }
        if (args.Length > 0 && args[0] == "variants") { Variants(); return; }
        Console.WriteLine("SW073_STAGE_PROBE v1");
        IntPtr self; OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out self); TokenFacts("self", self);
        Console.WriteLine("-- S1 OpenProcessToken(self) masks (Codex asks for DUPLICATE|QUERY|ASSIGN_PRIMARY|ADJUST_DEFAULT|ADJUST_SESSIONID|ADJUST_PRIVILEGES)");
        uint[] extra = { 0, TOKEN_DUPLICATE, TOKEN_ASSIGN_PRIMARY, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ADJUST_PRIVILEGES };
        string[] names = { "QUERY", "QUERY|DUPLICATE", "QUERY|ASSIGN_PRIMARY", "QUERY|ADJUST_DEFAULT", "QUERY|ADJUST_SESSIONID", "QUERY|ADJUST_PRIVILEGES" };
        for (int i = 0; i < extra.Length; i++) { IntPtr t = Open(TOKEN_QUERY | extra[i], "S1." + names[i]); if (t != IntPtr.Zero) CloseHandle(t); }
        IntPtr baseTok = Open(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES, "S2 get_current_token_for_restriction(full Codex mask)");
        if (baseTok == IntPtr.Zero) { baseTok = Open(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, "S2b fallback DUPLICATE|QUERY|ASSIGN_PRIMARY"); }
        if (baseTok == IntPtr.Zero) { Console.WriteLine("STOP: no usable base token"); return; }
        IntPtr ro = BuildReadonlyToken(baseTok, false, "readonly");
        if (ro != IntPtr.Zero) TokenFacts("codex-style readonly token", ro);
        Matrix(baseTok);
        if (ro == IntPtr.Zero) { Matrix(baseTok); Console.WriteLine("STOP: token creation failed"); return; }
        Console.WriteLine("-- S4/S5 job, desktop and process creation with the codex-style token");
        IntPtr job = MakeJob();
        Spawn("S4b plain", ro, null, IntPtr.Zero);
        Spawn("S4c desktop=Winsta0\\Default", ro, "Winsta0\\Default", IntPtr.Zero);
        if (job != IntPtr.Zero) Spawn("S4d job-list attribute", ro, "Winsta0\\Default", job);
        // private desktop exactly as Codex's PrivateDesktop::create / shared_private_desktop_for_user: SDDL D:P granting the caller's user SID all access
        IntPtr ub = Info(baseTok, 1); string us; { IntPtr s; ConvertSidToStringSidW(Marshal.ReadIntPtr(ub), out s); us = Marshal.PtrToStringUni(s); LocalFree(s); }
        IntPtr sd; uint sz; bool okd = ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;;0x10000000;;;" + us + ")(A;;GA;;;S-1-5-18)", 1, out sd, out sz);
        var sa = new SECURITY_ATTRIBUTES(); sa.nLength = Marshal.SizeOf(sa); sa.lpSecurityDescriptor = okd ? sd : IntPtr.Zero;
        string dn = "sw073_" + Guid.NewGuid().ToString("N").Substring(0, 12);
        IntPtr dh = CreateDesktopW(dn, IntPtr.Zero, IntPtr.Zero, 0, 0x000F01FF, ref sa); int de = Marshal.GetLastWin32Error();
        Line("S5a CreateDesktopW(private)", dh != IntPtr.Zero, dh != IntPtr.Zero ? null : "win32=" + de);
        if (dh != IntPtr.Zero) { Spawn("S5b private desktop", ro, "Winsta0\\" + dn, job != IntPtr.Zero ? job : IntPtr.Zero); CloseDesktop(dh); }
        Console.WriteLine("SW073_STAGE_PROBE end");
    }
}
