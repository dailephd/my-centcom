// C06 Windows Job-supervised launch helper (SW-046, B03-F). C# 5 (in-box csc.exe); Windows only.
//
// One helper process owns exactly ONE launch and ONE unnamed Job Object. It is not a service, not a broker and not a
// sandbox: it listens on no port, has no shell, no PATH search and no way to run anything but the single pinned
// executable named in the single launch request it accepts on stdin. It never sees a bearer token or an approval proof.
//
// What it does, in order: reads one strictly validated launch request; opens the pinned executable with
// FileShare.Read (so writers, renamers and deleters are refused while the handle is held) and compares its SHA-256 with
// the trusted digest; creates an unnamed Job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and no breakaway flag; creates the
// target CREATE_SUSPENDED with an explicit environment and an explicit inheritable-handle list; re-hashes the file the
// OS actually mapped (QueryFullProcessImageName follows renames); assigns the suspended process to the Job and confirms
// IsProcessInJob; resumes it (the previous suspend count must be exactly 1); relays stdout/stderr as bounded frames;
// on cancel, owner loss or root exit terminates the Job and positively verifies every member by PID AND creation time.
//
// What it does NOT prove: atomic image identity (the owner reaches this helper by path), filesystem write confinement,
// private-database isolation, or behavior/safety of the target. A Job Object restricts none of those.
//
// Wire format (both directions): 'M' 'C' version(1) type(1) length(u32 little endian) payload. length <= 65536.
//   in : 'L' launch (once, first)  payload = fields [tag u8][len u32][utf8]  tags 1 exe, 2 sha256, 3 cwd, 4 arg*, 5 env*
//        'C' cancel (payload empty)
//   out: 'H' held, 'S' started, 'O' stdout bytes, 'E' stderr bytes, 'X' root exit, 'T' tree report, 'F' failure, 'Z' end
// Text payloads are key=value lines. Raw handles, pointers, environment values and paths are never emitted.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace MyCentcom.Supervisor
{
    internal sealed class Fail : Exception
    {
        public readonly string Code; public readonly int Win32;
        public Fail(string code, int win32) : base(code) { Code = code; Win32 = win32; }
    }

    internal static class W
    {
        [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFO { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
        [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public STARTUPINFO si; public IntPtr attrs; }
        [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int pid, tid; }
        [StructLayout(LayoutKind.Sequential)] public struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }
        [StructLayout(LayoutKind.Sequential)] public struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
        [StructLayout(LayoutKind.Sequential)] public struct BASIC_LIMIT { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinWS, MaxWS; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
        [StructLayout(LayoutKind.Sequential)] public struct EXT_LIMIT { public BASIC_LIMIT Basic; public IO_COUNTERS Io; public UIntPtr ProcMem, JobMem, PeakProc, PeakJob; }
        [StructLayout(LayoutKind.Sequential)] public struct ACCOUNTING { public long a, b, c, d; public uint PageFaults, TotalProcesses, ActiveProcesses, TotalTerminated; }
        [StructLayout(LayoutKind.Sequential)] public struct FILETIME { public uint lo, hi; }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
        [DllImport("kernel32.dll")] public static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr CreateJobObjectW(IntPtr sa, string name);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetInformationJobObject(IntPtr job, int cls, ref EXT_LIMIT info, int len);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr proc);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool IsProcessInJob(IntPtr proc, IntPtr job, out bool r);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool QueryInformationJobObject(IntPtr job, int cls, ref ACCOUNTING info, int len, IntPtr ret);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool QueryInformationJobObject(IntPtr job, int cls, IntPtr buf, int len, IntPtr ret);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern int ResumeThread(IntPtr th);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr h, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint acc, bool inh, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetProcessTimes(IntPtr h, out FILETIME c, out FILETIME e, out FILETIME k, out FILETIME u);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint size);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern bool ReadFile(IntPtr h, byte[] buf, uint n, out uint read, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr CreateFileW(string name, uint acc, uint share, ref SECURITY_ATTRIBUTES sa, uint disp, uint fl, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder name, ref int size);
    }

    internal static class Program
    {
        const int MaxFrame = 65536, MaxControlFrames = 1024, Chunk = 16384, MaxArgs = 64, MaxArgvBytes = 16384, MaxEnv = 8, MaxPath = 1024, MaxEnvValue = 2048;
        const uint CREATE_SUSPENDED = 0x4, CREATE_UNICODE_ENVIRONMENT = 0x400, EXTENDED_STARTUPINFO_PRESENT = 0x80000, CREATE_NO_WINDOW = 0x08000000;
        const uint STILL_ACTIVE = 259, WAIT_TIMEOUT = 0x102;
        static readonly UTF8Encoding Strict = new UTF8Encoding(false, true);
        static Stream outStream;
        static readonly object outLock = new object();
        static readonly object stateLock = new object();
        static readonly object termLock = new object();
        static IntPtr job = IntPtr.Zero, hProc = IntPtr.Zero, hThread = IntPtr.Zero;
        static bool cancelFlag, ownerGone, protocolViolation, running, cancelEffective;
        static string cancelReason = "";
        static TermResult term;
#if TESTHOOKS
        static string injectHook = "";
        static IntPtr Hook(string name, IntPtr real) { return injectHook == name ? new IntPtr(-1) : real; }
#else
        static IntPtr Hook(string name, IntPtr real) { return real; }
#endif

        sealed class TermResult { public uint Total, Snapshot, ActiveAfter; public bool AllGone; public long WaitMs; public string Reason; }

        // ---------- framing ----------
        static void Send(byte type, byte[] payload, int off, int len)
        {
            lock (outLock)
            {
                try
                {
                    byte[] h = new byte[8]; h[0] = (byte)'M'; h[1] = (byte)'C'; h[2] = 1; h[3] = type;
                    h[4] = (byte)(len & 255); h[5] = (byte)((len >> 8) & 255); h[6] = (byte)((len >> 16) & 255); h[7] = (byte)((len >> 24) & 255);
                    outStream.Write(h, 0, 8); if (len > 0) outStream.Write(payload, off, len); outStream.Flush();
                }
                catch (IOException) { OwnerLost("stdout-closed"); }
            }
        }
        static void SendText(byte type, string text) { byte[] b = Encoding.UTF8.GetBytes(text); Send(type, b, 0, b.Length); }

        static bool ReadExact(Stream s, byte[] buf, int n, bool allowCleanEof)
        {
            int got = 0;
            while (got < n) { int r = s.Read(buf, got, n - got); if (r <= 0) { if (got == 0 && allowCleanEof) return false; throw new Fail("FRAME_TRUNCATED", 0); } got += r; }
            return true;
        }
        // returns false on clean EOF at a frame boundary
        static bool ReadFrame(Stream s, out byte type, out byte[] payload)
        {
            type = 0; payload = null; byte[] h = new byte[8];
            if (!ReadExact(s, h, 8, true)) return false;
            if (h[0] != (byte)'M' || h[1] != (byte)'C') throw new Fail("BAD_MAGIC", 0);
            if (h[2] != 1) throw new Fail("BAD_VERSION", 0);
            long len = (long)h[4] | ((long)h[5] << 8) | ((long)h[6] << 16) | ((long)h[7] << 24);
            if (len < 0 || len > MaxFrame) throw new Fail("FRAME_TOO_LARGE", 0);
            type = h[3]; payload = new byte[len]; if (len > 0) ReadExact(s, payload, (int)len, false);
            return true;
        }

        // ---------- request ----------
        sealed class Request { public string Exe, Sha, Cwd; public List<string> Args = new List<string>(); public List<string[]> Env = new List<string[]>(); }

        static string Clean(byte[] b, int max)
        {
            string s;
            try { s = Strict.GetString(b); } catch (ArgumentException) { throw new Fail("REQUEST_INVALID", 0); }
            if (s.Length > max) throw new Fail("REQUEST_INVALID", 0);
            foreach (char c in s) if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) throw new Fail("REQUEST_INVALID", 0);
            return s;
        }
        static string AbsPath(string p)
        {
            // Drive-letter form only; no '/', no ':' after the drive (alternate data streams), no wildcard or reserved characters.
            if (p.Length == 0 || !Regex.IsMatch(p, @"^[A-Za-z]:\\[^<>:""/|?*]*$")) throw new Fail("REQUEST_INVALID", 0);
            foreach (string part in p.Split('\\')) if (part == "." || part == "..") throw new Fail("REQUEST_INVALID", 0);
            return p;
        }
        static Request Parse(byte[] p)
        {
            Request r = new Request(); int i = 0, argBytes = 0;
            while (i < p.Length)
            {
                if (p.Length - i < 5) throw new Fail("REQUEST_INVALID", 0);
                byte tag = p[i]; long len = (long)p[i + 1] | ((long)p[i + 2] << 8) | ((long)p[i + 3] << 16) | ((long)p[i + 4] << 24); i += 5;
                if (len < 0 || len > p.Length - i) throw new Fail("REQUEST_INVALID", 0);
                byte[] v = new byte[len]; Buffer.BlockCopy(p, i, v, 0, (int)len); i += (int)len;
                switch (tag)
                {
                    case 1: if (r.Exe != null) throw new Fail("REQUEST_INVALID", 0); r.Exe = AbsPath(Clean(v, MaxPath)); break;
                    case 2: if (r.Sha != null) throw new Fail("REQUEST_INVALID", 0); r.Sha = Clean(v, 64); if (!Regex.IsMatch(r.Sha, "^[0-9a-fA-F]{64}$")) throw new Fail("REQUEST_INVALID", 0); break;
                    case 3: if (r.Cwd != null) throw new Fail("REQUEST_INVALID", 0); r.Cwd = AbsPath(Clean(v, MaxPath)); break;
                    case 4:
                        if (r.Args.Count >= MaxArgs) throw new Fail("REQUEST_INVALID", 0);
                        string a = Clean(v, MaxArgvBytes); argBytes += Encoding.UTF8.GetByteCount(a) + 1; if (argBytes > MaxArgvBytes) throw new Fail("REQUEST_INVALID", 0);
                        r.Args.Add(a); break;
                    case 5:
                        if (r.Env.Count >= MaxEnv) throw new Fail("REQUEST_INVALID", 0);
                        string kv = Clean(v, MaxEnvValue + 64); int eq = kv.IndexOf('=');
                        if (eq < 1 || !Regex.IsMatch(kv.Substring(0, eq), "^[A-Za-z_][A-Za-z0-9_]*$") || kv.Length - eq - 1 > MaxEnvValue || kv.Length - eq - 1 < 1) throw new Fail("REQUEST_INVALID", 0);
                        foreach (string[] e in r.Env) if (string.Equals(e[0], kv.Substring(0, eq), StringComparison.OrdinalIgnoreCase)) throw new Fail("REQUEST_INVALID", 0);
                        r.Env.Add(new string[] { kv.Substring(0, eq), kv.Substring(eq + 1) }); break;
#if TESTHOOKS
                    case 9: injectHook = Clean(v, 64); break;
#endif
                    default: throw new Fail("REQUEST_INVALID", 0);
                }
            }
            if (r.Exe == null || r.Sha == null || r.Cwd == null) throw new Fail("REQUEST_INVALID", 0);
            return r;
        }

        // ---------- helpers ----------
        static void AppendArg(StringBuilder sb, string a)
        {
            if (a.Length > 0 && a.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) { sb.Append(a); return; }
            sb.Append('"'); int bs = 0;
            foreach (char c in a)
            {
                if (c == '\\') bs++;
                else if (c == '"') { sb.Append('\\', bs * 2 + 1); sb.Append('"'); bs = 0; }
                else { sb.Append('\\', bs); bs = 0; sb.Append(c); }
            }
            sb.Append('\\', bs * 2); sb.Append('"');
        }
        static string Hex(byte[] b) { StringBuilder sb = new StringBuilder(); foreach (byte x in b) sb.Append(x.ToString("x2")); return sb.ToString(); }
        static string HashStream(Stream s) { using (SHA256 sha = SHA256.Create()) return Hex(sha.ComputeHash(s)); }
        static ulong CreateTime(int pid, out bool ok)
        {
            ok = false; IntPtr h = W.OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return 0;
            W.FILETIME c, e, k, u; bool r = W.GetProcessTimes(h, out c, out e, out k, out u); W.CloseHandle(h); ok = r;
            return r ? (((ulong)c.hi << 32) | c.lo) : 0;
        }
        static bool Alive(int pid, ulong ft)
        {
            IntPtr h = W.OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return false;
            W.FILETIME c, e, k, u; bool ok = W.GetProcessTimes(h, out c, out e, out k, out u); uint code; bool g = W.GetExitCodeProcess(h, out code); W.CloseHandle(h);
            return ok && g && code == STILL_ACTIVE && ((((ulong)c.hi << 32) | c.lo) == ft);
        }
        static List<int> JobPids()
        {
            int len = 8 + 8 * 512; IntPtr buf = Marshal.AllocHGlobal(len); List<int> l = new List<int>();
            if (W.QueryInformationJobObject(job, 3, buf, len, IntPtr.Zero)) { int n = Marshal.ReadInt32(buf, 4); for (int i = 0; i < n; i++) l.Add((int)Marshal.ReadInt64(buf, 8 + i * 8)); }
            Marshal.FreeHGlobal(buf); return l;
        }
        static W.ACCOUNTING Accounting() { W.ACCOUNTING a = new W.ACCOUNTING(); if (!W.QueryInformationJobObject(job, 1, ref a, Marshal.SizeOf(a), IntPtr.Zero)) { a.ActiveProcesses = 0xFFFFFFFF; a.TotalProcesses = 0xFFFFFFFF; } return a; }

        // Snapshot every Job member with PID + creation time, terminate the Job, then poll until every one is gone.
        static TermResult Terminate(string why)
        {
            lock (termLock)
            {
                if (term != null) return term;
                TermResult r = new TermResult(); r.Reason = why;
                List<KeyValuePair<int, ulong>> ids = new List<KeyValuePair<int, ulong>>();
                foreach (int pid in JobPids()) { bool ok; ulong ft = CreateTime(pid, out ok); if (ok) ids.Add(new KeyValuePair<int, ulong>(pid, ft)); }
                W.ACCOUNTING a = Accounting(); r.Total = a.TotalProcesses; r.Snapshot = (uint)ids.Count;
                bool killed = W.TerminateJobObject(job, 1);
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew(); bool gone = false;
                while (sw.ElapsedMilliseconds < 5000)
                {
                    gone = true; foreach (KeyValuePair<int, ulong> kv in ids) if (Alive(kv.Key, kv.Value)) { gone = false; break; }
                    if (gone && Accounting().ActiveProcesses == 0) break; gone = false; Thread.Sleep(20);
                }
                r.ActiveAfter = Accounting().ActiveProcesses; r.WaitMs = sw.ElapsedMilliseconds;
                r.AllGone = killed && gone && r.ActiveAfter == 0;
                term = r; return r;
            }
        }
        static void OwnerLost(string why)
        {
            lock (stateLock) { ownerGone = true; cancelFlag = true; if (cancelReason.Length == 0) cancelReason = why; }
            if (running && job != IntPtr.Zero) Terminate(why);
        }

        static void Reader(object o)
        {
            object[] st = (object[])o; IntPtr h = (IntPtr)st[0]; byte type = (byte)st[1]; byte[] buf = new byte[Chunk]; uint n;
            while (W.ReadFile(h, buf, (uint)buf.Length, out n, IntPtr.Zero) && n > 0) Send(type, buf, 0, (int)n); // blocking write = backpressure
        }

        static void Control(object o)
        {
            Stream sin = (Stream)o; int count = 0;
            try
            {
                for (;;)
                {
                    byte t; byte[] p;
                    if (!ReadFrame(sin, out t, out p)) { OwnerLost("owner-eof"); return; }
                    if (++count > MaxControlFrames) throw new Fail("TOO_MANY_FRAMES", 0);
                    if (t != (byte)'C' || p.Length != 0) throw new Fail("UNKNOWN_FRAME", 0);
                    bool doKill;
                    lock (stateLock) { cancelFlag = true; if (cancelReason.Length == 0) cancelReason = "cancel"; doKill = running; }
                    if (doKill) { if (W.WaitForSingleObject(hProc, 0) == WAIT_TIMEOUT) cancelEffective = true; Terminate("cancel"); }
                }
            }
            catch (Fail) { lock (stateLock) { protocolViolation = true; } OwnerLost("protocol-violation"); }
            catch (IOException) { OwnerLost("owner-io"); }
        }

        static int FailOut(string code, int win32)
        {
            SendText((byte)'F', "code=" + code + "\nwin32=" + win32 + "\n"); SendText((byte)'Z', "ok=0\n"); return 1;
        }

        // ---------- main ----------
        static int Main(string[] args)
        {
#if TESTHOOKS
            if (args.Length > 0) return TestModes.Run(args);
#endif
            if (args.Length != 0) return 2;
            outStream = Console.OpenStandardOutput(); Stream sin = Console.OpenStandardInput();
            Request req;
            try
            {
                byte t; byte[] p;
                if (!ReadFrame(sin, out t, out p) || t != (byte)'L') return FailOut("PROTOCOL_ERROR", 0);
                req = Parse(p);
            }
            catch (Fail f) { return FailOut(f.Code, f.Win32); }
            Thread ctl = new Thread(Control); ctl.IsBackground = true; ctl.Start(sin);
            int rc;
            try { rc = Launch(req); }
            catch (Fail f)
            {
                CleanupFailedLaunch();
                rc = FailOut(f.Code, f.Win32);
            }
            if (job != IntPtr.Zero) W.CloseHandle(job);
            Environment.Exit(rc); return rc;
        }

        static void CleanupFailedLaunch()
        {
            if (hProc != IntPtr.Zero && !running)
            {
                W.TerminateProcess(hProc, 1);
                if (W.WaitForSingleObject(hProc, 3000) != 0) SendText((byte)'F', "code=CLEANUP_UNCONFIRMED\nwin32=0\n");
            }
        }

        static int Launch(Request req)
        {
            FileStream hold = null;
            try { hold = new FileStream(req.Exe, FileMode.Open, FileAccess.Read, FileShare.Read); }
            catch (Exception) { throw new Fail("EXECUTABLE_UNREADABLE", Marshal.GetLastWin32Error()); }
            using (hold)
            {
                if (!string.Equals(HashStream(hold), req.Sha, StringComparison.OrdinalIgnoreCase)) throw new Fail("EXECUTABLE_DIGEST_MISMATCH", 0);
                SendText((byte)'H', "digestPrecheck=1\nshareMode=read-only\n");
#if TESTHOOKS
                if (injectHook.StartsWith("pause-after-hold:")) Thread.Sleep(int.Parse(injectHook.Substring(17)));
#endif
                IntPtr invalid = new IntPtr(-1);
                job = W.CreateJobObjectW(IntPtr.Zero, null);
                if (job == IntPtr.Zero) throw new Fail("JOB_CREATE_FAILED", Marshal.GetLastWin32Error());
                W.EXT_LIMIT li = new W.EXT_LIMIT(); li.Basic.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE only; no BREAKAWAY_OK / SILENT_BREAKAWAY_OK
#if TESTHOOKS
                IntPtr setTarget = Hook("job-set-invalid", job);
#else
                IntPtr setTarget = job;
#endif
                if (!W.SetInformationJobObject(setTarget, 9, ref li, Marshal.SizeOf(li))) throw new Fail("JOB_LIMIT_FAILED", Marshal.GetLastWin32Error());

                W.SECURITY_ATTRIBUTES sa = new W.SECURITY_ATTRIBUTES(); sa.nLength = Marshal.SizeOf(sa); sa.bInheritHandle = 1;
                IntPtr outR, outW, errR, errW;
                if (!W.CreatePipe(out outR, out outW, ref sa, 0)) throw new Fail("PIPE_FAILED", Marshal.GetLastWin32Error());
                if (!W.CreatePipe(out errR, out errW, ref sa, 0)) throw new Fail("PIPE_FAILED", Marshal.GetLastWin32Error());
                W.SetHandleInformation(outR, 1, 0); W.SetHandleInformation(errR, 1, 0);
                IntPtr nul = W.CreateFileW("NUL", 0x80000000, 3, ref sa, 3, 0x80, IntPtr.Zero);
                if (nul == invalid) throw new Fail("NUL_FAILED", Marshal.GetLastWin32Error());

                W.STARTUPINFOEX six = new W.STARTUPINFOEX(); six.si.cb = Marshal.SizeOf(typeof(W.STARTUPINFOEX));
                six.si.dwFlags = 0x100; six.si.hStdInput = nul; six.si.hStdOutput = outW; six.si.hStdError = errW;
                IntPtr sz = IntPtr.Zero; W.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref sz);
                IntPtr al = Marshal.AllocHGlobal(sz);
                if (!W.InitializeProcThreadAttributeList(al, 1, 0, ref sz)) throw new Fail("ATTR_FAILED", Marshal.GetLastWin32Error());
                IntPtr hl = Marshal.AllocHGlobal(24); Marshal.WriteIntPtr(hl, 0, nul); Marshal.WriteIntPtr(hl, 8, outW); Marshal.WriteIntPtr(hl, 16, errW);
                if (!W.UpdateProcThreadAttribute(al, 0, (IntPtr)0x00020002, hl, (IntPtr)24, IntPtr.Zero, IntPtr.Zero)) throw new Fail("ATTR_FAILED", Marshal.GetLastWin32Error());
                six.attrs = al;

                StringBuilder cmd = new StringBuilder(); AppendArg(cmd, req.Exe); foreach (string a in req.Args) { cmd.Append(' '); AppendArg(cmd, a); }
                req.Env.Sort(delegate (string[] x, string[] y) { return string.Compare(x[0], y[0], StringComparison.OrdinalIgnoreCase); });
                StringBuilder env = new StringBuilder(); foreach (string[] e in req.Env) { env.Append(e[0]); env.Append('='); env.Append(e[1]); env.Append('\0'); } env.Append('\0');
                IntPtr envp = Marshal.StringToHGlobalUni(env.ToString());

                W.PROCESS_INFORMATION pi;
                bool ok = W.CreateProcessW(req.Exe, cmd, IntPtr.Zero, IntPtr.Zero, true, CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, envp, req.Cwd, ref six, out pi);
                int le = Marshal.GetLastWin32Error();
                W.CloseHandle(outW); W.CloseHandle(errW); W.CloseHandle(nul); W.DeleteProcThreadAttributeList(al);
                if (!ok) throw new Fail("CREATE_PROCESS_FAILED", le);
                hProc = pi.hProcess; hThread = pi.hThread;

                // The file the OS actually mapped must still be the pinned bytes (the reported path follows renames).
                StringBuilder img = new StringBuilder(1024); int isz = img.Capacity;
                if (!W.QueryFullProcessImageNameW(hProc, 0, img, ref isz)) throw new Fail("IMAGE_QUERY_FAILED", Marshal.GetLastWin32Error());
                if (!string.Equals(img.ToString(), req.Exe, StringComparison.OrdinalIgnoreCase)) throw new Fail("IMAGE_PATH_CHANGED", 0);
                string mapped;
                try { using (FileStream f2 = new FileStream(img.ToString(), FileMode.Open, FileAccess.Read, FileShare.Read)) mapped = HashStream(f2); }
                catch (Exception) { throw new Fail("IMAGE_UNREADABLE", 0); }
                if (!string.Equals(mapped, req.Sha, StringComparison.OrdinalIgnoreCase)) throw new Fail("IMAGE_DIGEST_MISMATCH", 0);

#if TESTHOOKS
                IntPtr assignTarget = Hook("assign-invalid-job", job);
#else
                IntPtr assignTarget = job;
#endif
                if (!W.AssignProcessToJobObject(assignTarget, hProc)) throw new Fail("ASSIGN_FAILED", Marshal.GetLastWin32Error());
                bool inJob; if (!W.IsProcessInJob(hProc, job, out inJob)) throw new Fail("JOB_MEMBERSHIP_UNCONFIRMED", Marshal.GetLastWin32Error());
                if (!inJob) throw new Fail("JOB_MEMBERSHIP_UNCONFIRMED", 0);
                uint activeBefore = Accounting().ActiveProcesses;

                bool abortCancel; int prev;
                lock (stateLock)
                {
                    abortCancel = cancelFlag;
                    if (abortCancel) prev = 0;
                    else
                    {
#if TESTHOOKS
                        prev = W.ResumeThread(Hook("resume-invalid-thread", hThread));
#else
                        prev = W.ResumeThread(hThread);
#endif
                        if (prev == 1) running = true;
                    }
                }
                if (abortCancel) throw new Fail("CANCELLED_BEFORE_RESUME", 0);
                if (prev == -1) throw new Fail("RESUME_FAILED", Marshal.GetLastWin32Error());
                if (prev != 1) { Terminate("resume-anomaly"); throw new Fail("RESUME_UNEXPECTED_COUNT", prev); }

                bool tok; ulong ft = CreateTime(pi.pid, out tok);
                SendText((byte)'S', "pid=" + pi.pid + "\ncreateTime=" + ft + "\nassignedBeforeResume=1\ninJobConfirmed=1\nresumePrevCount=1\nactiveBeforeResume=" + activeBefore + "\nimageVerified=1\ndigestPrecheck=1\n");

                Thread to = new Thread(Reader); Thread te = new Thread(Reader);
                to.Start(new object[] { outR, (byte)'O' }); te.Start(new object[] { errR, (byte)'E' });

                W.WaitForSingleObject(hProc, 0xFFFFFFFF);
                uint code; W.GetExitCodeProcess(hProc, out code);
                TermResult tr = Terminate(cancelReason.Length > 0 ? cancelReason : "root-exit"); // also removes any descendants still running
                bool j1 = to.Join(5000), j2 = te.Join(5000);
                bool cancelled, owner, proto; lock (stateLock) { cancelled = cancelEffective; owner = ownerGone; proto = protocolViolation; }
                SendText((byte)'X', "exitCode=" + code + "\ncancelled=" + (cancelled ? 1 : 0) + "\nownerGone=" + (owner ? 1 : 0) + "\nprotocolViolation=" + (proto ? 1 : 0) + "\nreadersJoined=" + ((j1 && j2) ? 1 : 0) + "\n");
                SendText((byte)'T', "total=" + tr.Total + "\nsnapshot=" + tr.Snapshot + "\nallGone=" + (tr.AllGone ? 1 : 0) + "\nactiveAfter=" + tr.ActiveAfter + "\nwaitMs=" + tr.WaitMs + "\nreason=" + tr.Reason + "\n");
                SendText((byte)'Z', "ok=1\n");
                return 0;
            }
        }
    }

#if TESTHOOKS
    // TEST-ONLY native fixture modes. Compiled only into the separate test-hooks build; the production build has none.
    internal static class TestModes
    {
        public static int Run(string[] a)
        {
            switch (a[0])
            {
                case "breakaway": // breakaway <dir>
                {
                    bool inJob; W.IsProcessInJob(W.GetCurrentProcess(), IntPtr.Zero, out inJob);
                    W.STARTUPINFOEX si = new W.STARTUPINFOEX(); si.si.cb = Marshal.SizeOf(typeof(W.STARTUPINFOEX)); W.PROCESS_INFORMATION pi;
                    string self = System.Reflection.Assembly.GetExecutingAssembly().Location;
                    bool ok = W.CreateProcessW(self, new StringBuilder("\"" + self + "\" sleep 3000"), IntPtr.Zero, IntPtr.Zero, false, 0x01000000 | 0x8, IntPtr.Zero, null, ref si, out pi);
                    int le = Marshal.GetLastWin32Error();
                    File.WriteAllText(Path.Combine(a[1], "breakaway.txt"), "inJob=" + inJob + " breakaway=" + (ok ? "SUCCEEDED" : "FAILED win32=" + le));
                    return 0;
                }
                case "sleep": Thread.Sleep(int.Parse(a[1])); return 0;
                case "handles": // handles <dir>: census of handle types visible to this process
                {
                    SortedDictionary<string, int> counts = new SortedDictionary<string, int>();
                    for (int h = 4; h < 20000; h += 4)
                    {
                        uint fl; if (!GetHandleInformation(new IntPtr(h), out fl)) continue;
                        int need; IntPtr buf = Marshal.AllocHGlobal(1024); string tn = "?";
                        if (NtQueryObject(new IntPtr(h), 2, buf, 1024, out need) == 0) { int len = Marshal.ReadInt16(buf, 0); IntPtr sp = Marshal.ReadIntPtr(buf, 8); if (sp != IntPtr.Zero && len > 0) tn = Marshal.PtrToStringUni(sp, len / 2); }
                        Marshal.FreeHGlobal(buf); int c; counts.TryGetValue(tn, out c); counts[tn] = c + 1;
                    }
                    StringBuilder sb = new StringBuilder(); foreach (KeyValuePair<string, int> kv in counts) sb.Append(kv.Key + "=" + kv.Value + ";");
                    File.WriteAllText(Path.Combine(a[1], "handles.txt"), sb.ToString()); return 0;
                }
            }
            return 2;
        }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetHandleInformation(IntPtr h, out uint flags);
        [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr h, int cls, IntPtr buf, int len, out int ret);
    }
#endif
}
