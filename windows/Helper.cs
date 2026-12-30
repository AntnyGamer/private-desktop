using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;

class Helper {
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int processId);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetConsoleMode(IntPtr handle, out uint mode);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetConsoleMode(IntPtr handle, uint mode);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool WriteConsoleW(IntPtr handle, string buffer, uint count, out uint written, IntPtr reserved);
    [DllImport("kernel32.dll")] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, IntPtr data, int size);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll")] static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out Tag data, uint bytes);
    [StructLayout(LayoutKind.Sequential)] struct Tag { public uint attributes, tag; }

    // The owner joins before starting descendants. Its job handle is non-inheritable.
    static void OwnJob() {
        if (IntPtr.Size != 8) throw new InvalidOperationException();
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        byte[] limits = new byte[144]; // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, win64
        IntPtr buffer = Marshal.AllocHGlobal(limits.Length);
        Marshal.Copy(limits, 0, buffer, limits.Length);
        Marshal.WriteInt32(buffer, 16, 0x2000); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        bool ok = job != IntPtr.Zero && SetInformationJobObject(job, 9, buffer, limits.Length)
            && AssignProcessToJobObject(job, Process.GetCurrentProcess().Handle);
        Marshal.FreeHGlobal(buffer);
        if (!ok) throw new InvalidOperationException();
    }

    // Hold each ancestor against rename/deletion. Inspect the opened object itself,
    // including non-symlink reparse tags. The parent owns this process via stdin.
    static bool HoldDirectory(string path, List<SafeFileHandle> held) {
        if (path.Length < 3 || !Char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\') return false;
        string p = @"\\?\" + path.Substring(0, 2);
        foreach (string part in path.Substring(3).Split('\\')) {
            if (part.Length == 0) continue;
            if (part == "." || part == ".." || part.IndexOfAny(new[]{'/', ':', '\0'}) >= 0) return false;
            p += "\\" + part;
            var h = CreateFile(p, 0x80, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            held.Add(h);
            Tag tag;
            if (h.IsInvalid || !GetFileInformationByHandleEx(h, 9, out tag, 8)
                || (tag.attributes & 0x410) != 0x10) return false;
        }
        return true;
    }
    static int Guard(bool sequential) {
        var held = new List<SafeFileHandle>();
        try {
            string line;
            while ((line = Console.ReadLine()) != null) {
                // A scan has at most one directory in use. It sends the next
                // path only after enumeration and all guarded reads finish.
                if (sequential) {
                    foreach (var handle in held) handle.Dispose();
                    held.Clear();
                    if (line.Length == 0) {
                        Console.WriteLine("released");
                        Console.Out.Flush();
                        continue;
                    }
                    bool ok = true;
                    foreach (string part in line.Split('|')) {
                        if (part.Length == 0 || !HoldDirectory(part, held)) { ok = false; break; }
                    }
                    if (!ok) {
                        foreach (var handle in held) handle.Dispose();
                        held.Clear();
                    }
                    Console.WriteLine(ok ? "ready" : "unavailable");
                    Console.Out.Flush();
                    continue;
                }
                if (line == "") {
                    Console.WriteLine("ready");
                    Console.Out.Flush();
                    Console.ReadLine();
                    return 0;
                }
                if (!HoldDirectory(line,held)) return 1;
            }
            return sequential ? 0 : 1;
        } finally { foreach (var h in held) h.Dispose(); }
    }

    static int Protect(bool encrypt) {
        string input=Console.In.ReadToEnd();
        if(input.Length==0 || input.Length>16384)return 1;
        if(encrypt) {
            byte[] data=System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes(input),null,System.Security.Cryptography.DataProtectionScope.CurrentUser);
            Console.Write(Convert.ToBase64String(data));
        } else {
            byte[] data=System.Security.Cryptography.ProtectedData.Unprotect(Convert.FromBase64String(input),null,System.Security.Cryptography.DataProtectionScope.CurrentUser);
            Console.Write(Encoding.UTF8.GetString(data));
            Array.Clear(data,0,data.Length);
        }
        return 0;
    }

    static async System.Threading.Tasks.Task Pump(Stream source, Stream destination) {
        var data = new byte[16384];
        int count;
        while ((count = await source.ReadAsync(data, 0, data.Length)) > 0) {
            await destination.WriteAsync(data, 0, count);
            await destination.FlushAsync();
        }
    }
    // The connection worker receives only credentials at startup. Console commands
    // belong to the helper and never enter the worker's credential pipe.
    // Launch the UI via the existing desktop shell (explorer.exe) so it runs
    // outside PrivatePC-v2.exe's kill-on-job-close job object without enabling
    // breakaway for child terminal processes.
    static bool FocusExistingManager(string app) {
        try {
            string suffix;
            using (var sha = System.Security.Cryptography.SHA256.Create())
                suffix = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(app).ToUpperInvariant()))).Replace('/', '_');
            using (var existing = System.Threading.EventWaitHandle.OpenExisting(@"Local\PrivateDesktopManager-" + suffix + "-show")) {
                existing.Set();
                return true;
            }
        } catch { return false; }
    }
    static bool LaunchDetached(string app, string arguments = "") {
        string dir = Path.GetDirectoryName(app);
        // Grant foreground transfer right from the active terminal console so the UI opens above it.
        try { AllowSetForegroundWindow(-1 /* ASFW_ANY */); } catch {}
        if (FocusExistingManager(app)) return true;
        try {
            var shellWindowsType = Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"), false);
            if (shellWindowsType != null) {
                object shellWindows = Activator.CreateInstance(shellWindowsType);
                try {
                    object empty = Type.Missing;
                    int hwnd = 0;
                    object[] args = new object[] { 0, empty, 8 /* SWC_DESKTOP */, hwnd, 1 /* SWFO_NEEDDISPATCH */ };
                    var mods = new System.Reflection.ParameterModifier(5);
                    mods[3] = true;
                    object desktop = shellWindowsType.InvokeMember("FindWindowSW", System.Reflection.BindingFlags.InvokeMethod, null, shellWindows, args, new[] { mods }, null, null);
                    if (desktop != null) {
                        object doc = desktop.GetType().InvokeMember("Document", System.Reflection.BindingFlags.GetProperty, null, desktop, null);
                        object appObj = doc.GetType().InvokeMember("Application", System.Reflection.BindingFlags.GetProperty, null, doc, null);
                        appObj.GetType().InvokeMember("ShellExecute", System.Reflection.BindingFlags.InvokeMethod, null, appObj, new object[] { app, arguments, dir, "open", 1 });
                        return true;
                    }
                } finally {
                    if (shellWindows != null && Marshal.IsComObject(shellWindows)) Marshal.ReleaseComObject(shellWindows);
                }
            }
        } catch {}
        try {
            string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (File.Exists(explorer)) {
                Process.Start(new ProcessStartInfo(explorer, "\"" + app + "\"") { UseShellExecute = false });
                return true;
            }
        } catch {}
        return false;
    }
    static void ConsoleCommands() {
        uint mode;
        using (var handle = CreateFile("CONIN$", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (handle.IsInvalid || !GetConsoleMode(handle.DangerousGetHandle(), out mode)) return;
            using (var reader = new StreamReader(new FileStream(handle, FileAccess.Read), Console.InputEncoding)) {
                Console.WriteLine("Type ui and press Enter to open Private Desktop.");
                string line;
                while ((line = reader.ReadLine()) != null) {
                    if (line.Trim().Equals("ui", StringComparison.OrdinalIgnoreCase)) {
                        try {
                            var app = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "Private Desktop.exe"));
                            if (!File.Exists(app)) throw new FileNotFoundException();
                            if (!LaunchDetached(app, "--keep-open")) Console.Error.WriteLine("Could not open the Private Desktop window detached from this session.");
                        } catch { Console.Error.WriteLine("Could not open the Private Desktop window."); }
                    } else if (line.Trim().Length != 0) {
                        Console.WriteLine("Unknown command. Type ui and press Enter to open Private Desktop.");
                    }
                }
            }
        }
    }
    // Node writes UTF-8 to its pipes. A legacy Windows console's byte-oriented
    // output uses its OEM code page; write Unicode directly to a real console.
    // Redirected streams and terminal-session protocol bytes are kept unchanged.
    static async System.Threading.Tasks.Task PumpOutput(Stream source, bool error, bool diagnosticConsole) {
        IntPtr handle = GetStdHandle(error ? -12 : -11);
        uint mode;
        if (!diagnosticConsole || !GetConsoleMode(handle, out mode)) {
            await Pump(source, error ? Console.OpenStandardError() : Console.OpenStandardOutput());
            return;
        }
        using (var reader = new StreamReader(source, new UTF8Encoding(false), false, 4096, true)) {
            char[] chars = new char[4096];
            int pending = 0, n;
            while ((n = await reader.ReadAsync(chars, pending, chars.Length - pending)) > 0) {
                int count = n + pending;
                pending = char.IsHighSurrogate(chars[count - 1]) ? 1 : 0;
                WriteUnicode(handle, new string(chars, 0, count - pending));
                if (pending != 0) chars[0] = chars[count - 1];
            }
            if (pending != 0) WriteUnicode(handle, "\uFFFD");
        }
    }
    static void WriteUnicode(IntPtr handle, string text) {
        int offset = 0;
        while (offset < text.Length) {
            uint written;
            if (!WriteConsoleW(handle, text.Substring(offset), (uint)(text.Length - offset), out written, IntPtr.Zero)
                || written == 0 || written > text.Length - offset) throw new IOException("Could not write console output.");
            offset += (int)written;
        }
    }
    // A scheduled task may terminate PowerShell without running its finally
    // block. Hold the actual launcher process handle, not just a recyclable PID.
    static void WatchLauncher(string[] launch) {
        int pid;
        long ticks;
        if (launch.Length != 3 || !int.TryParse(launch[1], out pid) || !long.TryParse(launch[2], out ticks))
            throw new InvalidOperationException("Missing launcher identity.");
        var parent = Process.GetProcessById(pid);
        try {
            // Reading Handle first retains a handle even if that process exits.
            IntPtr handle = parent.Handle;
            if (handle == IntPtr.Zero || parent.StartTime.ToUniversalTime().Ticks != ticks || parent.HasExited)
                throw new InvalidOperationException("Launcher has exited or changed.");
        } catch { parent.Dispose(); throw; }
        var watcher = new System.Threading.Thread(delegate() {
            try { parent.WaitForExit(); }
            finally {
                parent.Dispose();
                // The helper owns a kill-on-close job containing all descendants.
                Environment.Exit(0);
            }
        });
        watcher.IsBackground = true;
        watcher.Start();
    }
    static bool EnableConsoleColors() {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"))) return false;
        IntPtr handle = GetStdHandle(-11);
        uint mode;
        if (!GetConsoleMode(handle, out mode)) return false;
        const uint enableVt = 0x0004;
        if ((mode & enableVt) != 0) return true;
        return SetConsoleMode(handle, mode | enableVt);
    }
    static int Run(string program, string args, string[] launcher = null, string directory = null, bool standaloneConsole = false) {
        OwnJob();
        if (launcher != null) WatchLauncher(launcher);
        bool diagnosticConsole = launcher != null || standaloneConsole;
        if (standaloneConsole) {
            try { Console.Title = "Private Desktop: ChatGPT access"; } catch {}
        }
        var info = new ProcessStartInfo(program, args) {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        if (diagnosticConsole && EnableConsoleColors()) {
            info.EnvironmentVariables["PRIVATE_PC_CONSOLE_COLOR"] = "1";
        }
        if (standaloneConsole) {
            info.EnvironmentVariables.Remove("NODE_OPTIONS");
            info.EnvironmentVariables.Remove("NODE_PATH");
        }
        // Start the worker from a trusted folder and hold every ancestor of
        // the requested working directory until Windows has created the child.
        Process child;
        var held = new List<SafeFileHandle>();
        try {
            if (directory != null) {
                if (!HoldDirectory(directory,held)) return 2;
                info.WorkingDirectory = directory;
            }
            child = Process.Start(info);
        } finally { foreach (var handle in held) handle.Dispose(); }
        using (var p = child) {
            // This byte precedes all child stderr. A failed guard or launch
            // cannot be confused with an exit code from a running command.
            if (directory != null) {
                var handshake = Console.OpenStandardError();
                handshake.WriteByte(1);
                handshake.Flush();
            }
            var output = PumpOutput(p.StandardOutput.BaseStream, false, diagnosticConsole);
            var error = PumpOutput(p.StandardError.BaseStream, true, diagnosticConsole);
            if (standaloneConsole) {
                try { p.StandardInput.Close(); } catch {}
                System.Threading.Tasks.Task.Run(delegate { ConsoleCommands(); });
            } else {
                System.Threading.Tasks.Task.Run(async delegate {
                    try { await Pump(Console.OpenStandardInput(), p.StandardInput.BaseStream); }
                    catch {} finally { try { p.StandardInput.Close(); } catch {} }
                    if (diagnosticConsole) ConsoleCommands();
                });
            }
            p.WaitForExit();
            try { System.Threading.Tasks.Task.WaitAll(new [] {output, error}, 5000); } catch {}
            return p.ExitCode;
        }
    }
    static void AppendJsonString(StringBuilder sb, string value) {
        sb.Append('"');
        foreach (char c in value) {
            switch (c) {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 32) sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }
    static int ListProcesses() {
        var sb = new StringBuilder(16384);
        sb.Append('[');
        bool first = true;
        foreach (var p in Process.GetProcesses()) {
            using (p) {
                int id;
                string name;
                long mem;
                double? cpu = null;
                try { id = p.Id; name = p.ProcessName; mem = p.WorkingSet64; }
                catch { continue; }
                try {
                    double seconds = p.TotalProcessorTime.TotalSeconds;
                    if (!double.IsNaN(seconds) && !double.IsInfinity(seconds)) cpu = Math.Round(seconds, 2);
                } catch {}
                if (!first) sb.Append(',');
                first = false;
                sb.Append("{\"Id\":").Append(id).Append(",\"ProcessName\":");
                AppendJsonString(sb, name ?? "");
                sb.Append(",\"WorkingSet64\":").Append(mem).Append(",\"CPU\":");
                sb.Append(cpu.HasValue ? cpu.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "null");
                sb.Append('}');
            }
        }
        sb.Append(']');
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.Write(sb.ToString());
        return 0;
    }
    static int MoveStream() {
        Console.OutputEncoding = new UTF8Encoding(false);
        string line;
        while ((line = Console.ReadLine()) != null) {
            if (line.Length == 0) break;
            string[] parts = line.Split('|');
            if (parts.Length != 3 || (parts[0] != "0" && parts[0] != "1")) {
                Console.WriteLine("2");
                Console.Out.Flush();
                continue;
            }
            try {
                string source = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1]));
                string target = Encoding.UTF8.GetString(Convert.FromBase64String(parts[2]));
                if (parts[0] == "1") Directory.Move(source, target);
                else File.Move(source, target);
                Console.WriteLine("0");
            } catch (IOException) {
                Console.WriteLine("3");
            } catch {
                Console.WriteLine("2");
            }
            Console.Out.Flush();
        }
        return 0;
    }
    static int GetProcessInfo(string pidArg) {
        int pid;
        if (!int.TryParse(pidArg, out pid) || pid <= 0) return 2;
        try {
            using (var p = Process.GetProcessById(pid)) {
                string name = p.ProcessName ?? "";
                string started = p.StartTime.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                long mem = p.WorkingSet64;
                double? cpu = null;
                try {
                    double seconds = p.TotalProcessorTime.TotalSeconds;
                    if (!double.IsNaN(seconds) && !double.IsInfinity(seconds)) cpu = Math.Round(seconds, 2);
                } catch {}
                var sb = new StringBuilder(256);
                sb.Append("{\"pid\":").Append(pid).Append(",\"name\":");
                AppendJsonString(sb, name);
                sb.Append(",\"started\":");
                AppendJsonString(sb, started);
                sb.Append(",\"memoryBytes\":").Append(mem).Append(",\"cpuSeconds\":");
                sb.Append(cpu.HasValue ? cpu.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "null");
                sb.Append('}');
                Console.OutputEncoding = new UTF8Encoding(false);
                Console.Write(sb.ToString());
                return 0;
            }
        } catch (ArgumentException) {
            return 3;
        } catch (InvalidOperationException) {
            return 3;
        } catch (System.ComponentModel.Win32Exception) {
            return 4;
        }
    }
    static string ResolveNodeExe() {
        string runtimeDir = AppDomain.CurrentDomain.BaseDirectory;
        string preferred = Path.Combine(runtimeDir, "node-v26.15.1", "node.exe");
        if (File.Exists(preferred)) return preferred;
        try {
            var dirs = Directory.GetDirectories(runtimeDir, "node-v*");
            Array.Sort(dirs, StringComparer.OrdinalIgnoreCase);
            for (int i = dirs.Length - 1; i >= 0; i--) {
                string candidate = Path.Combine(dirs[i], "node.exe");
                if (File.Exists(candidate)) return candidate;
            }
        } catch {}
        return preferred;
    }
    const string MsgChatGptBlocked = "The ChatGPT tunnel cannot start while the private tunnel is running. Disconnect the private tunnel first.";
    const string MsgPrivateBlocked = "The private tunnel cannot start while the ChatGPT tunnel is running. Disconnect the ChatGPT tunnel first.";
    static string ComputeInstallHash() {
        string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..")).TrimEnd('\\');
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(root.ToLowerInvariant()))).Replace("-", "");
    }
    static bool TryWaitMutex(System.Threading.Mutex mutex, int timeoutMs) {
        try { return mutex.WaitOne(timeoutMs); }
        catch (System.Threading.AbandonedMutexException) { return true; }
    }
    static bool IsMutexHeld(string name) {
        using (var probe = new System.Threading.Mutex(false, name)) {
            bool acquired = TryWaitMutex(probe, 0);
            if (acquired) {
                try { probe.ReleaseMutex(); } catch {}
                return false;
            }
            return true;
        }
    }
    // Atomically enforce mutual exclusion between the Private Tunnel ("host") and
    // ChatGPT relay console ("public") using a short-lived coordination gate.
    static int AcquireTunnelRole(string role, out System.Threading.Mutex held) {
        held = null;
        string hash = ComputeInstallHash();
        using (var gate = new System.Threading.Mutex(false, @"Local\PrivatePC-tunnel-gate-" + hash)) {
            bool gateHeld = TryWaitMutex(gate, 5000);
            if (!gateHeld) {
                Console.Error.WriteLine("Another tunnel startup is already in progress. Try again in a moment.");
                return 1;
            }
            try {
                if (role == "public") {
                    if (IsMutexHeld(@"Local\PrivatePC-" + hash) || IsMutexHeld(@"Local\PrivatePC-host-" + hash)) {
                        Console.Error.WriteLine(MsgChatGptBlocked);
                        return 10;
                    }
                    var owned = new System.Threading.Mutex(false, @"Local\PrivatePC-public-" + hash);
                    if (!TryWaitMutex(owned, 0)) {
                        owned.Dispose();
                        Console.Error.WriteLine("ChatGPT access console is already running for this installation.");
                        return 0;
                    }
                    held = owned;
                    return -1;
                }
                if (role == "host") {
                    if (IsMutexHeld(@"Local\PrivatePC-public-" + hash)) {
                        Console.Error.WriteLine(MsgPrivateBlocked);
                        return 11;
                    }
                    var owned = new System.Threading.Mutex(false, @"Local\PrivatePC-host-" + hash);
                    if (!TryWaitMutex(owned, 0)) {
                        owned.Dispose();
                        Console.Error.WriteLine("A previous Private Desktop host is still running. Close its launcher before reconnecting.");
                        return 1;
                    }
                    held = owned;
                    return -1;
                }
                return 2;
            } finally {
                try { gate.ReleaseMutex(); } catch {}
            }
        }
    }
    static int Main(string[] args) {
        try {
            if (args.Length == 0) return 2;
            Console.InputEncoding = new UTF8Encoding(false);
            if (args[0] == "processes") return ListProcesses();
            if (args[0] == "process-info" && args.Length == 2) return GetProcessInfo(args[1]);
            if (args[0] == "move-stream") return MoveStream();
            if (args[0] == "protect") return Protect(true);
            if (args[0] == "unprotect") return Protect(false);
            if (args[0] == "guard" || args[0] == "guard-stream") return Guard(args[0] == "guard-stream");
            if (args[0] == "peer") return Run(ResolveNodeExe(), "src/peer-host.ts", args);
            if (args[0] == "host" || args[0] == "public") {
                System.Threading.Mutex roleMutex = null;
                int blockCode = AcquireTunnelRole(args[0], out roleMutex);
                if (blockCode >= 0) return blockCode;
                try {
                    return args[0] == "host"
                        ? Run(ResolveNodeExe(), "src/start.ts --desktop", args)
                        : Run(ResolveNodeExe(), "src/public-host.ts --console", null, null, true);
                } finally {
                    if (roleMutex != null) {
                        try { roleMutex.ReleaseMutex(); } catch {}
                        roleMutex.Dispose();
                    }
                }
            }
            if (args[0] == "ui") {
                var app = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "Private Desktop.exe"));
                return File.Exists(app) && LaunchDetached(app, "--keep-open") ? 0 : 1;
            }
            if (args[0] == "guarded-session" && args.Length == 4) return Run(args[1], args[2], null, args[3]);
        } catch (Exception e) { Console.Error.WriteLine("Private Desktop helper could not complete this request: " + e.GetType().Name); }
        return 2;
    }
}
