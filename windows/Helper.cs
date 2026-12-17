using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using System.Drawing;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;

class Helper {
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetConsoleMode(IntPtr handle, out uint mode);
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
                    Console.WriteLine(HoldDirectory(line,held) ? "ready" : "unavailable");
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

    static int Review() {
        string request;
        using (var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false, true))) request=reader.ReadToEnd();
        if (request.Length == 0 || request.Length > 250000) return 1;
        Application.EnableVisualStyles();
        string[] parts = request.Split(new string[] {"\r\n\r\n"}, 2, StringSplitOptions.None);
        string action = parts.Length == 2 ? parts[0] : "Approval required";
        if(action.Length>150)return 2;
        string details = parts.Length == 2 ? parts[1] : request;
        bool sharing = action.StartsWith("SHARE OUTPUT");
        bool combined = action.StartsWith("REQUEST AND SHARE TEXT");
        bool fetch = action.StartsWith("REQUEST AND SHARE URL");
        Image preview = null;
        if (details.StartsWith("PREVIEW:")) {
            int split=details.IndexOf("\r\n");
            if(split<0)return 1;
            try { using(var stream=new MemoryStream(Convert.FromBase64String(details.Substring(8,split-8))))
                using(var image=Image.FromStream(stream)) preview=new Bitmap(image); }
            catch {return 1;}
            details=details.Substring(split+2);
        }
        using (preview)
        using (var icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath))
        using (var form = new Form())
        using (var timer = new Timer()) {
            form.Text = "Private Desktop | Approval required";
            if(icon!=null)form.Icon=icon;
            form.Size = new Size(900, 680); form.MinimumSize = new Size(640, 440);
            form.StartPosition = FormStartPosition.CenterScreen;
            form.TopMost = true;
            form.ShowInTaskbar = true;
            form.WindowState = FormWindowState.Normal;
            var header = new Label { Dock = DockStyle.Top, Height = 60, Padding = new Padding(14),
                Font = new Font("Segoe UI", 13, FontStyle.Bold), Text = action,
                BackColor = Color.FromArgb(34,45,60), ForeColor=Color.White };
            var warning = new Label { Dock = DockStyle.Top, Height = combined || fetch ? 78 : 54, Padding = new Padding(12,7,12,6),
                Text = sharing ? "Review exactly what will be sent to ChatGPT. Denying does not undo an action already performed."
                    : fetch ? "Fetch the requested public HTTPS address and share its resulting text, including validated redirects. The response is not known in advance. Deny if the address or content may be private."
                    : combined ? "This runs the exact command or sends the exact terminal input and shares its subsequent text output, including later pages, with ChatGPT. Output is not known in advance. Deny if the command is unexpected or could expose sensitive information."
                    : "Approve only an action you requested. Commands can access your Windows account. Deny unexpected requests." };
            var box = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, WordWrap = false,
                Font = new Font("Consolas", 10), ScrollBars = ScrollBars.Both, BackColor = Color.White, Text = details };
            var tabs = new TabControl { Dock = DockStyle.Fill };
            var tab = new TabPage("Exact details"); tab.Controls.Add(box); tabs.TabPages.Add(tab);
            if(preview!=null) { var imageTab=new TabPage("Image being shared");
                imageTab.Controls.Add(new PictureBox {Dock=DockStyle.Fill,Image=preview,SizeMode=PictureBoxSizeMode.Zoom});
                tabs.TabPages.Insert(0,imageTab);tabs.SelectedIndex=0; }
            var row = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 58, Padding = new Padding(8), FlowDirection = FlowDirection.RightToLeft };
            var deny = new Button { Text = "Deny", DialogResult = DialogResult.Cancel, Width = 105, Height = 34 };
            var allow = new Button { Text = sharing ? "Share once" : fetch ? "Fetch and share" : combined ? "Run and share text" : "Approve once", DialogResult = DialogResult.OK, Width = combined || fetch ? 180 : 135, Height = 34 };
            var wrap = new CheckBox {Text="Wrap text", AutoSize=true, Margin=new Padding(12,10,12,4)};
            wrap.CheckedChanged += delegate {box.WordWrap=wrap.Checked;box.ScrollBars=wrap.Checked?ScrollBars.Vertical:ScrollBars.Both;};
            var countdown=new Label {AutoSize=true,Margin=new Padding(12,10,12,4)};
            row.Controls.Add(deny); row.Controls.Add(allow); row.Controls.Add(wrap);row.Controls.Add(countdown);
            form.Controls.Add(tabs); form.Controls.Add(warning); form.Controls.Add(header); form.Controls.Add(row);
            form.AcceptButton = deny; form.CancelButton = deny;
            bool expired=false;
            var clock=new Stopwatch();
            countdown.Text="Expires in 60s";
            timer.Interval = 250; timer.Tick += delegate {
                int remaining=(int)Math.Ceiling(60-clock.Elapsed.TotalSeconds);
                countdown.Text="Expires in "+Math.Max(0,remaining)+"s";
                if(remaining<=0) { expired=true; form.Close(); }
            };
            form.Shown += delegate {
                clock.Start(); timer.Start();
                form.Activate(); form.BringToFront(); deny.Focus();
                var notice=Encoding.ASCII.GetBytes("review.shown\n");
                var output=Console.OpenStandardOutput(); output.Write(notice,0,notice.Length); output.Flush();
            };
            var result = form.ShowDialog();
            expired = expired || clock.Elapsed.TotalSeconds >= 60;
            return result == DialogResult.OK && !expired ? 0 : expired ? 3 : 1;
        }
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
    static int Run(string program, string args, string[] launcher = null, string directory = null) {
        OwnJob();
        if (launcher != null) WatchLauncher(launcher);
        bool diagnosticConsole = launcher != null;
        var info = new ProcessStartInfo(program, args) {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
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
            System.Threading.Tasks.Task.Run(async delegate {
                try { await Pump(Console.OpenStandardInput(), p.StandardInput.BaseStream); }
                catch {} finally { try { p.StandardInput.Close(); } catch {} }
            });
            p.WaitForExit();
            System.Threading.Tasks.Task.WaitAll(new [] {output, error}, 1500);
            return p.ExitCode;
        }
    }
    [STAThread] static int Main(string[] args) {
        try {
            if (args.Length == 0) return 2;
            if (args[0] == "review") return Review();
            Console.InputEncoding = new UTF8Encoding(false);
            if (args[0] == "protect") return Protect(true);
            if (args[0] == "unprotect") return Protect(false);
            if (args[0] == "guard" || args[0] == "guard-stream") return Guard(args[0] == "guard-stream");
            if (args[0] == "peer") return Run(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe"), "src/peer-host.ts", args);
            if (args[0] == "host") return Run(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe"), "src/start.ts --desktop", args);
            if (args[0] == "guarded-session" && args.Length == 4) return Run(args[1], args[2], null, args[3]);
        } catch (Exception e) { Console.Error.WriteLine("Private PC helper could not complete this request: " + e.GetType().Name); }
        return 2;
    }
}
