using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// The app is a single native Windows executable, with the local controller and
// server settings validator embedded as resources. No network listener or web UI.
internal sealed class PrivateDesktopManager : Form
{
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
    private void BringToForeground()
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Show();
        bool wasTopMost = TopMost;
        try {
            // Briefly pulse TopMost so Windows raises the UI above an active terminal without keeping it pinned.
            TopMost = true;
            BringToTopSafe();
            Activate();
            BringToFront();
        } finally {
            if (!wasTopMost) TopMost = false;
        }
    }
    private void BringToTopSafe()
    {
        try { BringWindowToTop(Handle); SetForegroundWindow(Handle); } catch {}
    }
    private static readonly Color Ink = Color.FromArgb(28, 40, 55);
    private static readonly Color Muted = Color.FromArgb(93, 108, 124);
    private static readonly Color Accent = Color.FromArgb(32, 78, 153);
    private static readonly Color Background = Color.FromArgb(244, 247, 251);
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 524288, RecursionLimit = 32 };
    private readonly Label state = new Label(), detail = new Label(), version = new Label(), notice = new Label();
    private readonly TextBox tunnel = new TextBox(), key = new TextBox(), workspace = new TextBox(), drives = new TextBox();
    private readonly ComboBox mode = new ComboBox();
    private readonly CheckBox writable = new CheckBox(), review = new CheckBox(), ps = new CheckBox(), cmd = new CheckBox(), ssh = new CheckBox();
    private readonly CheckBox detailedActivity = new CheckBox(), connectOnOpen = new CheckBox(), autoDelete = new CheckBox(), autoPreview = new CheckBox(), autoBrowser = new CheckBox(), autoGitHub = new CheckBox(), showKey = new CheckBox();
    private readonly Panel statusDot = new Panel();
    private readonly Panel noticeBar = new Panel();
    private Color statusDotColor = Color.FromArgb(123, 138, 156);
    private string latestLog = "";
    private readonly List<Label> wrappingLabels = new List<Label>();
    private readonly DataGridView devices = new DataGridView();
    private string originalDevices;
    private bool devicesEdited;
    private readonly Dictionary<string, string> deviceStatuses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private readonly ToolTip tips = new ToolTip();
    private readonly FlowLayoutPanel connectionActionRow;
    private readonly TextBox pairCode = new TextBox(), sshNameBox = new TextBox(), sshInstallBox = new TextBox(), sharingCodeBox = new TextBox();
    private readonly ComboBox sshHostCombo = new ComboBox();
    private readonly TableLayoutPanel sshPanel = new TableLayoutPanel();
    private readonly Label sshHintLabel = new Label(), sharingStateLabel = new Label(), sharingDetailLabel = new Label();
    private readonly Button pairBtn, toggleSshBtn, addSshBtn, saveSshOfflineBtn, checkDevicesBtn, saveDevicesBtn, removeDeviceBtn, reloadDevicesBtn;
    private readonly Button shareToggleBtn, newCodeBtn, copyCodeBtn, revokeControllersBtn;
    private bool sharingRunning, sshPanelOpen, sshNameAutoSetting, sshNameUserEdited;
    private int sharingPairedCount;
    private string pendingOfflineHost = "", pendingOfflineName = "", pendingOfflineInstall = "";
    private readonly NumericUpDown minutes = new NumericUpDown(), sessions = new NumericUpDown(), output = new NumericUpDown(), edit = new NumericUpDown();
    private readonly TextBox workspaceCommands = new TextBox();
    private readonly TextBox roots = new TextBox(), paths = new TextBox(), hosts = new TextBox(), blocked = new TextBox();
    private readonly Label profileState = new Label();
    private readonly List<Control> restrictionControls = new List<Control>();
    private readonly Label unrestrictedSettingsNote = new Label();
    private readonly TabControl tabs = new BufferedTabs();
    private readonly Button connect, disconnect, refresh, startup, viewLog, saveProfile, saveReconnect, saveSettings, saveAdvanced, checkUpdates, rollbackUpdate;
    private readonly Label updateLabel = new Label();
    private readonly List<Button> actionButtons = new List<Button>();
    private const int NormalPoll = 12000, MinimizedPoll = 30000, ConnectingPoll = 250;
    private readonly Timer timer = new Timer { Interval = NormalPoll };
    private readonly Stopwatch connecting = new Stopwatch();
    private string root, original, savedTunnel, latestVersion = "", rollbackVersion = "";
    private int savedMode, lastMode = 0, revision;
    private string savedSettingsState, savedAdvancedState;
    private bool running, managed, autoStart, valid, busy, updating, refreshing, confirming, statusUnavailable, unrestrictedWarned;
    private bool updateAvailable, rollbackAvailable, updateCheckRunning, autoUpdateChecked, updateErrorShown, launchingUpdater;
    private Process activeUpdaterProc;
    private Dictionary<string, object> settings;

    private static string Resource(string name)
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        using (var reader = new StreamReader(stream, Encoding.UTF8)) return reader.ReadToEnd();
    }

    // Keep the embedded controller well within Windows' command line limit.
    private static readonly Lazy<string> Controller = new Lazy<string>(() => {
        using (var buffer = new MemoryStream()) {
            byte[] bytes = Encoding.UTF8.GetBytes(Resource("Manager.ps1"));
            using (var zip = new GZipStream(buffer,CompressionMode.Compress,true))
                zip.Write(bytes,0,bytes.Length);
            return "$b=[IO.MemoryStream]::new([Convert]::FromBase64String('" + Convert.ToBase64String(buffer.ToArray()) +
                "'));$z=[IO.Compression.GZipStream]::new($b,[IO.Compression.CompressionMode]::Decompress);" +
                "$r=[IO.StreamReader]::new($z);try{$source=$r.ReadToEnd()}finally{$r.Dispose()};& ([scriptblock]::Create($source))";
        }
    });
    // Reuse a warm pwsh.exe controller across actions and status polls to avoid
    // paying ~300 ms process startup and script parsing on every request.
    private readonly System.Threading.SemaphoreSlim controllerLock = new System.Threading.SemaphoreSlim(1, 1);
    private Process controllerProcess;
    private bool controllerDisposed;
    private void StopController()
    {
        Process proc = System.Threading.Interlocked.Exchange(ref controllerProcess, null);
        if (proc == null) return;
        try { if (!proc.HasExited) { try { proc.StandardInput.Close(); } catch {} if (!proc.WaitForExit(400)) proc.Kill(); } } catch {}
        try { proc.Dispose(); } catch {}
    }
    private Process EnsureController()
    {
        if (controllerProcess != null && !controllerProcess.HasExited) return controllerProcess;
        StopController();
        string command = Controller.Value;
        var psi = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe"),
            "-NoLogo -NoProfile -NonInteractive -Command \"" + command + "\"") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        var process = Process.Start(psi);
        // Never display or retain subprocess stderr: it could contain input.
        process.ErrorDataReceived += delegate {};
        process.BeginErrorReadLine();
        controllerProcess = process;
        return process;
    }
    private async Task<Dictionary<string, object>> Call(Dictionary<string, object> request)
    {
        string actionName = TextValue(request, "action");
        bool canRetry = actionName == "status" || actionName == "discover" || actionName == "readDevices";
        int maxAttempts = canRetry ? 2 : 1;
        for (int attempt = 1; ; attempt++) {
            // The only process argument is fixed embedded controller code. User values
            // (especially the new key) are sent over a redirected private stdin pipe.
            await controllerLock.WaitAsync();
            try {
                if (controllerDisposed) throw new InvalidOperationException("The local manager is closing.");
                Process process = null;
                byte[] bytes = Encoding.UTF8.GetBytes(Json.Serialize(request) + "\n");
                try {
                    process = EnsureController();
                    try {
                        await process.StandardInput.BaseStream.WriteAsync(bytes, 0, bytes.Length);
                        await process.StandardInput.BaseStream.FlushAsync();
                    } finally {
                        Array.Clear(bytes, 0, bytes.Length);
                        request.Remove("key");
                    }
                    var readLine = process.StandardOutput.ReadLineAsync();
                    var completed = await Task.WhenAny(readLine, Task.Delay(45000));
                    if (completed != readLine) {
                        StopController();
                        throw new InvalidOperationException("The local manager timed out. Refresh the status before retrying.");
                    }
                    string result = await readLine;
                    if (result == null) {
                        bool exited = process.HasExited || await Task.Run(() => process.WaitForExit(1000));
                        int code = exited ? process.ExitCode : -1;
                        StopController();
                        if (attempt < maxAttempts && !controllerDisposed) continue;
                        throw new InvalidOperationException(controllerDisposed ? "The local manager is closing."
                            : code != 0 ? "The local manager did not start. Check PowerShell 7 and the installation."
                            : "No local status returned.");
                    }
                    var response = Json.Deserialize<Dictionary<string, object>>(result);
                    if (response == null || !Flag(response, "ok")) throw new InvalidOperationException(response == null ? "No local status returned." : TextValue(response, "error"));
                    return response;
                } catch (IOException) {
                    StopController();
                    if (attempt < maxAttempts && !controllerDisposed) continue;
                    throw new InvalidOperationException("The local manager did not start. Check PowerShell 7 and the installation.");
                } finally {
                    Array.Clear(bytes, 0, bytes.Length);
                    request.Remove("key");
                }
            } finally {
                try { controllerLock.Release(); } catch (ObjectDisposedException) {}
            }
        }
    }

    private static string TextValue(Dictionary<string, object> obj, string name)
    {
        object value;
        return obj.TryGetValue(name, out value) && value != null ? Convert.ToString(value) : "";
    }
    private static bool Flag(Dictionary<string, object> obj, string name)
    {
        object value;
        return obj.TryGetValue(name, out value) && value is bool && (bool)value;
    }
    private static string[] Values(Dictionary<string, object> obj, string name)
    {
        object value;
        if (!obj.TryGetValue(name, out value) || !(value is IEnumerable) || value is string) return new string[0];
        return ((IEnumerable)value).Cast<object>().Select(Convert.ToString).ToArray();
    }
    private Dictionary<string, object> Request(string action)
    {
        return new Dictionary<string, object> { {"action", action}, {"root", root ?? ""} };
    }

    // Draw the complete button so disabled text and background remain readable,
    // including when Windows changes the native disabled foreground color.
    private sealed class ManagerButton : Button
    {
        private readonly bool primary;
        private bool hover, down;
        public ManagerButton(bool primary)
        {
            this.primary = primary;
            FlatStyle = FlatStyle.Flat;
            UseVisualStyleBackColor = false;
            TextAlign = ContentAlignment.MiddleCenter;
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
        }
        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); hover = down = false; Invalidate(); }
        protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); if(e.Button==MouseButtons.Left) down=true; Invalidate(); }
        protected override void OnMouseUp(MouseEventArgs e) { base.OnMouseUp(e); down=false; Invalidate(); }
        protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); hover=down=false; Invalidate(); }
        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); down=false; Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            bool hc = SystemInformation.HighContrast;
            Color fill, text, border;
            if (hc) {
                fill = Enabled && primary ? SystemColors.Highlight : SystemColors.Control;
                text = !Enabled ? SystemColors.GrayText : primary ? SystemColors.HighlightText : SystemColors.ControlText;
                border = SystemColors.WindowText;
            } else if (!Enabled) {
                fill = Color.FromArgb(235, 239, 244);
                text = Color.FromArgb(83, 96, 111);
                border = Color.FromArgb(211, 219, 229);
            } else if (primary) {
                fill = down ? Color.FromArgb(22, 55, 115) : hover ? Color.FromArgb(29, 69, 137) : Accent;
                text = Color.White; border = fill;
            } else {
                fill = down ? Color.FromArgb(221, 231, 244) : hover ? Color.FromArgb(235, 242, 250) : Color.White;
                text = Ink; border = Color.FromArgb(180, 194, 210);
            }
            e.Graphics.Clear(Parent == null ? Background : Parent.BackColor);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
            float stroke = Math.Max(1f, (float)Math.Round(e.Graphics.DpiX / 96f));
            float inset = stroke / 2f;
            var box = new RectangleF(inset, inset, ClientSize.Width - stroke, ClientSize.Height - stroke);
            float radius = Math.Min(6f * e.Graphics.DpiX / 96f, Math.Min(box.Width, box.Height) / 3f);
            if (radius <= 0) return;
            float d = radius * 2;
            using (var shape = new GraphicsPath())
            using (var brush = new SolidBrush(fill))
            using (var pen = new Pen(border, stroke)) {
                shape.AddArc(box.Left, box.Top, d, d, 180, 90);
                shape.AddArc(box.Right-d, box.Top, d, d, 270, 90);
                shape.AddArc(box.Right-d, box.Bottom-d, d, d, 0, 90);
                shape.AddArc(box.Left, box.Bottom-d, d, d, 90, 90);
                shape.CloseFigure();
                e.Graphics.FillPath(brush, shape); e.Graphics.DrawPath(pen, shape);
            }
            TextRenderer.DrawText(e.Graphics, Text, Font, Rectangle.Inflate(ClientRectangle,-5,-2), text,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            if (Focused && ShowFocusCues && Enabled) ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(ClientRectangle,-4,-4), text, fill);
        }
    }

    private Button ButtonOf(string text, Action click, bool primary = false)
    {
        var b = new ManagerButton(primary) { Text = text, AccessibleName = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(76, 37), Padding = new Padding(12, 4, 12, 4),
            Margin = new Padding(0, 0, 8, 5), Font = new Font("Segoe UI", 10, FontStyle.Regular) };
        b.Click += delegate { if (!busy) click(); };
        actionButtons.Add(b); return b;
    }
    private static Label LabelOf(string text, bool bold = false, List<Label> track = null)
    {
        var label = new Label { Text = text, AutoSize = true, ForeColor = bold ? Ink : Muted,
            Font = new Font("Segoe UI", bold ? 10.5f : 9.5f, bold ? FontStyle.Bold : FontStyle.Regular),
            Margin = new Padding(0, 3, 0, 6), MaximumSize = new Size(690, 0) };
        if (track != null) track.Add(label);
        return label;
    }
    private static FlowLayoutPanel Row(params Control[] children)
    {
        var row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight, Margin = new Padding(0, 2, 0, 4), Dock = DockStyle.Fill };
        row.Controls.AddRange(children); return row;
    }
    private sealed class BufferedTabs : TabControl
    {
        public BufferedTabs() { DoubleBuffered = true; }
    }
    private sealed class BufferedTabPage : TabPage
    {
        public BufferedTabPage(string title) : base(title) { DoubleBuffered = true; }
    }
    private sealed class BufferedTable : TableLayoutPanel
    {
        public BufferedTable() { DoubleBuffered = true; }
    }
    private static TableLayoutPanel Page(TabControl tabs, string title)
    {
        var page = new BufferedTabPage(title) { BackColor = Color.White, UseVisualStyleBackColor = false, Padding = new Padding(16), AutoScroll = true };
        var table = new BufferedTable { ColumnCount = 1, RowCount = 0, Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); page.Controls.Add(table); tabs.TabPages.Add(page); return table;
    }
    private static void Add(TableLayoutPanel table, Control control)
    {
        int i = table.RowCount++; table.RowStyles.Add(new RowStyle(SizeType.AutoSize)); control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        table.Controls.Add(control, 0, i);
    }
    private static Control Section(string text)
    {
        var section = new TableLayoutPanel { ColumnCount=1, RowCount=0, AutoSize=true, AutoSizeMode=AutoSizeMode.GrowAndShrink, Margin=new Padding(0,7,0,2) };
        section.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        Add(section,new Panel { Height=1, BackColor=Color.FromArgb(210,220,232), Margin=new Padding(0,4,0,5) });
        var heading=LabelOf(text,true);
        heading.Font=new Font("Segoe UI",11.5f,FontStyle.Bold);
        Add(section,heading);
        return section;
    }
    private static void Field(TableLayoutPanel table, string label, Control control)
    {
        Add(table, LabelOf(label, true)); control.Margin = new Padding(0, 0, 0, 6); Add(table, control);
    }
    private static void LineBox(TextBox box)
    {
        box.BorderStyle = BorderStyle.FixedSingle; box.Font = new Font("Segoe UI", 11); box.Width = 640;
        box.HandleCreated += delegate { if (!box.Multiline) SendMessage(box.Handle, 0xD3, new IntPtr(3), new IntPtr(2 | (2 << 16))); };
        if (box.IsHandleCreated && !box.Multiline) SendMessage(box.Handle, 0xD3, new IntPtr(3), new IntPtr(2 | (2 << 16)));
    }
    private static void MultiBox(TextBox box)
    {
        LineBox(box); box.Multiline = true; box.ScrollBars = ScrollBars.Vertical; box.Height = 64; box.AcceptsReturn = true;
    }
    private static void Limit(NumericUpDown box, int min, int max)
    {
        box.Minimum = min; box.Maximum = max; box.Width = 110; box.ThousandsSeparator = true; box.Margin = new Padding(0, 0, 18, 10);
    }
    private static Control LimitField(string text, NumericUpDown box)
    {
        var t = new TableLayoutPanel { AutoSize = true, ColumnCount = 1, RowCount = 0, Margin = new Padding(0, 0, 14, 0) };
        Add(t, LabelOf(text)); Add(t, box); return t;
    }
    private static void Check(CheckBox box, string text) { box.Text = text; box.UseMnemonic = false; box.AutoSize = true; box.Margin = new Padding(0, 3, 18, 5); }
    private static void SetLabel(Label label, string text, int size)
    {
        label.Text = text; label.AutoSize = true; label.Font = new Font("Segoe UI", size, FontStyle.Bold); label.ForeColor = Ink;
    }

    public PrivateDesktopManager()
    {
        Text = "Private Desktop"; Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Segoe UI", 10); ForeColor = Ink; BackColor = Background;
        AutoScaleMode = AutoScaleMode.Dpi; ClientSize = new Size(820, 790); MinimumSize = new Size(720, 560);
        StartPosition = FormStartPosition.CenterScreen;
        var header = new TableLayoutPanel { Dock = DockStyle.Top, Height = 86, ColumnCount = 2, RowCount = 2, Padding = new Padding(22, 12, 22, 10), BackColor = Background };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var title = LabelOf("Private Desktop", true); title.Font = new Font("Segoe UI", 20, FontStyle.Bold); title.ForeColor = Ink;
        version.Text = "Local connection manager"; version.AutoSize = true; version.ForeColor = Muted; version.Anchor = AnchorStyles.Right;
        header.Controls.Add(title, 0, 0); header.Controls.Add(version, 1, 0);
        header.Controls.Add(LabelOf("Manage access to this PC through your private ChatGPT tunnel."), 0, 1);
        header.SetColumnSpan(header.GetControlFromPosition(0, 1), 2);
        noticeBar.Dock = DockStyle.Bottom; noticeBar.AutoSize = true; noticeBar.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        noticeBar.MinimumSize = new Size(0, 40); noticeBar.Padding = new Padding(22, 9, 22, 10); noticeBar.BackColor = Background;
        notice.AutoSize = true; notice.ForeColor = Muted; notice.Dock = DockStyle.Fill; notice.MaximumSize = new Size(740, 0);
        noticeBar.Controls.Add(notice);
        tabs.Dock = DockStyle.Fill; tabs.Padding = new Point(16, 9);
        var connection = Page(tabs, "Connection");
        SetLabel(state, "Loading connection…", 17);
        statusDot.Size = new Size(12, 12); statusDot.Margin = new Padding(0, 11, 9, 0); statusDot.BackColor = Color.White;
        statusDot.AccessibleName = "Connection indicator";
        statusDot.Paint += delegate(object sender, PaintEventArgs pe) {
            pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            var color = SystemInformation.HighContrast ? SystemColors.WindowText : statusDotColor;
            using (var brush = new SolidBrush(color)) pe.Graphics.FillEllipse(brush, 1, 1, statusDot.Width - 2, statusDot.Height - 2);
        };
        var stateRow = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(0, 0, 0, 2) };
        stateRow.Controls.Add(statusDot); stateRow.Controls.Add(state);
        Add(connection, stateRow);
        detail.AutoSize = true; detail.ForeColor = Muted; detail.MaximumSize = new Size(690, 0);
        detail.Margin = new Padding(21, 2, 3, 10); wrappingLabels.Add(detail); Add(connection, detail);
        connect = ButtonOf("Connect", async () => {
            if (ProfileEdited()) { ShowError("Choose Save & connect to use your profile changes."); return; }
            await Run("start");
        }, true);
        disconnect = ButtonOf("Disconnect", async () => { if (Confirm("Disconnect and stop active Private Desktop work?")) await Run("stop"); });
        startup = ButtonOf("Enable startup", async () => {
            if (autoStart || Confirm("Allow this Private Desktop connection to start when you sign in to Windows?")) { var r = Request("startup"); r["enabled"] = !autoStart; await Execute(r, false); }
        });
        refresh = ButtonOf("Refresh", async () => {
            if (string.IsNullOrEmpty(root)) await Initialize(false);
            else await RefreshStatus(false);
        });
        Check(connectOnOpen, "Auto-connect");
        connectOnOpen.AccessibleName = "Connect when I open Private Desktop";
        connectOnOpen.AutoCheck = false;
        connectOnOpen.CheckAlign = ContentAlignment.MiddleLeft;
        connectOnOpen.TextAlign = ContentAlignment.MiddleLeft;
        connectOnOpen.MinimumSize = new Size(0, 37);
        connectOnOpen.Margin = new Padding(4, 0, 0, 5);
        connectOnOpen.Click += async delegate {
            var request = Request("autoConnect");
            request["enabled"] = !connectOnOpen.Checked;
            await Execute(request, false);
        };
        tips.SetToolTip(startup, "Start Private Desktop automatically when you sign in to Windows.");
        tips.SetToolTip(connectOnOpen, "Connect automatically when you open Private Desktop (hold Shift to skip once).");
        connectionActionRow = Row(connect, disconnect, refresh, startup, connectOnOpen);
        Add(connection, connectionActionRow);
        Add(connection, Section("Connection profile"));
        profileState.AutoSize = true;
        profileState.ForeColor = Muted;
        profileState.Margin = new Padding(0, 2, 0, 6);
        wrappingLabels.Add(profileState);
        Add(connection, profileState);
        LineBox(tunnel); tunnel.MaxLength = 80; LineBox(key); key.UseSystemPasswordChar = true; key.MaxLength = 3000;
        Field(connection, "Tunnel ID", tunnel);
        Field(connection, "New API key", key);
        showKey.Text = "Show API key"; showKey.AutoSize = true; showKey.Margin = new Padding(0, 4, 14, 4);
        showKey.CheckedChanged += delegate { key.UseSystemPasswordChar = !showKey.Checked; };
        Add(connection, Row(showKey, LabelOf("Leave blank to keep your saved key.", false, wrappingLabels)));
        tips.SetToolTip(key, "Windows encrypts the saved API key for your account.");
        mode.DropDownStyle = ComboBoxStyle.DropDownList; mode.Items.AddRange(new object[]{"Review — individual approvals", "Routine — non-dangerous authorized actions", "Unrestricted — no approvals or restrictions"});
        mode.SelectedIndex = 0; Field(connection, "Approval mode", mode);
        mode.Margin = new Padding(0, 0, 0, 12);
        saveProfile = ButtonOf("Save profile", async () => await SaveProfile(false));
        saveReconnect = ButtonOf("Save & connect", async () => await SaveProfile(true), true);
        viewLog = ButtonOf("View log", OpenLatestLog);
        Add(connection, Row(saveReconnect, saveProfile, ButtonOf("Create API key", () => Open("https://platform.openai.com/api-keys")), ButtonOf("Tunnel settings", () => Open("https://platform.openai.com/settings/organization/tunnels"))));
        Add(connection, Section("Updates"));
        updateLabel.AutoSize = true;
        updateLabel.ForeColor = Muted;
        updateLabel.Margin = new Padding(0, 4, 0, 6);
        wrappingLabels.Add(updateLabel);
        Add(connection, updateLabel);
        checkUpdates = ButtonOf("Check updates", async () => await OnUpdateButton());
        rollbackUpdate = ButtonOf("Rollback", async () => await RollbackUpdate());
        rollbackUpdate.Visible = false;
        Add(connection, Row(checkUpdates, rollbackUpdate, viewLog));

        var general = Page(tabs, "Settings");
        Add(general, Section("Activity display"));
        Check(detailedActivity, "Detailed activity messages");
        detailedActivity.AutoCheck = false;
        detailedActivity.Checked = true;
        detailedActivity.Click += async delegate {
            var request = Request("activityDisplay");
            request["enabled"] = !detailedActivity.Checked;
            await Execute(request, false);
        };
        Add(general, detailedActivity);
        Add(general, LabelOf("Show commands and results. Sensitive-command detection is best-effort; interactive input is hidden. Saved logs contain only metadata.", false, wrappingLabels));
        Add(general, Section("Workspace and drives"));
        LineBox(workspace); LineBox(drives); Field(general, "Default workspace", workspace);
        Add(general, Row(ButtonOf("Browse workspace", () => {
            using (var dialog = new FolderBrowserDialog { Description = "Choose a dedicated local workspace", ShowNewFolderButton = true }) {
                if (dialog.ShowDialog(this) == DialogResult.OK) workspace.Text = dialog.SelectedPath;
            }
        })));
        Field(general, "Authorized drive letters (comma separated)", drives);
        Add(general, LabelOf("Windows permissions always apply; protected paths are blocked outside Unrestricted mode.", false, wrappingLabels));
        Add(general, Row(ButtonOf("Select fixed drives", () => SetDrives(false)), ButtonOf("Include removable", () => { if(Confirm("Authorize currently connected removable drive letters, including future devices assigned those letters?")) SetDrives(true); }), ButtonOf("Workspace only", () => drives.Clear())));
        unrestrictedSettingsNote.Text = "Unrestricted mode disables approval and restriction options.";
        unrestrictedSettingsNote.AutoSize = true; unrestrictedSettingsNote.ForeColor = Color.FromArgb(145, 55, 25);
        unrestrictedSettingsNote.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        unrestrictedSettingsNote.Margin = new Padding(0, 6, 0, 8);
        unrestrictedSettingsNote.MaximumSize = new Size(690, 0);
        unrestrictedSettingsNote.Visible = false;
        wrappingLabels.Add(unrestrictedSettingsNote);
        Add(general, unrestrictedSettingsNote);
        Action<Control> addRestriction = c => { restrictionControls.Add(c); Add(general, c); };
        addRestriction(Section("File and output access"));
        Check(writable, "Allow file edits"); Check(review, "Review sensitive output in ChatGPT"); addRestriction(Row(writable, review));
        addRestriction(Section("Routine mode approvals"));
        Check(autoDelete, "Allow verified file deletions without asking");
        addRestriction(Row(autoDelete));
        addRestriction(LabelOf("Permanently deletes one SHA-256-verified file; no Recycle Bin. Folders and protected paths remain blocked.", false, wrappingLabels));
        Check(autoPreview, "Auto-allow image/PDF previews");
        Check(autoBrowser, "Auto-allow browser clicks/fills");
        addRestriction(Row(autoPreview, autoBrowser));
        Check(autoGitHub, "Allow GitHub changes without asking");
        addRestriction(Row(autoGitHub));
        addRestriction(LabelOf("Allows repository changes, including deletion, via GitHub CLI. Off by default. Does not authorize credential, security or arbitrary shell commands.", false, wrappingLabels));
        Check(ps, "PowerShell"); Check(cmd, "CMD"); Check(ssh, "SSH"); addRestriction(Section("Allowed shells")); addRestriction(Row(ps, cmd, ssh));
        Add(general, LabelOf("Access changes apply on the next connection.", false, wrappingLabels));
        saveSettings = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(general, Row(saveSettings, ButtonOf("Reload", async () => await ReloadSettings())));
        var advanced = Page(tabs, "Advanced");
        Add(advanced, Section("Resource limits"));
        Limit(minutes, 1, 30000); Limit(sessions, 1, 64); Limit(output, 16, 65536); Limit(edit, 1, 64);
        Add(advanced, Row(LimitField("Session minutes", minutes), LimitField("Terminal sessions", sessions), LimitField("Output KiB", output), LimitField("Edit MiB", edit)));
        Add(advanced, Section("Additional folders"));
        MultiBox(roots);
        Field(advanced, "Folder aliases (alias=C:\\path, one per line)", roots);
        Add(advanced, Section("Terminal configuration"));
        MultiBox(workspaceCommands);
        Field(advanced, "Always allow these exact workspace commands in Routine mode", workspaceCommands);
        Add(advanced, LabelOf("One per line, prefixed with cmd or powershell and a space. Output is shared automatically. No wildcards or passwords.", false, wrappingLabels));
        MultiBox(paths); MultiBox(hosts); MultiBox(blocked);
        Field(advanced, "Extra terminal PATH directories (one per line)", paths);
        Field(advanced, "Allowed SSH hosts (one per line; empty = any approved alias)", hosts);
        Add(advanced, Section("Command restrictions"));
        Field(advanced, "Blocked command terms (one per line)", blocked);
        Add(advanced, LabelOf("Changes apply on the next connection.", false, wrappingLabels));
        saveAdvanced = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(advanced, Row(saveAdvanced, ButtonOf("Reload", async () => await ReloadSettings())));
        var peers = Page(tabs, "Devices");
        Add(peers, Section("Add another PC"));
        Add(peers, LabelOf("Paste a pairing code from the other PC (no SSH setup needed).", false, wrappingLabels));
        LineBox(pairCode);
        pairCode.MaxLength = 1024;
        pairCode.AccessibleName = "Pairing code";
        pairBtn = ButtonOf("Pair", async () => await PairWithCode(), true);
        pairBtn.AutoSize = false;
        pairBtn.MinimumSize = Size.Empty;
        pairBtn.Size = new Size(50, pairCode.Height);
        pairBtn.Padding = new Padding(6, 0, 6, 0);
        pairBtn.Anchor = AnchorStyles.None;
        pairCode.SizeChanged += delegate { pairBtn.Height = pairCode.Height; };
        var pairTable = new TableLayoutPanel { ColumnCount = 2, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Margin = new Padding(0, 2, 0, 4) };
        pairTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pairTable.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        pairCode.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        pairCode.Margin = new Padding(0, 0, 8, 5);
        pairBtn.Margin = new Padding(0, 0, 0, 5);
        pairTable.Controls.Add(pairCode, 0, 0);
        pairTable.Controls.Add(pairBtn, 1, 0);
        Add(peers, pairTable);
        toggleSshBtn = ButtonOf("Use SSH instead", () => {
            sshPanelOpen = !sshPanelOpen;
            sshPanel.Visible = sshPanelOpen;
            toggleSshBtn.Text = sshPanelOpen ? "Hide SSH options" : "Use SSH instead";
            toggleSshBtn.AccessibleName = toggleSshBtn.Text;
            peers.PerformLayout();
        });
        Add(peers, Row(toggleSshBtn));

        sshPanel.ColumnCount = 1;
        sshPanel.RowCount = 0;
        sshPanel.AutoSize = true;
        sshPanel.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        sshPanel.Visible = false;
        sshPanel.Padding = new Padding(10, 8, 10, 8);
        sshPanel.Margin = new Padding(0, 2, 0, 8);
        sshPanel.BackColor = Background;
        sshPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        sshHostCombo.DropDownStyle = ComboBoxStyle.DropDown;
        sshHostCombo.Font = new Font("Segoe UI", 10.5f);
        sshHostCombo.MaxLength = 260;
        sshHostCombo.AccessibleName = "SSH host, IP, or user@host";
        sshHostCombo.TextChanged += delegate {
            if (updating || sshNameUserEdited) return;
            string suggested = SuggestName(sshHostCombo.Text);
            sshNameAutoSetting = true;
            try { sshNameBox.Text = suggested; } finally { sshNameAutoSetting = false; }
            ClearOfflineHint();
        };
        LineBox(sshNameBox); sshNameBox.MaxLength = 80; sshNameBox.AccessibleName = "Device name";
        sshNameBox.TextChanged += delegate {
            if (updating || sshNameAutoSetting) return;
            sshNameUserEdited = sshNameBox.Text.Trim().Length > 0;
        };
        LineBox(sshInstallBox); sshInstallBox.MaxLength = 260; sshInstallBox.AccessibleName = "Remote installation folder (optional)";
        Field(sshPanel, "SSH host, IP, or user@host[:port] (no alias required)", sshHostCombo);
        Field(sshPanel, "Name (optional \u2014 auto-suggested)", sshNameBox);
        Field(sshPanel, "Remote installation folder (optional \u2014 auto-detected)", sshInstallBox);
        sshHintLabel.AutoSize = true;
        sshHintLabel.ForeColor = Color.FromArgb(160, 40, 40);
        sshHintLabel.Margin = new Padding(0, 2, 0, 6);
        sshHintLabel.Visible = false;
        wrappingLabels.Add(sshHintLabel);
        Add(sshPanel, sshHintLabel);
        addSshBtn = ButtonOf("Add & test", async () => await AddSshDevice(false, false), true);
        saveSshOfflineBtn = ButtonOf("Save anyway", async () => await AddSshDevice(true, false));
        saveSshOfflineBtn.Visible = false;
        Add(sshPanel, Row(addSshBtn, saveSshOfflineBtn));
        Add(peers, sshPanel);

        Add(peers, Section("Your devices"));
        devices.Height = 190;
        devices.BackgroundColor = Color.White;
        devices.BorderStyle = BorderStyle.FixedSingle;
        devices.GridColor = Color.FromArgb(220, 226, 232);
        devices.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        devices.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(246, 248, 251);
        devices.EnableHeadersVisualStyles = false;
        devices.ColumnHeadersDefaultCellStyle.BackColor = Background;
        devices.ColumnHeadersDefaultCellStyle.ForeColor = Ink;
        devices.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        devices.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
        devices.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        devices.AllowUserToAddRows = false;
        devices.AllowUserToResizeRows = false;
        devices.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        devices.MultiSelect = false;
        devices.RowHeadersWidth = 28;
        var colId = devices.Columns.Add("id", "ID");
        devices.Columns[colId].ReadOnly = true;
        devices.Columns[colId].FillWeight = 75;
        var colName = devices.Columns.Add("name", "Name");
        devices.Columns[colName].FillWeight = 105;
        var colType = devices.Columns.Add("transport", "Type");
        devices.Columns[colType].ReadOnly = true;
        devices.Columns[colType].FillWeight = 50;
        var colTarget = devices.Columns.Add("target", "Host / endpoint");
        devices.Columns[colTarget].FillWeight = 145;
        var colInstall = devices.Columns.Add("install", "Install folder (SSH)");
        devices.Columns[colInstall].FillWeight = 135;
        var colStatus = devices.Columns.Add("status", "Status");
        devices.Columns[colStatus].ReadOnly = true;
        devices.Columns[colStatus].FillWeight = 140;
        devices.SelectionChanged += delegate { if (!updating) UpdateButtons(); };
        devices.CurrentCellDirtyStateChanged += delegate { if (!updating && devices.IsCurrentCellDirty) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        devices.CellValueChanged += delegate { if (!updating) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        devices.UserDeletedRow += delegate { if (!updating) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        Add(peers, devices);
        checkDevicesBtn = ButtonOf("Check status", async () => await CheckDevicesStatus());
        saveDevicesBtn = ButtonOf("Save changes", async () => await EditDevices(true), true);
        removeDeviceBtn = ButtonOf("Remove", async () => await RemoveSelectedDevice());
        reloadDevicesBtn = ButtonOf("Reload", async () => await EditDevices(false));
        Add(peers, Row(checkDevicesBtn, saveDevicesBtn, removeDeviceBtn, reloadDevicesBtn));

        Add(peers, Section("Share this PC"));
        sharingStateLabel.AutoSize = true;
        sharingStateLabel.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
        sharingStateLabel.ForeColor = Ink;
        sharingStateLabel.Margin = new Padding(0, 2, 0, 2);
        Add(peers, sharingStateLabel);
        sharingDetailLabel.AutoSize = true;
        sharingDetailLabel.ForeColor = Muted;
        sharingDetailLabel.Margin = new Padding(0, 0, 0, 6);
        sharingDetailLabel.Text = "Start sharing to generate a one-time pairing code for another PC. Private network or VPN only.";
        wrappingLabels.Add(sharingDetailLabel);
        Add(peers, sharingDetailLabel);
        LineBox(sharingCodeBox);
        sharingCodeBox.ReadOnly = true;
        sharingCodeBox.Font = new Font("Consolas", 9.5f);
        sharingCodeBox.BackColor = Background;
        sharingCodeBox.AccessibleName = "Pairing code for this PC";
        sharingCodeBox.Visible = false;
        Add(peers, sharingCodeBox);
        shareToggleBtn = ButtonOf("Start sharing", async () => await ToggleSharing(), true);
        newCodeBtn = ButtonOf("New code", async () => await SharingAction("sharingNewCode"));
        copyCodeBtn = ButtonOf("Copy code", CopySharingCode);
        revokeControllersBtn = ButtonOf("Revoke all", async () => await RevokeControllers());
        Add(peers, Row(shareToggleBtn, newCodeBtn, copyCodeBtn, revokeControllersBtn));
        tabs.SelectedIndexChanged += async delegate {
            if (tabs.SelectedTab == peers.Parent && !busy && !string.IsNullOrEmpty(root)) {
                if (originalDevices == null) await EditDevices(false);
                else await RefreshSharingStatus();
            }
        };
        foreach (TextBox b in new[]{tunnel, key}) b.TextChanged += delegate { if(!updating) UpdateTabTitles(); };
        mode.SelectedIndexChanged += delegate {
            if (updating) return;
            if (mode.SelectedIndex == 2 && !unrestrictedWarned) {
                if (!Confirm("Unrestricted mode disables ALL approval prompts, output reviews, file path/hidden/protected/symlink blocks, blocked command terms, output redaction, shell/SSH allowlists, process name blocklist, and browser/URL origin/IP/download/credential-field restrictions.\n\nAnyone with access to this tunnel will have full access as your Windows user account. Continue?")) {
                    updating = true;
                    try { mode.SelectedIndex = lastMode; } finally { updating = false; }
                    return;
                }
                unrestrictedWarned = true;
            }
            lastMode = mode.SelectedIndex;
            UpdateModeVisibility();
            UpdateTabTitles();
        };
        foreach (TextBox b in new[]{workspace, drives, workspaceCommands, roots, paths, hosts, blocked}) b.TextChanged += delegate { if(!updating){ UpdateTabTitles(); } };
        foreach (CheckBox b in new[]{writable, review, autoDelete, autoPreview, autoBrowser, autoGitHub, ps, cmd, ssh}) b.CheckedChanged += delegate { if(!updating){ UpdateTabTitles(); } };
        foreach (NumericUpDown b in new[]{minutes,sessions,output,edit}) b.ValueChanged += delegate { if(!updating){ UpdateTabTitles(); } };
        Controls.Add(tabs); Controls.Add(noticeBar); Controls.Add(header);
        KeyPreview = true;
        KeyDown += async delegate(object sender, KeyEventArgs e) {
            if (e.KeyCode == Keys.F5 && !busy && !refreshing) {
                e.Handled = true;
                if (string.IsNullOrEmpty(root)) await Initialize(false);
                else await RefreshStatus(false);
            }
        };
        Resize += delegate {
            UpdateWrapWidths();
            if (!connecting.IsRunning) {
                int targetInterval = WindowState == FormWindowState.Minimized ? MinimizedPoll : NormalPoll;
                if (timer.Interval != targetInterval) {
                    timer.Interval = targetInterval;
                    if (WindowState != FormWindowState.Minimized && !busy && !refreshing && !string.IsNullOrEmpty(root))
                        BeginInvoke((Action)(async () => await RefreshStatus(false)));
                }
            }
        };
        Microsoft.Win32.SystemEvents.PowerModeChanged += OnPowerModeChanged;
        UpdateWrapWidths();
        UpdateModeVisibility();
        timer.Tick += async delegate { if (!busy && !confirming && !IsDisposed) await RefreshStatus(false); };
        Shown += async delegate {
            if (ShowInTaskbar && Opacity > 0) BringToForeground();
            await Initialize(true);
        };
        FormClosing += delegate(object sender, FormClosingEventArgs args) {
            if (busy) { args.Cancel = true; return; }
            if (!launchingUpdater && HasEdits() && !Confirm("Close without saving the changes?")) { args.Cancel = true; return; }
            revision++; key.Clear(); showKey.Checked = false; timer.Stop(); controllerDisposed = true; StopController(); StopActiveUpdater();
        };
        FormClosed += delegate { controllerDisposed = true; StopController(); StopActiveUpdater(); timer.Dispose(); };
        UpdateButtons();
    }
    private void StopActiveUpdater()
    {
        Process proc = System.Threading.Interlocked.Exchange(ref activeUpdaterProc, null);
        if (proc == null) return;
        try { if (!proc.HasExited) proc.Kill(); } catch {}
    }
    private void OnPowerModeChanged(object sender, Microsoft.Win32.PowerModeChangedEventArgs e)
    {
        if (e.Mode != Microsoft.Win32.PowerModes.Resume || IsDisposed || !IsHandleCreated) return;
        try {
            BeginInvoke((Action)(async () => {
                if (!busy && !refreshing && !IsDisposed && !string.IsNullOrEmpty(root)) await RefreshStatus(false);
            }));
        } catch (InvalidOperationException) {}
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing) {
            Microsoft.Win32.SystemEvents.PowerModeChanged -= OnPowerModeChanged;
            controllerDisposed = true;
            StopController();
            controllerLock.Dispose();
            tips.Dispose();
        }
        base.Dispose(disposing);
    }
    private void UpdateWrapWidths() {
        int max = Math.Max(420, ClientSize.Width - 76);
        notice.MaximumSize = new Size(Math.Max(420, ClientSize.Width - 48), 0);
        foreach (var label in wrappingLabels) label.MaximumSize = new Size(max, 0);
    }
    private void UpdateModeVisibility() {
        bool isUnrestricted = mode.SelectedIndex == 2;
        foreach (var control in restrictionControls) control.Visible = !isUnrestricted;
        unrestrictedSettingsNote.Visible = isUnrestricted;
        if (restrictionControls.Count > 0 && restrictionControls[0].Parent != null) restrictionControls[0].Parent.PerformLayout();
        if (tabs.TabPages.Count > 1) tabs.TabPages[1].PerformLayout();
    }
    private static void SetTabTitle(TabPage page, string title) {
        if (page.Text != title) page.Text = title;
    }
    private string SettingsState() {
        return Json.Serialize(new object[] { workspace.Text, drives.Text, writable.Checked, review.Checked, autoDelete.Checked, autoPreview.Checked, autoBrowser.Checked, autoGitHub.Checked, ps.Checked, cmd.Checked, ssh.Checked });
    }
    private string AdvancedState() { return Json.Serialize(new object[] { minutes.Value, sessions.Value, output.Value, edit.Value, roots.Text, workspaceCommands.Text, paths.Text, hosts.Text, blocked.Text }); }
    private bool SettingsEdited() { return savedSettingsState != null && SettingsState() != savedSettingsState; }
    private bool AdvancedEdited() { return savedAdvancedState != null && AdvancedState() != savedAdvancedState; }
    private bool dirty { get { return SettingsEdited() || AdvancedEdited(); } }
    private void UpdateTabTitles() {
        if (tabs.TabPages.Count < 4) return;
        SetTabTitle(tabs.TabPages[0], ProfileEdited() ? "Connection •" : "Connection");
        SetTabTitle(tabs.TabPages[1], SettingsEdited() ? "Settings •" : "Settings");
        SetTabTitle(tabs.TabPages[2], AdvancedEdited() ? "Advanced •" : "Advanced");
        SetTabTitle(tabs.TabPages[3], devicesEdited ? "Devices •" : "Devices");
    }
    private void OpenLatestLog() {
        try {
            if (string.IsNullOrEmpty(root) || string.IsNullOrEmpty(latestLog)) { ShowError("No session log is available yet."); return; }
            string runtimeDir = Path.GetFullPath(Path.Combine(root, ".runtime")) + Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(latestLog);
            if (!full.StartsWith(runtimeDir, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetFileName(full), "events.log", StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(full) || (File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0) {
                ShowError("Session log unavailable."); return;
            }
            Process.Start(new ProcessStartInfo("notepad.exe", "\"" + full + "\"") { UseShellExecute = false });
        } catch { ShowError("Could not open the session log."); }
    }
    private bool ProfileEdited() {
        return key.TextLength > 0 || (savedTunnel != null && (tunnel.Text != savedTunnel || mode.SelectedIndex != savedMode));
    }
    private bool HasEdits() { return dirty || ProfileEdited() || devicesEdited || devices.IsCurrentCellDirty; }
    private bool Confirm(string text) {
        confirming = true;
        try { return MessageBox.Show(this, text, "Private Desktop", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes; }
        finally { confirming = false; }
    }
    private void Open(string url) { try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { ShowError("Could not open your browser."); } }
    private void SetDrives(bool removable)
    {
        drives.Text = string.Join(", ", DriveInfo.GetDrives().Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || (removable && d.DriveType == DriveType.Removable))).Select(d => d.Name.Substring(0,1)).OrderBy(d => d));
    }
    private static string[] Lines(TextBox box)
    {
        return box.Lines.Select(s => s.Trim()).Where(s => s.Length > 0).ToArray();
    }
    private static void SetLimit(NumericUpDown box, Dictionary<string, object> cfg, string name)
    {
        decimal n = Convert.ToDecimal(cfg[name]);
        if (n < box.Minimum || n > box.Maximum) throw new InvalidOperationException("A saved resource setting is outside its allowed range.");
        box.Value = n;
    }
    private void LoadSettings(string json)
    {
        var cfg = Json.Deserialize<Dictionary<string, object>>(json);
        updating = true;
        try {
            workspace.Text = TextValue(cfg,"root"); drives.Text = string.Join(", ", Values(cfg,"ordinaryDrives"));
            writable.Checked = Flag(cfg,"writable"); review.Checked = Flag(cfg,"reviewOutput");
            autoDelete.Checked = Flag(cfg,"autoDeleteVerifiedFiles");
            autoPreview.Checked = !cfg.ContainsKey("autoPreviewAuthorizedFiles") || Flag(cfg,"autoPreviewAuthorizedFiles");
            autoBrowser.Checked = Flag(cfg,"autoBrowserActions");
            autoGitHub.Checked = Flag(cfg,"autoGitHubWrites");
            string[] shells = Values(cfg,"shells");
            ps.Checked = shells.Contains("powershell"); cmd.Checked = shells.Contains("cmd"); ssh.Checked = shells.Contains("ssh");
            SetLimit(minutes,cfg,"sessionMinutes"); SetLimit(sessions,cfg,"maxSessions"); SetLimit(output,cfg,"outputKiB"); SetLimit(edit,cfg,"editMiB");
            object value; var extra = cfg.TryGetValue("additionalRoots",out value) ? value as Dictionary<string,object> : null;
            roots.Lines = extra == null ? new string[0] : extra.Select(pair => pair.Key + "=" + Convert.ToString(pair.Value)).ToArray();
            workspaceCommands.Lines = Values(cfg,"workspaceCommands");
            paths.Lines = Values(cfg,"terminalPath"); hosts.Lines = Values(cfg,"sshHosts"); blocked.Lines = Values(cfg,"blockedTerms");
            settings = cfg; original = json; savedSettingsState = SettingsState(); savedAdvancedState = AdvancedState();
        } finally { updating = false; }
    }
    private void ApplyStatus(Dictionary<string,object> data, bool reload, bool loadProfile = false)
    {
        if (statusUnavailable) { statusUnavailable = false; notice.Text = ""; notice.ForeColor = Muted; }
        running = Flag(data,"running"); managed = Flag(data,"managed"); autoStart = Flag(data,"startup"); valid = Flag(data,"valid");
        connectOnOpen.Checked = Flag(data,"autoConnect");
        detailedActivity.Checked = !data.ContainsKey("detailedActivity") || Flag(data,"detailedActivity");
        state.Text = TextValue(data,"state"); detail.Text = TextValue(data,"detail");
        bool isReady = Flag(data,"ready"), isFailed = Flag(data,"failed");
        statusDotColor = isReady ? Color.FromArgb(22,112,75) : isFailed ? Color.FromArgb(165,45,45) : running ? Accent : Color.FromArgb(123,138,156);
        state.ForeColor = isReady ? Color.FromArgb(22,112,75) : isFailed ? Color.FromArgb(165, 45, 45) : running ? Accent : Ink;
        statusDot.Invalidate();
        latestLog = TextValue(data,"latestLog");
        string ver = TextValue(data,"version");
        if (data.ContainsKey("updateAvailable")) {
            updateAvailable = Flag(data,"updateAvailable");
            latestVersion = TextValue(data,"latestVersion");
        }
        if (data.ContainsKey("rollbackAvailable")) {
            rollbackAvailable = Flag(data,"rollbackAvailable");
            rollbackVersion = TextValue(data,"rollbackVersion");
        }
        version.Text = updateAvailable && !string.IsNullOrEmpty(latestVersion)
            ? "Version " + ver + "  \u2022  v" + latestVersion + " available"
            : "Version " + ver;
        updateLabel.Text = updateAvailable && !string.IsNullOrEmpty(latestVersion)
            ? "Update available: v" + latestVersion + " (settings, credentials and workspace are preserved)."
            : rollbackAvailable && !string.IsNullOrEmpty(rollbackVersion)
                ? "Up to date. Previous backup v" + rollbackVersion + " is available for rollback."
                : "Updates preserve settings, credentials, workspace and startup preferences.";
        updateLabel.ForeColor = updateAvailable ? Accent : Muted;
        if (!updateErrorShown) {
            string lastErr = TextValue(data,"lastUpdateError");
            if (!string.IsNullOrEmpty(lastErr)) {
                updateErrorShown = true;
                ShowError(lastErr);
                BeginInvoke((Action)(async () => { try { await Call(Request("dismissUpdateNotice")); } catch {} }));
            } else if (Flag(data,"interruptedUpdate")) {
                updateErrorShown = true;
                ShowError("A previous update was interrupted. Check updates or Rollback to recover cleanly.");
            }
        }
        string profileText = valid ? "Profile saved" : Flag(data,"saved") ? "Check saved profile" : "No saved profile";
        string startupText = autoStart ? "Connects at Windows sign-in" : "Windows startup off";
        profileState.Text = profileText + "   \u2022   " + startupText;
        if (loadProfile) {
            updating = true;
            try {
                savedTunnel = tunnel.Text = TextValue(data,"tunnel");
                string m = TextValue(data,"mode");
                savedMode = lastMode = mode.SelectedIndex = m == "unrestricted" ? 2 : m == "routine" ? 1 : 0;
                if (savedMode == 2) unrestrictedWarned = true;
            } finally { updating = false; }
            UpdateModeVisibility();
        }
        if (reload) LoadSettings(TextValue(data,"settings"));
        UpdateTabTitles();
    }
    private void EndWait()
    {
        connecting.Reset();
        timer.Interval = WindowState == FormWindowState.Minimized ? MinimizedPoll : NormalPoll;
    }
    // Only the window that initiated a new connection should close. Reopening
    // the manager while connected always leaves Disconnect and settings available.
    private void CheckConnection(Dictionary<string,object> data)
    {
        if (Flag(data,"started")) {
            connecting.Restart();
            timer.Interval = ConnectingPoll;
        }
        if (!connecting.IsRunning) return;
        if (Flag(data,"failed") || (!managed && connecting.Elapsed.TotalSeconds >= 8)) {
            EndWait();
            ShowError("The connection stopped. Check your network and saved profile, then try again.");
        } else if (connecting.Elapsed.TotalSeconds >= 60) {
            EndWait();
            ShowError("The tunnel took longer than expected. This window will stay open while you check its status.");
        } else if (managed && Flag(data,"ready")) {
            EndWait();
            if (!HasEdits()) { Close(); return; }
            notice.Text = "Connected. This window stayed open because you have unsaved changes.";
        } else {
            if (!managed) { state.Text = "Connecting…"; detail.Text = "Waiting for Windows to start the connection."; }
            notice.Text = "This window will close when the tunnel is ready.";
            notice.ForeColor = Muted;
        }
    }
    private void UpdateButtons()
    {
        bool loaded = !string.IsNullOrEmpty(root);
        bool ready = !busy && loaded && !statusUnavailable;
        foreach (var button in actionButtons) button.Enabled = ready;
        refresh.Text = loaded ? "Refresh" : "Try again";
        refresh.AccessibleName = refresh.Text;
        refresh.Enabled = !busy && !refreshing;
        bool idle = ready && !connecting.IsRunning && !running;
        connect.Enabled = idle && valid; disconnect.Enabled = ready && managed;
        startup.Enabled = ready && (autoStart || valid);
        startup.Text = autoStart ? "Disable startup" : "Enable startup";
        startup.AccessibleName = autoStart ? "Disable Windows startup" : "Enable Windows startup";
        viewLog.Enabled = !busy && loaded && !string.IsNullOrEmpty(latestLog);
        checkUpdates.Enabled = ready && !updateCheckRunning;
        checkUpdates.Text = updateCheckRunning ? "Checking…" : updateAvailable && !string.IsNullOrEmpty(latestVersion) ? "Update to v" + latestVersion : "Check updates";
        checkUpdates.AccessibleName = checkUpdates.Text;
        rollbackUpdate.Visible = rollbackAvailable;
        rollbackUpdate.Enabled = ready && rollbackAvailable && !updateCheckRunning;
        rollbackUpdate.Text = !string.IsNullOrEmpty(rollbackVersion) ? "Rollback to v" + rollbackVersion : "Rollback";
        rollbackUpdate.AccessibleName = rollbackUpdate.Text;
        saveProfile.Enabled = idle; saveReconnect.Enabled = idle || (ready && managed && !connecting.IsRunning);
        saveSettings.Enabled = saveAdvanced.Enabled = ready && settings != null;
        tabs.Enabled = !busy;
        tabs.TabPages[1].Enabled = tabs.TabPages[2].Enabled = loaded;
        tabs.TabPages[3].Enabled = loaded;
        devices.Enabled = !busy && loaded && originalDevices != null;
        bool devicesLoaded = ready && originalDevices != null;
        pairCode.Enabled = pairBtn.Enabled = toggleSshBtn.Enabled = ready;
        sshHostCombo.Enabled = sshNameBox.Enabled = sshInstallBox.Enabled = addSshBtn.Enabled = saveSshOfflineBtn.Enabled = ready;
        checkDevicesBtn.Enabled = devicesLoaded && devices.Rows.Count > 0;
        saveDevicesBtn.Enabled = devicesLoaded && devicesEdited;
        removeDeviceBtn.Enabled = devicesLoaded && devices.CurrentRow != null && !devices.CurrentRow.IsNewRow;
        reloadDevicesBtn.Enabled = ready;
        shareToggleBtn.Enabled = ready;
        shareToggleBtn.Text = sharingRunning ? "Stop sharing" : "Start sharing";
        shareToggleBtn.AccessibleName = shareToggleBtn.Text;
        newCodeBtn.Enabled = ready && sharingRunning;
        copyCodeBtn.Enabled = ready && sharingRunning && sharingCodeBox.Text.Length > 0;
        revokeControllersBtn.Enabled = ready && sharingRunning && sharingPairedCount > 0;
        tunnel.Enabled = key.Enabled = mode.Enabled = loaded;
        connectOnOpen.Enabled = ready;
        detailedActivity.Enabled = ready;
        UseWaitCursor = busy;
    }
    private void ShowError(string message)
    {
        notice.Text = message; notice.ForeColor = Color.FromArgb(160,40,40);
    }
    private async Task Initialize(bool onLaunch)
    {
        bool skipAutoConnect = !onLaunch || (ModifierKeys & Keys.Shift) != 0;
        busy = true; UpdateButtons();
        state.Text = "Loading connection…"; detail.Text = ""; notice.Text = "";
        try {
            root = Path.GetDirectoryName(Application.ExecutablePath);
            var found = await Call(Request("discover"));
            root = TextValue(found,"root");
            if (string.IsNullOrEmpty(root)) {
                using (var picker = new FolderBrowserDialog { Description = "Select your existing Private Desktop installation", ShowNewFolderButton = false }) {
                    if (picker.ShowDialog(this) != DialogResult.OK) { root = ""; state.Text = "No installation selected"; ShowError("Choose Try again to select your installation."); return; }
                    root = picker.SelectedPath;
                }
                found = await Call(Request("status"));
            }
            ApplyStatus(found.ContainsKey("settings") ? found : await Call(Request("status")), true, true);
            notice.Text = skipAutoConnect && connectOnOpen.Checked ? "Skipped automatic connection for this launch." : "";
            notice.ForeColor = Muted; timer.Start();
        } catch (Exception ex) { root = ""; state.Text = "Status unavailable"; detail.Text = "Choose Try again to reload the connection manager."; ShowError(ex.Message); return; }
        finally { busy = false; UpdateButtons(); }
        if (!skipAutoConnect && connectOnOpen.Checked && valid && !running) {
            await Run("start");
        } else if (!autoUpdateChecked && !string.IsNullOrEmpty(root)) {
            autoUpdateChecked = true;
            BeginInvoke((Action)(async () => await CheckForUpdatesAsync(false)));
        }
    }
    private async Task<Dictionary<string, object>> RunUpdaterScriptAsync(string arguments, int timeoutMs)
    {
        string pwsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe");
        string script = Path.Combine(root, @"scripts\Update-Private-Desktop.ps1");
        if (!File.Exists(script)) throw new InvalidOperationException("Update script is missing. Run Setup-Private-Desktop.cmd to repair.");
        var psi = new ProcessStartInfo(pwsh, "-NoLogo -NoProfile -NonInteractive -File \"" + script + "\" " + arguments + " -Json") {
            WorkingDirectory = root,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        using (var proc = Process.Start(psi)) {
            if (proc == null) throw new InvalidOperationException("Could not start the update helper.");
            System.Threading.Interlocked.Exchange(ref activeUpdaterProc, proc);
            try {
                var stdoutTask = proc.StandardOutput.ReadToEndAsync();
                var stderrTask = proc.StandardError.ReadToEndAsync();
                var exited = await Task.Run(() => proc.WaitForExit(timeoutMs));
                if (!exited) {
                    try { proc.Kill(); } catch {}
                    throw new InvalidOperationException("Update operation timed out. Check your internet connection and retry.");
                }
                string stdout = await stdoutTask;
                string stderr = await stderrTask;
                string jsonLine = stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => s.Trim()).LastOrDefault(s => s.StartsWith("{", StringComparison.Ordinal));
                if (proc.ExitCode != 0 || string.IsNullOrEmpty(jsonLine)) {
                    string errLine = stderr.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(s => s.Trim()).LastOrDefault();
                    throw new InvalidOperationException(!string.IsNullOrEmpty(errLine) ? errLine : "Could not reach GitHub for updates. Check your internet connection and retry.");
                }
                var parsed = Json.Deserialize<Dictionary<string, object>>(jsonLine);
                if (parsed == null) throw new InvalidOperationException("Update helper returned invalid status.");
                return parsed;
            } finally {
                System.Threading.Interlocked.CompareExchange(ref activeUpdaterProc, null, proc);
            }
        }
    }
    private async Task CheckForUpdatesAsync(bool force)
    {
        if (updateCheckRunning || string.IsNullOrEmpty(root) || IsDisposed) return;
        updateCheckRunning = true;
        if (force) { notice.Text = "Checking for updates…"; notice.ForeColor = Muted; }
        UpdateButtons();
        try {
            var data = await RunUpdaterScriptAsync(force ? "-CheckOnly -Force" : "-CheckOnly", 30000);
            if (IsDisposed) return;
            updateAvailable = Flag(data, "updateAvailable");
            latestVersion = TextValue(data, "latestVersion");
            rollbackAvailable = Flag(data, "rollbackAvailable");
            rollbackVersion = TextValue(data, "rollbackVersion");
            string curVer = TextValue(data, "currentVersion");
            version.Text = updateAvailable && !string.IsNullOrEmpty(latestVersion)
                ? "Version " + curVer + "  \u2022  v" + latestVersion + " available"
                : "Version " + curVer;
            updateLabel.Text = updateAvailable && !string.IsNullOrEmpty(latestVersion)
                ? "Update available: v" + latestVersion + " (settings, credentials and workspace are preserved)."
                : rollbackAvailable && !string.IsNullOrEmpty(rollbackVersion)
                    ? "Up to date (v" + curVer + "). Backup v" + rollbackVersion + " available for rollback."
                    : "Up to date (v" + curVer + ").";
            updateLabel.ForeColor = updateAvailable ? Accent : Muted;
            if (force) {
                notice.ForeColor = Muted;
                notice.Text = updateAvailable ? "Update v" + latestVersion + " is ready to install." : "Private Desktop is up to date (v" + curVer + ").";
            }
        } catch (Exception ex) {
            if (force && !IsDisposed) ShowError(ex.Message);
        } finally {
            updateCheckRunning = false;
            if (!IsDisposed) UpdateButtons();
        }
    }
    private void LaunchUpdater(string arguments)
    {
        if (updateCheckRunning) { ShowError("Wait for the current update check to finish."); return; }
        string pwsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe");
        string script = Path.Combine(root, @"scripts\Update-Private-Desktop.ps1");
        if (!File.Exists(script)) { ShowError("Update script missing. Run Setup-Private-Desktop.cmd to repair."); return; }
        using (var self = Process.GetCurrentProcess()) {
            string fullArgs = "-NoLogo -NoProfile -File \"" + script + "\" " + arguments +
                " -WaitPid " + self.Id + " -WaitTicks " + self.StartTime.ToUniversalTime().Ticks + " -RelaunchManager" +
                (managed ? " -Reconnect" : "");
            Process.Start(new ProcessStartInfo(pwsh, fullArgs) {
                WorkingDirectory = root,
                UseShellExecute = true,
                WindowStyle = ProcessWindowStyle.Normal
            });
        }
        revision++; key.Clear(); showKey.Checked = false; timer.Stop(); controllerDisposed = true; StopController();
        launchingUpdater = true;
        busy = false;
        Close();
    }
    private async Task OnUpdateButton()
    {
        if (busy) return;
        if (!updateAvailable || string.IsNullOrEmpty(latestVersion)) {
            await CheckForUpdatesAsync(true);
            return;
        }
        if (HasEdits() && !Confirm("You have unsaved changes. Download and verify update v" + latestVersion + " anyway? (You can cancel before restarting.)")) return;
        busy = true; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = "Downloading and verifying Private Desktop v" + latestVersion + "…";
        try {
            var data = await RunUpdaterScriptAsync("-StageOnly", 180000);
            if (!Flag(data, "staged") && TextValue(data, "reason") == "up_to_date") {
                updateAvailable = false;
                busy = false; UpdateButtons();
                notice.Text = "Private Desktop is already up to date.";
                return;
            }
            string ver = TextValue(data, "targetVersion");
            string msg = "Private Desktop v" + ver + " is downloaded and verified.\n\n" +
                (managed ? "Your active connection will pause briefly during installation and reconnect automatically." : "Your settings, credentials, workspace and devices will be preserved.") +
                "\n\nInstall v" + ver + " now? (Automatic rollback is enabled if anything fails.)";
            busy = false; UpdateButtons();
            if (!Confirm(msg)) {
                notice.ForeColor = Muted;
                notice.Text = "Update v" + ver + " is staged and ready to install later.";
                return;
            }
            LaunchUpdater("-ApplyStaged");
        } catch (Exception ex) {
            busy = false;
            ShowError(ex.Message);
            if (!IsDisposed) UpdateButtons();
        }
    }
    private async Task RollbackUpdate()
    {
        if (busy || !rollbackAvailable) return;
        string target = string.IsNullOrEmpty(rollbackVersion) ? "the previous version" : "v" + rollbackVersion;
        if (!Confirm("Roll back Private Desktop to " + target + "?\n\nYour settings, credentials, workspace and devices will be preserved." + (managed ? " Your active connection will reconnect automatically." : ""))) return;
        await Task.Yield();
        LaunchUpdater("-Rollback");
    }
    private async Task RefreshStatus(bool reload)
    {
        if (busy || (refreshing && !reload) || string.IsNullOrEmpty(root)) return;
        // Passive polling must not swallow a click or overwrite a newer action.
        int current = revision;
        if (reload) { busy = true; current = ++revision; UpdateButtons(); }
        else { refreshing = true; refresh.Enabled = false; }
        try {
            var req = Request("status");
            req["includeSettings"] = reload;
            var data = await Call(req);
            if (IsDisposed || current != revision || confirming) return;
            ApplyStatus(data, reload);
            if (!reload) CheckConnection(data);
        } catch (Exception ex) {
            if (IsDisposed || current != revision) return;
            // A missed poll says nothing about whether the launcher succeeded.
            // Retry the status check only, never the operation that started it.
            statusUnavailable = true;
            if (connecting.Elapsed.TotalSeconds >= 60) EndWait();
            statusDotColor = Color.FromArgb(165, 45, 45); statusDot.Invalidate();
            state.Text = "Status unavailable"; state.ForeColor = Ink;
            detail.Text = connecting.IsRunning ? "Checking again shortly. The connection may still be starting."
                : "Status will refresh automatically. You can also choose Refresh.";
            ShowError(ex.Message);
        } finally {
            if (reload) busy = false; else refreshing = false;
            if (!IsDisposed) UpdateButtons();
        }
    }
    private async Task Execute(Dictionary<string, object> request, bool reload)
    {
        if (busy) return;
        string action = TextValue(request,"action");
        revision++;
        if (action == "stop") EndWait();
        busy = true; UpdateButtons();
        notice.Text = action == "start" ? "Connecting…" : action == "stop" ? "Disconnecting…" : "Saving…";
        notice.ForeColor = Muted;
        Dictionary<string,object> data;
        try {
            data = await Call(request);
            ApplyStatus(data, reload, action == "saveProfile");
            notice.Text = action == "autoConnect" ? (connectOnOpen.Checked ? "Private Desktop will connect the next time you open it." : "Connect on open is off.")
                : action == "activityDisplay" ? (detailedActivity.Checked ? "Detailed activity enabled." : "Compact activity enabled.")
                : action == "saveSettings" && running ? "Saved. Disconnect and reconnect to apply the new settings."
                : action == "stop" ? "Disconnected." : action == "start" ? "" : "Changes saved.";
        }
        catch (Exception ex) { ShowError(ex.Message); return; }
        finally { busy = false; UpdateButtons(); }
        CheckConnection(data);
        if (!IsDisposed) UpdateButtons();
    }
    private async Task Run(string operation) { await Execute(Request(operation),false); }
    private async Task SaveProfile(bool reconnect)
    {
        if (running && !Confirm("Disconnect the current connection, save the new profile and start it again? Active work will stop.")) return;
        if (mode.SelectedIndex == 1 && !Confirm("Routine mode permits non-dangerous authorized actions without repeated approval. Dangerous, destructive, authenticated-session, and arbitrary shell operations require review in ChatGPT. Continue?")) return;
        var r = Request("saveProfile"); r["tunnel"] = tunnel.Text.Trim(); r["key"] = key.Text.Trim(); r["mode"] = mode.SelectedIndex == 2 ? "unrestricted" : mode.SelectedIndex == 1 ? "routine" : "review"; r["reconnect"] = reconnect;
        r["replaceRunning"] = reconnect && managed;
        key.Clear(); showKey.Checked = false; UpdateTabTitles(); await Execute(r,false);
    }
    private async Task ReloadSettings()
    {
        if (dirty && !Confirm("Discard unsaved settings and reload?")) return;
        await RefreshStatus(true);
    }
    private static string SuggestName(string input)
    {
        string clean = (input ?? "").Trim();
        if (clean.Length == 0) return "";
        int at = clean.LastIndexOf('@');
        if (at >= 0) clean = clean.Substring(at + 1);
        if (clean.StartsWith("[")) {
            int close = clean.IndexOf(']');
            if (close > 0) clean = clean.Substring(1, close - 1);
        } else if (clean.IndexOf(':') > 0 && clean.IndexOf(':') == clean.LastIndexOf(':')) {
            clean = clean.Substring(0, clean.LastIndexOf(':'));
        }
        if (System.Text.RegularExpressions.Regex.IsMatch(clean, @"^\d{1,3}(?:\.\d{1,3}){3}$") || clean.Contains(":")) {
            return "PC " + clean;
        }
        if (clean.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) clean = clean.Substring(0, clean.Length - 6);
        clean = clean.Trim();
        if (clean.Length == 0) return "";
        if (System.Text.RegularExpressions.Regex.IsMatch(clean, @"^[a-z0-9_-]+$")) {
            string[] parts = clean.Split(new[] { '-', '_' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++) {
                if (parts[i].Length <= 2) parts[i] = parts[i].ToUpperInvariant();
                else parts[i] = Char.ToUpperInvariant(parts[i][0]) + parts[i].Substring(1);
            }
            if (parts.Length > 0) return String.Join(" ", parts);
        }
        return clean;
    }
    private void ClearOfflineHint()
    {
        pendingOfflineHost = pendingOfflineName = pendingOfflineInstall = "";
        saveSshOfflineBtn.Visible = false;
        sshHintLabel.Visible = false;
        sshHintLabel.Text = "";
    }
    private void ApplySharing(Dictionary<string, object> data)
    {
        object rawSharing;
        var sharing = data != null && data.TryGetValue("sharing", out rawSharing) ? rawSharing as Dictionary<string, object> : null;
        if (sharing == null || !Flag(sharing, "running")) {
            sharingRunning = false;
            sharingPairedCount = 0;
            sharingStateLabel.Text = "Not sharing";
            sharingStateLabel.ForeColor = Ink;
            sharingDetailLabel.Text = "Start sharing to generate a one-time pairing code for another PC. Private network or VPN only.";
            sharingCodeBox.Text = "";
            sharingCodeBox.Visible = false;
            return;
        }
        sharingRunning = true;
        string[] endpoints = Values(sharing, "endpoints");
        object countObj;
        sharingPairedCount = sharing.TryGetValue("pairedCount", out countObj) && countObj != null ? Convert.ToInt32(countObj) : 0;
        string code = TextValue(sharing, "pairingCode");
        string expiresAt = TextValue(sharing, "pairingExpiresAt");
        sharingStateLabel.Text = endpoints.Length > 0 ? "Sharing on " + endpoints[0] : "Sharing active";
        sharingStateLabel.ForeColor = Color.FromArgb(22, 112, 75);
        string pairedText = sharingPairedCount == 1 ? "1 paired PC" : sharingPairedCount + " paired PCs";
        string extra = endpoints.Length > 1 ? "  \u2022  Also: " + String.Join(", ", endpoints.Skip(1).Take(2).ToArray()) : "";
        string expiryText = "";
        DateTime exp;
        if (!String.IsNullOrEmpty(expiresAt) && DateTime.TryParse(expiresAt, out exp)) {
            expiryText = "  \u2022  Code expires " + exp.ToLocalTime().ToString("t");
        }
        sharingDetailLabel.Text = pairedText + extra + expiryText + ". If Windows Firewall asks, allow Private networks only.";
        sharingCodeBox.Text = code;
        sharingCodeBox.Visible = code.Length > 0;
    }
    private void PopulateDevices(string raw)
    {
        var parsed = Json.Deserialize<ArrayList>(raw);
        if (parsed == null) throw new InvalidOperationException("Check peers.json before reloading.");
        var list = new List<Dictionary<string, object>>();
        foreach (object entry in parsed) {
            var dict = entry as Dictionary<string, object>;
            if (dict == null || !dict.ContainsKey("id") || !dict.ContainsKey("name")) {
                throw new InvalidOperationException("Check peers.json before reloading.");
            }
            string transport = TextValue(dict, "transport");
            bool isDirect = String.Equals(transport, "direct", StringComparison.OrdinalIgnoreCase);
            if (!isDirect && !dict.ContainsKey("host")) throw new InvalidOperationException("Check peers.json before reloading.");
            if (isDirect && (!dict.ContainsKey("endpoints") || !dict.ContainsKey("certPin"))) throw new InvalidOperationException("Check peers.json before reloading.");
            list.Add(dict);
        }
        updating = true;
        try {
            devices.Rows.Clear();
            foreach (var item in list) {
                string id = TextValue(item, "id");
                string name = TextValue(item, "name");
                bool isDirect = String.Equals(TextValue(item, "transport"), "direct", StringComparison.OrdinalIgnoreCase);
                string typeText = isDirect ? "Direct" : "SSH";
                string target = isDirect ? String.Join(", ", Values(item, "endpoints")) : TextValue(item, "host");
                string install = isDirect ? "" : TextValue(item, "install");
                string st;
                if (!deviceStatuses.TryGetValue(id, out st)) st = "Not checked";
                int idx = devices.Rows.Add(id, name, typeText, target, install, st);
                var row = devices.Rows[idx];
                row.Tag = item;
                if (isDirect) {
                    row.Cells["target"].ReadOnly = true;
                    row.Cells["install"].ReadOnly = true;
                    row.Cells["target"].Style.ForeColor = Muted;
                    row.Cells["install"].Style.ForeColor = Muted;
                }
            }
            originalDevices = raw;
            devicesEdited = false;
            UpdateTabTitles();
        } finally {
            updating = false;
        }
    }
    private async Task PairWithCode()
    {
        if (busy) return;
        string code = pairCode.Text.Trim();
        if (code.Length == 0) { ShowError("Paste the pairing code from the other PC first."); return; }
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = "Pairing with the other PC\u2026";
        try {
            var req = Request("pairDevice");
            req["code"] = code;
            var data = await Call(req);
            string raw = TextValue(data, "devices");
            var dev = data.ContainsKey("device") ? data["device"] as Dictionary<string, object> : null;
            string devId = dev != null ? TextValue(dev, "id") : "";
            string devName = dev != null ? TextValue(dev, "name") : "device";
            string ver = TextValue(data, "version");
            if (devId.Length > 0) deviceStatuses[devId] = "Online" + (ver.Length > 0 ? " v" + ver : "");
            PopulateDevices(raw);
            pairCode.Clear();
            notice.ForeColor = Color.FromArgb(22, 112, 75);
            notice.Text = "Paired with " + devName + ".";
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
    }
    private async Task AddSshDevice(bool saveOffline, bool trustHostKey)
    {
        if (busy) return;
        string host = (saveOffline && pendingOfflineHost.Length > 0 ? pendingOfflineHost : sshHostCombo.Text).Trim();
        string name = (saveOffline && pendingOfflineHost.Length > 0 ? pendingOfflineName : sshNameBox.Text).Trim();
        string install = (saveOffline && pendingOfflineHost.Length > 0 ? pendingOfflineInstall : sshInstallBox.Text).Trim();
        if (host.Length == 0) { ShowError("Enter an SSH host, IP address, or user@host[:port]."); return; }
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = saveOffline ? "Saving SSH device\u2026" : "Testing SSH connection and detecting Private Desktop folder\u2026";
        try {
            var req = Request("addSsh");
            req["host"] = host;
            req["name"] = name;
            req["install"] = install;
            req["trustHostKey"] = trustHostKey;
            req["saveOffline"] = saveOffline;
            var data = await Call(req);
            if (Flag(data, "failed")) {
                string errMsg = TextValue(data, "error");
                if (Flag(data, "needsHostTrust") && !trustHostKey && !saveOffline) {
                    busy = false; UpdateButtons();
                    if (Confirm("Trust the SSH host key for \"" + host + "\" and add it to known_hosts?\n\nOnly continue if you recognize this PC.")) {
                        await AddSshDevice(false, true);
                    } else {
                        sshHintLabel.Text = errMsg;
                        sshHintLabel.Visible = true;
                        ShowError(errMsg);
                    }
                    return;
                }
                pendingOfflineHost = host;
                pendingOfflineName = name;
                pendingOfflineInstall = install;
                sshHintLabel.Text = errMsg;
                sshHintLabel.Visible = true;
                saveSshOfflineBtn.Visible = true;
                ShowError(errMsg);
                return;
            }
            string raw = TextValue(data, "devices");
            var dev = data.ContainsKey("device") ? data["device"] as Dictionary<string, object> : null;
            string devId = dev != null ? TextValue(dev, "id") : "";
            string devName = dev != null ? TextValue(dev, "name") : host;
            bool peerUp = Flag(data, "peerRunning");
            string ver = TextValue(data, "version");
            string warning = TextValue(data, "warning");
            if (devId.Length > 0) {
                deviceStatuses[devId] = peerUp ? ("Online" + (ver.Length > 0 ? " v" + ver : "")) : (warning.Length > 0 ? "Saved (offline)" : "Not checked");
            }
            PopulateDevices(raw);
            ClearOfflineHint();
            updating = true;
            try { sshHostCombo.Text = ""; sshNameBox.Text = ""; sshInstallBox.Text = ""; } finally { updating = false; }
            sshNameUserEdited = false;
            notice.ForeColor = peerUp ? Color.FromArgb(22, 112, 75) : Muted;
            notice.Text = peerUp ? "Added and verified " + devName + "." : (warning.Length > 0 ? "Added " + devName + ". " + warning : "Added " + devName + ".");
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
    }
    private async Task CheckDevicesStatus()
    {
        if (busy || devices.Rows.Count == 0) return;
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = "Checking device status\u2026";
        try {
            var req = Request("checkDevices");
            req["ids"] = new string[0];
            var data = await Call(req);
            object rawResults;
            var results = data.TryGetValue("results", out rawResults) ? rawResults as ArrayList : null;
            int online = 0, total = 0;
            string firstErr = "";
            if (results != null) {
                foreach (object entry in results) {
                    var item = entry as Dictionary<string, object>;
                    if (item == null) continue;
                    total++;
                    string id = TextValue(item, "id");
                    bool up = Flag(item, "online");
                    string ver = TextValue(item, "version");
                    object msObj;
                    int ms = item.TryGetValue("elapsedMs", out msObj) && msObj != null ? Convert.ToInt32(msObj) : 0;
                    string err = TextValue(item, "error");
                    string text;
                    if (up) {
                        online++;
                        text = "Online" + (ver.Length > 0 ? " v" + ver : "") + " (" + ms + " ms)";
                    } else {
                        text = "Offline";
                        if (firstErr.Length == 0 && err.Length > 0) firstErr = TextValue(item, "name") + ": " + err;
                    }
                    deviceStatuses[id] = text;
                    foreach (DataGridViewRow row in devices.Rows) {
                        if (String.Equals(Convert.ToString(row.Cells["id"].Value), id, StringComparison.OrdinalIgnoreCase)) {
                            row.Cells["status"].Value = text;
                            row.Cells["status"].ToolTipText = up ? text : err;
                            row.Cells["status"].Style.ForeColor = up ? Color.FromArgb(22, 112, 75) : Color.FromArgb(160, 40, 40);
                            break;
                        }
                    }
                }
            }
            if (firstErr.Length > 0) {
                ShowError(online + "/" + total + " online. " + firstErr);
            } else {
                notice.ForeColor = online == total ? Color.FromArgb(22, 112, 75) : Muted;
                notice.Text = online + "/" + total + " online.";
            }
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
    }
    private async Task RemoveSelectedDevice()
    {
        if (busy || devices.CurrentRow == null || devices.CurrentRow.IsNewRow) return;
        string id = Convert.ToString(devices.CurrentRow.Cells["id"].Value).Trim();
        string name = Convert.ToString(devices.CurrentRow.Cells["name"].Value).Trim();
        if (id.Length == 0) return;
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = "Removing " + (name.Length > 0 ? name : id) + "\u2026";
        try {
            var req = Request("removeDevice");
            req["id"] = id;
            var data = await Call(req);
            deviceStatuses.Remove(id);
            PopulateDevices(TextValue(data, "devices"));
            notice.ForeColor = Muted;
            notice.Text = "Removed " + (name.Length > 0 ? name : id) + ".";
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
    }
    private async Task ToggleSharing()
    {
        await SharingAction(sharingRunning ? "sharingStop" : "startSharing");
    }
    private async Task RevokeControllers()
    {
        if (!Confirm("Disconnect all paired PCs? They will need a new pairing code to reconnect.")) return;
        var req = Request("sharingRevoke");
        req["all"] = true;
        await SharingAction("sharingRevoke", req);
    }
    private async Task RefreshSharingStatus()
    {
        if (busy || string.IsNullOrEmpty(root)) return;
        try {
            var data = await Call(Request("sharingStatus"));
            ApplySharing(data);
            UpdateButtons();
        } catch {}
    }
    private async Task SharingAction(string action, Dictionary<string, object> custom = null)
    {
        if (busy) return;
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = action == "startSharing" ? "Starting sharing\u2026"
            : action == "sharingStop" ? "Stopping sharing\u2026"
            : action == "sharingNewCode" ? "Generating pairing code\u2026"
            : "Updating sharing\u2026";
        try {
            var data = await Call(custom ?? Request(action));
            ApplySharing(data);
            notice.ForeColor = sharingRunning ? Color.FromArgb(22, 112, 75) : Muted;
            notice.Text = action == "startSharing" ? "Sharing ready. Copy the pairing code to the other PC."
                : action == "sharingStop" ? "Sharing stopped."
                : action == "sharingNewCode" ? "New single-use pairing code ready."
                : "Revoked all paired PCs.";
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
    }
    private void CopySharingCode()
    {
        if (sharingCodeBox.Text.Length == 0) return;
        try {
            Clipboard.SetText(sharingCodeBox.Text);
            notice.ForeColor = Color.FromArgb(22, 112, 75);
            notice.Text = "Pairing code copied. Paste it into Private Desktop \u2192 Devices \u2192 Pair on the other PC.";
        } catch {
            sharingCodeBox.SelectAll();
            sharingCodeBox.Focus();
            ShowError("Could not copy automatically. Press Ctrl+C to copy the selected code.");
        }
    }
    private async Task EditDevices(bool save)
    {
        if (busy || !devices.EndEdit()) return;
        var request = Request(save ? "saveDevices" : "readDevices");
        if (save) {
            if (originalDevices == null) { ShowError("Reload the device list first."); return; }
            var rows = new List<Dictionary<string, object>>();
            var explicitIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "local" };
            foreach (DataGridViewRow row in devices.Rows) {
                if (row.IsNewRow) continue;
                string existingId = Convert.ToString(row.Cells["id"].Value).Trim();
                if (existingId.Length > 0) explicitIds.Add(existingId);
            }
            foreach (DataGridViewRow row in devices.Rows) {
                if (row.IsNewRow) continue;
                string id = Convert.ToString(row.Cells["id"].Value).Trim();
                string name = Convert.ToString(row.Cells["name"].Value).Trim();
                string target = Convert.ToString(row.Cells["target"].Value).Trim();
                string install = Convert.ToString(row.Cells["install"].Value).Trim();
                if (id.Length == 0 && name.Length == 0 && target.Length == 0 && install.Length == 0) continue;
                var orig = row.Tag as Dictionary<string, object>;
                bool isDirect = orig != null && String.Equals(TextValue(orig, "transport"), "direct", StringComparison.OrdinalIgnoreCase);
                if (name.Length == 0) name = isDirect ? "Paired PC" : SuggestName(target);
                if (id.Length == 0) {
                    string slug = System.Text.RegularExpressions.Regex.Replace(name.ToLowerInvariant(), "[^a-z0-9_-]+", "-").Trim('-', '_');
                    if (slug.Length == 0) slug = "device";
                    if (slug.Length > 32) slug = slug.Substring(0, 32).TrimEnd('-', '_');
                    if (slug.Length == 0) slug = "device";
                    id = slug;
                    for (int suffix = 2; !explicitIds.Add(id); suffix++) id = slug + "-" + suffix;
                }
                if (isDirect) {
                    var item = new Dictionary<string, object>(orig);
                    item["id"] = id;
                    item["name"] = name;
                    rows.Add(item);
                } else {
                    if (target.Length == 0) { ShowError("Each SSH device needs a host, IP, or alias."); return; }
                    var item = new Dictionary<string, object>();
                    item["id"] = id;
                    item["name"] = name;
                    item["host"] = target;
                    if (install.Length > 0) item["install"] = install;
                    rows.Add(item);
                }
            }
            request["devices"] = rows;
            request["original"] = originalDevices;
            request["validator"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("peer-policy.ts")));
        } else if (devicesEdited && !Confirm("Discard device changes and reload?")) return;
        busy = true; revision++; UpdateButtons();
        try {
            var data = await Call(request);
            PopulateDevices(TextValue(data, "devices"));
            string[] aliases = Values(data, "sshAliases");
            if (aliases.Length > 0) {
                updating = true;
                try {
                    string prev = sshHostCombo.Text;
                    sshHostCombo.Items.Clear();
                    sshHostCombo.Items.AddRange(aliases);
                    sshHostCombo.Text = prev;
                } finally { updating = false; }
            }
            ApplySharing(data);
            notice.ForeColor = Muted;
            notice.Text = save ? "Devices saved." : "";
        } catch (Exception ex) { ShowError(ex.Message); }
        finally { updating = false; busy = false; UpdateButtons(); }
    }
    private async Task SaveSettings()
    {
        if (settings == null) return;
        var c = new Dictionary<string,object>(settings);
        var aliases = new Dictionary<string,object>();
        foreach (string line in Lines(roots)) {
            int split = line.IndexOf('=');
            if (split < 1 || split == line.Length-1 || aliases.ContainsKey(line.Substring(0,split).Trim())) { ShowError("Additional folders must have unique alias=path entries."); return; }
            aliases.Add(line.Substring(0,split).Trim(),line.Substring(split+1).Trim());
        }
        c["root"] = workspace.Text.Trim(); c["ordinaryDrives"] = drives.Text.Split(new[]{',',' ',';'},StringSplitOptions.RemoveEmptyEntries).Select(s=>s.TrimEnd('\\',':').ToUpperInvariant()).Distinct().ToArray();
        c["writable"] = writable.Checked; c["reviewOutput"] = review.Checked;
        c["autoDeleteVerifiedFiles"] = autoDelete.Checked;
        c["autoPreviewAuthorizedFiles"] = autoPreview.Checked;
        c["autoBrowserActions"] = autoBrowser.Checked;
        c["autoGitHubWrites"] = autoGitHub.Checked;
        var approved = Lines(workspaceCommands);
        if (approved.Length > 32 || approved.Any(line => line.Length > 1024 ||
            !(line.StartsWith("cmd ",StringComparison.Ordinal) || line.StartsWith("powershell ",StringComparison.Ordinal)))) {
            ShowError("Enter up to 32 commands, each starting with cmd or powershell followed by a space."); return;
        }
        if (approved.Length > 0 && (!approved.SequenceEqual(Values(settings,"workspaceCommands")) ||
            workspace.Text.Trim() != TextValue(settings,"root") || !Lines(paths).SequenceEqual(Values(settings,"terminalPath"))) &&
            !Confirm("Allow these exact commands and share their output without prompting on every connection? Anyone with tunnel access can run them. Scripts, programs and workspace files can change. Avoid commands that run editable code, accept input, expose secrets or modify important data.")) return;
        c["workspaceCommands"] = approved;
        var shells = new List<string>(); if(ps.Checked) shells.Add("powershell"); if(cmd.Checked) shells.Add("cmd"); if(ssh.Checked) shells.Add("ssh");
        c["shells"] = shells.ToArray(); c["sessionMinutes"] = (int)minutes.Value; c["maxSessions"] = (int)sessions.Value;
        c["outputKiB"] = (int)output.Value; c["editMiB"] = (int)edit.Value; c["additionalRoots"] = aliases;
        c["terminalPath"] = Lines(paths); c["sshHosts"] = Lines(hosts); c["blockedTerms"] = Lines(blocked);
        string warning = "";
        if (mode.SelectedIndex != 2) {
            if (autoDelete.Checked && !Flag(settings,"autoDeleteVerifiedFiles"))
                warning += "Anyone with access to this connection can permanently delete individual writable files without review in Routine mode. Hash matching checks file contents, not intent.\n\n";
            bool wasAutoPreview = !settings.ContainsKey("autoPreviewAuthorizedFiles") || Flag(settings,"autoPreviewAuthorizedFiles");
            if (autoPreview.Checked && !wasAutoPreview)
                warning += "Image and PDF page previews from authorized ordinary folders will be shared with ChatGPT without asking in Routine mode.\n\n";
            if (autoBrowser.Checked && !Flag(settings,"autoBrowserActions"))
                warning += "After you approve a browser session for an HTTPS site, ordinary non-credential clicks and fills on that exact site will run without asking in Routine mode.\n\n";
            if (autoGitHub.Checked && !Flag(settings,"autoGitHubWrites"))
                warning += "Anyone with tunnel access can use the signed-in GitHub CLI account to modify or delete repositories, files, branches, pull requests, and other supported GitHub resources without review. Changes can be irreversible; repository visibility may also change.\n\n";
        }
        if (!Confirm(warning + "Save these settings for the next connection?")) return;
        var r = Request("saveSettings"); r["settings"] = c; r["original"] = original;
        r["validator"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("settings-policy.ts")));
        await Execute(r,true);
    }
    [STAThread] private static void Main()
    {
        string suffix;
        using (var sha = System.Security.Cryptography.SHA256.Create())
            suffix = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(Application.ExecutablePath.ToUpperInvariant()))).Replace('/', '_');
        string name = @"Local\PrivateDesktopManager-" + suffix;
        bool first;
        using (var signal = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.AutoReset, name + "-show"))
        using (var mutex = new System.Threading.Mutex(true, name, out first)) {
            if (!first) { signal.Set(); return; }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            using (var app = new PrivateDesktopManager()) {
                var waiter = System.Threading.ThreadPool.RegisterWaitForSingleObject(signal, (state, timedOut) => {
                    if (timedOut || app.IsDisposed || !app.IsHandleCreated) return;
                    try {
                        app.BeginInvoke((Action)(() => {
                            if (app.IsDisposed) return;
                            app.BringToForeground();
                        }));
                    } catch (InvalidOperationException) {}
                }, null, -1, false);
                try { Application.Run(app); }
                finally { waiter.Unregister(null); }
            }
        }
    }
}