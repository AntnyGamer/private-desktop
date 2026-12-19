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
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// The app is a single native Windows executable, with the local controller and
// server settings validator embedded as resources. No network listener or web UI.
internal sealed class PrivateDesktopManager : Form
{
    private static readonly Color Ink = Color.FromArgb(28, 40, 55);
    private static readonly Color Muted = Color.FromArgb(93, 108, 124);
    private static readonly Color Accent = Color.FromArgb(32, 78, 153);
    private static readonly Color Background = Color.FromArgb(244, 247, 251);
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 524288, RecursionLimit = 32 };
    private readonly Label state = new Label(), detail = new Label(), version = new Label(), notice = new Label();
    private readonly TextBox tunnel = new TextBox(), key = new TextBox(), workspace = new TextBox(), drives = new TextBox();
    private readonly ComboBox mode = new ComboBox();
    private readonly CheckBox writable = new CheckBox(), review = new CheckBox(), ps = new CheckBox(), cmd = new CheckBox(), ssh = new CheckBox();
    private readonly CheckBox connectOnOpen = new CheckBox(), autoDelete = new CheckBox(), autoPreview = new CheckBox(), autoBrowser = new CheckBox(), showKey = new CheckBox();
    private readonly Panel statusDot = new Panel();
    private readonly Panel noticeBar = new Panel();
    private Color statusDotColor = Color.FromArgb(123, 138, 156);
    private string latestLog = "";
    private readonly List<Label> wrappingLabels = new List<Label>();
    private readonly DataGridView devices = new DataGridView();
    private string originalDevices;
    private bool devicesEdited;
    private readonly NumericUpDown minutes = new NumericUpDown(), sessions = new NumericUpDown(), output = new NumericUpDown(), edit = new NumericUpDown();
    private readonly TextBox workspaceCommands = new TextBox();
    private readonly TextBox roots = new TextBox(), paths = new TextBox(), hosts = new TextBox(), blocked = new TextBox();
    private readonly Label profileState = new Label();
    private readonly TabControl tabs = new TabControl();
    private readonly Button connect, disconnect, refresh, startup, viewLog, saveProfile, saveReconnect, saveSettings, saveAdvanced;
    private readonly List<Button> actionButtons = new List<Button>();
    private const int NormalPoll = 12000, ConnectingPoll = 1000;
    private readonly Timer timer = new Timer { Interval = NormalPoll };
    private readonly Stopwatch connecting = new Stopwatch();
    private string root, original, savedTunnel;
    private int savedMode, revision;
    private bool running, managed, autoStart, valid, busy, dirty, updating, refreshing, confirming, statusUnavailable;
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
    private static async Task<Dictionary<string, object>> Call(Dictionary<string, object> request)
    {
        // The only process argument is fixed embedded controller code. User values
        // (especially the new key) are sent over a redirected private stdin pipe.
        string command = Controller.Value;
        var psi = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe"),
            "-NoLogo -NoProfile -NonInteractive -Command \"" + command + "\"") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        using (var process = Process.Start(psi))
        {
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            try
            {
                // Bypass StreamWriter's system code page; the controller expects UTF-8.
                byte[] bytes = Encoding.UTF8.GetBytes(Json.Serialize(request));
                try { await process.StandardInput.BaseStream.WriteAsync(bytes, 0, bytes.Length); }
                finally { Array.Clear(bytes, 0, bytes.Length); request.Remove("key"); process.StandardInput.Close(); }
                bool ended = await Task.Run(() => process.WaitForExit(45000));
                if (!ended) { process.Kill(); throw new InvalidOperationException("The local manager timed out. Refresh the status before retrying."); }
                string result = await stdout;
                await stderr; // Never display subprocess stderr: it could contain input.
                if (process.ExitCode != 0) throw new InvalidOperationException("The local manager did not start. Check PowerShell 7 and the installation.");
                var response = Json.Deserialize<Dictionary<string, object>>(result);
                if (response == null || !Flag(response, "ok")) throw new InvalidOperationException(response == null ? "No local status returned." : TextValue(response, "error"));
                return response;
            }
            finally { request.Remove("key"); }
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
            var box = new RectangleF(0.5f, 0.5f, ClientSize.Width - 1f, ClientSize.Height - 1f);
            float radius = Math.Min(6f * e.Graphics.DpiX / 96f, Math.Min(box.Width, box.Height) / 3f);
            if (radius <= 0) return;
            float d = radius * 2;
            using (var shape = new GraphicsPath())
            using (var brush = new SolidBrush(fill))
            using (var pen = new Pen(border)) {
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
            MinimumSize = new Size(108, 37), Padding = new Padding(12, 4, 12, 4),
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
    private static TableLayoutPanel Page(TabControl tabs, string title)
    {
        var page = new TabPage(title) { BackColor = Color.White, Padding = new Padding(16), AutoScroll = true };
        var table = new TableLayoutPanel { ColumnCount = 1, RowCount = 0, Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); page.Controls.Add(table); tabs.TabPages.Add(page); return table;
    }
    private static void Add(TableLayoutPanel table, Control control)
    {
        int i = table.RowCount++; table.RowStyles.Add(new RowStyle(SizeType.AutoSize)); control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        table.Controls.Add(control, 0, i);
    }
    private static void Field(TableLayoutPanel table, string label, Control control)
    {
        Add(table, LabelOf(label, true)); control.Margin = new Padding(0, 0, 0, 6); Add(table, control);
    }
    private static void LineBox(TextBox box)
    {
        box.BorderStyle = BorderStyle.FixedSingle; box.Font = new Font("Segoe UI", 11); box.Width = 640;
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
        detail.Margin = new Padding(21, 2, 3, 12); wrappingLabels.Add(detail); Add(connection, detail);
        connect = ButtonOf("Connect", async () => {
            if (ProfileEdited()) { ShowError("Choose Save & connect to use your profile changes."); return; }
            await Run("start");
        }, true);
        disconnect = ButtonOf("Disconnect", async () => { if (Confirm("Disconnect and stop active Private Desktop work?")) await Run("stop"); });
        startup = ButtonOf("Enable Windows startup", async () => {
            if (autoStart || Confirm("Allow this reviewed connection to start when you sign in to Windows?")) { var r = Request("startup"); r["enabled"] = !autoStart; await Execute(r, false); }
        });
        refresh = ButtonOf("Refresh", async () => {
            if (string.IsNullOrEmpty(root)) await Initialize(false);
            else await RefreshStatus(false);
        });
        Add(connection, Row(connect, disconnect, refresh, startup));
        Check(connectOnOpen, "Connect when I open Private Desktop");
        connectOnOpen.AutoCheck = false;
        connectOnOpen.Click += async delegate {
            var request = Request("autoConnect");
            request["enabled"] = !connectOnOpen.Checked;
            await Execute(request, false);
        };
        Add(connection, connectOnOpen);
        profileState.AutoSize = true;
        profileState.ForeColor = Muted;
        profileState.Margin = new Padding(0, 3, 0, 6);
        wrappingLabels.Add(profileState);
        Add(connection, profileState);
        LineBox(tunnel); tunnel.MaxLength = 80; LineBox(key); key.UseSystemPasswordChar = true; key.MaxLength = 3000;
        Field(connection, "Tunnel ID", tunnel);
        Field(connection, "New API key", key);
        showKey.Text = "Show API key while typing"; showKey.AutoSize = true; showKey.Margin = new Padding(0, 0, 18, 2);
        showKey.CheckedChanged += delegate { key.UseSystemPasswordChar = !showKey.Checked; };
        Add(connection, showKey);
        Add(connection, LabelOf("Leave blank to keep your saved key. Windows encrypts it for your account.", false, wrappingLabels));
        mode.DropDownStyle = ComboBoxStyle.DropDownList; mode.Items.AddRange(new object[]{"Routine — ordinary authorized actions", "Review — individual approvals"});
        mode.SelectedIndex = 1; Field(connection, "Approval mode", mode);
        saveProfile = ButtonOf("Save profile", async () => await SaveProfile(false));
        saveReconnect = ButtonOf("Save & connect", async () => await SaveProfile(true), true);
        viewLog = ButtonOf("View log", OpenLatestLog);
        Add(connection, Row(saveReconnect, saveProfile, viewLog, ButtonOf("Create API key", () => Open("https://platform.openai.com/api-keys")), ButtonOf("Tunnel settings", () => Open("https://platform.openai.com/settings/organization/tunnels"))));

        var general = Page(tabs, "Settings");
        Add(general, LabelOf("Save settings at any time. Changes apply on the next connection."));
        LineBox(workspace); LineBox(drives); Field(general, "Default workspace", workspace);
        Add(general, Row(ButtonOf("Browse workspace", () => {
            using (var dialog = new FolderBrowserDialog { Description = "Choose a dedicated local workspace", ShowNewFolderButton = true }) {
                if (dialog.ShowDialog(this) == DialogResult.OK) workspace.Text = dialog.SelectedPath;
            }
        })));
        Field(general, "Authorized drive letters (comma separated)", drives);
        Add(general, LabelOf("Ordinary files on these drives are accessible. Protected paths and Windows permissions still apply."));
        Add(general, Row(ButtonOf("Select fixed drives", () => SetDrives(false)), ButtonOf("Include removable", () => { if(Confirm("Authorize currently connected removable drive letters, including future devices assigned those letters?")) SetDrives(true); }), ButtonOf("Workspace only", () => drives.Clear())));
        Check(writable, "Allow file edits"); Check(review, "Review sensitive output in ChatGPT"); Add(general, Row(writable, review));
        Check(autoDelete, "Allow verified file deletions without asking (Routine mode)");
        Add(general, Row(autoDelete));
        Add(general, LabelOf("Permanently deletes one file with a matching SHA-256. No Recycle Bin. Folders and protected paths stay blocked."));
        Check(autoPreview, "Auto-allow image/PDF previews (Routine)");
        Check(autoBrowser, "Auto-allow browser clicks/fills (Routine)");
        Add(general, Row(autoPreview, autoBrowser));
        Check(ps, "PowerShell"); Check(cmd, "CMD"); Check(ssh, "SSH"); Add(general, LabelOf("Allowed shells", true)); Add(general, Row(ps, cmd, ssh));
        Limit(minutes, 1, 30000); Limit(sessions, 1, 64); Limit(output, 16, 65536); Limit(edit, 1, 64);
        Add(general, LabelOf("Resource limits", true)); Add(general, Row(LimitField("Session minutes", minutes), LimitField("Terminal sessions", sessions), LimitField("Output KiB", output), LimitField("Edit MiB", edit)));
        saveSettings = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(general, Row(saveSettings, ButtonOf("Reload", async () => await ReloadSettings())));
        var advanced = Page(tabs, "Advanced");
        MultiBox(workspaceCommands);
        Field(advanced, "Always allow these exact workspace commands in Routine mode", workspaceCommands);
        Add(advanced, LabelOf("One per line. Begin each line with cmd or powershell and a space. Output is shared automatically. No wildcards or passwords."));
        MultiBox(roots); MultiBox(paths); MultiBox(hosts); MultiBox(blocked);
        Field(advanced, "Additional folders (alias=C:\\path, one per line)", roots);
        Field(advanced, "Extra terminal PATH directories (one per line)", paths);
        Field(advanced, "Allowed SSH hosts (one per line; empty = any approved alias)", hosts);
        Field(advanced, "Blocked command terms (one per line)", blocked);
        saveAdvanced = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(advanced, Row(saveAdvanced, ButtonOf("Reload", async () => await ReloadSettings())));
        var peers = Page(tabs, "Devices");
        Add(peers, LabelOf("Other Windows PCs",true));
        Add(peers, LabelOf("Use an existing SSH alias and the Private Desktop folder on each PC. Start the peer launcher on that PC before connecting."));
        devices.Height = 270;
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
        devices.AllowUserToResizeRows = false;
        devices.RowHeadersWidth = 36;
        devices.Columns.Add("id","Device ID");
        devices.Columns.Add("name","Name");
        devices.Columns.Add("host","SSH alias");
        devices.Columns.Add("install","Remote installation folder");
        devices.Columns["install"].FillWeight=200;
        devices.CurrentCellDirtyStateChanged += delegate { if(!updating && devices.IsCurrentCellDirty){ devicesEdited=true; UpdateTabTitles(); } };
        devices.CellValueChanged += delegate { if(!updating){ devicesEdited=true; UpdateTabTitles(); } };
        devices.UserDeletedRow += delegate { if(!updating){ devicesEdited=true; UpdateTabTitles(); } };
        Add(peers,devices);
        Add(peers,LabelOf(@"Type in the blank row to add a PC. Select a row and press Delete to remove it. Never enter passwords or keys.", false, wrappingLabels));
        Add(peers,Row(ButtonOf("Save devices",async()=>await EditDevices(true),true),
            ButtonOf("Reload",async()=>await EditDevices(false))));
        tabs.SelectedIndexChanged += async delegate {
            if (tabs.SelectedTab == peers.Parent && originalDevices == null && !busy && !string.IsNullOrEmpty(root))
                await EditDevices(false);
        };
        foreach (TextBox b in new[]{tunnel, key}) b.TextChanged += delegate { if(!updating) UpdateTabTitles(); };
        mode.SelectedIndexChanged += delegate { if(!updating) UpdateTabTitles(); };
        foreach (TextBox b in new[]{workspace, drives, workspaceCommands, roots, paths, hosts, blocked}) b.TextChanged += delegate { if(!updating){ dirty = true; UpdateTabTitles(); } };
        foreach (CheckBox b in new[]{writable, review, autoDelete, autoPreview, autoBrowser, ps, cmd, ssh}) b.CheckedChanged += delegate { if(!updating){ dirty = true; UpdateTabTitles(); } };
        foreach (NumericUpDown b in new[]{minutes,sessions,output,edit}) b.ValueChanged += delegate { if(!updating){ dirty = true; UpdateTabTitles(); } };
        Controls.Add(tabs); Controls.Add(noticeBar); Controls.Add(header);
        KeyPreview = true;
        KeyDown += async delegate(object sender, KeyEventArgs e) {
            if (e.KeyCode == Keys.F5 && !busy && !refreshing) {
                e.Handled = true;
                if (string.IsNullOrEmpty(root)) await Initialize(false);
                else await RefreshStatus(false);
            }
        };
        Resize += delegate { UpdateWrapWidths(); };
        UpdateWrapWidths();
        timer.Tick += async delegate { if (!busy && !confirming && !IsDisposed) await RefreshStatus(false); };
        Shown += async delegate { await Initialize(true); };
        FormClosing += delegate(object sender, FormClosingEventArgs args) {
            if (busy) { args.Cancel = true; return; }
            if (HasEdits() && !Confirm("Close without saving the changes?")) { args.Cancel = true; return; }
            revision++; key.Clear(); showKey.Checked = false; timer.Stop();
        };
        FormClosed += delegate { timer.Dispose(); };
        UpdateButtons();
    }
    private void UpdateWrapWidths() {
        int max = Math.Max(420, ClientSize.Width - 76);
        notice.MaximumSize = new Size(Math.Max(420, ClientSize.Width - 48), 0);
        foreach (var label in wrappingLabels) label.MaximumSize = new Size(max, 0);
    }
    private void UpdateTabTitles() {
        if (tabs.TabPages.Count < 4) return;
        tabs.TabPages[0].Text = ProfileEdited() ? "Connection •" : "Connection";
        tabs.TabPages[1].Text = dirty ? "Settings •" : "Settings";
        tabs.TabPages[2].Text = dirty ? "Advanced •" : "Advanced";
        tabs.TabPages[3].Text = devicesEdited ? "Devices •" : "Devices";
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
            string[] shells = Values(cfg,"shells");
            ps.Checked = shells.Contains("powershell"); cmd.Checked = shells.Contains("cmd"); ssh.Checked = shells.Contains("ssh");
            SetLimit(minutes,cfg,"sessionMinutes"); SetLimit(sessions,cfg,"maxSessions"); SetLimit(output,cfg,"outputKiB"); SetLimit(edit,cfg,"editMiB");
            object value; var extra = cfg.TryGetValue("additionalRoots",out value) ? value as Dictionary<string,object> : null;
            roots.Lines = extra == null ? new string[0] : extra.Select(pair => pair.Key + "=" + Convert.ToString(pair.Value)).ToArray();
            workspaceCommands.Lines = Values(cfg,"workspaceCommands");
            paths.Lines = Values(cfg,"terminalPath"); hosts.Lines = Values(cfg,"sshHosts"); blocked.Lines = Values(cfg,"blockedTerms");
            settings = cfg; original = json; dirty = false;
        } finally { updating = false; }
    }
    private void ApplyStatus(Dictionary<string,object> data, bool reload, bool loadProfile = false)
    {
        if (statusUnavailable) { statusUnavailable = false; notice.Text = ""; notice.ForeColor = Muted; }
        running = Flag(data,"running"); managed = Flag(data,"managed"); autoStart = Flag(data,"startup"); valid = Flag(data,"valid");
        connectOnOpen.Checked = Flag(data,"autoConnect");
        state.Text = TextValue(data,"state"); detail.Text = TextValue(data,"detail");
        bool isReady = Flag(data,"ready"), isFailed = Flag(data,"failed");
        statusDotColor = isReady ? Color.FromArgb(22,112,75) : isFailed ? Color.FromArgb(165,45,45) : running ? Accent : Color.FromArgb(123,138,156);
        state.ForeColor = isReady ? Color.FromArgb(22,112,75) : isFailed ? Color.FromArgb(165, 45, 45) : running ? Accent : Ink;
        statusDot.Invalidate();
        latestLog = TextValue(data,"latestLog");
        version.Text = "Version " + TextValue(data,"version");
        string profileText = valid ? "Profile saved" : Flag(data,"saved") ? "Check saved profile" : "No saved profile";
        string startupText = autoStart ? "Connects at Windows sign-in" : "Windows startup off";
        profileState.Text = profileText + "   \u2022   " + startupText;
        if (loadProfile) {
            updating = true;
            try {
                savedTunnel = tunnel.Text = TextValue(data,"tunnel");
                savedMode = mode.SelectedIndex = TextValue(data,"mode") == "routine" ? 0 : 1;
            } finally { updating = false; }
        }
        if (reload) LoadSettings(TextValue(data,"settings"));
        UpdateTabTitles();
    }
    private void EndWait()
    {
        connecting.Reset();
        timer.Interval = NormalPoll;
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
        startup.Enabled = ready && (autoStart || valid); startup.Text = autoStart ? "Disable Windows startup" : "Enable Windows startup"; startup.AccessibleName = startup.Text;
        viewLog.Enabled = !busy && loaded && !string.IsNullOrEmpty(latestLog);
        saveProfile.Enabled = idle; saveReconnect.Enabled = idle || (ready && managed && !connecting.IsRunning);
        saveSettings.Enabled = saveAdvanced.Enabled = ready && settings != null;
        tabs.Enabled = !busy;
        tabs.TabPages[1].Enabled = tabs.TabPages[2].Enabled = loaded;
        tabs.TabPages[3].Enabled = loaded;
        devices.Enabled = !busy && loaded && originalDevices != null;
        tunnel.Enabled = key.Enabled = mode.Enabled = loaded;
        connectOnOpen.Enabled = ready;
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
            }
            ApplyStatus(await Call(Request("status")), true, true);
            notice.Text = skipAutoConnect && connectOnOpen.Checked ? "Skipped automatic connection for this launch." : "";
            notice.ForeColor = Muted; timer.Start();
        } catch (Exception ex) { root = ""; state.Text = "Status unavailable"; detail.Text = "Choose Try again to reload the connection manager."; ShowError(ex.Message); return; }
        finally { busy = false; UpdateButtons(); }
        if (!skipAutoConnect && connectOnOpen.Checked && valid && !running) await Run("start");
    }
    private async Task RefreshStatus(bool reload)
    {
        if (busy || (refreshing && !reload) || string.IsNullOrEmpty(root)) return;
        // Passive polling must not swallow a click or overwrite a newer action.
        int current = revision;
        if (reload) { busy = true; current = ++revision; UpdateButtons(); }
        else { refreshing = true; refresh.Enabled = false; }
        try {
            var data = await Call(Request("status"));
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
        if (mode.SelectedIndex == 0 && !Confirm("Routine mode permits ordinary authorized file reads and edits without repeated approval. Sensitive operations require review in ChatGPT. Continue?")) return;
        var r = Request("saveProfile"); r["tunnel"] = tunnel.Text.Trim(); r["key"] = key.Text.Trim(); r["mode"] = mode.SelectedIndex == 0 ? "routine" : "review"; r["reconnect"] = reconnect;
        r["replaceRunning"] = reconnect && managed;
        key.Clear(); showKey.Checked = false; UpdateTabTitles(); await Execute(r,false);
    }
    private async Task ReloadSettings()
    {
        if (dirty && !Confirm("Discard unsaved settings and reload?")) return;
        await RefreshStatus(true);
    }
    private async Task EditDevices(bool save)
    {
        if (busy || !devices.EndEdit()) return;
        var request=Request(save?"saveDevices":"readDevices");
        if(save) {
            if(originalDevices==null) { ShowError("Reload the device list first."); return; }
            var rows=new List<Dictionary<string,string>>();
            foreach(DataGridViewRow row in devices.Rows){
                if(row.IsNewRow)continue;
                var item=new Dictionary<string,string>();
                foreach(DataGridViewColumn col in devices.Columns)
                    item[col.Name]=Convert.ToString(row.Cells[col.Index].Value).Trim();
                rows.Add(item);
            }
            if(!Confirm("Save these SSH destinations for future device calls? Each remote PC keeps its own approval policy."))return;
            request["devices"]=rows;
            request["original"]=originalDevices;
            request["validator"]=Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("peer-policy.ts")));
        } else if(devicesEdited && !Confirm("Discard device changes and reload?"))return;
        busy=true; revision++; UpdateButtons();
        try{
            var data=await Call(request);
            string raw=TextValue(data,"devices");
            var records=Json.Deserialize<List<Dictionary<string,string>>>(raw);
            if(records==null || records.Any(x=>x==null || !new[]{"id","name","host","install"}.All(x.ContainsKey)))throw new InvalidOperationException("Check peers.json before reloading.");
            updating=true;
            devices.Rows.Clear();
            foreach(var item in records)
                devices.Rows.Add(item["id"],item["name"],item["host"],item["install"]);
            originalDevices=raw; devicesEdited=false; UpdateTabTitles();
            notice.ForeColor=Muted;
            notice.Text=save?"Devices saved. Changes apply on the next device call.":"";
        }catch(Exception ex){ShowError(ex.Message);}
        finally{updating=false;busy=false;UpdateButtons();}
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
        if (autoDelete.Checked && !Flag(settings,"autoDeleteVerifiedFiles"))
            warning += "Anyone with access to this connection can permanently delete individual writable files without review in Routine mode. Hash matching checks file contents, not intent.\n\n";
        bool wasAutoPreview = !settings.ContainsKey("autoPreviewAuthorizedFiles") || Flag(settings,"autoPreviewAuthorizedFiles");
        if (autoPreview.Checked && !wasAutoPreview)
            warning += "Image and PDF page previews from authorized ordinary folders will be shared with ChatGPT without asking in Routine mode.\n\n";
        if (autoBrowser.Checked && !Flag(settings,"autoBrowserActions"))
            warning += "After you approve a browser session for an HTTPS site, ordinary non-credential clicks and fills on that exact site will run without asking in Routine mode.\n\n";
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
            using (var app = new PrivateDesktopManager())
            using (var poll = new Timer { Interval = 200 }) {
                poll.Tick += (sender, args) => {
                    if (!signal.WaitOne(0)) return;
                    if (app.WindowState == FormWindowState.Minimized) app.WindowState = FormWindowState.Normal;
                    app.Show(); app.Activate(); app.BringToFront();
                };
                poll.Start(); Application.Run(app);
            }
        }
    }
}