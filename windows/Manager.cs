using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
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
    private readonly NumericUpDown minutes = new NumericUpDown(), sessions = new NumericUpDown(), output = new NumericUpDown(), edit = new NumericUpDown();
    private readonly TextBox roots = new TextBox(), paths = new TextBox(), hosts = new TextBox(), blocked = new TextBox();
    private readonly Label profileState = new Label(), startupState = new Label();
    private readonly TabControl tabs = new TabControl();
    private readonly Button connect, disconnect, startup, saveProfile, saveReconnect, saveSettings, saveAdvanced;
    private readonly List<Button> actionButtons = new List<Button>();
    private readonly Timer timer = new Timer { Interval = 12000 };
    private string root, original;
    private bool running, managed, autoStart, saved, busy, dirty, updating;
    private Dictionary<string, object> settings;

    private static string Resource(string name)
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        using (var reader = new StreamReader(stream, Encoding.UTF8)) return reader.ReadToEnd();
    }

    private static async Task<Dictionary<string, object>> Call(Dictionary<string, object> request)
    {
        // The only process argument is fixed embedded controller code. User values
        // (especially the new key) are sent over a redirected private stdin pipe.
        string code = Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("Manager.ps1")));
        string command = "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + code + "'))))";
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
    private static Label LabelOf(string text, bool bold = false)
    {
        return new Label { Text = text, AutoSize = true, ForeColor = bold ? Ink : Muted,
            Font = new Font("Segoe UI", bold ? 10.5f : 9.5f, bold ? FontStyle.Bold : FontStyle.Regular),
            Margin = new Padding(0, 3, 0, 6), MaximumSize = new Size(690, 0) };
    }
    private static FlowLayoutPanel Row(params Control[] children)
    {
        var row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight, Margin = new Padding(0, 2, 0, 8), Dock = DockStyle.Fill };
        row.Controls.AddRange(children); return row;
    }
    private static TableLayoutPanel Page(TabControl tabs, string title)
    {
        var page = new TabPage(title) { BackColor = Color.White, Padding = new Padding(18), AutoScroll = true };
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
        Add(table, LabelOf(label, true)); control.Margin = new Padding(0, 0, 0, 12); Add(table, control);
    }
    private static void LineBox(TextBox box)
    {
        box.BorderStyle = BorderStyle.FixedSingle; box.Font = new Font("Segoe UI", 11); box.Width = 640;
    }
    private static void MultiBox(TextBox box)
    {
        LineBox(box); box.Multiline = true; box.ScrollBars = ScrollBars.Vertical; box.Height = 75; box.AcceptsReturn = true;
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
    private static void Check(CheckBox box, string text) { box.Text = text; box.AutoSize = true; box.Margin = new Padding(0, 3, 18, 7); }
    private static void SetLabel(Label label, string text, int size)
    {
        label.Text = text; label.AutoSize = true; label.Font = new Font("Segoe UI", size, FontStyle.Bold); label.ForeColor = Ink;
    }

    public PrivateDesktopManager()
    {
        Text = "Private Desktop"; Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Segoe UI", 10); ForeColor = Ink; BackColor = Background;
        AutoScaleMode = AutoScaleMode.Dpi; ClientSize = new Size(800, 665); MinimumSize = new Size(720, 560);
        StartPosition = FormStartPosition.CenterScreen;
        var header = new TableLayoutPanel { Dock = DockStyle.Top, Height = 86, ColumnCount = 2, RowCount = 2, Padding = new Padding(22, 12, 22, 10), BackColor = Background };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var title = LabelOf("Private Desktop", true); title.Font = new Font("Segoe UI", 20, FontStyle.Bold); title.ForeColor = Ink;
        version.Text = "Local connection manager"; version.AutoSize = true; version.ForeColor = Muted; version.Anchor = AnchorStyles.Right;
        header.Controls.Add(title, 0, 0); header.Controls.Add(version, 1, 0);
        header.Controls.Add(LabelOf("Manage access to this PC through your private ChatGPT tunnel."), 0, 1);
        header.SetColumnSpan(header.GetControlFromPosition(0, 1), 2);
        notice.Dock = DockStyle.Bottom; notice.Height = 38; notice.Padding = new Padding(16, 8, 8, 2); notice.ForeColor = Muted;
        tabs.Dock = DockStyle.Fill; tabs.Padding = new Point(16, 9);
        var connection = Page(tabs, "Connection");
        SetLabel(state, "Loading connection…", 17); Add(connection, state);
        detail.AutoSize = true; detail.ForeColor = Muted; detail.MaximumSize = new Size(690, 0); Add(connection, detail);
        connect = ButtonOf("Connect", async () => await Run("start"), true);
        disconnect = ButtonOf("Disconnect", async () => { if (Confirm("Disconnect and stop active Private Desktop work?")) await Run("stop"); });
        startup = ButtonOf("Enable startup", async () => {
            if (autoStart || Confirm("Allow this reviewed connection to start when you sign in to Windows?")) { var r = Request("startup"); r["enabled"] = !autoStart; await Execute(r, false); }
        });
        Add(connection, Row(connect, disconnect, ButtonOf("Refresh", async () => await RefreshStatus(false)), startup));
        profileState.AutoSize = startupState.AutoSize = true;
        profileState.ForeColor = startupState.ForeColor = Muted;
        profileState.Margin = startupState.Margin = new Padding(0, 3, 8, 6);
        Add(connection, Row(profileState, startupState));
        Add(connection, LabelOf("Connection profile", true));
        LineBox(tunnel); tunnel.MaxLength = 80; LineBox(key); key.UseSystemPasswordChar = true; key.MaxLength = 3000;
        Field(connection, "Tunnel ID", tunnel);
        Field(connection, "New API key", key);
        Add(connection, LabelOf("Leave blank to keep the saved key. Keys are encrypted for your Windows account and never displayed."));
        mode.DropDownStyle = ComboBoxStyle.DropDownList; mode.Items.AddRange(new object[]{"Routine — ordinary authorized actions", "Review — individual approvals"});
        mode.SelectedIndex = 1; Field(connection, "Approval mode", mode);
        saveProfile = ButtonOf("Save profile", async () => await SaveProfile(false));
        saveReconnect = ButtonOf("Save & connect", async () => await SaveProfile(true), true);
        Add(connection, Row(saveReconnect, saveProfile, ButtonOf("Create API key", () => Open("https://platform.openai.com/api-keys")), ButtonOf("Tunnel settings", () => Open("https://platform.openai.com/settings/organization/tunnels"))));

        var general = Page(tabs, "Settings");
        Add(general, LabelOf("Disconnect before saving settings; reconnect to apply changes."));
        LineBox(workspace); LineBox(drives); Field(general, "Default workspace", workspace);
        Add(general, Row(ButtonOf("Browse workspace", () => {
            using (var dialog = new FolderBrowserDialog { Description = "Choose a dedicated local workspace", ShowNewFolderButton = true }) {
                if (dialog.ShowDialog(this) == DialogResult.OK) workspace.Text = dialog.SelectedPath;
            }
        })));
        Field(general, "Authorized drive letters (comma separated)", drives);
        Add(general, LabelOf("Ordinary files on these drives are accessible. Protected paths and Windows permissions still apply."));
        Add(general, Row(ButtonOf("Select fixed drives", () => SetDrives(false)), ButtonOf("Include removable", () => { if(Confirm("Authorize currently connected removable drive letters, including future devices assigned those letters?")) SetDrives(true); }), ButtonOf("Workspace only", () => drives.Clear())));
        Check(writable, "Allow file edits"); Check(review, "Review output when required"); Add(general, Row(writable, review));
        Check(ps, "PowerShell"); Check(cmd, "CMD"); Check(ssh, "SSH"); Add(general, LabelOf("Allowed shells", true)); Add(general, Row(ps, cmd, ssh));
        Limit(minutes, 1, 30000); Limit(sessions, 1, 64); Limit(output, 16, 65536); Limit(edit, 1, 64);
        Add(general, LabelOf("Resource limits", true)); Add(general, Row(LimitField("Session minutes", minutes), LimitField("Terminal sessions", sessions), LimitField("Output KiB", output), LimitField("Edit MiB", edit)));
        saveSettings = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(general, Row(saveSettings, ButtonOf("Reload", async () => await ReloadSettings())));
        var advanced = Page(tabs, "Advanced");
        MultiBox(roots); MultiBox(paths); MultiBox(hosts); MultiBox(blocked);
        Field(advanced, "Additional folders (alias=C:\\path, one per line)", roots);
        Field(advanced, "Extra terminal PATH directories (one per line)", paths);
        Field(advanced, "Allowed SSH hosts (one per line; empty = any approved alias)", hosts);
        Field(advanced, "Blocked command terms (one per line)", blocked);
        saveAdvanced = ButtonOf("Save settings", async () => await SaveSettings(), true);
        Add(advanced, Row(saveAdvanced, ButtonOf("Reload", async () => await ReloadSettings())));
        foreach (TextBox b in new[]{workspace, drives, roots, paths, hosts, blocked}) b.TextChanged += delegate { if(!updating) dirty = true; };
        foreach (CheckBox b in new[]{writable, review, ps, cmd, ssh}) b.CheckedChanged += delegate { if(!updating) dirty = true; };
        foreach (NumericUpDown b in new[]{minutes,sessions,output,edit}) b.ValueChanged += delegate { if(!updating) dirty = true; };
        Controls.Add(tabs); Controls.Add(notice); Controls.Add(header);
        timer.Tick += async delegate { if (!busy && !IsDisposed) await RefreshStatus(false); };
        Shown += async delegate { await Initialize(); };
        FormClosing += delegate(object sender, FormClosingEventArgs args) {
            if (busy) { args.Cancel = true; return; }
            if ((dirty || key.TextLength > 0) && !Confirm("Close without saving the changes?")) { args.Cancel = true; return; }
            key.Clear(); timer.Stop();
        };
        UpdateButtons();
    }
    private bool Confirm(string text) { return MessageBox.Show(this, text, "Private Desktop", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes; }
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
            string[] shells = Values(cfg,"shells");
            ps.Checked = shells.Contains("powershell"); cmd.Checked = shells.Contains("cmd"); ssh.Checked = shells.Contains("ssh");
            SetLimit(minutes,cfg,"sessionMinutes"); SetLimit(sessions,cfg,"maxSessions"); SetLimit(output,cfg,"outputKiB"); SetLimit(edit,cfg,"editMiB");
            object value; var extra = cfg.TryGetValue("additionalRoots",out value) ? value as Dictionary<string,object> : null;
            roots.Lines = extra == null ? new string[0] : extra.Select(pair => pair.Key + "=" + Convert.ToString(pair.Value)).ToArray();
            paths.Lines = Values(cfg,"terminalPath"); hosts.Lines = Values(cfg,"sshHosts"); blocked.Lines = Values(cfg,"blockedTerms");
            settings = cfg; original = json; dirty = false;
        } finally { updating = false; }
    }
    private void ApplyStatus(Dictionary<string,object> data, bool reload)
    {
        running = Flag(data,"running"); managed = Flag(data,"managed"); autoStart = Flag(data,"startup"); saved = Flag(data,"saved");
        state.Text = TextValue(data,"state"); detail.Text = TextValue(data,"detail");
        state.ForeColor = state.Text == "Tunnel ready" ? Color.FromArgb(22,112,75) : state.Text == "Connection interrupted" ? Color.FromArgb(165, 45, 45) : running ? Accent : Ink;
        version.Text = "Server " + TextValue(data,"version"); profileState.Text = saved ? "Profile saved" : "No saved profile";
        startupState.Text = autoStart ? "  •  Windows startup enabled" : "  •  Windows startup disabled";
        if (reload) {
            tunnel.Text = TextValue(data,"tunnel");
            mode.SelectedIndex = TextValue(data,"mode") == "routine" ? 0 : 1;
            LoadSettings(TextValue(data,"settings"));
        }
    }
    private void UpdateButtons()
    {
        bool ready = !busy && !string.IsNullOrEmpty(root);
        foreach (var button in actionButtons) button.Enabled = ready;
        connect.Enabled = ready && saved && !running; disconnect.Enabled = ready && managed;
        startup.Enabled = ready && !running && (autoStart || saved); startup.Text = autoStart ? "Disable startup" : "Enable startup"; startup.AccessibleName = startup.Text;
        saveProfile.Enabled = ready && !running; saveReconnect.Enabled = ready && (!running || managed);
        saveSettings.Enabled = saveAdvanced.Enabled = ready && !running && settings != null;
        // Disable actual actions while busy without graying the whole interface.
        tabs.Enabled = !string.IsNullOrEmpty(root);
        UseWaitCursor = busy;
    }
    private void ShowError(string message)
    {
        notice.Text = message; notice.ForeColor = Color.FromArgb(160,40,40);
    }
    private async Task Initialize()
    {
        busy = true; UpdateButtons();
        try {
            root = Path.GetDirectoryName(Application.ExecutablePath);
            var found = await Call(Request("discover"));
            root = TextValue(found,"root");
            if (string.IsNullOrEmpty(root)) {
                using (var picker = new FolderBrowserDialog { Description = "Select your existing Private Desktop installation", ShowNewFolderButton = false }) {
                    if (picker.ShowDialog(this) != DialogResult.OK) { root = ""; ShowError("Reopen the app and select your installation."); return; }
                    root = picker.SelectedPath;
                }
            }
            ApplyStatus(await Call(Request("status")), true);
            notice.Text = "Local installation loaded."; notice.ForeColor = Muted; timer.Start();
        } catch (Exception ex) { root = ""; ShowError(ex.Message); }
        finally { busy = false; UpdateButtons(); }
    }
    private async Task RefreshStatus(bool reload)
    {
        if (busy || string.IsNullOrEmpty(root)) return;
        busy = true;
        try { ApplyStatus(await Call(Request("status")), reload); }
        catch (Exception ex) { state.Text = "Status unavailable"; ShowError(ex.Message); }
        finally { busy = false; UpdateButtons(); }
    }
    private async Task Execute(Dictionary<string, object> request, bool reload)
    {
        if (busy) return;
        busy = true; UpdateButtons(); notice.Text = "Applying…"; notice.ForeColor = Muted;
        try { ApplyStatus(await Call(request), reload); notice.Text = "Done."; }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { busy = false; UpdateButtons(); }
    }
    private async Task Run(string operation) { await Execute(Request(operation),false); }
    private async Task SaveProfile(bool reconnect)
    {
        if (running && !Confirm("Disconnect the current connection, save the new profile and start it again? Active work will stop.")) return;
        if (mode.SelectedIndex == 0 && !Confirm("Routine mode permits ordinary authorized file reads and edits without repeated local approval. Sensitive operations remain reviewed. Continue?")) return;
        var r = Request("saveProfile"); r["tunnel"] = tunnel.Text.Trim(); r["key"] = key.Text.Trim(); r["mode"] = mode.SelectedIndex == 0 ? "routine" : "review"; r["reconnect"] = reconnect;
        key.Clear(); await Execute(r,false);
    }
    private async Task ReloadSettings()
    {
        if (dirty && !Confirm("Discard unsaved settings and reload?")) return;
        await RefreshStatus(true);
    }
    private async Task SaveSettings()
    {
        if (running) { ShowError("Disconnect before saving settings."); return; }
        if (settings == null) return;
        var c = new Dictionary<string,object>(settings);
        var aliases = new Dictionary<string,object>();
        foreach (string line in Lines(roots)) {
            int split = line.IndexOf('=');
            if (split < 1 || split == line.Length-1 || aliases.ContainsKey(line.Substring(0,split).Trim())) { ShowError("Additional folders must have unique alias=path entries."); return; }
            aliases.Add(line.Substring(0,split).Trim(),line.Substring(split+1).Trim());
        }
        c["root"] = workspace.Text.Trim(); c["ordinaryDrives"] = drives.Text.Split(new[]{',',' ',';'},StringSplitOptions.RemoveEmptyEntries).Select(s=>s.ToUpperInvariant()).Distinct().ToArray();
        c["writable"] = writable.Checked; c["reviewOutput"] = review.Checked;
        var shells = new List<string>(); if(ps.Checked) shells.Add("powershell"); if(cmd.Checked) shells.Add("cmd"); if(ssh.Checked) shells.Add("ssh");
        c["shells"] = shells.ToArray(); c["sessionMinutes"] = (int)minutes.Value; c["maxSessions"] = (int)sessions.Value;
        c["outputKiB"] = (int)output.Value; c["editMiB"] = (int)edit.Value; c["additionalRoots"] = aliases;
        c["terminalPath"] = Lines(paths); c["sshHosts"] = Lines(hosts); c["blockedTerms"] = Lines(blocked);
        if (!Confirm("Save these local access and resource settings? Changes apply the next time you connect.")) return;
        var r = Request("saveSettings"); r["settings"] = c; r["original"] = original;
        r["validator"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("settings-policy.ts")));
        await Execute(r,true);
    }
    [STAThread] private static void Main()
    {
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        using (var app = new PrivateDesktopManager()) Application.Run(app);
    }
}
