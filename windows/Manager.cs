using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// The app is a single native Windows executable, with the local controller and
// server settings validator embedded as resources. No network listener or web UI.
internal sealed class PrivateDesktopManager : Form, IMessageFilter
{
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowLong(IntPtr window, int index);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowLong(IntPtr window, int index, int value);
    [DllImport("user32.dll")] private static extern bool RedrawWindow(IntPtr hWnd, IntPtr lprcUpdate, IntPtr hrgnUpdate, uint flags);
    bool IMessageFilter.PreFilterMessage(ref Message m) {
        if (m.Msg == 0x020A || m.Msg == 0x020E || m.Msg == 0x0115 || m.Msg == 0x0114) {
            Control target = Control.FromHandle(m.HWnd);
            if (target != null && dropdowns != null) {
                for (int i = 0; i < dropdowns.Length; i++) {
                    ComboBox box = dropdowns[i];
                    if (box.DroppedDown && target != box && !box.Contains(target)) box.DroppedDown = false;
                }
            }
        }
        return false;
    }
    private const int WM_SETREDRAW = 0x000B;
    private const uint RDW_INVALIDATE = 0x0001;
    private const uint RDW_ALLCHILDREN = 0x0080;
    private static void InvalidateControlTree(IntPtr handle)
    {
        if (handle != IntPtr.Zero) RedrawWindow(handle, IntPtr.Zero, IntPtr.Zero, RDW_INVALIDATE | RDW_ALLCHILDREN);
    }
    private static void SuspendLayoutTree(Control root)
    {
        root.SuspendLayout();
        foreach (Control child in root.Controls) {
            if (child.HasChildren) SuspendLayoutTree(child);
        }
    }
    private static void ResumeLayoutTree(Control root, bool performLayout)
    {
        foreach (Control child in root.Controls) {
            if (child.HasChildren) ResumeLayoutTree(child, false);
        }
        root.ResumeLayout(performLayout);
    }
    private static void ApplyOpaqueCardChildren(Control root, Color cardBack)
    {
        foreach (Control child in root.Controls) {
            if (child is CardPanel || child is InputFrame || child is Button || child is TextBox ||
                child is ComboBox || child is NumericUpDown || child is DataGridView || child is PictureBox || child is PillLabel) {
                continue;
            }
            if ((child is Label || child is CheckBox || child is FlowLayoutPanel || child is TableLayoutPanel) &&
                child.BackColor == Color.Transparent) {
                child.BackColor = cardBack;
            }
            if (child.HasChildren) ApplyOpaqueCardChildren(child, cardBack);
        }
    }
    private static void ReleaseBuildTree(Control root)
    {
        foreach (Control child in root.Controls) {
            if (child.HasChildren) ReleaseBuildTree(child);
            CardPanel card = child as CardPanel;
            if (card != null) {
                ApplyOpaqueCardChildren(card, card.BackColor);
                card.ReleaseBuildLayout();
                continue;
            }
            BufferedTable tbl = child as BufferedTable;
            if (tbl != null) { tbl.ReleaseBuildLayout(); continue; }
            BufferedTabPage page = child as BufferedTabPage;
            if (page != null) page.ReleaseBuildLayout();
        }
    }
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
    private Bitmap appIconBmp;
    private static readonly Color Ink = Color.FromArgb(15, 23, 42);
    private static readonly Color Muted = Color.FromArgb(100, 116, 139);
    private static readonly Color Accent = Color.FromArgb(37, 99, 235);
    private static readonly Color AccentHover = Color.FromArgb(29, 78, 216);
    private static readonly Color AccentPress = Color.FromArgb(30, 64, 175);
    private static readonly Color AccentSoft = Color.FromArgb(239, 246, 255);
    private static readonly Color Background = Color.FromArgb(243, 245, 249);
    private static readonly Color Surface = Color.White;
    private static readonly Color CardBorder = Color.FromArgb(226, 232, 240);
    private static readonly Color InputBorder = Color.FromArgb(203, 213, 225);
    private static readonly Color Success = Color.FromArgb(5, 150, 105);
    private static readonly Color SuccessSoft = Color.FromArgb(236, 253, 245);
    private static readonly Color Danger = Color.FromArgb(220, 38, 38);
    private static readonly Color DangerSoft = Color.FromArgb(254, 242, 242);
    private static readonly Color WarningInk = Color.FromArgb(146, 64, 14);
    private static readonly Color WarningSoft = Color.FromArgb(255, 251, 235);
    private static readonly Color WarningBorder = Color.FromArgb(253, 230, 138);
    private static readonly string UiFontFamily = ResolveFont("Segoe UI Variable Text", "Segoe UI");
    private static readonly string DisplayFontFamily = ResolveFont("Segoe UI Variable Display", UiFontFamily);
    private static readonly string MonoFontFamily = ResolveFont("Cascadia Mono", "Consolas");
    private static string ResolveFont(string preferred, string fallback)
    {
        try {
            using (var probe = new Font(preferred, 10f)) {
                if (String.Equals(probe.Name, preferred, StringComparison.OrdinalIgnoreCase)) return preferred;
            }
        } catch {}
        return fallback;
    }
    private struct FontKey : IEquatable<FontKey>
    {
        public readonly string Family;
        public readonly float Size;
        public readonly FontStyle Style;
        public FontKey(string family, float size, FontStyle style)
        {
            Family = family; Size = size; Style = style;
        }
        public bool Equals(FontKey other)
        {
            return Size == other.Size && Style == other.Style && String.Equals(Family, other.Family, StringComparison.Ordinal);
        }
        public override bool Equals(object obj) { return obj is FontKey && Equals((FontKey)obj); }
        public override int GetHashCode()
        {
            unchecked {
                int h = Family != null ? Family.GetHashCode() : 0;
                h = (h * 397) ^ Size.GetHashCode();
                return (h * 397) ^ (int)Style;
            }
        }
    }
    private static readonly Dictionary<FontKey, Font> FontCache = new Dictionary<FontKey, Font>();
    private static Font CachedFont(string family, float size, FontStyle style)
    {
        FontKey key = new FontKey(family, size, style);
        Font f;
        lock (FontCache) {
            if (!FontCache.TryGetValue(key, out f)) {
                f = new Font(family, size, style);
                FontCache[key] = f;
            }
        }
        return f;
    }
    private static Font UiFont(float size, FontStyle style = FontStyle.Regular) { return CachedFont(UiFontFamily, size, style); }
    private static Font DisplayFont(float size, FontStyle style = FontStyle.Regular) { return CachedFont(DisplayFontFamily, size, style); }
    private static Font MonoFont(float size) { return CachedFont(MonoFontFamily, size, FontStyle.Regular); }
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    private static int ColorRef(Color c) { return c.R | (c.G << 8) | (c.B << 16); }
    private void ApplyModernChrome()
    {
        if (SystemInformation.HighContrast || !IsHandleCreated) return;
        try {
            int round = 2;
            DwmSetWindowAttribute(Handle, 33, ref round, 4);
            int caption = ColorRef(Background);
            DwmSetWindowAttribute(Handle, 35, ref caption, 4);
            int textColor = ColorRef(Ink);
            DwmSetWindowAttribute(Handle, 36, ref textColor, 4);
        } catch {}
    }
    private static Color OpaqueBack(Control c)
    {
        for (Control cur = c; cur != null; cur = cur.Parent) {
            if (cur.BackColor != Color.Empty && cur.BackColor != Color.Transparent && cur.BackColor.A == 255) {
                return cur.BackColor;
            }
        }
        return Background;
    }
    private static GraphicsPath RoundedRect(RectangleF box, float radius)
    {
        var path = new GraphicsPath();
        float r = Math.Min(radius, Math.Min(box.Width, box.Height) / 2f);
        if (r <= 0.5f) { path.AddRectangle(box); return path; }
        float d = r * 2f;
        path.AddArc(box.Left, box.Top, d, d, 180, 90);
        path.AddArc(box.Right - d, box.Top, d, d, 270, 90);
        path.AddArc(box.Right - d, box.Bottom - d, d, d, 0, 90);
        path.AddArc(box.Left, box.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 524288, RecursionLimit = 32 };
    private readonly Label state = new Label(), detail = new Label(), version = new Label(), notice = new Label();
    private readonly Label overviewChatGptState = new Label(), overviewChatGptDetail = new Label();
    private readonly Label overviewTunnelState = new Label(), overviewTunnelDetail = new Label(), overviewAppMeta = new Label();
    private readonly Label publicStatusState = new Label(), publicEmptyLabel = new Label(), publicSharedPathLabel = new Label();
    private readonly Label publicModeSummary = new Label(), tunnelModeSummary = new Label(), publicUnrestrictedNote = new Label(), tunnelUnrestrictedNote = new Label(), settingsApplyNote = new Label(), advancedApplyNote = new Label();
    private readonly TextBox tunnel = new ManagerTextBox(), key = new ManagerTextBox(), workspace = new ManagerTextBox(), drives = new ManagerTextBox();
    private readonly ComboBox mode = CreateApprovalModeCombo("Private Tunnel approval mode");
    private readonly CheckBox writable = new CheckBox(), review = new CheckBox(), ps = new CheckBox(), cmd = new CheckBox(), ssh = new CheckBox();
    private readonly CheckBox detailedActivity = new CheckBox(), publicDetailedActivity = new CheckBox(), autoCloseOnConsole = new CheckBox(), connectOnOpen = new CheckBox(), startup = new CheckBox(), autoDelete = new CheckBox(), autoPreview = new CheckBox(), autoBrowser = new CheckBox(), autoGitHub = new CheckBox(), showKey = new CheckBox();
    private readonly StatusDot statusDot = new StatusDot(22);
    private readonly StatusDot overviewChatGptDot = new StatusDot(22);
    private readonly StatusDot overviewTunnelDot = new StatusDot(18);
    private readonly StatusDot publicStatusDot = new StatusDot(22);
    private readonly Panel noticeBar = new Panel();
    private Color tunnelDotColor = Color.FromArgb(100, 116, 139);
    private Color tunnelHaloColor = Color.FromArgb(241, 245, 249);
    private Color tunnelStateForeColor = Ink;
    private string latestLog = "";
    private readonly List<Label> wrappingLabels = new List<Label>();
    private readonly DataGridView devices = new DataGridView();
    private string originalDevices;
    private bool devicesEdited;
    private readonly Dictionary<string, string> deviceStatuses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private readonly ToolTip tips = new ToolTip();
    private readonly ComboBox[] dropdowns;
    private readonly TextBox pairCode = new ManagerTextBox(), sshNameBox = new ManagerTextBox(), sshInstallBox = new ManagerTextBox(), sharingCodeBox = new ManagerTextBox();
    private readonly ComboBox sshHostCombo = new ManagerComboBox();
    private readonly TableLayoutPanel sshPanel = Card(Color.FromArgb(248, 250, 252), CardBorder);
    private readonly Label sshHintLabel = new Label(), sharingStateLabel = new Label(), sharingDetailLabel = new Label();
    private readonly Button pairBtn, toggleSshBtn, addSshBtn, saveSshOfflineBtn, checkDevicesBtn, saveDevicesBtn, removeDeviceBtn, reloadDevicesBtn;
    private readonly Button shareToggleBtn, newCodeBtn, copyCodeBtn, revokeControllersBtn;
    private bool sharingRunning, sshPanelOpen, sshNameAutoSetting, sshNameUserEdited;
    private int sharingPairedCount;
    private string pendingOfflineHost = "", pendingOfflineName = "", pendingOfflineInstall = "";
    private readonly NumericUpDown minutes = new NumericUpDown(), sessions = new NumericUpDown(), output = new NumericUpDown(), edit = new NumericUpDown();
    private readonly TextBox workspaceCommands = new ManagerTextBox();
    private readonly TextBox roots = new ManagerTextBox(), paths = new ManagerTextBox(), hosts = new ManagerTextBox(), blocked = new ManagerTextBox();
    private readonly Label profileState = new Label();
    private readonly List<Control> restrictionControls = new List<Control>();
    private readonly Label unrestrictedSettingsNote = new Label();
    private readonly TabControl tabs = new BufferedTabs();
    private readonly TabPage overviewTab, chatGptTab, devicesTab, settingsTab, advancedTab, tunnelTab;
    private readonly Button connect, disconnect, refresh, viewLog, exportReportBtn, saveProfile, saveReconnect, saveSettings, saveAdvanced, checkUpdates, rollbackUpdate;
    private readonly Button overviewChatGptBtn, overviewTunnelBtn, publicUnconfiguredTunnelBtn;
    private readonly Label updateLabel = new Label();
    private readonly List<Button> actionButtons = new List<Button>();
    private const int NormalPoll = 12000, MinimizedPoll = 30000, ConnectingPoll = 250;
    private readonly Timer timer = new Timer { Interval = NormalPoll };
    private readonly Stopwatch connecting = new Stopwatch();
    private string root, original, savedTunnel, latestVersion = "", rollbackVersion = "";
    private int savedMode, lastMode = 0, revision;
    private string savedSettingsState, savedAdvancedState;
    private bool running, managed, autoStart, valid, busy, updating, refreshing, queuedManualRefresh, confirming, statusUnavailable, unrestrictedWarned;
    private bool updateAvailable, rollbackAvailable, updateCheckRunning, autoUpdateChecked, updateErrorShown, launchingUpdater;
    private Process activeUpdaterProc;
    private Dictionary<string, object> settings;

    private static bool SetText(Control control, string text)
    {
        if (control.Text == text) return false;
        control.Text = text;
        return true;
    }
    private readonly Dictionary<Control, bool> desiredVisibility = new Dictionary<Control, bool>();
    private bool SetVisible(Control control, bool visible)
    {
        bool prev;
        if (desiredVisibility.TryGetValue(control, out prev) && prev == visible) return false;
        desiredVisibility[control] = visible;
        control.Visible = visible;
        return true;
    }
    private static void SetButtonText(Button button, string text, string accessibleName = null)
    {
        string a11y = accessibleName ?? text;
        SetText(button, text);
        if (button.AccessibleName != a11y) button.AccessibleName = a11y;
    }
    private TableLayoutPanel StateRow(StatusDot dot, Label heading, Label body, int headingSize, int dotTop, int dotRight, float bodySize, int bodyBottom)
    {
        SetLabel(heading, heading.Text, headingSize);
        heading.Margin = new Padding(0, 0, 0, 2);
        dot.Margin = new Padding(0, dotTop, dotRight, 0);
        body.AutoSize = true;
        body.ForeColor = Muted;
        body.BackColor = Color.Transparent;
        body.Font = UiFont(bodySize);
        body.MaximumSize = new Size(660, 0);
        body.Margin = new Padding(0, 0, 0, bodyBottom);
        wrappingLabels.Add(body);
        var row = new TableLayoutPanel { ColumnCount = 2, RowCount = 2, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, BackColor = Color.Transparent, Margin = Padding.Empty };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.Controls.Add(dot, 0, 0);
        row.Controls.Add(heading, 1, 0);
        row.Controls.Add(body, 1, 1);
        return row;
    }
    private CardPanel WarningBanner(Label note, string text)
    {
        var banner = Card(WarningSoft, WarningBorder, 10f);
        note.Text = text;
        note.AutoSize = true;
        note.ForeColor = WarningInk;
        note.BackColor = Color.Transparent;
        note.Font = UiFont(9.5f, FontStyle.Bold);
        note.Margin = Padding.Empty;
        note.MaximumSize = new Size(660, 0);
        note.Visible = false;
        wrappingLabels.Add(note);
        Add(banner, note);
        banner.Visible = false;
        return banner;
    }
    private sealed class StatusDot : Panel
    {
        private Color dotColor = Color.FromArgb(100, 116, 139);
        private Color haloColor = Color.FromArgb(241, 245, 249);
        public StatusDot(int size = 22)
        {
            Size = new Size(size, size);
            BackColor = Surface;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }
        public void SetColors(Color dot, Color halo)
        {
            if (dotColor == dot && haloColor == halo) return;
            dotColor = dot;
            haloColor = halo;
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs pe)
        {
            pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            pe.Graphics.Clear(OpaqueBack(Parent));
            if (SystemInformation.HighContrast) {
                int d = Math.Max(8, Width / 2);
                int off = (Width - d) / 2;
                using (var brush = new SolidBrush(SystemColors.WindowText)) pe.Graphics.FillEllipse(brush, off, off, d, d);
                return;
            }
            using (var halo = new SolidBrush(haloColor)) pe.Graphics.FillEllipse(halo, 0, 0, Width - 1, Height - 1);
            int core = Math.Max(6, (Width * 9) / 22);
            int inset = (Width - core) / 2;
            using (var brush = new SolidBrush(dotColor)) pe.Graphics.FillEllipse(brush, inset, inset, core, core);
        }
    }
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
    // repeating process startup and script parsing on every request.
    private readonly System.Threading.SemaphoreSlim controllerLock = new System.Threading.SemaphoreSlim(1, 1);
    private Process controllerProcess;
    private NamedPipeClientStream publicPipe;
    private StreamWriter publicPipeWriter;
    private readonly object publicPipeLock = new object();
    private int publicPipeGen, publicConsolePid, publicConsoleHelperPid;
    private bool publicHostConnected, publicHostStarting, publicRunningFromStatus, hasPublicLinks, pendingPublicAdd;
    private string publicNodePath = "";
    private bool publicHostConfigured, publicHostExited, publicHasPending;
    private volatile bool autoCloseEligible;
    private readonly bool keepOpenOnLaunch;
    private int publicOnlineCount;
    private const string PublicBlockedMessage = "The ChatGPT tunnel cannot start while the private tunnel is running. Disconnect the private tunnel first.";
    private const string PrivateBlockedMessage = "The private tunnel cannot start while the ChatGPT tunnel is running. Disconnect the ChatGPT tunnel first.";
    private bool PrivateTunnelActive { get { return running || managed || connecting.IsRunning; } }
    private bool ChatGptTunnelActive { get { return publicHostConnected || publicHostStarting || publicRunningFromStatus; } }
    private static readonly object[] ApprovalModeItems = new object[] {
        "Review: individual approvals",
        "Routine: non-dangerous authorized actions",
        "Unrestricted: no approvals or restrictions"
    };
    private static ComboBox CreateApprovalModeCombo(string accessibleName)
    {
        var box = new ManagerComboBox {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Font = UiFont(10f),
            AccessibleName = accessibleName
        };
        box.Items.AddRange(ApprovalModeItems);
        box.SelectedIndex = 0;
        return box;
    }
    private readonly ComboBox accounts = new ManagerComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 310, AccessibleName = "Linked ChatGPT accounts", Anchor = AnchorStyles.Left, Margin = new Padding(0, 0, 0, 5) };
    private readonly ComboBox publicModeBox = CreateApprovalModeCombo("ChatGPT approval mode for all linked accounts");
    private bool syncingPublicMode, syncingAccounts;
    private int lastPublicMode, pendingPublicMode = -1, publicModeSeq, ackedPublicModeSeq;
    private int lastPublicLog = 1, pendingPublicLog = -1, publicLogSeq, ackedPublicLogSeq;
    private CardPanel publicUnrestrictedBanner, tunnelUnrestrictedBanner;
    private Button publicConsoleBtn, publicDisconnectBtn, publicLinkBtn, publicSharedBtn, publicRevokeBtn;
    private string[] publicIds = new string[0];
    private string[] publicFolders = new string[0];
    private string publicWorkspace;
    private Label publicInfo;
    private const string PublicSetupHint = "Go to the ChatGPT tab to link your ChatGPT account and get started.";
    private const string PublicPipePrefix = @"\\.\pipe\PrivatePD-Public-";

    private void StopLegacyPublicConsole()
    {
        if (string.IsNullOrEmpty(root)) return;
        string pidPath = Path.Combine(root, ".runtime", "public-console.json");
        if (!File.Exists(pidPath)) return;
        try {
            var data = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(pidPath, Encoding.UTF8));
            int pid;
            if (data != null && data.ContainsKey("pid") && int.TryParse(TextValue(data, "pid"), out pid) && pid > 0) {
                try {
                    using (var p = Process.GetProcessById(pid)) {
                        if (string.Equals(p.ProcessName, "node", StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(publicNodePath) &&
                            string.Equals(p.MainModule.FileName, publicNodePath, StringComparison.OrdinalIgnoreCase)) {
                            p.Kill();
                            p.WaitForExit(1500);
                        }
                    }
                } catch {}
            }
        } catch {}
        try { File.Delete(pidPath); } catch {}
    }
    private bool TryReadPublicConsoleDescriptor(out int pid, out string pipeName, out string token)
    {
        pid = 0; pipeName = ""; token = "";
        if (string.IsNullOrEmpty(root)) return false;
        string path = Path.Combine(root, ".runtime", "public-console.dpapi");
        try {
            if (!File.Exists(path)) return false;
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) return false;
            string cipher = File.ReadAllText(path, Encoding.UTF8).Trim();
            if (cipher.Length == 0 || cipher.Length > 16384) return false;
            byte[] plain = ProtectedData.Unprotect(Convert.FromBase64String(cipher), null, DataProtectionScope.CurrentUser);
            string json;
            try { json = Encoding.UTF8.GetString(plain); } finally { Array.Clear(plain, 0, plain.Length); }
            var data = Json.Deserialize<Dictionary<string, object>>(json);
            if (data == null) return false;
            int.TryParse(TextValue(data, "pid"), out pid);
            pipeName = TextValue(data, "pipe");
            token = TextValue(data, "token");
            if (pipeName.StartsWith(PublicPipePrefix, StringComparison.Ordinal) &&
                pipeName.Length == PublicPipePrefix.Length + 32 &&
                pipeName.Substring(PublicPipePrefix.Length).All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) &&
                token.Length >= 24 && token.Length <= 128) {
                return true;
            }
        } catch {}
        pid = 0; pipeName = ""; token = "";
        return false;
    }
    private Process LaunchPublicConsole()
    {
        if (string.IsNullOrEmpty(root)) return null;
        try {
            string helperExe = Path.Combine(root, ".runtime", "PrivatePC-v2.exe");
            if (!File.Exists(helperExe)) return null;
            var psi = new ProcessStartInfo(helperExe, "public") {
                WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = false
            };
            psi.EnvironmentVariables.Remove("NODE_OPTIONS");
            psi.EnvironmentVariables.Remove("NODE_PATH");
            return Process.Start(psi);
        } catch { return null; }
    }
    private void DetachPublicHost()
    {
        System.Threading.Interlocked.Increment(ref publicPipeGen);
        NamedPipeClientStream pipe;
        StreamWriter writer;
        lock (publicPipeLock) {
            pipe = publicPipe;
            writer = publicPipeWriter;
            publicPipe = null;
            publicPipeWriter = null;
            publicConsolePid = 0;
            publicConsoleHelperPid = 0;
            publicHostConnected = false;
            publicHostStarting = false;
        }
        try { if (writer != null) writer.Dispose(); } catch {}
        try { if (pipe != null) pipe.Dispose(); } catch {}
    }
    private bool TrySendPublicRaw(string line)
    {
        lock (publicPipeLock) {
            if (publicPipeWriter == null || publicPipe == null || !publicPipe.IsConnected) return false;
            try { publicPipeWriter.WriteLine(line); return true; } catch { return false; }
        }
    }
    private bool IsNodeProcessAlive(int pid)
    {
        if (pid <= 0) return false;
        try {
            using (var p = Process.GetProcessById(pid)) {
                if (p.HasExited || !string.Equals(p.ProcessName, "node", StringComparison.OrdinalIgnoreCase)) return false;
                if (!string.IsNullOrEmpty(publicNodePath)) {
                    try { return string.Equals(p.MainModule.FileName, publicNodePath, StringComparison.OrdinalIgnoreCase); }
                    catch {}
                }
                return true;
            }
        } catch { return false; }
    }
    private async Task<int> ConnectAndListenPublicPipeAsync(int gen, int timeoutMs, bool isAttach = false, Process launchedHelper = null)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!controllerDisposed && gen == publicPipeGen && DateTime.UtcNow <= deadline) {
            if (launchedHelper != null) {
                try {
                    if (launchedHelper.HasExited) {
                        if (launchedHelper.ExitCode == 10) return 10;
                        if (launchedHelper.ExitCode != 0) return -1;
                        // Exit code 0 means another public helper already owns the mutex; keep retrying attach.
                        launchedHelper = null;
                    }
                } catch {}
            }
            int pid; string pipeName; string token;
            if (!TryReadPublicConsoleDescriptor(out pid, out pipeName, out token)) {
                if (isAttach) return 0;
            } else if (isAttach && !IsNodeProcessAlive(pid)) {
                return 0;
            } else {
                string shortName = pipeName.Substring(@"\\.\pipe\".Length);
                NamedPipeClientStream client = null;
                StreamWriter writer = null;
                StreamReader reader = null;
                try {
                    client = new NamedPipeClientStream(".", shortName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    client.Connect(300);
                    writer = new StreamWriter(client, new UTF8Encoding(false), 1024, true) { AutoFlush = true };
                    reader = new StreamReader(client, Encoding.UTF8, false, 4096, true);
                    writer.WriteLine(Json.Serialize(new Dictionary<string, string> { { "auth", token } }));
                    var readTask = reader.ReadLineAsync();
                    var doneTask = await Task.WhenAny(readTask, Task.Delay(3000));
                    if (doneTask != readTask) {
                        readTask.ContinueWith(t => { var ignored = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                    }
                    string firstLine = doneTask == readTask ? await readTask : null;
                    if (firstLine != null && gen == publicPipeGen && !controllerDisposed) {
                        lock (publicPipeLock) {
                            if (gen != publicPipeGen || controllerDisposed) {
                                try { writer.Dispose(); } catch {}
                                try { reader.Dispose(); } catch {}
                                try { client.Dispose(); } catch {}
                                return 0;
                            }
                            publicPipe = client;
                            publicPipeWriter = writer;
                            publicConsolePid = pid;
                            publicConsoleHelperPid = launchedHelper != null ? launchedHelper.Id : 0;
                            publicHostConnected = true;
                            publicHostStarting = false;
                            publicRunningFromStatus = true;
                            // Attaching to an already-running console means the user reopened the UI
                            // (or typed `ui`), so never immediately auto-close it.
                            if (isAttach) autoCloseEligible = false;
                        }
                        if (IsHandleCreated && !controllerDisposed) {
                            try { BeginInvoke((Action)(() => { if (gen == publicPipeGen && !controllerDisposed) PublicMessage(firstLine); })); }
                            catch (InvalidOperationException) {}
                        }
                        var listener = Task.Run(async () => {
                            try {
                                string line;
                                while (!controllerDisposed && gen == publicPipeGen && (line = await reader.ReadLineAsync()) != null) {
                                    string captured = line;
                                    if (IsHandleCreated && !controllerDisposed) {
                                        try { BeginInvoke((Action)(() => { if (gen == publicPipeGen && !controllerDisposed) PublicMessage(captured); })); }
                                        catch (InvalidOperationException) { break; }
                                    }
                                }
                            } catch {}
                            finally {
                                try { reader.Dispose(); } catch {}
                                bool shouldReset = false;
                                int resetGen = 0;
                                NamedPipeClientStream oldPipe = null;
                                StreamWriter oldWriter = null;
                                lock (publicPipeLock) {
                                    if (gen == publicPipeGen && !controllerDisposed) {
                                        resetGen = System.Threading.Interlocked.Increment(ref publicPipeGen);
                                        oldPipe = publicPipe;
                                        oldWriter = publicPipeWriter;
                                        publicPipe = null;
                                        publicPipeWriter = null;
                                        publicConsolePid = 0;
                                        publicConsoleHelperPid = 0;
                                        publicHostConnected = false;
                                        publicHostStarting = false;
                                        shouldReset = true;
                                    }
                                }
                                try { if (oldWriter != null) oldWriter.Dispose(); } catch {}
                                try { if (oldPipe != null) oldPipe.Dispose(); } catch {}
                                if (shouldReset && IsHandleCreated && !controllerDisposed) {
                                    try { BeginInvoke((Action)(() => { if (!controllerDisposed && publicPipeGen == resetGen) { publicRunningFromStatus = false; ResetPublicHostState(true); } })); }
                                    catch (InvalidOperationException) {}
                                }
                            }
                        });
                        return 1;
                    }
                } catch {}
                try { if (writer != null) writer.Dispose(); } catch {}
                try { if (reader != null) reader.Dispose(); } catch {}
                try { if (client != null) client.Dispose(); } catch {}
            }
            await Task.Delay(150);
        }
        return 0;
    }

    private static string PublicModeName(int index)
    {
        return index == 2 ? "Unrestricted" : index == 1 ? "Routine" : "Review";
    }
    private static string ApprovalModeDescription(int index, string scope)
    {
        if (index == 2) return "Turns off local approvals, output reviews, and normal access restrictions for " + scope + ".";
        if (index == 1) return "Runs authorized file edits, searches, basic diagnostics, and local opt-ins automatically. Still asks before destructive, shell, or sensitive actions.";
        return "Asks in ChatGPT before most actions and sensitive output (default).";
    }
    private static string LogLevelWireName(int index)
    {
        return index == 1 ? "detailed" : "standard";
    }
    private CardPanel BuildConsoleActivityCard(CheckBox checkbox, string description, Action onToggle)
    {
        var card = CardOf("Console activity");
        Check(checkbox, "Detailed activity messages");
        checkbox.Margin = new Padding(0, 3, 0, 5);
        checkbox.AutoCheck = false;
        checkbox.Checked = true;
        checkbox.Click += delegate { onToggle(); };
        Add(card, checkbox);
        Add(card, LabelOf(description, false, wrappingLabels));
        return card;
    }
    private void SyncPublicSequenced(Dictionary<string, object> message, string seqKey, int targetValue, ref int localSeq, ref int ackedSeq, ref int lastValue, ref int pendingValue, Action<int> apply)
    {
        int msgSeq = 0;
        object seqObj;
        if (message.TryGetValue(seqKey, out seqObj) && seqObj != null) {
            int.TryParse(Convert.ToString(seqObj), out msgSeq);
        }
        // Only apply authoritative updates once all newer in-flight requests are acknowledged.
        if (msgSeq >= localSeq) {
            if (msgSeq > ackedSeq) ackedSeq = msgSeq;
            lastValue = targetValue;
            pendingValue = -1;
            apply(targetValue);
        }
    }
    private void SendPublicSequenced(int chosen, string actionPrefix, string wireValue, ref int localSeq, int ackedSeq, int lastValue, ref int pendingValue, Action<int> apply)
    {
        int fallback = pendingValue >= 0 ? pendingValue : lastValue;
        int reqSeq = ++localSeq;
        if (!PublicAction(actionPrefix + ":" + wireValue + ":" + reqSeq)) {
            localSeq = Math.Max(ackedSeq, reqSeq - 1);
            apply(fallback);
        } else {
            pendingValue = chosen;
        }
    }
    private void ApplyPublicLogSelection(int index)
    {
        bool check = index == 1;
        if (publicDetailedActivity.Checked != check) publicDetailedActivity.Checked = check;
    }
    private void InvalidateTabLayout(TabPage page)
    {
        if (page == null) return;
        if (tabs.SelectedTab == page) {
            page.PerformLayout();
            return;
        }
        BufferedTabs bt = tabs as BufferedTabs;
        int idx = tabs.TabPages.IndexOf(page);
        if (bt != null && idx >= 0) bt.InvalidatePageLayout(idx);
    }
    private string SelectedPublicId()
    {
        return accounts.SelectedIndex >= 0 && accounts.SelectedIndex < publicIds.Length ? publicIds[accounts.SelectedIndex] : "";
    }
    private string SelectedPublicFolder()
    {
        int idx = accounts.SelectedIndex;
        if (idx < 0 || idx >= publicIds.Length) return "";
        if (idx < publicFolders.Length && !string.IsNullOrEmpty(publicFolders[idx])) return publicFolders[idx];
        return "ChatGPT-" + publicIds[idx];
    }
    private void ApplyPublicModeSelection(int index)
    {
        if (publicModeBox.SelectedIndex == index) return;
        syncingPublicMode = true;
        try { publicModeBox.SelectedIndex = index; } finally { syncingPublicMode = false; }
    }
    private void UpdatePublicSummary()
    {
        int selectedMode = publicModeBox.SelectedIndex >= 0 ? publicModeBox.SelectedIndex : (pendingPublicMode >= 0 ? pendingPublicMode : lastPublicMode);
        string modeName = PublicModeName(selectedMode);
        bool chatGptChanged = false, overviewChanged = false;
        chatGptChanged |= SetText(publicModeSummary, ApprovalModeDescription(selectedMode, "ALL linked ChatGPT accounts on this computer"));
        if (publicUnconfiguredTunnelBtn != null) chatGptChanged |= SetVisible(publicUnconfiguredTunnelBtn, !publicHostConfigured);
        if (publicConsoleBtn != null) chatGptChanged |= SetVisible(publicConsoleBtn, publicHostConfigured);
        if (publicDisconnectBtn != null) chatGptChanged |= SetVisible(publicDisconnectBtn, publicHostConfigured);
        if (autoCloseOnConsole != null) chatGptChanged |= SetVisible(autoCloseOnConsole, publicHostConfigured);

        Color dot, halo, fg;
        string heading, summary, overviewDetail;
        if (string.IsNullOrEmpty(root)) {
            if (statusUnavailable || state.Text == "No installation selected") {
                dot = Color.FromArgb(100, 116, 139); halo = Color.FromArgb(241, 245, 249); fg = Muted;
                heading = "Installation not loaded";
                summary = "Select or reload the Private Desktop installation on Overview to manage ChatGPT access.";
                overviewDetail = summary;
            } else {
                dot = Accent; halo = AccentSoft; fg = Accent;
                heading = "Loading ChatGPT access\u2026";
                summary = "Checking configured connections.";
                overviewDetail = summary;
            }
        } else if (!publicHostConfigured) {
            dot = Color.FromArgb(100, 116, 139); halo = Color.FromArgb(241, 245, 249); fg = Muted;
            heading = "Not configured in this build";
            summary = "This build has no relay config (src\\public-release.json). Use the Private Tunnel tab with your own OpenAI tunnel, or install a release build.";
            overviewDetail = "Relay linking is not configured in this build. Use Private Tunnel below with your own OpenAI tunnel.";
        } else if (PrivateTunnelActive && !publicHostConnected) {
            dot = WarningInk; halo = WarningSoft; fg = WarningInk;
            heading = "Unavailable (private tunnel running)";
            summary = PublicBlockedMessage;
            overviewDetail = PublicBlockedMessage;
        } else if (publicHostStarting) {
            dot = Accent; halo = AccentSoft; fg = Accent;
            heading = "Starting ChatGPT console\u2026";
            summary = "Starting or attaching to the ChatGPT console window. Type ui there to bring this window forward.";
            overviewDetail = summary;
        } else if (publicRunningFromStatus && !publicHostConnected) {
            dot = Accent; halo = AccentSoft; fg = Accent;
            heading = "ChatGPT console running";
            summary = "Attaching to the active ChatGPT console. Click Start console to reconnect if needed, or close its window to disconnect.";
            overviewDetail = summary;
        } else if (publicHostExited) {
            dot = Danger; halo = DangerSoft; fg = Danger;
            heading = "ChatGPT console stopped";
            summary = "Click Start console to restart the ChatGPT console and reconnect linked accounts.";
            overviewDetail = summary;
        } else if (!publicHostConnected) {
            dot = Color.FromArgb(100, 116, 139); halo = Color.FromArgb(241, 245, 249); fg = Ink;
            heading = "Disconnected";
            summary = "Click Link account or Start console to connect to ChatGPT.";
            overviewDetail = "Approval mode: " + modeName + " (all linked accounts). Go to the ChatGPT tab to link your account.";
        } else if (publicHasPending) {
            dot = WarningInk; halo = WarningSoft; fg = WarningInk;
            heading = "Pending revocation";
            summary = "Local access stopped. The ChatGPT console will finish revoking when online. Type ui there to reopen this window.";
            overviewDetail = "Approval mode: " + modeName + " (all linked ChatGPT accounts). " + summary;
        } else if (publicIds.Length == 0) {
            dot = Color.FromArgb(100, 116, 139); halo = Color.FromArgb(241, 245, 249); fg = Ink;
            heading = "No ChatGPT account linked";
            summary = "Click Link account to sign in, then connect the same account in ChatGPT.";
            overviewDetail = "Approval mode: " + modeName + " (all linked accounts). Go to the ChatGPT tab to link your account.";
        } else if (publicOnlineCount > 0) {
            dot = Success; halo = SuccessSoft; fg = Success;
            string acctWord = publicIds.Length == 1 ? "account" : "accounts";
            heading = publicIds.Length == 1
                ? "Connected (online)"
                : "Connected (" + publicOnlineCount + " of " + publicIds.Length + " online)";
            summary = "Running in the ChatGPT console window. Type ui there to reopen this window, or close it (or press Ctrl+C) to disconnect.";
            overviewDetail = publicIds.Length + " linked " + acctWord + ". Approval mode: " + modeName + " (all linked accounts on this PC).";
        } else {
            dot = Accent; halo = AccentSoft; fg = Accent;
            string acctWord = publicIds.Length == 1 ? "account" : "accounts";
            heading = publicIds.Length == 1 ? "Linked (connecting\u2026)" : publicIds.Length + " linked " + acctWord + " (offline)";
            summary = "Waiting to connect to the relay. Type ui in the ChatGPT console to reopen this window.";
            overviewDetail = "Approval mode: " + modeName + " (all linked accounts on this PC). Checking connection automatically.";
        }

        publicStatusDot.SetColors(dot, halo);
        overviewChatGptDot.SetColors(dot, halo);
        chatGptChanged |= SetText(publicStatusState, heading);
        publicStatusState.ForeColor = fg;
        overviewChanged |= SetText(overviewChatGptState, heading);
        overviewChatGptState.ForeColor = fg;
        chatGptChanged |= SetText(publicInfo, summary);
        overviewChanged |= SetText(overviewChatGptDetail, overviewDetail);

        bool hasAccounts = publicHostConfigured && !publicHostExited && publicIds.Length > 0;
        chatGptChanged |= SetVisible(accounts, hasAccounts);
        chatGptChanged |= SetVisible(publicEmptyLabel, !hasAccounts);
        string emptyText = !publicHostConfigured
            ? "Public ChatGPT relay linking is unavailable in this build."
            : publicHostExited
                ? "ChatGPT console is stopped. Click Start console to reconnect linked accounts."
                : publicHasPending
                    ? "No active ChatGPT accounts. A pending revocation will finish when online."
                    : "No ChatGPT accounts are linked to this computer yet.";
        chatGptChanged |= SetText(publicEmptyLabel, emptyText);

        string selectedFolder = SelectedPublicFolder();
        bool showPath = hasAccounts && !string.IsNullOrEmpty(publicWorkspace) && !string.IsNullOrEmpty(selectedFolder);
        chatGptChanged |= SetVisible(publicSharedPathLabel, showPath);
        if (showPath) chatGptChanged |= SetText(publicSharedPathLabel, "Shared folder: " + Path.Combine(publicWorkspace, selectedFolder));

        string applyText = publicHostConnected
            ? "Changes restart ChatGPT access immediately and apply to Private Tunnel on its next connection."
            : "Access changes apply on the next connection.";
        if (settingsApplyNote != null) SetText(settingsApplyNote, applyText);
        if (advancedApplyNote != null) SetText(advancedApplyNote, applyText);
        overviewChanged |= UpdateAppMetaSummary();
        if (chatGptChanged) InvalidateTabLayout(chatGptTab);
        if (overviewChanged) InvalidateTabLayout(overviewTab);
    }
    private void UpdateOverviewTunnelSummary()
    {
        overviewTunnelDot.SetColors(tunnelDotColor, tunnelHaloColor);
        bool changed = SetText(overviewTunnelState, "Private Tunnel: " + state.Text);
        overviewTunnelState.ForeColor = tunnelStateForeColor;
        string extra = ChatGptTunnelActive && !PrivateTunnelActive
            ? PrivateBlockedMessage
            : string.IsNullOrEmpty(detail.Text) ? "Optional alternative using your own OpenAI tunnel." : detail.Text;
        changed |= SetText(overviewTunnelDetail, extra);
        changed |= UpdateAppMetaSummary();
        if (changed) InvalidateTabLayout(overviewTab);
    }
    private bool UpdateAppMetaSummary()
    {
        var parts = new List<string>();
        if (!string.IsNullOrEmpty(workspace.Text)) parts.Add("Workspace: " + workspace.Text);
        if (originalDevices != null) parts.Add("Remote devices: " + devices.Rows.Count);
        return SetText(overviewAppMeta, string.Join("   |   ", parts.ToArray()));
    }
    private void ResetPublicHostState(bool exited)
    {
        publicHostExited = exited;
        publicHostStarting = false;
        publicHasPending = false;
        pendingPublicAdd = false;
        publicOnlineCount = 0;
        publicIds = new string[0];
        publicFolders = new string[0];
        publicWorkspace = "";
        publicConsolePid = 0;
        publicConsoleHelperPid = 0;
        publicModeSeq = ackedPublicModeSeq = 0;
        pendingPublicMode = -1;
        publicLogSeq = ackedPublicLogSeq = 0;
        pendingPublicLog = -1;
        if (exited) autoCloseEligible = false;
        ApplyPublicModeSelection(lastPublicMode);
        ApplyPublicLogSelection(lastPublicLog);
        UpdatePublicSummary();
        UpdateOverviewTunnelSummary();
        UpdateModeVisibility();
        UpdateButtons();
    }
    private bool PublicAction(string action)
    {
        if (!TrySendPublicRaw(action)) {
            ShowError("ChatGPT console is stopped. Click Start console to restore ChatGPT connections.");
            return false;
        }
        return true;
    }
    private void PublicMessage(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        Dictionary<string,object> message;
        try { message = Json.Deserialize<Dictionary<string,object>>(line); }
        catch { return; }
        if (message == null) return;
        if (message.ContainsKey("error")) { ShowError(TextValue(message, "error")); return; }
        if (message.ContainsKey("open")) {
            var url = TextValue(message, "open");
            if (url.StartsWith("https://", StringComparison.Ordinal)) Open(url);
            return;
        }
        if (message.ContainsKey("confirm")) {
            bool grant = Confirm("Link this PC to " + TextValue(message, "confirm") + "?\n\nAnyone connecting that account can use Private Desktop tools allowed by your local settings (current approval mode: " + PublicModeName(lastPublicMode) + ", which applies to all linked ChatGPT accounts on this computer) while the ChatGPT console is running. Requests and results pass through the relay and ChatGPT. Never share secrets or sensitive data.");
            PublicAction(grant ? "approve" : "cancel");
            return;
        }
        string selected = SelectedPublicId();
        publicWorkspace = TextValue(message, "workspace");
        publicIds = Values(message, "ids");
        string[] folders = Values(message, "folders");
        publicFolders = folders.Length == publicIds.Length ? folders : new string[0];
        string[] labels = Values(message, "labels");
        publicOnlineCount = labels.Count(l => l != null && l.EndsWith(" (online)", StringComparison.Ordinal));
        syncingAccounts = true;
        try {
            if (accounts.Items.Count == labels.Length) {
                for (int i = 0; i < labels.Length; i++) {
                    if (!Equals(accounts.Items[i], labels[i])) accounts.Items[i] = labels[i];
                }
            } else {
                accounts.BeginUpdate();
                try {
                    accounts.Items.Clear();
                    if (labels.Length > 0) accounts.Items.AddRange(labels);
                } finally { accounts.EndUpdate(); }
            }
            int nextIndex = publicIds.Length > 0 && labels.Length > 0 ? Math.Min(labels.Length - 1, Math.Max(0, Array.IndexOf(publicIds, selected))) : -1;
            if (accounts.SelectedIndex != nextIndex) accounts.SelectedIndex = nextIndex;
        } finally { syncingAccounts = false; }
        string m = TextValue(message, "mode");
        int targetMode = m == "unrestricted" ? 2 : m == "routine" ? 1 : 0;
        SyncPublicSequenced(message, "modeSeq", targetMode, ref publicModeSeq, ref ackedPublicModeSeq, ref lastPublicMode, ref pendingPublicMode, ApplyPublicModeSelection);
        if (message.ContainsKey("logLevel")) {
            string lv = TextValue(message, "logLevel");
            int targetLog = lv == "detailed" ? 1 : 0;
            SyncPublicSequenced(message, "logSeq", targetLog, ref publicLogSeq, ref ackedPublicLogSeq, ref lastPublicLog, ref pendingPublicLog, ApplyPublicLogSelection);
        }
        int pendingCount = 0;
        int.TryParse(TextValue(message, "pending"), out pendingCount);
        publicHasPending = pendingCount > 0;
        if (publicIds.Length == 0 && !publicHasPending && !valid && !running && string.IsNullOrEmpty(notice.Text)) {
            notice.Text = PublicSetupHint;
            notice.ForeColor = Accent;
        } else if ((publicIds.Length > 0 || publicHasPending || valid || running) && notice.Text == PublicSetupHint) {
            notice.Text = "";
            notice.ForeColor = Muted;
        }
        UpdatePublicSummary();
        UpdateOverviewTunnelSummary();
        UpdateModeVisibility();
        UpdateButtons();
        if (pendingPublicAdd && publicHostConnected) {
            pendingPublicAdd = false;
            PublicAction("add");
        }
        if (autoCloseEligible && !busy && !confirming && !connecting.IsRunning) {
            bool shouldClose = autoCloseOnConsole.Checked;
            autoCloseEligible = false;
            if (shouldClose) {
                if (HasEdits()) {
                    notice.Text = "ChatGPT console is running. This window stayed open because you have unsaved changes.";
                    notice.ForeColor = Muted;
                } else if (publicIds.Length > 0 || publicHasPending) {
                    BeginInvoke((Action)(() => {
                        if (!IsDisposed && !busy && !confirming && !HasEdits() && publicHostConnected && (publicIds.Length > 0 || publicHasPending)) {
                            Close();
                        }
                    }));
                } else {
                    notice.Text = "Kept open because no ChatGPT account is linked yet.";
                    notice.ForeColor = Muted;
                }
            }
        }
    }
    private bool StartPublicHost(string node, bool skipInitialAttach = false, bool attachOnly = false)
    {
        if (node.Length == 0) {
            publicHostConfigured = false;
            publicHostExited = false;
            publicHostStarting = false;
            autoCloseEligible = false;
            UpdatePublicSummary();
            UpdateModeVisibility();
            return false;
        }
        publicNodePath = node;
        publicHostConfigured = true;
        if (publicHostConnected || publicHostStarting) return true;
        if (attachOnly) {
            UpdatePublicSummary();
            UpdateModeVisibility();
            int attachGen = System.Threading.Interlocked.Increment(ref publicPipeGen);
            Task.Run(async () => {
                await ConnectAndListenPublicPipeAsync(attachGen, 1200, true);
            });
            return false;
        }
        publicHostExited = false;
        publicHostStarting = true;
        publicModeSeq = ackedPublicModeSeq = 0;
        pendingPublicMode = -1;
        publicLogSeq = ackedPublicLogSeq = 0;
        pendingPublicLog = -1;
        int gen = System.Threading.Interlocked.Increment(ref publicPipeGen);
        bool suppressFocus = autoCloseEligible && autoCloseOnConsole.Checked;
        UpdatePublicSummary();
        UpdateOverviewTunnelSummary();
        UpdateModeVisibility();
        UpdateButtons();
        Task.Run(async () => {
            // Attach seamlessly to an already-running ChatGPT console before checking/launching a new one.
            if (!skipInitialAttach && await ConnectAndListenPublicPipeAsync(gen, 2000, true) == 1) return;
            if (controllerDisposed || gen != publicPipeGen) return;
            // Backend mutual-exclusion check before spawning the ChatGPT console.
            try {
                await Call(Request("checkStartPublic"));
            } catch (Exception ex) {
                if (gen == publicPipeGen && !controllerDisposed && IsHandleCreated) {
                    string message = ex.Message;
                    try { BeginInvoke((Action)(() => {
                        if (gen != publicPipeGen || controllerDisposed) return;
                        ResetPublicHostState(false);
                        ShowError(message);
                    })); } catch (InvalidOperationException) {}
                }
                return;
            }
            if (controllerDisposed || gen != publicPipeGen) return;
            StopLegacyPublicConsole();
            Process launched = LaunchPublicConsole();
            if (launched == null) {
                if (gen == publicPipeGen && !controllerDisposed && IsHandleCreated) {
                    try { BeginInvoke((Action)(() => {
                        if (gen != publicPipeGen || controllerDisposed) return;
                        ResetPublicHostState(true);
                        SetText(publicInfo, "Cannot start ChatGPT console. Repair this installation.");
                    })); } catch (InvalidOperationException) {}
                }
                return;
            }
            if (ShowInTaskbar && Opacity > 0 && IsHandleCreated && !controllerDisposed && !suppressFocus) {
                try { BeginInvoke((Action)(() => { if (!controllerDisposed) BringToForeground(); })); }
                catch (InvalidOperationException) {}
            }
            int result = 0;
            try { result = await ConnectAndListenPublicPipeAsync(gen, 12000, false, launched); }
            finally { try { launched.Dispose(); } catch {} }
            if (result == 1) return;
            if (gen == publicPipeGen && !controllerDisposed && IsHandleCreated) {
                try { BeginInvoke((Action)(() => {
                    if (gen != publicPipeGen || controllerDisposed) return;
                    if (result == 10) {
                        ResetPublicHostState(false);
                        ShowError(PublicBlockedMessage);
                    } else {
                        ResetPublicHostState(true);
                    }
                })); } catch (InvalidOperationException) {}
            }
        });
        return true;
    }
    private static string InstallHashHex(string installPath)
    {
        string norm = Path.GetFullPath(installPath).TrimEnd('\\').ToLowerInvariant();
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(norm))).Replace("-", "");
    }
    private async Task<bool> StopPublicHostAsync()
    {
        int oldPid = publicConsolePid;
        int oldHelperPid = publicConsoleHelperPid;
        string installRoot = root;
        TrySendPublicRaw("shutdown");
        DetachPublicHost();
        bool exited = await Task.Run(() => {
            bool nodeDone = true, helperDone = true;
            if (oldPid > 0) {
                try {
                    using (var p = Process.GetProcessById(oldPid)) {
                        if (string.Equals(p.ProcessName, "node", StringComparison.OrdinalIgnoreCase)) nodeDone = p.WaitForExit(6000);
                    }
                } catch {}
            }
            if (oldHelperPid > 0) {
                try {
                    using (var hp = Process.GetProcessById(oldHelperPid)) {
                        if (string.Equals(hp.ProcessName, "PrivatePC-v2", StringComparison.OrdinalIgnoreCase)) helperDone = hp.WaitForExit(6000);
                    }
                } catch {}
            } else if (nodeDone && !string.IsNullOrEmpty(installRoot)) {
                string mutexName = "Local\\PrivatePC-public-" + InstallHashHex(installRoot);
                var deadline = DateTime.UtcNow.AddSeconds(6);
                while (DateTime.UtcNow < deadline) {
                    try {
                        using (var m = new System.Threading.Mutex(false, mutexName)) {
                            bool got = false;
                            try { got = m.WaitOne(0); } catch (System.Threading.AbandonedMutexException) { got = true; }
                            if (got) {
                                try { m.ReleaseMutex(); } catch {}
                                break;
                            }
                        }
                    } catch { break; }
                    System.Threading.Thread.Sleep(150);
                }
            }
            return nodeDone && helperDone;
        });
        if (exited) publicRunningFromStatus = false;
        return exited;
    }
    private async Task<bool> RestartPublicHostAsync(string node)
    {
        if (!await StopPublicHostAsync()) {
            ResetPublicHostState(true);
            return false;
        }
        return StartPublicHost(node, true);
    }
    private async Task OnPublicDisconnectButton()
    {
        if (busy || !publicHostConnected || publicHostStarting) return;
        if (!Confirm("Disconnect the ChatGPT tunnel and stop active work on it?")) return;
        autoCloseEligible = false;
        busy = true; UpdateButtons();
        notice.Text = "Disconnecting ChatGPT tunnel\u2026";
        notice.ForeColor = Muted;
        try {
            bool exited = await StopPublicHostAsync();
            ResetPublicHostState(true);
            if (!exited) {
                ShowError("The ChatGPT console is still closing. Wait a moment and try again.");
            } else {
                notice.Text = "Disconnected.";
                notice.ForeColor = Muted;
            }
        } finally {
            busy = false;
            UpdateButtons();
        }
        if (!IsDisposed && !string.IsNullOrEmpty(root)) await RefreshStatus(false, true);
    }
    private void OnPublicLinkButton()
    {
        if (busy || !publicHostConfigured || publicHostStarting) return;
        autoCloseEligible = false;
        if (publicHostConnected) {
            PublicAction("add");
            return;
        }
        if (PrivateTunnelActive) {
            ShowError(PublicBlockedMessage);
            return;
        }
        if (string.IsNullOrEmpty(publicNodePath)) return;
        pendingPublicAdd = true;
        StartPublicHost(publicNodePath, false, false);
    }
    private async Task OnPublicConsoleButton()
    {
        if (busy || !publicHostConfigured || publicHostStarting || string.IsNullOrEmpty(publicNodePath)) return;
        autoCloseEligible = false;
        if (publicHostConnected) {
            if (publicOnlineCount > 0 && !Confirm("Restart the ChatGPT console? Active ChatGPT calls will be interrupted briefly while it reconnects.")) return;
            busy = true; UpdateButtons();
            notice.Text = "Restarting ChatGPT console\u2026";
            notice.ForeColor = Muted;
            try {
                bool ok = await RestartPublicHostAsync(publicNodePath);
                if (!ok) ShowError("The previous ChatGPT console is still closing. Click Start console in a moment.");
                else notice.Text = "";
            } finally {
                busy = false;
                UpdateButtons();
            }
            return;
        }
        if (PrivateTunnelActive) {
            ShowError(PublicBlockedMessage);
            return;
        }
        StartPublicHost(publicNodePath, false, false);
    }
    private bool controllerDisposed;
    private void StopController()
    {
        Process proc = System.Threading.Interlocked.Exchange(ref controllerProcess, null);
        if (proc == null) return;
        try { if (!proc.HasExited) { try { proc.StandardInput.Close(); } catch {} if (!proc.WaitForExit(400)) proc.Kill(); } } catch {}
        try { proc.Dispose(); } catch {}
    }
    private static readonly string PowerShellExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7\pwsh.exe");
    private Process EnsureController()
    {
        if (controllerProcess != null && !controllerProcess.HasExited) return controllerProcess;
        StopController();
        string command = Controller.Value;
        var psi = new ProcessStartInfo(PowerShellExe,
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
                            : code != 0 ? "The local manager did not start. Check PowerShell 7.2 or newer and the installation."
                            : "No local status returned.");
                    }
                    var response = Json.Deserialize<Dictionary<string, object>>(result);
                    if (response == null || !Flag(response, "ok")) throw new InvalidOperationException(response == null ? "No local status returned." : TextValue(response, "error"));
                    return response;
                } catch (IOException) {
                    StopController();
                    if (attempt < maxAttempts && !controllerDisposed) continue;
                    throw new InvalidOperationException("The local manager did not start. Check PowerShell 7.2 or newer and the installation.");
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
            bool dangerBtn = Text == "Disconnect" || Text == "Revoke" || Text == "Revoke all" || Text == "Remove";
            Color fill, text, border;
            if (hc) {
                fill = Enabled && primary ? SystemColors.Highlight : SystemColors.Control;
                text = !Enabled ? SystemColors.GrayText : primary ? SystemColors.HighlightText : SystemColors.ControlText;
                border = SystemColors.WindowText;
            } else if (!Enabled) {
                fill = Color.FromArgb(241, 245, 249);
                text = Color.FromArgb(148, 163, 184);
                border = Color.FromArgb(226, 232, 240);
            } else if (primary) {
                fill = down ? AccentPress : hover ? AccentHover : Accent;
                text = Color.White; border = fill;
            } else if (dangerBtn) {
                fill = down ? Color.FromArgb(254, 226, 226) : hover ? DangerSoft : Surface;
                text = hover || down ? Danger : Ink;
                border = hover || down ? Color.FromArgb(252, 165, 165) : InputBorder;
            } else {
                fill = down ? Color.FromArgb(226, 232, 240) : hover ? Color.FromArgb(248, 250, 252) : Surface;
                text = Ink; border = hover ? Color.FromArgb(148, 163, 184) : InputBorder;
            }
            e.Graphics.Clear(OpaqueBack(Parent));
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
            float stroke = Math.Max(1f, (float)Math.Round(e.Graphics.DpiX / 96f));
            float inset = stroke / 2f;
            var box = new RectangleF(inset, inset, ClientSize.Width - stroke, ClientSize.Height - stroke);
            float radius = Math.Min(7f * e.Graphics.DpiX / 96f, Math.Min(box.Width, box.Height) / 3f);
            if (radius <= 0) return;
            using (var shape = RoundedRect(box, radius))
            using (var brush = new SolidBrush(fill))
            using (var pen = new Pen(border, stroke)) {
                e.Graphics.FillPath(brush, shape); e.Graphics.DrawPath(pen, shape);
            }
            TextRenderer.DrawText(e.Graphics, Text, Font, Rectangle.Inflate(ClientRectangle,-4,-2), text, CenteredText);
            if (Focused && ShowFocusCues && Enabled) ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(ClientRectangle,-4,-4), text, fill);
        }
    }

    private const TextFormatFlags CenteredText = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
        TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
    private const TextFormatFlags LeftText = TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
        TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
    private Button ButtonOf(string text, Action click, bool primary = false)
    {
        var b = new ManagerButton(primary) { Text = text, AccessibleName = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(70, 36), Padding = new Padding(12, 4, 12, 4),
            Margin = new Padding(0, 0, 7, 5), Font = UiFont(9.5f, primary ? FontStyle.Bold : FontStyle.Regular),
            Cursor = Cursors.Hand };
        b.Click += delegate { if (!busy) click(); };
        actionButtons.Add(b); return b;
    }
    private static Label LabelOf(string text, bool bold = false, List<Label> track = null)
    {
        var label = new Label { Text = text, AutoSize = true, ForeColor = bold ? Ink : Muted, BackColor = Color.Transparent,
            Font = UiFont(bold ? 9.5f : 9f, bold ? FontStyle.Bold : FontStyle.Regular),
            Margin = new Padding(0, 2, 0, 5), MaximumSize = new Size(660, 0) };
        if (track != null) track.Add(label);
        return label;
    }
    private sealed class ActionRow : FlowLayoutPanel
    {
        public override Size GetPreferredSize(Size proposedSize)
        {
            // Measure wrapped actions at the available card width, not the default 200px panel width.
            if (Parent != null && Parent.ClientSize.Width > Parent.Padding.Horizontal + Margin.Horizontal)
                proposedSize.Width = Parent.ClientSize.Width - Parent.Padding.Horizontal - Margin.Horizontal;
            return base.GetPreferredSize(proposedSize);
        }
    }
    private static FlowLayoutPanel Row(params Control[] children)
    {
        var row = new ActionRow { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true,
            BackColor = Color.Transparent, FlowDirection = FlowDirection.LeftToRight, Margin = new Padding(0, 2, 0, 0) };
        row.Controls.AddRange(children); return row;
    }
    private sealed class CardPanel : TableLayoutPanel
    {
        private readonly Color fill;
        private readonly Color border;
        private readonly float radius;
        private bool buildSuspended = true;
        public void ReleaseBuildLayout()
        {
            if (buildSuspended) { buildSuspended = false; ResumeLayout(true); }
        }
        public CardPanel(Color fillColor, Color borderColor, float cornerRadius = 10f)
        {
            SuspendLayout();
            fill = fillColor;
            border = borderColor;
            radius = cornerRadius;
            DoubleBuffered = true;
            BackColor = fillColor;
            ColumnCount = 1;
            RowCount = 0;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16, 11, 16, 9);
            Margin = new Padding(0, 0, 0, 8);
            GrowStyle = TableLayoutPanelGrowStyle.AddRows;
            ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        protected override void OnPaintBackground(PaintEventArgs e)
        {
            e.Graphics.Clear(OpaqueBack(Parent));
            if (SystemInformation.HighContrast) {
                using (var b = new SolidBrush(SystemColors.Window))
                using (var p = new Pen(SystemColors.WindowFrame, 1f)) {
                    e.Graphics.FillRectangle(b, 0, 0, Width - 1, Height - 1);
                    e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
                }
                return;
            }
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
            float stroke = Math.Max(1f, (float)Math.Round(e.Graphics.DpiX / 96f));
            float inset = stroke / 2f;
            float rad = radius * e.Graphics.DpiX / 96f;
            var shadow = new RectangleF(inset, inset + 1f, Width - stroke, Math.Max(1f, Height - stroke - 1f));
            using (var sp = RoundedRect(shadow, rad))
            using (var sb = new SolidBrush(Color.FromArgb(10, 15, 23, 42))) {
                e.Graphics.FillPath(sb, sp);
            }
            var box = new RectangleF(inset, inset, Width - stroke, Math.Max(1f, Height - stroke - 1f));
            using (var shape = RoundedRect(box, rad))
            using (var br = new SolidBrush(fill))
            using (var pen = new Pen(border, stroke)) {
                e.Graphics.FillPath(br, shape);
                e.Graphics.DrawPath(pen, shape);
            }
        }
    }
    private static CardPanel Card(Color fillColor, Color borderColor, float cornerRadius = 10f)
    {
        return new CardPanel(fillColor, borderColor, cornerRadius);
    }
    private static CardPanel CardOf(string heading = null)
    {
        var card = Card(Surface, CardBorder, 10f);
        if (!String.IsNullOrEmpty(heading)) {
            var lbl = new Label {
                Text = heading, AutoSize = true, ForeColor = Ink, BackColor = Color.Transparent,
                Font = DisplayFont(10.5f, FontStyle.Bold), Margin = new Padding(0, 0, 0, 6)
            };
            Add(card, lbl);
        }
        return card;
    }
    private sealed class BufferedTabs : TabControl
    {
        private int hovered = -1;
        private bool switching;
        private int lastTabWidth = -1;
        private float lastTabDpi = -1f;
        private int[] laidOutWidths = new int[0];
        public void UpdateTabItemSize()
        {
            if (TabCount == 0 || switching) return;
            float dpiScale = 1f;
            if (IsHandleCreated) {
                using (Graphics g = CreateGraphics()) dpiScale = Math.Max(1f, g.DpiX / 96f);
            }
            if (ClientSize.Width == lastTabWidth && Math.Abs(dpiScale - lastTabDpi) < 0.01f) return;
            lastTabWidth = ClientSize.Width;
            lastTabDpi = dpiScale;
            int h = Math.Max(32, (int)Math.Round(36 * dpiScale));
            int widest = 0;
            Font tf = UiFont(9.5f, FontStyle.Bold);
            foreach (TabPage page in TabPages) {
                string raw = page.Text ?? "";
                string label = raw.EndsWith(" \u2022") ? raw.Substring(0, raw.Length - 2) : raw;
                int w = TextRenderer.MeasureText(label, tf, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
                if (w > widest) widest = w;
            }
            int minW = widest + (int)Math.Round(30 * dpiScale);
            int availW = ClientSize.Width > 0 ? Math.Max(1, (ClientSize.Width - (int)Math.Round(8 * dpiScale)) / TabCount) : minW;
            int targetW = ClientSize.Width > 0
                ? Math.Max(Math.Min(minW, availW), Math.Min((int)Math.Round(126 * dpiScale), availW))
                : Math.Max((int)Math.Round(108 * dpiScale), minW);
            Size next = new Size(Math.Max(64, targetW), h);
            if (ItemSize != next) ItemSize = next;
        }
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            UpdateTabItemSize();
        }
        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            UpdateTabItemSize();
        }
        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
        public void InvalidatePageLayout(int index)
        {
            if (index >= 0 && index < laidOutWidths.Length) laidOutWidths[index] = -1;
        }
        private void EnsureLaidOutArray()
        {
            if (laidOutWidths.Length != TabCount) {
                int[] next = new int[TabCount];
                for (int i = 0; i < next.Length; i++) next[i] = i < laidOutWidths.Length ? laidOutWidths[i] : -1;
                laidOutWidths = next;
            }
        }
        private void SwitchPageAtomic(int fromIdx, int toIdx, Action doSwitch)
        {
            EnsureLaidOutArray();
            switching = true;
            TabPage oldPage = fromIdx >= 0 && fromIdx < TabCount ? TabPages[fromIdx] : null;
            TabPage newPage = toIdx >= 0 && toIdx < TabCount ? TabPages[toIdx] : null;
            BufferedTabPage newBtp = newPage as BufferedTabPage;

            bool needsLayout = newPage != null && laidOutWidths[toIdx] != ClientSize.Width;
            if (oldPage != null) SuspendLayoutTree(oldPage);
            if (newPage != null) SuspendLayoutTree(newPage);
            SendMessage(Handle, WM_SETREDRAW, IntPtr.Zero, IntPtr.Zero);
            try {
                if (newBtp != null) newBtp.ReleaseBuildLayout();
                doSwitch();
            } finally {
                try {
                    if (oldPage != null) ResumeLayoutTree(oldPage, false);
                    if (newPage != null) {
                        ResumeLayoutTree(newPage, false);
                        if (needsLayout) {
                            newPage.PerformLayout();
                            laidOutWidths[toIdx] = ClientSize.Width;
                        }
                    }
                } finally {
                    switching = false;
                    SendMessage(Handle, WM_SETREDRAW, new IntPtr(1), IntPtr.Zero);
                    InvalidateControlTree(Handle);
                }
            }
        }
        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.ExStyle |= 0x02000000; return cp; } // WS_EX_COMPOSITED: buffer native child windows together.
        }
        public BufferedTabs()
        {
            DoubleBuffered = true;
            SizeMode = TabSizeMode.Fixed;
            ItemSize = new Size(124, 36);
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        protected override void WndProc(ref Message m)
        {
            // Suppress classic 3D TabControl border around each TabPage.
            if (m.Msg == 0x1328 && !DesignMode) {
                base.WndProc(ref m);
                RECT rc = (RECT)Marshal.PtrToStructure(m.LParam, typeof(RECT));
                rc.Left -= 4; rc.Top -= 1; rc.Right += 4; rc.Bottom += 4;
                Marshal.StructureToPtr(rc, m.LParam, true);
                return;
            }
            // Freeze redraw and suppress redundant TableLayoutPanel re-measure across TCM_SETCURSEL.
            if (m.Msg == 0x130C && IsHandleCreated && !switching) {
                int target = m.WParam.ToInt32();
                Message copy = m;
                SwitchPageAtomic(SelectedIndex, target, delegate { base.WndProc(ref copy); });
                m.Result = copy.Result;
                return;
            }
            base.WndProc(ref m);
        }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && IsHandleCreated) {
                for (int i = 0; i < TabCount; i++) {
                    if (GetTabRect(i).Contains(e.Location)) {
                        if (i != SelectedIndex && TabPages[i].Enabled && !switching) {
                            int target = i;
                            SwitchPageAtomic(SelectedIndex, target, delegate { SelectedIndex = target; });
                        }
                        if (!Focused) Focus();
                        return;
                    }
                }
            }
            base.OnMouseDown(e);
        }
        protected override void OnSelectedIndexChanged(EventArgs e)
        {
            BufferedTabPage btp = SelectedTab as BufferedTabPage;
            if (btp != null) btp.ReleaseBuildLayout();
            base.OnSelectedIndexChanged(e);
            if (!switching && IsHandleCreated) InvalidateControlTree(Handle);
        }
        [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            int hit = -1;
            for (int i = 0; i < TabCount; i++) {
                if (GetTabRect(i).Contains(e.Location)) { hit = i; break; }
            }
            if (hit != hovered) { hovered = hit; Cursor = hit >= 0 ? Cursors.Hand : Cursors.Default; Invalidate(); }
        }
        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (hovered != -1) { hovered = -1; Cursor = Cursors.Default; Invalidate(); }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            bool hc = SystemInformation.HighContrast;
            var g = e.Graphics;
            g.Clear(hc ? SystemColors.Control : Background);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int barBottom = TabCount > 0 ? GetTabRect(0).Bottom : ItemSize.Height;
            if (!hc) {
                using (var line = new Pen(CardBorder, 1f)) {
                    g.DrawLine(line, 0, barBottom - 1, Width, barBottom - 1);
                }
            }
            for (int i = 0; i < TabCount; i++) {
                Rectangle r = GetTabRect(i);
                r.Inflate(-4, -5);
                bool active = i == SelectedIndex;
                bool isHover = i == hovered && !active;
                bool enabled = TabPages[i].Enabled;
                string raw = TabPages[i].Text ?? "";
                bool dirtyDot = raw.EndsWith(" \u2022");
                string text = dirtyDot ? raw.Substring(0, raw.Length - 2) : raw;
                if (isHover && enabled && !hc) {
                    using (var path = RoundedRect(new RectangleF(r.X, r.Y, r.Width, r.Height), 7f))
                    using (var hb = new SolidBrush(Color.FromArgb(232, 237, 245))) {
                        g.FillPath(hb, path);
                    }
                } else if (active && !hc) {
                    using (var path = RoundedRect(new RectangleF(r.X, r.Y + 1, r.Width, r.Height - 2), 7f))
                    using (var ab = new SolidBrush(Color.FromArgb(227, 236, 252))) {
                        g.FillPath(ab, path);
                    }
                }
                Color fg = hc
                    ? (active ? SystemColors.Highlight : !enabled ? SystemColors.GrayText : SystemColors.ControlText)
                    : (!enabled ? Color.FromArgb(148, 163, 184) : active ? Accent : Muted);
                float dpiScale = Math.Max(1f, g.DpiX / 96f);
                int dotSize = Math.Max(5, (int)Math.Round(6 * dpiScale));
                int dotGap = Math.Max(3, (int)Math.Round(4 * dpiScale));
                Font tf = UiFont(9.5f, active ? FontStyle.Bold : FontStyle.Regular);
                string displayText = dirtyDot && hc ? raw : text;
                Rectangle textRect = dirtyDot && !hc ? new Rectangle(r.X, r.Y, Math.Max(8, r.Width - (dotSize + dotGap)), r.Height) : r;
                TextRenderer.DrawText(g, displayText, tf, textRect, fg, CenteredText);
                if (dirtyDot && !hc) {
                    int width = Math.Min(textRect.Width, TextRenderer.MeasureText(g, displayText, tf, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width);
                    int dotX = Math.Min(r.Right - dotSize - 1, textRect.X + (textRect.Width + width) / 2 + dotGap);
                    int dotY = r.Y + (r.Height - dotSize) / 2;
                    using (var db = new SolidBrush(Color.FromArgb(217, 119, 6))) {
                        g.FillEllipse(db, dotX, dotY, dotSize, dotSize);
                    }
                }
                if (active && !hc) {
                    int barInset = (int)Math.Round(18 * dpiScale);
                    int barHeight = Math.Max(2, (int)Math.Round(3 * dpiScale));
                    using (var bar = new SolidBrush(Accent)) {
                        g.FillRectangle(bar, r.X + barInset, barBottom - barHeight, Math.Max(12, r.Width - barInset * 2), barHeight);
                    }
                }
                if (active && Focused && ShowFocusCues) {
                    ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(r, -2, -2), fg, hc ? SystemColors.Control : Background);
                }
            }
        }
    }
    private sealed class BufferedTabPage : TabPage
    {
        private bool buildSuspended = true;
        public void ReleaseBuildLayout()
        {
            if (buildSuspended) { buildSuspended = false; ResumeLayout(true); }
        }
        public BufferedTabPage(string title) : base(title)
        {
            SuspendLayout();
            DoubleBuffered = true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }
    }
    private sealed class BufferedTable : TableLayoutPanel
    {
        private bool buildSuspended = true;
        public void ReleaseBuildLayout()
        {
            if (buildSuspended) { buildSuspended = false; ResumeLayout(true); }
        }
        public BufferedTable()
        {
            SuspendLayout();
            DoubleBuffered = true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }
    }
    private static TableLayoutPanel Page(TabControl tabs, string title)
    {
        var page = new BufferedTabPage(title) { BackColor = Background, UseVisualStyleBackColor = false, Padding = new Padding(18, 10, 18, 10), AutoScroll = true };
        var table = new BufferedTable { ColumnCount = 1, RowCount = 0, Dock = DockStyle.Top, BackColor = Background, Padding = new Padding(0, 0, 0, 12), AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); page.Controls.Add(table); tabs.TabPages.Add(page); return table;
    }
    private static void Add(TableLayoutPanel table, Control control)
    {
        int i = table.RowCount++; table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var label = control as Label;
        if (label != null) label.TextAlign = ContentAlignment.MiddleLeft;
        if (control is Button) control = Row(control);
        bool inline = control is Label || control is CheckBox || control is NumericUpDown;
        control.Anchor = AnchorStyles.Top | AnchorStyles.Left | (inline ? AnchorStyles.None : AnchorStyles.Right);
        table.Controls.Add(control, 0, i);
    }
    private sealed class ManagerComboBox : ComboBox
    {
        private const int WM_MOUSEWHEEL = 0x020A;
        protected override void WndProc(ref Message m)
        {
            // Prevent scrolling the page from silently changing a closed dropdown value.
            if (m.Msg == WM_MOUSEWHEEL && !DroppedDown) {
                for (Control parent = Parent; parent != null; parent = parent.Parent) {
                    var scroll = parent as ScrollableControl;
                    if (scroll != null && scroll.AutoScroll) {
                        PrivateDesktopManager.SendMessage(scroll.Handle, m.Msg, m.WParam, m.LParam);
                        return;
                    }
                }
            }
            base.WndProc(ref m);
        }
    }
    private sealed class ManagerTextBox : TextBox
    {
        private const int WM_MOUSEWHEEL = 0x020A;
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_MOUSEWHEEL && (!Multiline || TextLength == 0)) {
                for (Control parent = Parent; parent != null; parent = parent.Parent) {
                    var scroll = parent as ScrollableControl;
                    if (scroll != null && scroll.AutoScroll) {
                        PrivateDesktopManager.SendMessage(scroll.Handle, m.Msg, m.WParam, m.LParam);
                        return;
                    }
                }
            }
            base.WndProc(ref m);
        }
    }
    private sealed class InputFrame : Panel
    {
        private bool focused;
        public InputFrame(TextBox inner)
        {
            bool multiline = inner.Multiline;
            BackColor = Surface;
            Padding = new Padding(9, multiline ? 6 : 5, 9, multiline ? 6 : 5);
            Margin = new Padding(0, 0, 0, 6);
            Height = multiline ? 74 : 32;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            if (multiline) {
                inner.Dock = DockStyle.Fill;
            } else {
                inner.TextAlign = HorizontalAlignment.Left;
                // Use the native edit height so the caret and text stay together at any DPI.
                Layout += delegate {
                    inner.SetBounds(Padding.Left, Math.Max(0, (ClientSize.Height - inner.Height) / 2),
                        Math.Max(0, ClientSize.Width - Padding.Horizontal), inner.Height);
                };
            }
            inner.GotFocus += delegate { focused = true; Invalidate(); };
            inner.LostFocus += delegate { focused = false; Invalidate(); };
            inner.EnabledChanged += delegate { BackColor = inner.Enabled ? Surface : Color.FromArgb(248, 250, 252); Invalidate(); };
            Controls.Add(inner);
        }
        protected override void OnPaintBackground(PaintEventArgs e)
        {
            e.Graphics.Clear(OpaqueBack(Parent));
            if (SystemInformation.HighContrast) {
                using (var b = new SolidBrush(SystemColors.Window))
                using (var p = new Pen(focused ? SystemColors.Highlight : SystemColors.WindowFrame, focused ? 2f : 1f)) {
                    e.Graphics.FillRectangle(b, 0, 0, Width - 1, Height - 1);
                    e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
                }
                return;
            }
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
            float stroke = focused ? 1.5f : 1f;
            float inset = stroke / 2f;
            var box = new RectangleF(inset, inset, Width - stroke, Height - stroke);
            using (var shape = RoundedRect(box, 7f * e.Graphics.DpiX / 96f))
            using (var br = new SolidBrush(Enabled && BackColor != Color.Empty ? BackColor : Color.FromArgb(248, 250, 252)))
            using (var pen = new Pen(focused ? Accent : InputBorder, stroke)) {
                e.Graphics.FillPath(br, shape);
                e.Graphics.DrawPath(pen, shape);
            }
        }
    }
    private static void Field(TableLayoutPanel table, string label, Control control)
    {
        Add(table, LabelOf(label, true));
        TextBox tb = control as TextBox;
        if (tb != null) {
            tb.BorderStyle = BorderStyle.None;
            tb.BackColor = tb.ReadOnly ? Color.FromArgb(248, 250, 252) : Surface;
            var frame = new InputFrame(tb);
            if (tb.ReadOnly) frame.BackColor = Color.FromArgb(248, 250, 252);
            Add(table, frame);
            return;
        }
        var combo = control as ComboBox;
        if (combo != null) CenterCombo(combo);
        control.Margin = new Padding(0, 0, 0, 8);
        Add(table, control);
    }
    private static void CenterCombo(ComboBox box)
    {
        box.DrawMode = DrawMode.OwnerDrawFixed;
        box.ItemHeight = box.Font.Height + 2;
        box.DrawItem += delegate(object sender, DrawItemEventArgs e) {
            e.DrawBackground();
            if (e.Index >= 0 && e.Index < box.Items.Count)
                TextRenderer.DrawText(e.Graphics, box.GetItemText(box.Items[e.Index]), box.Font, Rectangle.Inflate(e.Bounds, -8, 0),
                    box.Enabled ? e.ForeColor : SystemColors.GrayText, LeftText);
            e.DrawFocusRectangle();
        };
        if (box.DropDownStyle == ComboBoxStyle.DropDownList) return;
        // Windows paints the editable portion separately from the drop-down items.
        box.HandleCreated += delegate {
            const int GWL_STYLE = -16, ES_CENTER = 1, ES_RIGHT = 2;
            IntPtr editHandle = FindWindowEx(box.Handle, IntPtr.Zero, "Edit", null);
            if (editHandle != IntPtr.Zero)
                SetWindowLong(editHandle, GWL_STYLE, GetWindowLong(editHandle, GWL_STYLE) & ~(ES_CENTER | ES_RIGHT));
        };
    }
    private static void LineBox(TextBox box)
    {
        box.BorderStyle = BorderStyle.None; box.Font = UiFont(10f); box.ForeColor = Ink; box.BackColor = Surface; box.Width = 600;
    }
    private static void MultiBox(TextBox box)
    {
        LineBox(box); box.Multiline = true; box.ScrollBars = ScrollBars.Vertical; box.Height = 64; box.AcceptsReturn = true;
    }
    private static void Limit(NumericUpDown box, int min, int max)
    {
        box.TextAlign = HorizontalAlignment.Left;
        box.Minimum = min; box.Maximum = max; box.Width = 118; box.Font = UiFont(10f); box.ThousandsSeparator = true; box.Margin = new Padding(0, 2, 0, 6);
    }
    private static Control LimitField(string text, NumericUpDown box)
    {
        var t = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, RowCount = 0, BackColor = Color.Transparent, Margin = new Padding(0, 0, 12, 0) };
        t.SuspendLayout();
        Add(t, LabelOf(text, true)); Add(t, box);
        t.ResumeLayout(false);
        return t;
    }
    private static void Check(CheckBox box, string text)
    {
        box.TextAlign = ContentAlignment.MiddleLeft;
        box.CheckAlign = ContentAlignment.MiddleLeft;
        box.Text = text; box.UseMnemonic = false; box.AutoSize = true; box.BackColor = Color.Transparent;
        box.ForeColor = Ink; box.Font = UiFont(9.5f); box.Cursor = Cursors.Hand; box.Margin = new Padding(0, 3, 18, 5);
    }
    private static void SetLabel(Label label, string text, int size)
    {
        label.Text = text; label.AutoSize = true; label.BackColor = Color.Transparent;
        label.Font = DisplayFont(size, FontStyle.Bold); label.ForeColor = Ink;
    }
    private sealed class PillLabel : Control
    {
        private Color fill = Color.FromArgb(241, 245, 249);
        private Color ink = Muted;
        private Color border = CardBorder;
        public PillLabel()
        {
            AutoSize = false;
            Height = 26;
            Font = UiFont(8.5f, FontStyle.Bold);
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        public void SetStyle(string text, Color bg, Color fg, Color edge)
        {
            if (Text == text && fill == bg && ink == fg && border == edge) return;
            Text = text;
            fill = bg; ink = fg; border = edge;
            Size measured = TextRenderer.MeasureText(text ?? "", Font);
            Size = new Size(Math.Max(54, measured.Width + 20), 26);
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(OpaqueBack(Parent));
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            var box = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
            using (var shape = RoundedRect(box, (Height - 1f) / 2f))
            using (var br = new SolidBrush(SystemInformation.HighContrast ? SystemColors.Control : fill))
            using (var pen = new Pen(SystemInformation.HighContrast ? SystemColors.WindowText : border, 1f)) {
                e.Graphics.FillPath(br, shape);
                e.Graphics.DrawPath(pen, shape);
            }
            TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, SystemInformation.HighContrast ? SystemColors.ControlText : ink, CenteredText);
        }
    }
    private readonly PillLabel versionPill = new PillLabel();

    public PrivateDesktopManager(bool keepOpenOnLaunch = false)
    {
        this.keepOpenOnLaunch = keepOpenOnLaunch;
        SuspendLayout();
        tabs.SuspendLayout();
        noticeBar.SuspendLayout();
        Text = "Private Desktop"; Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = UiFont(9.5f); ForeColor = Ink; BackColor = Background;
        AutoScaleMode = AutoScaleMode.Dpi;
        int initialHeight = 680;
        try {
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            int chromeH = SystemInformation.CaptionHeight + SystemInformation.FrameBorderSize.Height * 2 + 8;
            int maxClientH = Math.Max(480, (int)(wa.Height * 0.80) - chromeH);
            if (initialHeight > maxClientH) initialHeight = maxClientH;
        } catch {}
        ClientSize = new Size(820, initialHeight); MinimumSize = new Size(720, 520);
        DoubleBuffered = true;
        StartPosition = FormStartPosition.CenterScreen;
        HandleCreated += delegate { ApplyModernChrome(); };
        if (IsHandleCreated) ApplyModernChrome();

        var header = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 3, RowCount = 2, Padding = new Padding(22, 8, 22, 6), BackColor = Background };
        header.SuspendLayout();
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var iconBox = new PictureBox { Size = new Size(40, 40), Margin = new Padding(0, 2, 13, 0), BackColor = Color.Transparent };
        if (Icon != null) {
            try {
                using (var big = new Icon(Icon, new Size(64, 64))) appIconBmp = big.ToBitmap();
            } catch {
                try { appIconBmp = Icon.ToBitmap(); } catch {}
            }
        }
        iconBox.Paint += delegate(object sender, PaintEventArgs pe) {
            pe.Graphics.Clear(OpaqueBack(iconBox.Parent));
            pe.Graphics.SmoothingMode = SmoothingMode.HighQuality;
            pe.Graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;
            pe.Graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
            if (appIconBmp != null && !IsDisposed) pe.Graphics.DrawImage(appIconBmp, new Rectangle(0, 0, iconBox.Width, iconBox.Height));
        };
        header.Controls.Add(iconBox, 0, 0); header.SetRowSpan(iconBox, 2);
        var title = new Label { Text = "Private Desktop", AutoSize = true, Font = DisplayFont(17f, FontStyle.Bold), ForeColor = Ink, BackColor = Color.Transparent, Margin = new Padding(0, 0, 0, 0) };
        var subtitle = new Label { Text = "Manage ChatGPT access to this Windows PC.", AutoSize = true, Font = UiFont(9f), ForeColor = Muted, BackColor = Color.Transparent, Margin = new Padding(0, 1, 0, 0) };
        header.Controls.Add(title, 1, 0);
        header.Controls.Add(subtitle, 1, 1);
        version.Text = "Local manager"; version.Visible = false;
        versionPill.SetStyle("Local manager", Color.FromArgb(226, 232, 240), Muted, CardBorder);
        versionPill.Anchor = AnchorStyles.Right;
        versionPill.Margin = new Padding(10, 4, 0, 0);
        header.Controls.Add(versionPill, 2, 0); header.SetRowSpan(versionPill, 2);

        noticeBar.Dock = DockStyle.Bottom; noticeBar.AutoSize = true; noticeBar.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        noticeBar.Visible = false; noticeBar.Padding = new Padding(22, 7, 22, 7); noticeBar.BackColor = Surface;
        noticeBar.Paint += delegate(object sender, PaintEventArgs pe) {
            if (SystemInformation.HighContrast) return;
            using (var pen = new Pen(CardBorder, 1f)) pe.Graphics.DrawLine(pen, 0, 0, noticeBar.Width, 0);
        };
        notice.AutoSize = true; notice.ForeColor = Muted; notice.BackColor = Color.Transparent; notice.Font = UiFont(9f); notice.Dock = DockStyle.Top; notice.MaximumSize = new Size(740, 0);
        notice.TextAlign = ContentAlignment.MiddleLeft;
        noticeBar.Controls.Add(notice);
        notice.TextChanged += delegate { noticeBar.Visible = !string.IsNullOrWhiteSpace(notice.Text); };
        tabs.Dock = DockStyle.Fill; tabs.Padding = new Point(16, 9);

        var overview = Page(tabs, "Overview");
        overviewTab = overview.Parent as TabPage;
        var overviewChatGptCard = CardOf("ChatGPT access");
        overviewChatGptState.Text = "Loading ChatGPT access\u2026";
        overviewChatGptDot.AccessibleName = "ChatGPT access indicator";
        Add(overviewChatGptCard, StateRow(overviewChatGptDot, overviewChatGptState, overviewChatGptDetail, 14, 5, 10, 9.5f, 10));
        overviewChatGptBtn = ButtonOf("Go to ChatGPT tab", () => tabs.SelectedTab = chatGptTab, true);
        Add(overviewChatGptCard, Row(overviewChatGptBtn));
        Add(overview, overviewChatGptCard);

        var overviewStatusCard = CardOf("Application status");
        overviewTunnelState.Text = "Private Tunnel: Loading\u2026";
        overviewTunnelDot.AccessibleName = "Private Tunnel indicator";
        Add(overviewStatusCard, StateRow(overviewTunnelDot, overviewTunnelState, overviewTunnelDetail, 11, 4, 9, 9f, 6));
        overviewAppMeta.AutoSize = true; overviewAppMeta.ForeColor = Muted; overviewAppMeta.BackColor = Color.Transparent;
        overviewAppMeta.Font = UiFont(9f); overviewAppMeta.MaximumSize = new Size(660, 0);
        overviewAppMeta.Margin = new Padding(0, 0, 0, 8); wrappingLabels.Add(overviewAppMeta);
        Add(overviewStatusCard, overviewAppMeta);
        refresh = ButtonOf("Refresh", async () => {
            if (string.IsNullOrEmpty(root)) await Initialize(false);
            else await RefreshStatus(false, true);
        });
        overviewTunnelBtn = ButtonOf("Go to Private Tunnel tab", () => tabs.SelectedTab = tunnelTab);
        Add(overviewStatusCard, Row(refresh, overviewTunnelBtn));
        Add(overview, overviewStatusCard);

        var updatesCard = CardOf("Updates");
        updateLabel.AutoSize = true;
        updateLabel.ForeColor = Muted;
        updateLabel.BackColor = Color.Transparent;
        updateLabel.Font = UiFont(9f);
        updateLabel.Margin = new Padding(0, 0, 0, 8);
        wrappingLabels.Add(updateLabel);
        Add(updatesCard, updateLabel);
        checkUpdates = ButtonOf("Check for updates", async () => await OnUpdateButton());
        rollbackUpdate = ButtonOf("Rollback", async () => await RollbackUpdate());
        rollbackUpdate.Visible = false;
        Add(updatesCard, Row(checkUpdates, rollbackUpdate));
        Add(overview, updatesCard);

        var chatGpt = Page(tabs, "ChatGPT");
        chatGptTab = chatGpt.Parent as TabPage;
        var publicStatusCard = CardOf("Connection status");
        publicStatusState.Text = "Loading ChatGPT access\u2026";
        publicStatusDot.AccessibleName = "ChatGPT connection indicator";
        publicInfo = new Label { Text = "Checking connections\u2026" };
        Add(publicStatusCard, StateRow(publicStatusDot, publicStatusState, publicInfo, 14, 5, 10, 9f, 8));
        publicUnconfiguredTunnelBtn = ButtonOf("Go to Private Tunnel tab", () => tabs.SelectedTab = tunnelTab);
        publicUnconfiguredTunnelBtn.Visible = false;
        publicConsoleBtn = ButtonOf("Start console", async () => await OnPublicConsoleButton());
        publicConsoleBtn.Visible = false;
        publicDisconnectBtn = ButtonOf("Disconnect", async () => await OnPublicDisconnectButton());
        publicDisconnectBtn.Visible = false;
        Check(autoCloseOnConsole, "Auto-close window when console starts");
        autoCloseOnConsole.AccessibleName = "Close Private Desktop automatically when the ChatGPT console starts";
        autoCloseOnConsole.AutoCheck = false;
        autoCloseOnConsole.Anchor = AnchorStyles.Left;
        autoCloseOnConsole.Margin = new Padding(6, 0, 0, 5);
        autoCloseOnConsole.Visible = false;
        autoCloseOnConsole.Click += async delegate {
            autoCloseEligible = false;
            var request = Request("autoCloseChatGpt");
            request["enabled"] = !autoCloseOnConsole.Checked;
            await Execute(request, false);
        };
        tips.SetToolTip(autoCloseOnConsole, "Close Private Desktop once the ChatGPT console is running with a linked account (hold Shift on launch to keep it open).");
        Add(publicStatusCard, Row(publicUnconfiguredTunnelBtn, publicConsoleBtn, publicDisconnectBtn, autoCloseOnConsole));
        Add(chatGpt, publicStatusCard);

        var publicAccountsCard = CardOf("Linked ChatGPT accounts");
        publicEmptyLabel.AutoSize = true;
        publicEmptyLabel.ForeColor = Muted;
        publicEmptyLabel.BackColor = Color.Transparent;
        publicEmptyLabel.Font = UiFont(9.5f);
        publicEmptyLabel.Margin = new Padding(0, 0, 0, 6);
        publicEmptyLabel.MaximumSize = new Size(660, 0);
        publicEmptyLabel.Text = "No ChatGPT accounts are linked to this computer yet.";
        wrappingLabels.Add(publicEmptyLabel);
        Add(publicAccountsCard, publicEmptyLabel);
        CenterCombo(accounts);
        accounts.Font = UiFont(10f);
        accounts.Visible = false;
        accounts.SelectedIndexChanged += delegate {
            if (syncingAccounts) return;
            UpdatePublicSummary();
            UpdateButtons();
        };
        Add(publicAccountsCard, accounts);
        publicSharedPathLabel.AutoSize = true;
        publicSharedPathLabel.ForeColor = Muted;
        publicSharedPathLabel.BackColor = Color.Transparent;
        publicSharedPathLabel.Font = UiFont(9f);
        publicSharedPathLabel.Margin = new Padding(0, 2, 0, 8);
        publicSharedPathLabel.MaximumSize = new Size(660, 0);
        publicSharedPathLabel.Visible = false;
        wrappingLabels.Add(publicSharedPathLabel);
        Add(publicAccountsCard, publicSharedPathLabel);
        publicLinkBtn = ButtonOf("Link account", OnPublicLinkButton, true);
        publicSharedBtn = ButtonOf("Shared folder", () => {
            string selectedFolder = SelectedPublicFolder();
            if (string.IsNullOrEmpty(publicWorkspace) || string.IsNullOrEmpty(selectedFolder)) return;
            string folder = Path.Combine(publicWorkspace, selectedFolder);
            if (!Directory.Exists(folder)) { ShowError("The shared folder was not found on this PC."); return; }
            Open(folder);
        });
        publicRevokeBtn = ButtonOf("Revoke", () => {
            int i = accounts.SelectedIndex;
            if (i < 0 || i >= publicIds.Length || i >= accounts.Items.Count) return;
            string id = publicIds[i];
            if (Confirm("Revoke this PC for " + accounts.Items[i] + "? Local access stops immediately. Shared files stay on this PC (re-linking the same account reuses this shared folder).")) PublicAction(id);
        });
        Add(publicAccountsCard, Row(publicLinkBtn, publicSharedBtn, publicRevokeBtn));
        Add(chatGpt, publicAccountsCard);

        var publicModeCard = CardOf("Approval mode");
        Field(publicModeCard, "Approval mode (all linked ChatGPT accounts)", publicModeBox);
        publicModeBox.Margin = new Padding(0, 0, 0, 4);
        publicModeBox.SelectedIndexChanged += delegate {
            if (syncingPublicMode || !publicHostConnected || publicModeBox.SelectedIndex < 0) return;
            int chosen = publicModeBox.SelectedIndex;
            int fallbackMode = pendingPublicMode >= 0 ? pendingPublicMode : lastPublicMode;
            if (chosen == lastPublicMode && publicModeSeq == ackedPublicModeSeq) return;
            if (chosen == 2 && !Confirm("Unrestricted mode turns off local approvals, output reviews, and normal access restrictions for ALL linked ChatGPT accounts on this computer, not just the selected account.\n\nAnyone with access to any linked ChatGPT account can use your Windows account directly. Continue?")) {
                ApplyPublicModeSelection(fallbackMode);
                UpdatePublicSummary();
                UpdateModeVisibility();
                return;
            }
            string modeName = chosen == 2 ? "unrestricted" : chosen == 1 ? "routine" : "review";
            SendPublicSequenced(chosen, "mode", modeName, ref publicModeSeq, ackedPublicModeSeq, lastPublicMode, ref pendingPublicMode, ApplyPublicModeSelection);
            UpdatePublicSummary();
            UpdateModeVisibility();
        };
        tips.SetToolTip(publicModeBox, "Applies to all linked ChatGPT accounts on this computer. Independent of Private Tunnel.");
        publicModeSummary.AutoSize = true;
        publicModeSummary.ForeColor = Muted;
        publicModeSummary.BackColor = Color.Transparent;
        publicModeSummary.Font = UiFont(9f);
        publicModeSummary.Margin = new Padding(0, 2, 0, 4);
        publicModeSummary.MaximumSize = new Size(660, 0);
        publicModeSummary.Text = ApprovalModeDescription(0, "ALL linked ChatGPT accounts on this computer");
        wrappingLabels.Add(publicModeSummary);
        Add(publicModeCard, publicModeSummary);
        Add(publicModeCard, LabelOf("Persists across restarts and replaces active sessions when changed. Independent of Private Tunnel.", false, wrappingLabels));
        Add(chatGpt, publicModeCard);

        var publicActivityCard = BuildConsoleActivityCard(
            publicDetailedActivity,
            "Show commands and results in the ChatGPT console. Sensitive-command detection is best-effort; interactive input is hidden. Saved logs contain only metadata.",
            delegate {
                if (!publicHostConnected) return;
                int chosen = publicDetailedActivity.Checked ? 0 : 1;
                publicDetailedActivity.Checked = chosen == 1;
                SendPublicSequenced(chosen, "log", LogLevelWireName(chosen), ref publicLogSeq, ackedPublicLogSeq, lastPublicLog, ref pendingPublicLog, ApplyPublicLogSelection);
            }
        );
        tips.SetToolTip(publicDetailedActivity, "Controls ChatGPT console verbosity. Independent of approval mode and Private Tunnel.");
        Add(chatGpt, publicActivityCard);

        publicUnrestrictedBanner = WarningBanner(publicUnrestrictedNote, "Unrestricted mode is on for ALL linked ChatGPT accounts on this PC. Local approvals and access restrictions are turned off.");
        Add(chatGpt, publicUnrestrictedBanner);

        var privateTunnel = Page(tabs, "Private Tunnel");
        tunnelTab = privateTunnel.Parent as TabPage;
        Add(privateTunnel, LabelOf("Optional alternative using your own OpenAI tunnel with its own approval mode.", false, wrappingLabels));

        var statusCard = CardOf("Tunnel status");
        state.Text = "Loading connection\u2026";
        statusDot.AccessibleName = "Private Tunnel connection indicator";
        Add(statusCard, StateRow(statusDot, state, detail, 14, 5, 10, 9.5f, 10));
        connect = ButtonOf("Connect", async () => {
            if (ProfileEdited()) { ShowError("Choose Save & connect to use your profile changes."); return; }
            await Run("start");
        }, true);
        disconnect = ButtonOf("Disconnect", async () => { if (Confirm("Disconnect the Private Tunnel and stop active work on it?")) await Run("stop"); });
        Check(startup, "Run on Windows startup");
        startup.AccessibleName = "Start the Private Tunnel automatically when you sign in to Windows";
        startup.AutoCheck = false;
        startup.Anchor = AnchorStyles.Left;
        startup.Margin = new Padding(6, 0, 12, 5);
        startup.Click += async delegate {
            if (autoStart || Confirm("Start the Private Tunnel automatically when you sign in to Windows?")) {
                var r = Request("startup");
                r["enabled"] = !autoStart;
                await Execute(r, false);
            }
        };
        Check(connectOnOpen, "Auto-connect on open");
        connectOnOpen.AccessibleName = "Connect the Private Tunnel automatically when you open Private Desktop";
        connectOnOpen.AutoCheck = false;
        connectOnOpen.Anchor = AnchorStyles.Left;
        connectOnOpen.Margin = new Padding(0, 0, 0, 5);
        connectOnOpen.Click += async delegate {
            var request = Request("autoConnect");
            request["enabled"] = !connectOnOpen.Checked;
            await Execute(request, false);
        };
        tips.SetToolTip(startup, "Start the Private Tunnel when you sign in to Windows.");
        tips.SetToolTip(connectOnOpen, "Connect the Private Tunnel when you open Private Desktop (hold Shift to skip once).");
        Add(statusCard, Row(connect, disconnect, startup, connectOnOpen));
        Add(privateTunnel, statusCard);

        var profileCard = CardOf("Connection profile");
        profileState.AutoSize = true;
        profileState.ForeColor = Muted;
        profileState.BackColor = Color.Transparent;
        profileState.Font = UiFont(9f);
        profileState.Margin = new Padding(0, 0, 0, 8);
        wrappingLabels.Add(profileState);
        Add(profileCard, profileState);
        LineBox(tunnel); tunnel.MaxLength = 80; LineBox(key); key.UseSystemPasswordChar = true; key.MaxLength = 3000;
        Field(profileCard, "Tunnel ID", tunnel);
        Field(profileCard, "New API key", key);
        showKey.Text = "Show API key"; showKey.AutoSize = true; showKey.BackColor = Color.Transparent; showKey.Font = UiFont(9f); showKey.Anchor = AnchorStyles.Left; showKey.Margin = new Padding(0, 2, 14, 5);
        showKey.TextAlign = ContentAlignment.MiddleLeft;
        showKey.CheckedChanged += delegate { key.UseSystemPasswordChar = !showKey.Checked; };
        var keepKeyNote = LabelOf("Leave blank to keep your saved key.", false, wrappingLabels);
        keepKeyNote.Anchor = AnchorStyles.Left;
        keepKeyNote.Margin = new Padding(0, 2, 0, 5);
        Add(profileCard, Row(showKey, keepKeyNote));
        tips.SetToolTip(key, "Windows encrypts the saved API key for your account.");
        Field(profileCard, "Approval mode (Private Tunnel only)", mode);
        mode.Margin = new Padding(0, 0, 0, 4);
        tunnelModeSummary.AutoSize = true;
        tunnelModeSummary.ForeColor = Muted;
        tunnelModeSummary.BackColor = Color.Transparent;
        tunnelModeSummary.Font = UiFont(9f);
        tunnelModeSummary.Margin = new Padding(0, 2, 0, 4);
        tunnelModeSummary.MaximumSize = new Size(660, 0);
        tunnelModeSummary.Text = ApprovalModeDescription(0, "Private Tunnel");
        wrappingLabels.Add(tunnelModeSummary);
        Add(profileCard, tunnelModeSummary);
        Add(profileCard, LabelOf("Independent of the ChatGPT tab approval mode.", false, wrappingLabels));
        saveProfile = ButtonOf("Save profile", async () => await SaveProfile(false));
        saveReconnect = ButtonOf("Save & connect", async () => await SaveProfile(true), true);
        Add(profileCard, Row(saveReconnect, saveProfile, ButtonOf("Create API key", () => Open("https://platform.openai.com/api-keys")), ButtonOf("Tunnel settings", () => Open("https://platform.openai.com/settings/organization/tunnels"))));
        Add(privateTunnel, profileCard);

        var activityCard = BuildConsoleActivityCard(
            detailedActivity,
            "Show commands and results in the Private Tunnel console. Sensitive-command detection is best-effort; interactive input is hidden. Saved logs contain only metadata.",
            async delegate {
                var request = Request("activityDisplay");
                request["enabled"] = !detailedActivity.Checked;
                await Execute(request, false);
            }
        );
        tips.SetToolTip(detailedActivity, "Controls Private Tunnel console verbosity. Independent of approval mode and ChatGPT.");
        Add(privateTunnel, activityCard);

        tunnelUnrestrictedBanner = WarningBanner(tunnelUnrestrictedNote, "Unrestricted mode is on for Private Tunnel. Local approvals and access restrictions are turned off.");
        Add(privateTunnel, tunnelUnrestrictedBanner);

        var peers = Page(tabs, "Devices");
        devicesTab = peers.Parent as TabPage;
        var addPeerCard = CardOf("Add another PC");
        Add(addPeerCard, LabelOf("Paste a pairing code from the other PC (no SSH setup needed).", false, wrappingLabels));
        LineBox(pairCode);
        pairCode.MaxLength = 4096;
        pairCode.AccessibleName = "Pairing code";
        var pairFrame = new InputFrame(pairCode) { Margin = new Padding(0, 0, 8, 0) };
        pairBtn = ButtonOf("Pair", async () => await PairWithCode(), true);
        pairBtn.AutoSize = false;
        pairBtn.MinimumSize = new Size(76, 32);
        pairBtn.Size = new Size(76, 32);
        pairBtn.Padding = new Padding(10, 0, 10, 0);
        pairBtn.Anchor = AnchorStyles.None;
        pairBtn.Margin = new Padding(0, 0, 0, 0);
        var pairTable = new TableLayoutPanel { ColumnCount = 2, RowCount = 1, BackColor = Color.Transparent, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Margin = new Padding(0, 2, 0, 6) };
        pairTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pairTable.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        pairFrame.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        pairTable.Controls.Add(pairFrame, 0, 0);
        pairTable.Controls.Add(pairBtn, 1, 0);
        Add(addPeerCard, pairTable);
        toggleSshBtn = ButtonOf("Use SSH instead", () => {
            sshPanelOpen = !sshPanelOpen;
            sshPanel.Visible = sshPanelOpen;
            toggleSshBtn.Text = sshPanelOpen ? "Hide SSH options" : "Use SSH instead";
            toggleSshBtn.AccessibleName = toggleSshBtn.Text;
            peers.PerformLayout();
        });
        Add(addPeerCard, Row(toggleSshBtn));

        sshPanel.Visible = false;
        sshPanel.Padding = new Padding(14, 12, 14, 10);
        sshPanel.Margin = new Padding(0, 6, 0, 2);
        sshHostCombo.DropDownStyle = ComboBoxStyle.DropDown;
        sshHostCombo.Font = UiFont(10f);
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
        Field(sshPanel, "Name (optional, auto-suggested)", sshNameBox);
        Field(sshPanel, "Remote installation folder (optional, auto-detected)", sshInstallBox);
        sshHintLabel.AutoSize = true;
        sshHintLabel.BackColor = Color.Transparent;
        sshHintLabel.ForeColor = Danger;
        sshHintLabel.Font = UiFont(9f);
        sshHintLabel.Margin = new Padding(0, 2, 0, 6);
        sshHintLabel.Visible = false;
        wrappingLabels.Add(sshHintLabel);
        Add(sshPanel, sshHintLabel);
        addSshBtn = ButtonOf("Add & test", async () => await AddSshDevice(false, false), true);
        saveSshOfflineBtn = ButtonOf("Save anyway", async () => await AddSshDevice(true, false));
        saveSshOfflineBtn.Visible = false;
        Add(sshPanel, Row(addSshBtn, saveSshOfflineBtn));
        Add(addPeerCard, sshPanel);
        Add(peers, addPeerCard);

        var devicesCard = CardOf("Your devices");
        devices.Height = 180;
        devices.BackgroundColor = Surface;
        devices.BorderStyle = BorderStyle.None;
        devices.GridColor = Color.FromArgb(238, 242, 247);
        devices.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        devices.DefaultCellStyle.BackColor = Surface;
        devices.DefaultCellStyle.ForeColor = Ink;
        devices.DefaultCellStyle.Font = UiFont(9.5f);
        devices.DefaultCellStyle.SelectionBackColor = AccentSoft;
        devices.DefaultCellStyle.SelectionForeColor = Ink;
        devices.DefaultCellStyle.Padding = new Padding(6, 0, 6, 0);
        devices.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
        devices.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 252);
        devices.AlternatingRowsDefaultCellStyle.SelectionBackColor = AccentSoft;
        devices.AlternatingRowsDefaultCellStyle.SelectionForeColor = Ink;
        devices.EnableHeadersVisualStyles = false;
        devices.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        devices.ColumnHeadersHeight = 34;
        devices.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 252);
        devices.ColumnHeadersDefaultCellStyle.ForeColor = Muted;
        devices.ColumnHeadersDefaultCellStyle.Font = UiFont(8.5f, FontStyle.Bold);
        devices.ColumnHeadersDefaultCellStyle.Padding = new Padding(6, 0, 6, 0);
        devices.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
        devices.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        devices.AdvancedColumnHeadersBorderStyle.Bottom = DataGridViewAdvancedCellBorderStyle.Single;
        // Native sortable headers reserve space on one side even with no sort arrow.
        devices.CellPainting += delegate(object sender, DataGridViewCellPaintingEventArgs e) {
            if (e.RowIndex != -1 || e.ColumnIndex < 0 || SystemInformation.HighContrast) return;
            var column = devices.Columns[e.ColumnIndex];
            var sort = column.HeaderCell.SortGlyphDirection;
            var style = e.CellStyle;
            int inset = e.ColumnIndex == 0 ? 6 : sort == SortOrder.None ? 3 : style.Font.Height;
            if (e.CellBounds.Width <= 2 * inset) return;
            e.Paint(e.ClipBounds, e.PaintParts & ~(DataGridViewPaintParts.ContentForeground | DataGridViewPaintParts.ContentBackground));
            TextRenderer.DrawText(e.Graphics, column.HeaderText, style.Font, Rectangle.Inflate(e.CellBounds, -inset, 0), style.ForeColor, LeftText);
            if (sort != SortOrder.None) {
                var arrow = new Rectangle(e.CellBounds.Right - inset, e.CellBounds.Top, inset, e.CellBounds.Height);
                TextRenderer.DrawText(e.Graphics, sort == SortOrder.Ascending ? "\u25B2" : "\u25BC", style.Font, arrow, style.ForeColor, CenteredText);
            }
            e.Handled = true;
        };
        devices.RowTemplate.Height = 34;
        devices.RowHeadersVisible = false;
        devices.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        devices.AllowUserToAddRows = false;
        devices.AllowUserToResizeRows = false;
        devices.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        devices.MultiSelect = false;
        var colId = devices.Columns.Add("id", "ID");
        devices.Columns[colId].ReadOnly = true;
        devices.Columns[colId].FillWeight = 75;
        var colName = devices.Columns.Add("name", "Name");
        devices.Columns[colName].FillWeight = 105;
        var colType = devices.Columns.Add("transport", "Type");
        devices.Columns[colType].ReadOnly = true;
        devices.Columns[colType].FillWeight = 65;
        var colTarget = devices.Columns.Add("target", "Host / endpoint");
        devices.Columns[colTarget].FillWeight = 145;
        var colInstall = devices.Columns.Add("install", "Install folder (SSH)");
        devices.Columns[colInstall].FillWeight = 145;
        var colStatus = devices.Columns.Add("status", "Status");
        devices.Columns[colStatus].ReadOnly = true;
        devices.Columns[colStatus].FillWeight = 115;
        devices.SelectionChanged += delegate { if (!updating) UpdateButtons(); };
        devices.CurrentCellDirtyStateChanged += delegate { if (!updating && devices.IsCurrentCellDirty) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        devices.CellValueChanged += delegate { if (!updating) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        devices.UserDeletedRow += delegate { if (!updating) { devicesEdited = true; UpdateTabTitles(); UpdateButtons(); } };
        var gridWrap = new Panel { BackColor = Surface, Padding = new Padding(1), Margin = new Padding(0, 0, 0, 8), Height = 184 };
        devices.Dock = DockStyle.Fill;
        gridWrap.Paint += delegate(object sender, PaintEventArgs pe) {
            if (SystemInformation.HighContrast) return;
            using (var pen = new Pen(CardBorder, 1f)) pe.Graphics.DrawRectangle(pen, 0, 0, gridWrap.Width - 1, gridWrap.Height - 1);
        };
        gridWrap.Controls.Add(devices);
        Add(devicesCard, gridWrap);
        checkDevicesBtn = ButtonOf("Check status", async () => await CheckDevicesStatus());
        saveDevicesBtn = ButtonOf("Save changes", async () => await EditDevices(true), true);
        removeDeviceBtn = ButtonOf("Remove", async () => await RemoveSelectedDevice());
        reloadDevicesBtn = ButtonOf("Reload", async () => await EditDevices(false));
        Add(devicesCard, Row(checkDevicesBtn, saveDevicesBtn, removeDeviceBtn, reloadDevicesBtn));
        Add(peers, devicesCard);

        var shareCard = CardOf("Share this PC");
        sharingStateLabel.AutoSize = true;
        sharingStateLabel.Font = UiFont(10f, FontStyle.Bold);
        sharingStateLabel.ForeColor = Ink;
        sharingStateLabel.BackColor = Color.Transparent;
        sharingStateLabel.Margin = new Padding(0, 0, 0, 2);
        Add(shareCard, sharingStateLabel);
        sharingDetailLabel.AutoSize = true;
        sharingDetailLabel.ForeColor = Muted;
        sharingDetailLabel.BackColor = Color.Transparent;
        sharingDetailLabel.Font = UiFont(9f);
        sharingDetailLabel.Margin = new Padding(0, 0, 0, 8);
        sharingDetailLabel.Text = "Start sharing to generate a one-time pairing code for another PC. Private network or VPN only.";
        wrappingLabels.Add(sharingDetailLabel);
        Add(shareCard, sharingDetailLabel);
        LineBox(sharingCodeBox);
        sharingCodeBox.ReadOnly = true;
        sharingCodeBox.Font = MonoFont(9.5f);
        sharingCodeBox.BackColor = Color.FromArgb(248, 250, 252);
        sharingCodeBox.AccessibleName = "Pairing code for this PC";
        var sharingCodeWrap = new InputFrame(sharingCodeBox) { BackColor = Color.FromArgb(248, 250, 252), Visible = false };
        sharingCodeBox.TextChanged += delegate { sharingCodeWrap.Visible = sharingCodeBox.TextLength > 0; };
        Add(shareCard, sharingCodeWrap);
        shareToggleBtn = ButtonOf("Start sharing", async () => await ToggleSharing(), true);
        newCodeBtn = ButtonOf("New code", async () => await SharingAction("sharingNewCode"));
        copyCodeBtn = ButtonOf("Copy code", CopySharingCode);
        revokeControllersBtn = ButtonOf("Revoke all", async () => await RevokeControllers());
        Add(shareCard, Row(shareToggleBtn, newCodeBtn, copyCodeBtn, revokeControllersBtn));
        Add(peers, shareCard);

        var general = Page(tabs, "Settings");
        settingsTab = general.Parent as TabPage;
        var workspaceCard = CardOf("Workspace and drives");
        LineBox(workspace); LineBox(drives); Field(workspaceCard, "Default workspace", workspace);
        Add(workspaceCard, Row(ButtonOf("Browse workspace", () => {
            using (var dialog = new FolderBrowserDialog { Description = "Choose a dedicated local workspace", ShowNewFolderButton = true }) {
                if (dialog.ShowDialog(this) == DialogResult.OK) workspace.Text = dialog.SelectedPath;
            }
        })));
        Field(workspaceCard, "Authorized drive letters (comma separated)", drives);
        Add(workspaceCard, LabelOf("Windows permissions always apply; protected paths are blocked outside Unrestricted mode.", false, wrappingLabels));
        Add(workspaceCard, Row(ButtonOf("Select fixed drives", () => SetDrives(false)), ButtonOf("Include removable", () => { if(Confirm("Authorize currently connected removable drive letters, including future devices assigned those letters?")) SetDrives(true); }), ButtonOf("Workspace only", () => drives.Clear())));
        Add(general, workspaceCard);

        Add(general, WarningBanner(unrestrictedSettingsNote, "Private Tunnel is in Unrestricted mode. Restrictions below are turned off."));

        Action<Control> addRestriction = c => { restrictionControls.Add(c); Add(general, c); };
        var accessCard = CardOf("File and output access");
        Check(writable, "Allow file edits"); Check(review, "Review sensitive output in ChatGPT");
        Add(accessCard, Row(writable, review));
        addRestriction(accessCard);

        var routineCard = CardOf("Routine mode approvals");
        Check(autoDelete, "Allow verified file deletions without asking");
        Add(routineCard, Row(autoDelete));
        Add(routineCard, LabelOf("Allows up to 32 SHA-256-verified files per call. Deletion is permanent by default. Recycle Bin mode is optional.", false, wrappingLabels));
        Check(autoPreview, "Auto-allow image/PDF previews");
        Check(autoBrowser, "Auto-allow browser clicks/fills");
        Add(routineCard, Row(autoPreview, autoBrowser));
        Check(autoGitHub, "Allow GitHub changes without asking");
        Add(routineCard, Row(autoGitHub));
        Add(routineCard, LabelOf("Allows repository changes, including deletion, via GitHub CLI. Off by default. Does not authorize credential, security or arbitrary shell commands.", false, wrappingLabels));
        addRestriction(routineCard);

        var shellsCard = CardOf("Allowed shells");
        Check(ps, "PowerShell"); Check(cmd, "CMD"); Check(ssh, "SSH");
        Add(shellsCard, Row(ps, cmd, ssh));
        addRestriction(shellsCard);

        settingsApplyNote.Text = "Access changes apply on the next Private Tunnel connection.";
        settingsApplyNote.AutoSize = true; settingsApplyNote.ForeColor = Muted; settingsApplyNote.BackColor = Color.Transparent;
        settingsApplyNote.Font = UiFont(9f); settingsApplyNote.Margin = new Padding(0, 2, 0, 5); settingsApplyNote.MaximumSize = new Size(660, 0);
        wrappingLabels.Add(settingsApplyNote);
        Add(general, settingsApplyNote);
        saveSettings = ButtonOf("Save settings", async () => await SaveSettings(), true);
        var saveRow = Row(saveSettings, ButtonOf("Reload", async () => await ReloadSettings()));
        saveRow.Margin = new Padding(0, 2, 0, 4);
        Add(general, saveRow);

        var advanced = Page(tabs, "Advanced");
        advancedTab = advanced.Parent as TabPage;
        var limitsCard = CardOf("Resource limits");
        Limit(minutes, 1, 30000); Limit(sessions, 1, 64); Limit(output, 16, 65536); Limit(edit, 1, 64);
        var limitsGrid = new TableLayoutPanel { ColumnCount = 4, RowCount = 1, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, BackColor = Color.Transparent, Margin = new Padding(0, 2, 0, 2) };
        for (int i = 0; i < 4; i++) limitsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        limitsGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        limitsGrid.Controls.Add(LimitField("Session minutes", minutes), 0, 0);
        limitsGrid.Controls.Add(LimitField("Terminal sessions", sessions), 1, 0);
        limitsGrid.Controls.Add(LimitField("Output KiB", output), 2, 0);
        limitsGrid.Controls.Add(LimitField("Edit MiB", edit), 3, 0);
        Add(limitsCard, limitsGrid); limitsGrid.Anchor = AnchorStyles.Top | AnchorStyles.Left;
        Add(advanced, limitsCard);

        var foldersCard = CardOf("Additional folders");
        MultiBox(roots);
        Field(foldersCard, "Folder aliases (alias=C:\\path, one per line)", roots);
        Add(advanced, foldersCard);

        var termCard = CardOf("Terminal configuration");
        MultiBox(workspaceCommands);
        Field(termCard, "Always allow these exact workspace commands in Routine mode", workspaceCommands);
        Add(termCard, LabelOf("One per line, prefixed with cmd or powershell and a space. Output is shared automatically. No wildcards or passwords.", false, wrappingLabels));
        MultiBox(paths); MultiBox(hosts);
        Field(termCard, "Extra terminal PATH directories (one per line)", paths);
        Field(termCard, "Allowed SSH hosts (one per line; empty = any approved alias)", hosts);
        Add(advanced, termCard);

        var blockCard = CardOf("Command restrictions");
        MultiBox(blocked);
        Field(blockCard, "Blocked command terms (one per line)", blocked);
        Add(advanced, blockCard);

        advancedApplyNote.Text = "Access changes apply on the next Private Tunnel connection.";
        advancedApplyNote.AutoSize = true; advancedApplyNote.ForeColor = Muted; advancedApplyNote.BackColor = Color.Transparent;
        advancedApplyNote.Font = UiFont(9f); advancedApplyNote.Margin = new Padding(0, 2, 0, 5); advancedApplyNote.MaximumSize = new Size(660, 0);
        wrappingLabels.Add(advancedApplyNote);
        Add(advanced, advancedApplyNote);
        saveAdvanced = ButtonOf("Save settings", async () => await SaveSettings(), true);
        var advancedSaveRow = Row(saveAdvanced, ButtonOf("Reload", async () => await ReloadSettings()));
        advancedSaveRow.Margin = saveRow.Margin;
        Add(advanced, advancedSaveRow);

        var diagnosticsCard = CardOf("Diagnostics");
        viewLog = ButtonOf("View log", OpenLatestLog);
        exportReportBtn = ButtonOf("Export report", async () => await ExportDiagnosticReport());
        tips.SetToolTip(viewLog, "Open the latest Private Tunnel session log (events.log).");
        tips.SetToolTip(exportReportBtn, "Save a local-only redacted diagnostic ZIP to your user folder (nothing uploaded).");
        Add(diagnosticsCard, Row(viewLog, exportReportBtn));
        Add(advanced, diagnosticsCard);

        tabs.Selecting += delegate(object sender, TabControlCancelEventArgs e) {
            if (e.TabPage != null && !e.TabPage.Enabled) e.Cancel = true;
        };
        tabs.SelectedIndexChanged += async delegate {
            if (tabs.SelectedTab == devicesTab && !busy && !string.IsNullOrEmpty(root)) {
                if (originalDevices == null) await EditDevices(false);
                else await RefreshSharingStatus();
            }
        };
        foreach (TextBox b in new[]{tunnel, key}) b.TextChanged += delegate { if(!updating) UpdateTabTitles(); };
        mode.SelectedIndexChanged += delegate {
            if (updating) return;
            if (mode.SelectedIndex == 2 && !unrestrictedWarned) {
                if (!Confirm("Unrestricted mode turns off all approvals, path and command restrictions, output redaction, shell/SSH allowlists, and browser/URL limits.\n\nAnyone with access to this tunnel can use your Windows account directly. Continue?")) {
                    updating = true;
                    try { mode.SelectedIndex = lastMode; } finally { updating = false; }
                    return;
                }
                unrestrictedWarned = true;
            } else if (lastMode == 2 && mode.SelectedIndex != 2) {
                unrestrictedWarned = false;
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
            if (e.KeyCode == Keys.F5 && !busy) {
                e.Handled = true;
                if (string.IsNullOrEmpty(root)) await Initialize(false);
                else await RefreshStatus(false, true);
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
        UpdatePublicSummary();
        UpdateOverviewTunnelSummary();
        UpdateModeVisibility();
        ((BufferedTabs)tabs).UpdateTabItemSize();
        foreach (TabPage p in tabs.TabPages) ReleaseBuildTree(p);
        BufferedTabPage firstPage = tabs.TabPages.Count > 0 ? tabs.TabPages[0] as BufferedTabPage : null;
        if (firstPage != null) firstPage.ReleaseBuildLayout();
        header.ResumeLayout(false);
        noticeBar.ResumeLayout(false);
        tabs.ResumeLayout(false);
        ResumeLayout(true);
        Load += delegate {
            ClampToScreenWorkArea();
            if (ShowInTaskbar && Opacity > 0 && !controllerDisposed) {
                Task.Run(delegate { PrewarmController(); });
            }
        };
        timer.Tick += async delegate { if (!busy && !confirming && !IsDisposed) await RefreshStatus(false); };
        Shown += async delegate {
            if (ShowInTaskbar && Opacity > 0) BringToForeground();
            await Initialize(true);
        };
        FormClosing += delegate(object sender, FormClosingEventArgs args) {
            if (busy) { args.Cancel = true; return; }
            if (!launchingUpdater && HasEdits() && !Confirm("Close without saving the changes?")) { args.Cancel = true; return; }
            bool stopIdleConsole = !launchingUpdater && args.CloseReason == CloseReason.UserClosing &&
                publicHostConnected && publicIds.Length == 0 && !publicHasPending;
            revision++; key.Clear(); showKey.Checked = false; timer.Stop(); controllerDisposed = true; StopController(); StopActiveUpdater();
            if (stopIdleConsole) TrySendPublicRaw("shutdown");
            DetachPublicHost();
        };
        FormClosed += delegate { Application.RemoveMessageFilter(this); controllerDisposed = true; StopController(); StopActiveUpdater(); timer.Dispose(); };
        dropdowns = new[] { mode, publicModeBox, accounts, sshHostCombo };
        UpdateButtons();
        Application.AddMessageFilter(this);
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
            DetachPublicHost();
            controllerLock.Dispose();
            tips.Dispose();
            if (appIconBmp != null) { appIconBmp.Dispose(); appIconBmp = null; }
        }
        base.Dispose(disposing);
    }
    private void ClampToScreenWorkArea() {
        if (StartPosition != FormStartPosition.CenterScreen) return;
        Rectangle wa = Screen.FromControl(this).WorkingArea;
        int maxH = Math.Max(MinimumSize.Height, (int)(wa.Height * 0.80));
        int maxW = Math.Max(MinimumSize.Width, (int)(wa.Width * 0.90));
        bool changed = false;
        if (Height > maxH) { Height = maxH; changed = true; }
        if (Width > maxW) { Width = maxW; changed = true; }
        if (changed) CenterToScreen();
    }
    private int lastWrapWidth = -1;
    private void UpdateWrapWidths() {
        int noticeMax = Math.Max(380, ClientSize.Width - 52);
        Size noticeSize = new Size(noticeMax, 0);
        if (notice.MaximumSize != noticeSize) notice.MaximumSize = noticeSize;
        int max = Math.Max(380, ClientSize.Width - 136);
        if (max == lastWrapWidth) return;
        lastWrapWidth = max;
        Size labelSize = new Size(max, 0);
        if (!IsHandleCreated) {
            foreach (var label in wrappingLabels) {
                if (label.MaximumSize != labelSize) label.MaximumSize = labelSize;
            }
            return;
        }
        BufferedTabs bt = tabs as BufferedTabs;
        for (int i = 0; i < tabs.TabPages.Count; i++) {
            if (i != tabs.SelectedIndex) {
                SuspendLayoutTree(tabs.TabPages[i]);
                if (bt != null) bt.InvalidatePageLayout(i);
            }
        }
        try {
            foreach (var label in wrappingLabels) {
                if (label.MaximumSize != labelSize) label.MaximumSize = labelSize;
            }
        } finally {
            for (int i = 0; i < tabs.TabPages.Count; i++) {
                if (i != tabs.SelectedIndex) ResumeLayoutTree(tabs.TabPages[i], false);
            }
        }
    }
    private void PrewarmController()
    {
        if (controllerDisposed) return;
        try {
            if (!controllerLock.Wait(0)) return;
            try {
                if (!controllerDisposed) EnsureController();
            } finally {
                try { controllerLock.Release(); } catch (ObjectDisposedException) {}
            }
            if (controllerDisposed) StopController();
        } catch {}
    }
    private void UpdateModeVisibility() {
        bool tunnelUnrestricted = mode.SelectedIndex == 2;
        bool publicUnrestricted = publicHostConfigured && (publicModeBox.SelectedIndex >= 0 ? publicModeBox.SelectedIndex : lastPublicMode) == 2;
        bool hideRestrictions = publicHostConfigured ? (publicUnrestricted && tunnelUnrestricted) : tunnelUnrestricted;
        bool showBanner = publicUnrestricted || tunnelUnrestricted;
        SetText(tunnelModeSummary, ApprovalModeDescription(mode.SelectedIndex, "Private Tunnel"));
        bool chatGptBannerChanged = false;
        if (publicUnrestrictedBanner != null) chatGptBannerChanged |= SetVisible(publicUnrestrictedBanner, publicUnrestricted);
        if (publicUnrestrictedNote != null) chatGptBannerChanged |= SetVisible(publicUnrestrictedNote, publicUnrestricted);
        if (chatGptBannerChanged) InvalidateTabLayout(chatGptTab);
        bool tunnelBannerChanged = false;
        if (tunnelUnrestrictedBanner != null) tunnelBannerChanged |= SetVisible(tunnelUnrestrictedBanner, tunnelUnrestricted);
        if (tunnelUnrestrictedNote != null) tunnelBannerChanged |= SetVisible(tunnelUnrestrictedNote, tunnelUnrestricted);
        if (tunnelBannerChanged) InvalidateTabLayout(tunnelTab);
        string bannerText = "";
        if (publicHostConfigured && publicUnrestricted && tunnelUnrestricted)
            bannerText = "Both ChatGPT and Private Tunnel are in Unrestricted mode. Restrictions below are turned off.";
        else if (publicHostConfigured && publicUnrestricted)
            bannerText = "ChatGPT is in Unrestricted mode, so these restrictions only apply to Private Tunnel.";
        else if (publicHostConfigured && tunnelUnrestricted)
            bannerText = "Private Tunnel is in Unrestricted mode, so these restrictions only apply to ChatGPT.";
        else if (tunnelUnrestricted)
            bannerText = "Private Tunnel is in Unrestricted mode. Restrictions below are turned off.";
        foreach (var control in restrictionControls) {
            SetVisible(control, !hideRestrictions);
        }
        SetText(unrestrictedSettingsNote, bannerText);
        SetVisible(unrestrictedSettingsNote, showBanner);
        if (unrestrictedSettingsNote.Parent != null)
            SetVisible(unrestrictedSettingsNote.Parent, showBanner);
        if (settingsTab != null) {
            int settingsIdx = tabs.TabPages.IndexOf(settingsTab);
            if (tabs.SelectedTab == settingsTab && restrictionControls.Count > 0 && restrictionControls[0].Parent != null)
                restrictionControls[0].Parent.PerformLayout();
            BufferedTabs bt = tabs as BufferedTabs;
            if (bt != null && settingsIdx >= 0) bt.InvalidatePageLayout(settingsIdx);
            if (tabs.SelectedTab == settingsTab) settingsTab.PerformLayout();
        }
    }
    private static void SetTabTitle(TabPage page, string title) {
        if (page.Text != title) {
            page.Text = title;
            if (page.Parent != null) page.Parent.Invalidate();
        }
    }
    private string SettingsState() {
        return Json.Serialize(new object[] { workspace.Text, drives.Text, writable.Checked, review.Checked, autoDelete.Checked, autoPreview.Checked, autoBrowser.Checked, autoGitHub.Checked, ps.Checked, cmd.Checked, ssh.Checked });
    }
    private string AdvancedState() { return Json.Serialize(new object[] { minutes.Value, sessions.Value, output.Value, edit.Value, roots.Text, workspaceCommands.Text, paths.Text, hosts.Text, blocked.Text }); }
    private bool SettingsEdited() { return savedSettingsState != null && SettingsState() != savedSettingsState; }
    private bool AdvancedEdited() { return savedAdvancedState != null && AdvancedState() != savedAdvancedState; }
    private bool dirty { get { return SettingsEdited() || AdvancedEdited(); } }
    private void UpdateTabTitles() {
        if (overviewTab == null) return;
        SetTabTitle(overviewTab, "Overview");
        SetTabTitle(chatGptTab, "ChatGPT");
        SetTabTitle(devicesTab, devicesEdited ? "Devices \u2022" : "Devices");
        SetTabTitle(settingsTab, SettingsEdited() ? "Settings \u2022" : "Settings");
        SetTabTitle(advancedTab, AdvancedEdited() ? "Advanced \u2022" : "Advanced");
        SetTabTitle(tunnelTab, ProfileEdited() ? "Private Tunnel \u2022" : "Private Tunnel");
    }
    private async Task ExportDiagnosticReport()
    {
        if (busy || string.IsNullOrEmpty(root)) return;
        busy = true; revision++; UpdateButtons();
        notice.ForeColor = Muted;
        notice.Text = "Generating redacted local diagnostic report\u2026";
        try {
            var data = await Call(Request("exportReport"));
            string reportPath = TextValue(data, "reportPath");
            notice.ForeColor = Success;
            notice.Text = "Saved redacted diagnostic report (nothing uploaded): " + reportPath;
            try {
                if (File.Exists(reportPath)) Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + reportPath + "\"") { UseShellExecute = false });
            } catch {}
        } catch (Exception ex) {
            ShowError(ex.Message);
        } finally {
            busy = false;
            UpdateButtons();
        }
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
        return key.TextLength > 0 || (savedTunnel != null && (tunnel.Text.Trim() != savedTunnel || mode.SelectedIndex != savedMode));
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
        if (data.ContainsKey("publicRunning")) publicRunningFromStatus = Flag(data,"publicRunning");
        if (data.ContainsKey("hasPublicLinks")) hasPublicLinks = Flag(data,"hasPublicLinks");
        startup.Checked = autoStart;
        connectOnOpen.Checked = Flag(data,"autoConnect");
        autoCloseOnConsole.Checked = Flag(data,"autoCloseChatGpt");
        detailedActivity.Checked = !data.ContainsKey("detailedActivity") || Flag(data,"detailedActivity");
        SetText(state, TextValue(data,"state"));
        string nextDetail = ChatGptTunnelActive && !PrivateTunnelActive ? PrivateBlockedMessage : TextValue(data,"detail");
        SetText(detail, nextDetail);
        bool isReady = Flag(data,"ready"), isFailed = Flag(data,"failed");
        tunnelDotColor = isReady ? Success : isFailed ? Danger : running ? Accent : Color.FromArgb(100,116,139);
        tunnelHaloColor = isReady ? SuccessSoft : isFailed ? DangerSoft : running ? AccentSoft : Color.FromArgb(241,245,249);
        tunnelStateForeColor = isReady ? Success : isFailed ? Danger : running ? Accent : Ink;
        state.ForeColor = tunnelStateForeColor;
        statusDot.SetColors(tunnelDotColor, tunnelHaloColor);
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
        string verLabel = updateAvailable && !string.IsNullOrEmpty(latestVersion)
            ? "v" + ver + " (v" + latestVersion + " available)"
            : "v" + ver;
        SetText(version, verLabel);
        if (updateAvailable && !string.IsNullOrEmpty(latestVersion)) versionPill.SetStyle(verLabel, AccentSoft, Accent, Color.FromArgb(191, 219, 254));
        else versionPill.SetStyle(verLabel, Color.FromArgb(226, 232, 240), Muted, CardBorder);
        SetText(updateLabel, updateAvailable && !string.IsNullOrEmpty(latestVersion)
            ? "Update available: v" + latestVersion + " (keeps your settings, accounts, and workspace)."
            : rollbackAvailable && !string.IsNullOrEmpty(rollbackVersion)
                ? "Up to date. Backup v" + rollbackVersion + " is available for rollback."
                : "Updates keep your settings, accounts, workspace, and startup options.");
        updateLabel.ForeColor = updateAvailable ? Accent : Muted;
        if (!updateErrorShown) {
            string lastErr = TextValue(data,"lastUpdateError");
            if (!string.IsNullOrEmpty(lastErr)) {
                updateErrorShown = true;
                ShowError(lastErr);
                BeginInvoke((Action)(async () => { try { await Call(Request("dismissUpdateNotice")); } catch {} }));
            } else if (Flag(data,"interruptedUpdate")) {
                updateErrorShown = true;
                ShowError("The last update was interrupted. Run Check for updates or Rollback to recover.");
            }
        }
        string profileText = valid ? "Profile saved" : Flag(data,"saved") ? "Check saved profile" : "No saved profile";
        string startupText = autoStart ? "Connects at Windows sign-in" : "Windows startup off";
        SetText(profileState, profileText + ". " + startupText + ".");
        if ((valid || running) && notice.Text == PublicSetupHint) { notice.Text = ""; notice.ForeColor = Muted; }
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
        UpdatePublicSummary();
        UpdateOverviewTunnelSummary();
        UpdateTabTitles();
    }
    private void ApplyStatusUnavailable(string message)
    {
        // A missed poll says nothing about whether the launcher succeeded.
        // Retry the status check only, never the operation that started it.
        statusUnavailable = true;
        if (connecting.Elapsed.TotalSeconds >= 60) EndWait();
        tunnelDotColor = Danger; tunnelHaloColor = DangerSoft; tunnelStateForeColor = Ink;
        statusDot.SetColors(tunnelDotColor, tunnelHaloColor);
        SetText(state, "Status unavailable"); state.ForeColor = tunnelStateForeColor;
        SetText(detail, connecting.IsRunning ? "Checking again shortly. The connection may still be starting."
            : "Status will refresh automatically. You can also choose Refresh.");
        UpdateOverviewTunnelSummary();
        ShowError(message);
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
            UpdatePublicSummary();
        }
        if (!connecting.IsRunning) return;
        if (Flag(data,"failed") || (!managed && !Flag(data,"ready") && TextValue(data,"state") != "Manual connection running" && connecting.Elapsed.TotalSeconds >= 8)) {
            EndWait();
            ShowError("The connection stopped. Check your network and saved profile, then try again.");
        } else if (connecting.Elapsed.TotalSeconds >= 60) {
            EndWait();
            ShowError("The tunnel took longer than expected. This window will stay open while you check its status.");
        } else if ((managed || running) && Flag(data,"ready")) {
            EndWait();
            if (!HasEdits()) { Close(); return; }
            notice.Text = "Connected. This window stayed open because you have unsaved changes.";
        } else {
            if (!managed) { SetText(state, "Connecting\u2026"); SetText(detail, "Waiting for Windows to start the connection."); UpdateOverviewTunnelSummary(); }
            notice.Text = "This window will close when the tunnel is ready.";
            notice.ForeColor = Muted;
        }
    }
    private void UpdateButtons()
    {
        bool loaded = !string.IsNullOrEmpty(root);
        bool ready = !busy && loaded && !statusUnavailable;
        bool publicReady = !busy && loaded && publicHostConnected;
        // Resolve final states before applying them, avoiding transient enabled states.
        var buttonStates = actionButtons.ToDictionary(button => button, button => ready);
        SetButtonText(refresh, loaded ? "Refresh" : "Try again");
        buttonStates[refresh] = !busy;
        buttonStates[overviewChatGptBtn] = !busy && loaded;
        buttonStates[overviewTunnelBtn] = !busy && loaded;
        buttonStates[publicUnconfiguredTunnelBtn] = !busy && loaded;
        buttonStates[publicConsoleBtn] = !busy && loaded && publicHostConfigured && !publicHostStarting && !string.IsNullOrEmpty(publicNodePath) && !(PrivateTunnelActive && !publicHostConnected);
        SetButtonText(publicConsoleBtn, publicHostConnected ? "Restart console" : publicHostStarting ? "Starting\u2026" : "Start console");
        buttonStates[publicDisconnectBtn] = publicReady && !publicHostStarting;
        autoCloseOnConsole.Enabled = ready && publicHostConfigured;
        bool idle = ready && !connecting.IsRunning && !running;
        bool privateAllowed = idle && !ChatGptTunnelActive;
        buttonStates[connect] = privateAllowed && valid; buttonStates[disconnect] = ready && managed;
        startup.Enabled = ready && (autoStart || valid);
        buttonStates[viewLog] = !busy && loaded && !string.IsNullOrEmpty(latestLog);
        buttonStates[exportReportBtn] = !busy && loaded;
        buttonStates[checkUpdates] = ready && !updateCheckRunning;
        SetButtonText(checkUpdates, updateCheckRunning ? "Checking\u2026" : updateAvailable && !string.IsNullOrEmpty(latestVersion) ? "Update to v" + latestVersion : "Check for updates");
        rollbackUpdate.Visible = rollbackAvailable;
        buttonStates[rollbackUpdate] = ready && rollbackAvailable && !updateCheckRunning;
        SetButtonText(rollbackUpdate, !string.IsNullOrEmpty(rollbackVersion) ? "Rollback to v" + rollbackVersion : "Rollback");
        buttonStates[saveProfile] = idle; buttonStates[saveReconnect] = privateAllowed || (ready && managed && !connecting.IsRunning && !ChatGptTunnelActive);
        buttonStates[saveSettings] = buttonStates[saveAdvanced] = ready && settings != null;
        tabs.Enabled = !busy;
        chatGptTab.Enabled = devicesTab.Enabled = settingsTab.Enabled = advancedTab.Enabled = tunnelTab.Enabled = loaded;
        devices.Enabled = !busy && loaded && originalDevices != null;
        bool devicesLoaded = ready && originalDevices != null;
        pairCode.Enabled = buttonStates[pairBtn] = buttonStates[toggleSshBtn] = ready;
        sshHostCombo.Enabled = sshNameBox.Enabled = sshInstallBox.Enabled = buttonStates[addSshBtn] = buttonStates[saveSshOfflineBtn] = ready;
        bool hasPublicAccount = publicIds.Length > 0;
        accounts.Enabled = publicReady && hasPublicAccount;
        publicModeBox.Enabled = publicReady;
        publicDetailedActivity.Enabled = publicReady;
        buttonStates[publicLinkBtn] = publicReady || (ready && publicHostConfigured && !publicHostStarting && !PrivateTunnelActive);
        buttonStates[publicSharedBtn] = publicReady && hasPublicAccount && !string.IsNullOrEmpty(publicWorkspace);
        buttonStates[publicRevokeBtn] = publicReady && hasPublicAccount;
        buttonStates[checkDevicesBtn] = devicesLoaded && devices.Rows.Count > 0;
        buttonStates[saveDevicesBtn] = devicesLoaded && devicesEdited;
        buttonStates[removeDeviceBtn] = devicesLoaded && devices.CurrentRow != null && !devices.CurrentRow.IsNewRow;
        buttonStates[reloadDevicesBtn] = ready;
        buttonStates[shareToggleBtn] = ready;
        SetButtonText(shareToggleBtn, sharingRunning ? "Stop sharing" : "Start sharing");
        buttonStates[newCodeBtn] = ready && sharingRunning;
        buttonStates[copyCodeBtn] = ready && sharingRunning && sharingCodeBox.Text.Length > 0;
        buttonStates[revokeControllersBtn] = ready && sharingRunning && sharingPairedCount > 0;
        tunnel.Enabled = key.Enabled = mode.Enabled = loaded;
        connectOnOpen.Enabled = ready;
        detailedActivity.Enabled = ready;
        foreach (var entry in buttonStates) {
            if (entry.Key.Enabled != entry.Value) entry.Key.Enabled = entry.Value;
        }
        UseWaitCursor = busy;
    }
    private void ShowError(string message)
    {
        notice.Text = message; notice.ForeColor = Danger;
    }
    private async Task Initialize(bool onLaunch)
    {
        bool shiftHeld = (ModifierKeys & Keys.Shift) != 0;
        bool skippedByShift = onLaunch && shiftHeld;
        bool skipAutoConnect = !onLaunch || shiftHeld || keepOpenOnLaunch;
        autoCloseEligible = onLaunch && !shiftHeld && !keepOpenOnLaunch;
        busy = true; UpdateButtons();
        SetText(state, "Loading connection\u2026"); SetText(detail, ""); notice.Text = "";
        UpdateOverviewTunnelSummary();
        try {
            root = Path.GetDirectoryName(Application.ExecutablePath);
            var found = await Call(Request("discover"));
            root = TextValue(found,"root");
            if (string.IsNullOrEmpty(root)) {
                using (var picker = new FolderBrowserDialog { Description = "Select your existing Private Desktop installation", ShowNewFolderButton = false }) {
                    if (picker.ShowDialog(this) != DialogResult.OK) {
                        root = "";
                        SetText(state, "No installation selected");
                        SetText(detail, "Choose Try again to select your installation.");
                        UpdateOverviewTunnelSummary();
                        UpdatePublicSummary();
                        ShowError("Choose Try again to select your installation.");
                        return;
                    }
                    root = picker.SelectedPath;
                }
                found = await Call(Request("status"));
            }
            if (!found.ContainsKey("settings")) found = await Call(Request("status"));
            ApplyStatus(found, true, true);
            string publicNode = TextValue(found, "publicNode");
            bool willAutoConnect = !skipAutoConnect && connectOnOpen.Checked && valid && !running && !publicRunningFromStatus;
            bool blockedAutoConnect = !skipAutoConnect && connectOnOpen.Checked && valid && !running && publicRunningFromStatus;
            if (willAutoConnect || blockedAutoConnect) autoCloseEligible = false;
            if (publicNode.Length > 0) {
                if (PrivateTunnelActive || willAutoConnect) {
                    publicNodePath = publicNode;
                    publicHostConfigured = true;
                    UpdatePublicSummary();
                } else if (hasPublicLinks || publicRunningFromStatus) {
                    StartPublicHost(publicNode, false, false);
                } else {
                    // Do not auto-launch an idle empty ChatGPT console that would block Private Tunnel.
                    StartPublicHost(publicNode, false, true);
                }
            } else {
                StartPublicHost("");
            }
            bool autoCloseConfigured = publicHostConfigured && hasPublicLinks && autoCloseOnConsole.Checked;
            notice.Text = blockedAutoConnect ? PrivateBlockedMessage
                : skippedByShift && connectOnOpen.Checked && autoCloseConfigured ? "Skipped automatic startup actions for this launch."
                : skippedByShift && connectOnOpen.Checked ? "Skipped automatic Private Tunnel connection for this launch."
                : skippedByShift && autoCloseConfigured ? "Skipped auto-close for this launch."
                : "";
            notice.ForeColor = blockedAutoConnect ? Danger : Muted; timer.Start();
        } catch (Exception ex) {
            root = "";
            tunnelDotColor = Danger; tunnelHaloColor = DangerSoft; tunnelStateForeColor = Ink;
            statusDot.SetColors(tunnelDotColor, tunnelHaloColor);
            SetText(state, "Status unavailable"); state.ForeColor = tunnelStateForeColor;
            SetText(detail, "Choose Try again to reload the connection manager.");
            statusUnavailable = true;
            UpdateOverviewTunnelSummary();
            UpdatePublicSummary();
            ShowError(ex.Message);
            return;
        }
        finally { busy = false; UpdateButtons(); }
        if (!skipAutoConnect && connectOnOpen.Checked && valid && !running && !publicRunningFromStatus) {
            await Run("start");
        } else if (!autoUpdateChecked && !string.IsNullOrEmpty(root)) {
            autoUpdateChecked = true;
            BeginInvoke((Action)(async () => await CheckForUpdatesAsync(false)));
        }
    }
    private async Task<Dictionary<string, object>> RunUpdaterScriptAsync(string arguments, int timeoutMs)
    {
        string script = Path.Combine(root, @"scripts\Update-Private-Desktop.ps1");
        if (!File.Exists(script)) throw new InvalidOperationException("Update script is missing. Run Setup-Private-Desktop.cmd to repair.");
        var psi = new ProcessStartInfo(PowerShellExe, "-NoLogo -NoProfile -NonInteractive -File \"" + script + "\" " + arguments + " -Json") {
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
                        .Select(s => System.Text.RegularExpressions.Regex.Replace(s, "\x1B\\[[0-?]*[ -/]*[@-~]", "").Trim()).LastOrDefault(s => s.Length > 0);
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
            string verLabel = updateAvailable && !string.IsNullOrEmpty(latestVersion)
                ? "v" + curVer + " (v" + latestVersion + " available)"
                : "v" + curVer;
            version.Text = verLabel;
            if (updateAvailable && !string.IsNullOrEmpty(latestVersion)) versionPill.SetStyle(verLabel, AccentSoft, Accent, Color.FromArgb(191, 219, 254));
            else versionPill.SetStyle(verLabel, Color.FromArgb(226, 232, 240), Muted, CardBorder);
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
        string script = Path.Combine(root, @"scripts\Update-Private-Desktop.ps1");
        if (!File.Exists(script)) { ShowError("Update script missing. Run Setup-Private-Desktop.cmd to repair."); return; }
        using (var self = Process.GetCurrentProcess()) {
            string fullArgs = "-NoLogo -NoProfile -File \"" + script + "\" " + arguments +
                " -WaitPid " + self.Id + " -WaitTicks " + self.StartTime.ToUniversalTime().Ticks + " -RelaunchManager" +
                (managed ? " -Reconnect" : "");
            Process.Start(new ProcessStartInfo(PowerShellExe, fullArgs) {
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
    private async Task RefreshStatus(bool reload, bool manual = false)
    {
        if (busy || string.IsNullOrEmpty(root)) return;
        if (!reload && refreshing) {
            if (manual) queuedManualRefresh = true;
            return;
        }
        // Passive polling must not swallow an explicit Refresh click or overwrite a newer action.
        if (reload) {
            queuedManualRefresh = false;
            busy = true;
            int reloadRev = ++revision;
            UpdateButtons();
            try {
                var req = Request("status");
                req["includeSettings"] = true;
                var data = await Call(req);
                if (IsDisposed || reloadRev != revision || confirming) return;
                ApplyStatus(data, true);
            } catch (Exception ex) {
                if (IsDisposed || reloadRev != revision) return;
                ApplyStatusUnavailable(ex.Message);
            } finally {
                busy = false;
                if (!IsDisposed) UpdateButtons();
            }
            return;
        }
        refreshing = true;
        try {
            do {
                queuedManualRefresh = false;
                int current = revision;
                try {
                    var req = Request("status");
                    req["includeSettings"] = false;
                    var data = await Call(req);
                    if (IsDisposed || current != revision || confirming) return;
                    ApplyStatus(data, false);
                    CheckConnection(data);
                } catch (Exception ex) {
                    if (IsDisposed || current != revision) return;
                    ApplyStatusUnavailable(ex.Message);
                }
            } while (queuedManualRefresh && !busy && !IsDisposed && !confirming);
        } finally {
            queuedManualRefresh = false;
            refreshing = false;
            if (!IsDisposed) UpdateButtons();
        }
    }
    private async Task Execute(Dictionary<string, object> request, bool reload)
    {
        if (busy) return;
        string action = TextValue(request,"action");
        revision++;
        queuedManualRefresh = false;
        if (action == "stop") EndWait();
        busy = true; UpdateButtons();
        notice.Text = action == "start" ? "Connecting\u2026" : action == "stop" ? "Disconnecting\u2026" : "Saving\u2026";
        notice.ForeColor = Muted;
        Dictionary<string,object> data;
        try {
            data = await Call(request);
            ApplyStatus(data, reload, action == "saveProfile");
            bool publicRestarted = true;
            bool shouldRestartPublic = action == "saveSettings" && publicHostConnected;
            if (shouldRestartPublic) {
                string node = TextValue(data, "publicNode");
                if (string.IsNullOrEmpty(node)) node = publicNodePath;
                publicRestarted = await RestartPublicHostAsync(node);
            }
            if (shouldRestartPublic && !publicRestarted) {
                ShowError("Settings saved, but ChatGPT console is still closing. Click Start console in a moment.");
            } else {
                notice.Text = action == "autoConnect" ? (connectOnOpen.Checked ? "Private Tunnel will connect the next time you open Private Desktop." : "Private Tunnel auto-connect is off.")
                    : action == "autoCloseChatGpt" ? (autoCloseOnConsole.Checked ? "Private Desktop will close when the ChatGPT console starts." : "Auto-close on ChatGPT console start is off.")
                    : action == "activityDisplay" ? (detailedActivity.Checked ? "Detailed Private Tunnel activity enabled." : "Compact Private Tunnel activity enabled.")
                    : shouldRestartPublic && running ? "Saved. ChatGPT access restarted; disconnect and reconnect Private Tunnel to apply."
                    : shouldRestartPublic ? "Saved. ChatGPT access restarted."
                    : action == "saveSettings" && publicRunningFromStatus ? "Saved. Restart the ChatGPT console to apply."
                    : action == "saveSettings" && running ? "Saved. Disconnect and reconnect Private Tunnel to apply."
                    : action == "stop" ? "Disconnected." : action == "start" ? "" : "Changes saved.";
            }
        }
        catch (Exception ex) { ShowError(ex.Message); return; }
        finally { busy = false; UpdateButtons(); }
        CheckConnection(data);
        if (!IsDisposed) UpdateButtons();
    }
    private async Task Run(string operation) { await Execute(Request(operation),false); }
    private async Task SaveProfile(bool reconnect)
    {
        if (running && !Confirm("Disconnect the Private Tunnel, save the new profile and start it again? Active work on the Private Tunnel will stop.")) return;
        if (mode.SelectedIndex == 1 && savedMode != 1 && !Confirm("Routine mode permits non-dangerous authorized actions without repeated approval. Dangerous, destructive, authenticated-session, and arbitrary shell operations require review in ChatGPT. Continue?")) return;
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
        string extra = endpoints.Length > 1 ? ". Also: " + String.Join(", ", endpoints.Skip(1).Take(2).ToArray()) : "";
        string expiryText = "";
        DateTime exp;
        if (!String.IsNullOrEmpty(expiresAt) && DateTime.TryParse(expiresAt, out exp)) {
            expiryText = ". Code expires " + exp.ToLocalTime().ToString("t");
        }
        sharingDetailLabel.Text = pairedText + extra + expiryText + ". Allow Private networks only if Windows Firewall asks.";
        sharingCodeBox.Text = code;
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
            UpdateAppMetaSummary();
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
                            row.Cells["status"].Style.ForeColor = up ? Success : Danger;
                    row.Cells["status"].Style.SelectionForeColor = up ? Success : Danger;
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
            !Confirm("Allow these exact commands and share their output without prompting in Routine mode? Anyone with access through ChatGPT or Private Tunnel can run them. Scripts, programs and workspace files can change. Avoid commands that run editable code, accept input, expose secrets or modify important data.")) return;
        c["workspaceCommands"] = approved;
        var shells = new List<string>(); if(ps.Checked) shells.Add("powershell"); if(cmd.Checked) shells.Add("cmd"); if(ssh.Checked) shells.Add("ssh");
        c["shells"] = shells.ToArray(); c["sessionMinutes"] = (int)minutes.Value; c["maxSessions"] = (int)sessions.Value;
        c["outputKiB"] = (int)output.Value; c["editMiB"] = (int)edit.Value; c["additionalRoots"] = aliases;
        c["terminalPath"] = Lines(paths); c["sshHosts"] = Lines(hosts); c["blockedTerms"] = Lines(blocked);
        string warning = "";
        bool restrictionsActive = (publicHostConfigured && publicModeBox.SelectedIndex != 2) || mode.SelectedIndex != 2;
        if (restrictionsActive) {
            if (autoDelete.Checked && !Flag(settings,"autoDeleteVerifiedFiles"))
                warning += "Anyone with access to this PC in Routine mode can permanently delete up to 32 writable files per call without review. Hash matching only checks file contents.\n\n";
            bool wasAutoPreview = !settings.ContainsKey("autoPreviewAuthorizedFiles") || Flag(settings,"autoPreviewAuthorizedFiles");
            if (autoPreview.Checked && !wasAutoPreview)
                warning += "Image and PDF page previews from authorized ordinary folders will be shared with ChatGPT without asking in Routine mode.\n\n";
            if (autoBrowser.Checked && !Flag(settings,"autoBrowserActions"))
                warning += "After you approve a browser session for an HTTPS site, ordinary non-credential clicks and fills on that exact site will run without asking in Routine mode.\n\n";
            if (autoGitHub.Checked && !Flag(settings,"autoGitHubWrites"))
                warning += "Anyone with access to this PC in Routine mode can use the signed-in GitHub CLI account to modify or delete repositories, files, branches, pull requests, and other supported GitHub resources without review. Changes can be irreversible; repository visibility may also change.\n\n";
        }
        string savePrompt = publicHostConnected
            ? "Save these settings now? (ChatGPT access restarts immediately.)"
            : publicRunningFromStatus
                ? "Save these settings now? (Restart the running ChatGPT console manually to apply.)"
                : "Save these settings for the next connection?";
        if (!Confirm(warning + savePrompt)) return;
        var r = Request("saveSettings"); r["settings"] = c; r["original"] = original;
        r["validator"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(Resource("settings-policy.ts")));
        await Execute(r,true);
    }
    [STAThread] private static void Main(string[] args)
    {
        bool keepOpen = args != null && args.Any(a => string.Equals(a, "--keep-open", StringComparison.OrdinalIgnoreCase));
        string suffix;
        using (var sha = System.Security.Cryptography.SHA256.Create())
            suffix = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(Application.ExecutablePath.ToUpperInvariant()))).Replace('/', '_');
        string name = @"Local\PrivateDesktopManager-" + suffix;
        bool first;
        using (var signal = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.AutoReset, name + "-show"))
        using (var mutex = new System.Threading.Mutex(true, name, out first)) {
            if (!first) { signal.Set(); return; }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            using (var app = new PrivateDesktopManager(keepOpen)) {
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
