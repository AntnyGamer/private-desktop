using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class ManagerTests
{
    static readonly string Root = Path.GetDirectoryName(Application.ExecutablePath);
    static readonly string Session = Path.Combine(Root, @".runtime\session-test");
    static readonly string Started = Path.Combine(Root, "started");
    static volatile bool healthy;
    static int requests;
    static PrivateDesktopManager app;

    static T Field<T>(string name)
    {
        return (T)app.GetType().GetField(name,BindingFlags.NonPublic | BindingFlags.Instance).GetValue(app);
    }
    static void SetField(string name, object value)
    {
        app.GetType().GetField(name,BindingFlags.NonPublic | BindingFlags.Instance).SetValue(app,value);
    }
    static object CallMethod(string name, params object[] args)
    {
        return app.GetType().GetMethod(name,BindingFlags.NonPublic | BindingFlags.Instance).Invoke(app,args);
    }
    static void Check(bool ok, string message)
    {
        if (!ok) throw new Exception(message + " " + Field<Label>("notice").Text);
    }
    static void Until(Func<bool> done, string message)
    {
        var watch = Stopwatch.StartNew();
        do { Application.DoEvents(); Thread.Sleep(10); } while (!done() && watch.ElapsedMilliseconds < 15000);
        Check(done(),message);
    }
    static void Open(bool unavailable = false)
    {
        app = new PrivateDesktopManager { ShowInTaskbar=false, Opacity=0, StartPosition=FormStartPosition.Manual,
                                         Location=new System.Drawing.Point(-5000,-5000) };
        SetField("autoUpdateChecked", true);
        app.Show();
        Until(() => !Field<bool>("busy") && (unavailable ? Field<Label>("state").Text == "Status unavailable"
            : Field<string>("original") != null),"Startup failed.");
    }
    static void Toggle()
    {
        var option = Field<CheckBox>("connectOnOpen");
        var before = option.Checked;
        typeof(CheckBox).GetMethod("OnClick",BindingFlags.Instance|BindingFlags.NonPublic).Invoke(option,new object[]{EventArgs.Empty});
        Until(() => !Field<bool>("busy") && before != option.Checked,"Could not save the preference.");
    }
    static void Serve(TcpListener server)
    {
        while (true) {
            using (var client = server.AcceptTcpClient())
            using (var stream = client.GetStream())
            using (var reader = new StreamReader(stream)) {
                var path = reader.ReadLine();
                while (!String.IsNullOrEmpty(reader.ReadLine())) {}
                bool ready = healthy && path == "GET /readyz HTTP/1.1";
                var bytes = Encoding.ASCII.GetBytes("HTTP/1.1 " + (ready ? "200 OK" : "503 Unavailable") +
                    "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.Write(bytes,0,bytes.Length);
                Interlocked.Increment(ref requests);
            }
        }
    }
    static void Exercise(string address)
    {
        Open();
        Check(!Field<CheckBox>("connectOnOpen").Checked && !Field<Button>("connect").Enabled,"Unsafe defaults.");
        var tabs = Field<TabControl>("tabs");
        var overviewTab = Field<TabPage>("overviewTab");
        var chatGptTab = Field<TabPage>("chatGptTab");
        var devicesTab = Field<TabPage>("devicesTab");
        var settingsTab = Field<TabPage>("settingsTab");
        var advancedTab = Field<TabPage>("advancedTab");
        var tunnelTab = Field<TabPage>("tunnelTab");
        Check(tabs.TabCount == 6 &&
            tabs.TabPages[0] == overviewTab && overviewTab.Text == "Overview" &&
            tabs.TabPages[1] == chatGptTab && chatGptTab.Text == "ChatGPT" &&
            tabs.TabPages[2] == tunnelTab && tunnelTab.Text == "Private Tunnel" &&
            tabs.TabPages[3] == devicesTab && devicesTab.Text == "Devices" &&
            tabs.TabPages[4] == settingsTab && settingsTab.Text == "Settings" &&
            tabs.TabPages[5] == advancedTab && advancedTab.Text == "Advanced",
            "Unexpected tab count or ordering.");
        Check(tabs.SelectedTab == overviewTab, "Expected Overview as the landing tab.");
        Check(Field<Label>("overviewChatGptState").Text == "Not configured in this build",
            "Overview did not report unconfigured ChatGPT state cleanly.");
        Check(Field<Button>("overviewChatGptBtn").Text == "Go to ChatGPT tab" &&
            Field<Button>("overviewTunnelBtn").Text == "Go to Private Tunnel tab" &&
            Field<Button>("publicUnconfiguredTunnelBtn").Text == "Go to Private Tunnel tab",
            "Internal navigation buttons should describe tab switching accurately.");
        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        Check(!Field<Button>("publicLinkBtn").Enabled && !Field<Button>("publicSharedBtn").Enabled &&
            !Field<Button>("publicRevokeBtn").Enabled && !Field<ComboBox>("publicModeBox").Enabled &&
            !Field<CheckBox>("publicDetailedActivity").Enabled &&
            Field<Button>("publicUnconfiguredTunnelBtn").Visible,
            "Unconfigured ChatGPT tab did not report unavailable state cleanly.");
        var publicModeControl = Field<ComboBox>("publicModeBox");
        var tunnelModeControl = Field<ComboBox>("mode");
        Check(publicModeControl.Items.Count == 3 && tunnelModeControl.Items.Count == 3 &&
            Equals(publicModeControl.Items[0], tunnelModeControl.Items[0]) &&
            Equals(publicModeControl.Items[1], tunnelModeControl.Items[1]) &&
            Equals(publicModeControl.Items[2], tunnelModeControl.Items[2]),
            "ChatGPT and Private Tunnel approval mode dropdowns do not match exactly.");
        tabs.SelectedTab = overviewTab; Application.DoEvents();
        Check(tabs.ItemSize.Width * tabs.TabCount <= tabs.ClientSize.Width + 2,
            "Tab strip overflowed default width: " + (tabs.ItemSize.Width * tabs.TabCount) + " > " + tabs.ClientSize.Width);
        var prevSize = app.Size;
        app.Size = app.MinimumSize; Application.DoEvents();
        Check(tabs.ItemSize.Width * tabs.TabCount <= tabs.ClientSize.Width + 2,
            "Tab strip overflowed minimum width: " + (tabs.ItemSize.Width * tabs.TabCount) + " > " + tabs.ClientSize.Width);
        app.Size = prevSize; Application.DoEvents();

        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        SetField("publicHostConfigured", true);
        SetField("publicNodePath", "C:\\node\\node.exe");
        SetField("publicHostExited", true);
        CallMethod("UpdatePublicSummary");
        CallMethod("UpdateButtons");
        Check(Field<Button>("publicConsoleBtn").Visible && Field<Button>("publicConsoleBtn").Enabled &&
            Field<Button>("publicConsoleBtn").Text == "Start console" &&
            Field<Button>("publicDisconnectBtn").Visible && !Field<Button>("publicDisconnectBtn").Enabled &&
            Field<CheckBox>("autoCloseOnConsole").Visible,
            "Stopped ChatGPT console did not offer an enabled Start console button and disabled Disconnect button.");
        SetField("publicHostExited", false);
        SetField("publicHostConnected", true);
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\",\"22222222-2222-2222-2222-222222222222\"],\"labels\":[\"alice@example.com (online)\",\"bob@example.com (offline)\"],\"folders\":[\"ChatGPT-aaaaaaaaaaaa\",\"ChatGPT-bbbbbbbbbbbb\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0,\"logLevel\":\"detailed\",\"logSeq\":0}");
        Check(Field<Button>("publicConsoleBtn").Text == "Restart console" &&
            Field<Button>("publicDisconnectBtn").Enabled &&
            Field<Label>("publicSharedPathLabel").Text.Contains("ChatGPT-aaaaaaaaaaaa"),
            "Connected ChatGPT console did not show Restart console, enabled Disconnect, or deterministic shared folder.");
        // Mutual exclusion UI: while ChatGPT tunnel is connected, Private Tunnel Connect & Save & connect are blocked.
        Check(!Field<Button>("connect").Enabled && !Field<Button>("saveReconnect").Enabled &&
            Field<Label>("overviewTunnelDetail").Text.Contains("ChatGPT tunnel is running"),
            "Private Tunnel controls/status did not reflect active ChatGPT tunnel.");
        // Mutual exclusion UI: while Private Tunnel is active and ChatGPT is disconnected, ChatGPT start/link are blocked.
        SetField("publicHostConnected", false);
        SetField("publicRunningFromStatus", false);
        SetField("running", true);
        CallMethod("UpdatePublicSummary");
        CallMethod("UpdateButtons");
        Check(!Field<Button>("publicConsoleBtn").Enabled && !Field<Button>("publicLinkBtn").Enabled &&
            Field<Label>("publicStatusState").Text.Contains("private tunnel running") &&
            Field<Label>("publicInfo").Text.Contains("private tunnel is running"),
            "ChatGPT controls/status did not reflect active Private Tunnel.");
        SetField("running", false);
        SetField("publicHostConnected", true);
        CallMethod("UpdatePublicSummary");
        CallMethod("UpdateButtons");
        Field<ComboBox>("accounts").SelectedIndex = 1; Application.DoEvents();
        Check(Field<Label>("publicSharedPathLabel").Text.Contains("ChatGPT-bbbbbbbbbbbb"),
            "Switching linked account did not update deterministic shared folder path.");
        Field<ComboBox>("accounts").SelectedIndex = 0; Application.DoEvents();
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\",\"22222222-2222-2222-2222-222222222222\"],\"labels\":[\"alice@example.com (online)\",\"bob@example.com (offline)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0,\"logLevel\":\"detailed\",\"logSeq\":0}");
        var publicActivityBox = Field<CheckBox>("publicDetailedActivity");
        var tunnelActivityBox = Field<CheckBox>("detailedActivity");
        Check(publicActivityBox.Text == tunnelActivityBox.Text && publicActivityBox.Checked,
            "ChatGPT Detailed activity messages checkbox did not match Private Tunnel or default to checked.");
        SetField("publicLogSeq", 2);
        CallMethod("ApplyPublicLogSelection", 0);
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\"],\"labels\":[\"alice@example.com (online)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0,\"logLevel\":\"detailed\",\"logSeq\":1}");
        Check(!publicActivityBox.Checked,
            "Stale status reverted in-flight ChatGPT Console activity toggle.");
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\"],\"labels\":[\"alice@example.com (online)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0,\"logLevel\":\"standard\",\"logSeq\":2}");
        Check(!publicActivityBox.Checked && Field<int>("lastPublicLog") == 0 && Field<int>("pendingPublicLog") == -1,
            "Authoritative logLevel response did not sync ChatGPT Console activity checkbox.");
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\",\"22222222-2222-2222-2222-222222222222\"],\"labels\":[\"alice@example.com (online)\",\"bob@example.com (offline)\"],\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0,\"logLevel\":\"off\",\"logSeq\":2}");
        Check(!publicActivityBox.Checked && tunnelActivityBox.Checked && !Field<bool>("publicHasPending") && Field<ComboBox>("publicModeBox").SelectedIndex == 0,
            "Legacy off logLevel, missing pending field, or checkbox independence check failed.");
        Check(Field<ComboBox>("accounts").Items.Count == 2 &&
            Field<Label>("overviewChatGptState").Text.Contains("1 of 2 online") &&
            Field<Label>("overviewChatGptDetail").Text.Contains("all linked accounts") &&
            Field<Label>("publicSharedPathLabel").Text.Contains("ChatGPT-11111111-1111-1111-1111-111111111111"),
            "Public status did not populate ChatGPT and Overview summaries.");
        Field<ComboBox>("accounts").SelectedIndex = 1; Application.DoEvents();
        Check(Field<Label>("publicSharedPathLabel").Text.Contains("ChatGPT-22222222-2222-2222-2222-222222222222"),
            "Switching linked account did not update shared folder path.");
        SetField("publicModeSeq", 2);
        CallMethod("ApplyPublicModeSelection", 2);
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\"],\"labels\":[\"alice@example.com (online)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":1}");
        Check(Field<ComboBox>("publicModeBox").SelectedIndex == 2,
            "Stale status reverted in-flight ChatGPT mode selection.");
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\"],\"labels\":[\"alice@example.com (online)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":2}");
        Check(Field<ComboBox>("publicModeBox").SelectedIndex == 0 && Field<int>("lastPublicMode") == 0 && Field<int>("pendingPublicMode") == -1,
            "Authoritative mode response did not resync ChatGPT mode dropdown.");
        CallMethod("PublicMessage", "{\"ids\":[],\"labels\":[],\"pending\":1,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":2}");
        Check(Field<Label>("publicStatusState").Text == "Pending revocation" &&
            Field<Label>("publicEmptyLabel").Text.Contains("pending revocation") &&
            Field<Label>("notice").Text != "Go to the ChatGPT tab to link your ChatGPT account and get started.",
            "Pending revocation with no active accounts showed misleading copy.");
        tabs.SelectedTab = settingsTab; Application.DoEvents();
        var restrictionsList = Field<System.Collections.Generic.List<Control>>("restrictionControls");
        var bannerNote = Field<Label>("unrestrictedSettingsNote");
        var tunnelMode = Field<ComboBox>("mode");
        int savedTunnelIdx = tunnelMode.SelectedIndex;
        SetField("unrestrictedWarned", true);
        CallMethod("ApplyPublicModeSelection", 2);
        CallMethod("UpdateModeVisibility");
        Check(restrictionsList.TrueForAll(c => c.Visible) && bannerNote.Visible && bannerNote.Text.Contains("ChatGPT is in Unrestricted mode"),
            "ChatGPT Unrestricted hid Settings restrictions still used by Private Tunnel.");
        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        Check(Field<Panel>("publicUnrestrictedBanner").Visible, "ChatGPT Unrestricted banner was hidden on ChatGPT tab.");
        tabs.SelectedTab = tunnelTab; Application.DoEvents();
        Check(!Field<Panel>("tunnelUnrestrictedBanner").Visible, "Private Tunnel Unrestricted banner showed while in Review mode.");
        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        SetField("updating", true); tunnelMode.SelectedIndex = 2; SetField("updating", false);
        CallMethod("UpdateModeVisibility");
        tabs.SelectedTab = settingsTab; Application.DoEvents();
        Check(restrictionsList.TrueForAll(c => !c.Visible) && bannerNote.Visible && bannerNote.Text.Contains("Both ChatGPT and Private Tunnel"),
            "Both Unrestricted toggled while Settings was hidden did not hide Settings restrictions.");
        tabs.SelectedTab = tunnelTab; Application.DoEvents();
        Check(Field<Panel>("tunnelUnrestrictedBanner").Visible, "Private Tunnel Unrestricted banner was hidden on Private Tunnel tab.");
        tabs.SelectedTab = settingsTab; Application.DoEvents();
        CallMethod("ApplyPublicModeSelection", 0);
        CallMethod("UpdateModeVisibility");
        Check(restrictionsList.TrueForAll(c => c.Visible) && bannerNote.Visible && bannerNote.Text.Contains("Private Tunnel is in Unrestricted mode"),
            "Private Tunnel Unrestricted hid Settings restrictions still used by ChatGPT.");
        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        Check(!Field<Panel>("publicUnrestrictedBanner").Visible, "ChatGPT Unrestricted banner stayed visible after switching back to Review.");
        tabs.SelectedTab = settingsTab; Application.DoEvents();
        SetField("updating", true); tunnelMode.SelectedIndex = savedTunnelIdx; SetField("updating", false);
        SetField("unrestrictedWarned", false);
        SetField("publicHostConfigured", false);
        SetField("publicHostConnected", false);
        SetField("publicNodePath", "");
        CallMethod("ResetPublicHostState", false);
        CallMethod("UpdateModeVisibility");
        var autoCloseBox = Field<CheckBox>("autoCloseOnConsole");
        Check(!autoCloseBox.Checked, "Auto-close on ChatGPT console start should default to off.");
        SetField("publicHostConfigured", true);
        CallMethod("UpdateButtons");
        typeof(CheckBox).GetMethod("OnClick",BindingFlags.Instance|BindingFlags.NonPublic).Invoke(autoCloseBox,new object[]{EventArgs.Empty});
        Until(() => !Field<bool>("busy") && autoCloseBox.Checked, "Could not save auto-close preference.");
        SetField("autoCloseEligible", true);
        Field<Label>("notice").Text = "";
        CallMethod("ResetPublicHostState", true);
        Check(!Field<bool>("autoCloseEligible") && Field<Label>("notice").Text == "",
            "ResetPublicHostState(true) should clear autoCloseEligible without setting an empty-account notice.");
        SetField("autoCloseEligible", true);
        CallMethod("PublicMessage", "{\"ids\":[],\"labels\":[],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0}");
        Check(!app.IsDisposed && Field<Label>("notice").Text.Contains("no ChatGPT account is linked"),
            "Auto-close closed the window with zero linked accounts.");
        SetField("autoCloseEligible", false);
        CallMethod("PublicMessage", "{\"ids\":[\"11111111-1111-1111-1111-111111111111\"],\"labels\":[\"alice@example.com (online)\"],\"pending\":0,\"workspace\":\"C:\\\\Work\",\"mode\":\"review\",\"modeSeq\":0}");
        Check(!app.IsDisposed, "Auto-close triggered when not eligible.");
        typeof(CheckBox).GetMethod("OnClick",BindingFlags.Instance|BindingFlags.NonPublic).Invoke(autoCloseBox,new object[]{EventArgs.Empty});
        Until(() => !Field<bool>("busy") && !autoCloseBox.Checked, "Could not disable auto-close preference.");
        SetField("publicHostConfigured", false);
        CallMethod("ResetPublicHostState", false);
        CallMethod("UpdateModeVisibility");
        Console.WriteLine("Passed six-tab order, unconfigured/public ChatGPT summaries, console restart, shared folder reuse, auto-close, modeSeq sync, and independent Settings checks.");

        using (var reopened = new PrivateDesktopManager(true) { ShowInTaskbar=false, Opacity=0, StartPosition=FormStartPosition.Manual,
                                                              Location=new System.Drawing.Point(-5000,-5000) }) {
            var oldApp = app;
            app = reopened;
            try {
                SetField("autoUpdateChecked", true);
                app.Show();
                Until(() => !Field<bool>("busy") && Field<string>("original") != null, "Reopen (--keep-open) startup failed.");
                Check(!Field<bool>("autoCloseEligible"), "Reopening with --keep-open must not arm auto-close.");
            } finally {
                app.Close();
                app = oldApp;
            }
        }
        Console.WriteLine("Passed --keep-open reopen check.");

        tabs.SelectedTab = devicesTab;
        Until(() => Field<DataGridView>("devices").Enabled,"Devices did not load.");
        Check(Field<string>("originalDevices")=="[]","Expected empty device list.");
        string peersFile = Path.Combine(Root,"peers.json");
        string seedPin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        string seedJson = "[{\"id\":\"office\",\"name\":\"Office PC\",\"transport\":\"direct\",\"endpoints\":[\"192.168.1.42:47832\"],\"certPin\":\"" + seedPin + "\"},{\"id\":\"laptop\",\"name\":\"My Laptop\",\"host\":\"alice@192.168.1.99:2222\"}]";
        File.WriteAllText(peersFile, seedJson);
        Field<Button>("reloadDevicesBtn").PerformClick();
        Until(() => !Field<bool>("busy") && Field<DataGridView>("devices").Rows.Count == 2,"Existing devices did not load.");
        var grid = Field<DataGridView>("devices");
        Check(Convert.ToString(grid.Rows[0].Cells["transport"].Value)=="Direct" && Convert.ToString(grid.Rows[1].Cells["transport"].Value)=="SSH","Device types incorrect.");
        int saveBtnFlips = 0, refreshBtnFlips = 0, logBoxFlips = 0;
        var saveDevicesButton = Field<Button>("saveDevicesBtn");
        var refreshButton = Field<Button>("refresh");
        var publicLogControl = Field<CheckBox>("publicDetailedActivity");
        EventHandler countSave = delegate { saveBtnFlips++; };
        EventHandler countRefresh = delegate { refreshBtnFlips++; };
        EventHandler countLogBox = delegate { logBoxFlips++; };
        saveDevicesButton.EnabledChanged += countSave;
        refreshButton.EnabledChanged += countRefresh;
        publicLogControl.EnabledChanged += countLogBox;
        try {
            var passivePoll = (Task)CallMethod("RefreshStatus", false, false);
            Until(() => passivePoll.IsCompleted && !Field<bool>("refreshing"), "Passive poll did not complete.");
            Check(saveBtnFlips == 0 && refreshBtnFlips == 0 && logBoxFlips == 0,
                "Passive background poll toggled Enabled state (save=" + saveBtnFlips + ", refresh=" + refreshBtnFlips + ", logBox=" + logBoxFlips + ").");
        } finally {
            saveDevicesButton.EnabledChanged -= countSave;
            refreshButton.EnabledChanged -= countRefresh;
            publicLogControl.EnabledChanged -= countLogBox;
        }
        grid.Rows[1].Cells["name"].Value = "Work Laptop";
        Check(devicesTab.Text == "Devices \u2022", "Devices dirty dot did not appear.");
        Field<Button>("saveDevicesBtn").PerformClick();
        Until(() => !Field<bool>("busy") && !Field<bool>("devicesEdited"),"Devices save failed or unexpectedly prompted.");
        string savedPeers = File.ReadAllText(peersFile);
        Check(savedPeers.Contains(seedPin) && savedPeers.Contains("\"Work Laptop\"") && savedPeers.Contains("alice@192.168.1.99:2222"),
            "Saving edited devices did not preserve direct and alias-free SSH records.");
        File.WriteAllText(peersFile, "[]");
        Field<Button>("reloadDevicesBtn").PerformClick();
        Until(() => !Field<bool>("busy") && Field<DataGridView>("devices").Rows.Count == 0,"Could not reset devices list.");
        Console.WriteLine("Passed Devices preservation, direct+SSH display, no-flicker polling, and no-confirm save checks.");
        tabs.SelectedTab = tunnelTab;
        Toggle();
        Check(!File.Exists(Started),"Checking the option must not launch a task.");
        app.Close();
        Open();
        tabs = Field<TabControl>("tabs");
        tunnelTab = Field<TabPage>("tunnelTab");
        overviewTab = Field<TabPage>("overviewTab");
        Check(Field<CheckBox>("connectOnOpen").Checked && !File.Exists(Started),"No saved profile should mean no launch.");
        tabs.SelectedTab = tunnelTab; Application.DoEvents();
        Field<TextBox>("tunnel").Text = "  " + Field<string>("savedTunnel") + " ";
        Check(!(bool)CallMethod("ProfileEdited"), "Surrounding whitespace in Tunnel ID falsely marked profile dirty.");
        Field<TextBox>("tunnel").Text = "tunnel_0123456789abcdef0123456789abcdef";
        Check(tunnelTab.Text == "Private Tunnel \u2022", "Private Tunnel dirty dot did not appear.");
        Field<TextBox>("key").Text = "disposable-local-test-value";
        Field<Button>("saveProfile").PerformClick();
        Until(() => Field<Button>("connect").Enabled,"Profile did not save.");
        Check(!Field<bool>("autoStart"),"App preference changed Windows sign-in.");
        app.Close();
        Console.WriteLine("Passed default, opt-in, persistence, missing profile and independent sign-in checks.");

        string outage = Path.Combine(Root,"unavailable");
        File.WriteAllText(outage,"test");
        Open(true);
        tabs = Field<TabControl>("tabs");
        chatGptTab = Field<TabPage>("chatGptTab");
        tabs.SelectedTab = chatGptTab; Application.DoEvents();
        Check(tabs.SelectedTab == Field<TabPage>("overviewTab"), "Selecting a disabled tab while unloaded was not prevented.");
        Check(Field<Button>("refresh").Enabled && !Field<Button>("saveReconnect").Enabled,"No safe retry after startup failure.");
        File.Delete(outage);
        Field<Button>("refresh").PerformClick();
        Until(() => Field<Button>("connect").Enabled,"Retry did not restore controls.");
        Check(!File.Exists(Started),"Retry unexpectedly launched a connection.");
        app.Close();
        Console.WriteLine("Passed recovery from an unavailable scheduler at startup.");

        var idFile = Path.Combine(Root,@".runtime\tunnel.id");
        string id = File.ReadAllText(idFile);
        File.WriteAllText(idFile,"tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        Open();
        Check(!File.Exists(Started) && !Field<Button>("connect").Enabled,"Mismatched profile connected.");
        app.Close();
        File.WriteAllText(idFile,id);
        Console.WriteLine("Passed profile mismatch check.");

        File.WriteAllText(Path.Combine(Session,"events.log"),"2026-01-01T00:00:00Z tunnel.ready\n");
        File.WriteAllText(Path.Combine(Session,"health-9.url"),address);
        string newest = Path.Combine(Session,"health-10.url");
        File.WriteAllText(newest,"http://example.invalid:80");
        Open();
        Check(File.ReadAllText(Started) == "x" && !app.IsDisposed,"Auto-connect must wait for readiness.");
        string name;
        using (var sha = SHA256.Create())
            name = @"Local\PrivatePC-" + BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Root.ToLowerInvariant()))).Replace("-","");
        using (var lease = new Mutex(true,name)) {
            for (int poll = 0; poll < 2; poll++) {
                var stalePoll = (Task)CallMethod("RefreshStatus", false, false);
                Until(() => stalePoll.IsCompleted && !Field<bool>("refreshing"),"Refresh stalled.");
            }
            Check(!app.IsDisposed && requests == 0,"Stale log or older endpoint reported ready.");
            File.WriteAllText(newest,address);
            Until(() => requests > 0 && !Field<bool>("refreshing"),"No live health request.");
            Check(!app.IsDisposed,"A 503 response closed the window.");
            File.WriteAllText(outage,"test");
            Until(() => Field<bool>("statusUnavailable"),"No status error surfaced.");
            Check(Field<Stopwatch>("connecting").IsRunning && !Field<Button>("connect").Enabled,"A failed poll abandoned the connection.");
            File.Delete(outage);
            healthy = true;
            Until(() => app.IsDisposed,"Successful auto-connect did not close the window.");
            Check(File.ReadAllText(Started) == "x","Status recovery launched a duplicate connection.");
            Open();
            Check(!app.IsDisposed && Field<Button>("disconnect").Enabled && File.ReadAllText(Started) == "x","Reopening lost controls or connected twice.");
            int beforeFailedPoll = requests;
            healthy = false;
            var firstPoll = (Task)CallMethod("RefreshStatus", false, false);
            Check(Field<bool>("refreshing"), "Expected passive poll to be in flight.");
            Field<Button>("refresh").PerformClick();
            Check(Field<bool>("queuedManualRefresh"), "Manual Refresh click during passive poll was silently ignored.");
            Until(() => firstPoll.IsCompleted && requests >= beforeFailedPoll + 2 && !Field<bool>("refreshing"),
                "Queued manual refresh did not execute after in-flight passive poll.");
            Check(Field<Label>("state").Text == "Tunnel unavailable","A failed live health check was masked while the connection was running.");
            Check(Field<Label>("overviewTunnelState").Text == "Private Tunnel: Tunnel unavailable","Overview did not reflect Private Tunnel status.");
            Check(Field<Button>("disconnect").Enabled,"A transient health failure incorrectly disconnected the running host.");
            Check(Field<Button>("saveSettings").Enabled && Field<Button>("saveAdvanced").Enabled,"Cannot save while connected.");
            Check(Field<CheckBox>("autoDelete").Checked,"Saved choices were lost while connected.");
            tabs = Field<TabControl>("tabs"); // Open() replaced the original manager instance.
            settingsTab = Field<TabPage>("settingsTab");
            tunnelTab = Field<TabPage>("tunnelTab");
            var modeBox = Field<ComboBox>("mode");
            Check(modeBox.Items.Count == 3,"Unrestricted mode missing from dropdown.");
            var warnedField = app.GetType().GetField("unrestrictedWarned",BindingFlags.NonPublic | BindingFlags.Instance);
            var restrictions = Field<System.Collections.Generic.List<Control>>("restrictionControls");
            var note = Field<Label>("unrestrictedSettingsNote");
            Func<Control,bool> selfVisible = c => c.Visible;
            int prevMode = modeBox.SelectedIndex;
            tabs.SelectedTab = settingsTab; Application.DoEvents();
            warnedField.SetValue(app,true);
            modeBox.SelectedIndex = 2; Application.DoEvents();
            var restrictedOptions = new[]{"writable","review","autoDelete","autoPreview","autoBrowser","autoGitHub","ps","cmd","ssh"};
            Func<Control,bool> settingsVisible = c => c.Visible;
            Check(restrictions.Count > 0 && restrictions.TrueForAll(c => !selfVisible(c)) && selfVisible(note) &&
                Array.TrueForAll(restrictedOptions, optionName => !settingsVisible(Field<CheckBox>(optionName))),
                "Unrestricted mode did not hide restriction checkboxes. mode=" + modeBox.SelectedIndex +
                " visibleRestrictions=" + restrictions.FindAll(c => selfVisible(c)).Count +
                " total=" + restrictions.Count + " note=" + selfVisible(note));
            tabs.SelectedTab = tunnelTab; Application.DoEvents();
            Check(settingsVisible(Field<CheckBox>("detailedActivity")), "Console activity option missing on Private Tunnel tab.");
            tabs.SelectedTab = settingsTab; Application.DoEvents();
            modeBox.SelectedIndex = prevMode; Application.DoEvents();
            Check(restrictions.TrueForAll(c => selfVisible(c)) && !selfVisible(note) &&
                Array.TrueForAll(restrictedOptions, optionName => settingsVisible(Field<CheckBox>(optionName))),"Switching back from Unrestricted did not restore restriction checkboxes.");
            warnedField.SetValue(app,false);
            tabs.SelectedTab = tunnelTab; Application.DoEvents();
            Toggle();
            app.Close();
            lease.ReleaseMutex();
        }
        Console.WriteLine("Passed auto-connect, queued manual refresh, stale health, retry numbering, offline, ready and reopen checks.");

        foreach (var action in new[]{"connect","saveReconnect","unsaved","failed"}) {
            File.Delete(Started);
            Open();
            Check(!File.Exists(Started) && !Field<CheckBox>("connectOnOpen").Checked,"Opt-out was lost.");
            if (action == "unsaved") Field<TextBox>("drives").Text = "D";
            healthy = false;
            Field<TabControl>("tabs").SelectedTab = Field<TabPage>("tunnelTab"); Application.DoEvents();
            Field<Button>(action == "saveReconnect" ? action : "connect").PerformClick();
            Until(() => File.Exists(Started) && Field<Stopwatch>("connecting").IsRunning,"No manual start.");
            if (action == "failed") {
                healthy = false;
                File.AppendAllText(Path.Combine(Session,"events.log"),"2026-01-01T00:00:01Z doctor.failed\n");
            } else {
                healthy = true;
            }
            using (var lease = new Mutex(true,name)) {
                Until(() => app.IsDisposed || !Field<Stopwatch>("connecting").IsRunning,"Manager never settled.");
                bool keep = action == "unsaved" || action == "failed";
                Check(app.IsDisposed != keep,"Wrong window behavior for " + action);
                if (keep) app.Dispose();
                lease.ReleaseMutex();
            }
            Console.WriteLine("Passed " + action + " window behavior.");
        }

        File.WriteAllText(Started,"x");
        Environment.SetEnvironmentVariable("PRIVATE_MANAGER_ALLOW_STOP","1");
        try {
            Open();
            Check(!app.IsDisposed && Field<Button>("disconnect").Enabled,"Expected connected state before disconnect.");
            var runMethod = app.GetType().GetMethod("Run",BindingFlags.NonPublic | BindingFlags.Instance);
            var stopTask = (Task)runMethod.Invoke(app,new object[]{"stop"});
            Until(() => stopTask.IsCompleted && !Field<bool>("busy"),"Disconnect did not finish.");
            Check(!stopTask.IsFaulted,"Disconnect threw an error: " + (stopTask.Exception == null ? "" : stopTask.Exception.Message));
            Check(!app.IsDisposed,"Disconnect closed the UI window.");
            Check(!File.Exists(Started) && Field<Label>("state").Text == "Disconnected" && Field<Label>("notice").Text == "Disconnected." &&
                !Field<Button>("disconnect").Enabled && Field<Button>("connect").Enabled,
                "Unexpected post-disconnect UI state.");
        } finally {
            Environment.SetEnvironmentVariable("PRIVATE_MANAGER_ALLOW_STOP",null);
        }
        app.Close();
        Console.WriteLine("Passed disconnect keeps UI open check.");
    }
    [STAThread] static int Main()
    {
        Environment.SetEnvironmentVariable("PRIVATE_MANAGER_FIXTURE",Root);
        var listener = new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        Task.Run(() => Serve(listener));
        try {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            int status=1;
            EventHandler run=null;
            run = delegate {
                Application.Idle -= run;
                try {
                    Exercise("http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port);
                    status=0;
                } catch (Exception error) { Console.Error.WriteLine(error); }
                finally { Application.ExitThread(); }
            };
            Application.Idle += run;
            Application.Run();
            return status;
        } catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        finally { listener.Stop(); if (app != null) app.Dispose(); }
    }
}
