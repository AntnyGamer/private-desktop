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
    static void Check(bool ok, string message)
    {
        if (!ok) throw new Exception(message + " " + Field<Label>("notice").Text);
    }
    static void Until(Func<bool> done, string message)
    {
        var watch = Stopwatch.StartNew();
        do { Application.DoEvents(); Thread.Sleep(20); } while (!done() && watch.ElapsedMilliseconds < 15000);
        Check(done(),message);
    }
    static void Open(bool unavailable = false)
    {
        app = new PrivateDesktopManager { ShowInTaskbar=false, Opacity=0, StartPosition=FormStartPosition.Manual,
                                         Location=new System.Drawing.Point(-5000,-5000) };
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
        tabs.SelectedIndex = 3;
        Until(() => Field<DataGridView>("devices").Enabled,"Devices did not load.");
        Check(Field<string>("originalDevices")=="[]","Expected empty device list.");
        tabs.SelectedIndex = 0;
        Toggle();
        Check(!File.Exists(Started),"Checking the option must not launch a task.");
        app.Close();
        Open();
        Check(Field<CheckBox>("connectOnOpen").Checked && !File.Exists(Started),"No saved profile should mean no launch.");
        Field<TextBox>("tunnel").Text = "tunnel_0123456789abcdef0123456789abcdef";
        Field<TextBox>("key").Text = "disposable-local-test-value";
        Field<Button>("saveProfile").PerformClick();
        Until(() => Field<Button>("connect").Enabled,"Profile did not save.");
        Check(!Field<bool>("autoStart"),"App preference changed Windows sign-in.");
        app.Close();
        Console.WriteLine("Passed default, opt-in, persistence, missing profile and independent sign-in checks.");

        string outage = Path.Combine(Root,"unavailable");
        File.WriteAllText(outage,"test");
        Open(true);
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
            var clock = Stopwatch.StartNew();
            Until(() => clock.ElapsedMilliseconds >= 2500 && !Field<bool>("refreshing"),"Refresh stalled.");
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
            Check(Field<Button>("saveSettings").Enabled && Field<Button>("saveAdvanced").Enabled,"Cannot save while connected.");
            Check(Field<CheckBox>("chatReview").Checked && Field<CheckBox>("autoDelete").Checked,"Saved choices were lost while connected.");
            Toggle();
            app.Close();
            lease.ReleaseMutex();
        }
        Console.WriteLine("Passed auto-connect, stale health, retry numbering, offline, ready and reopen checks.");

        foreach (var action in new[]{"connect","saveReconnect","unsaved","failed"}) {
            File.Delete(Started);
            Open();
            Check(!File.Exists(Started) && !Field<CheckBox>("connectOnOpen").Checked,"Opt-out was lost.");
            if (action == "unsaved") Field<TextBox>("drives").Text = "D";
            Field<Button>(action == "saveReconnect" ? action : "connect").PerformClick();
            Until(() => File.Exists(Started) && Field<Stopwatch>("connecting").IsRunning,"No manual start.");
            if (action == "failed") {
                healthy = false;
                File.AppendAllText(Path.Combine(Session,"events.log"),"2026-01-01T00:00:01Z doctor.failed\n");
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
