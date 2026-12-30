using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

static class PrivateDesktopShared
{
    public const string MsgChatGptBlocked = "The ChatGPT tunnel cannot start while the private tunnel is running. Disconnect the private tunnel first.";
    public const string MsgPrivateBlocked = "The private tunnel cannot start while the ChatGPT tunnel is running. Disconnect the ChatGPT tunnel first.";

    public static string InstallHashHex(string installPath)
    {
        string norm = Path.GetFullPath(installPath).TrimEnd('\\').ToLowerInvariant();
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(norm))).Replace("-", "");
    }

    public static string ManagerInstanceSuffix(string exePath)
    {
        using (var sha = SHA256.Create())
            return Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(exePath.ToUpperInvariant()))).Replace('/', '_');
    }

    public static bool TryWaitMutex(Mutex mutex, int timeoutMs)
    {
        try { return mutex.WaitOne(timeoutMs); }
        catch (AbandonedMutexException) { return true; }
    }

    public static bool IsMutexHeld(string name)
    {
        using (var probe = new Mutex(false, name)) {
            bool acquired = TryWaitMutex(probe, 0);
            if (acquired) {
                try { probe.ReleaseMutex(); } catch {}
                return false;
            }
            return true;
        }
    }

    public static Version ParseNodeDirVersion(string dirPath)
    {
        string name = Path.GetFileName(dirPath);
        Version parsed;
        if (name != null && name.StartsWith("node-v", StringComparison.OrdinalIgnoreCase) &&
            Version.TryParse(name.Substring(6), out parsed)) {
            return parsed;
        }
        return new Version(0, 0, 0);
    }
}
