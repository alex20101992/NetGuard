using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Interzicerea pornirii unor programe (regulile BlockLaunch) prin Image File Execution Options:
/// pentru fiecare executabil interzis, Windows pornește în locul lui agentul NetGuard („--ifeo-blocked”),
/// care afișează utilizatorului mesajul de blocare. Încercarea apare în telemetria proceselor (Blocked = true).
///
/// Conturile de sistem (SYSTEM, LOCAL SERVICE, NETWORK SERVICE) sunt lăsate să pornească programul: serviciile,
/// actualizările Windows și instalările MSI folosesc frecvent cmd / PowerShell. Pornirea „ocolește” IFEO prin
/// crearea procesului cu DEBUG_ONLY_THIS_PROCESS și detașarea imediată.
///
/// Cheile scrise de NetGuard au valoarea NetGuardLaunchBlock = 1; un Debugger pus de altcineva nu e suprascris.
/// </summary>
public sealed class LaunchBlocker(ILogger<LaunchBlocker> log)
{
    public const string IfeoPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    public const string Marker = "NetGuardLaunchBlock";
    public const string Switch = "--ifeo-blocked";

    /// <summary>Rădăcina (configurabilă pentru teste: o cheie sub HKCU).</summary>
    public Func<RegistryView, RegistryKey> Root { get; init; } = v => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, v);
    public string BasePath { get; init; } = IfeoPath;
    public string AgentExe { get; init; } = Environment.ProcessPath ?? "";

    public IReadOnlySet<string> Active { get; private set; } = new HashSet<string>();

    /// <summary>Sincronizează IFEO cu lista de executabile interzise; întoarce erorile (sau listă goală).</summary>
    public List<string> Apply(IEnumerable<string> executables)
    {
        var wanted = executables.Select(e => e.ToLowerInvariant()).Where(e => !LaunchControl.Protected.Contains(e)).ToHashSet();
        var errors = new List<string>();
        var debugger = $"\"{AgentExe}\" {Switch}";
        var applied = new HashSet<string>();
        foreach (var view in Views())
        {
            using var root = Root(view);
            using var ifeo = root.CreateSubKey(BasePath, true);
            // Eliminăm blocările care nu mai sunt cerute (doar ale noastre)
            // Unele subchei ale Windows (ex. Microsoft Defender: MsSense.exe) sunt protejate și nu pot fi nici citite:
            // le citim doar în mod citire, le sărim pe cele inaccesibile și scriem doar în cheile marcate NetGuard.
            foreach (var name in ifeo.GetSubKeyNames())
            {
                if (wanted.Contains(name.ToLowerInvariant())) continue;
                try
                {
                    using (var ro = ifeo.OpenSubKey(name, false))
                        if (ro?.GetValue(Marker) is null) continue;
                    using var k = ifeo.OpenSubKey(name, true);
                    if (k is null) continue;
                    k.DeleteValue("Debugger", false);
                    k.DeleteValue(Marker, false);
                    var empty = k.ValueCount == 0 && k.SubKeyCount == 0;
                    k.Dispose();
                    if (empty) ifeo.DeleteSubKey(name, false);
                    log.LogInformation("Pornirea lui {Exe} este din nou permisă", name);
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
                {
                    // cheie protejată a sistemului: nu e a noastră
                }
            }
            foreach (var exe in wanted)
            {
                try
                {
                    using var k = ifeo.CreateSubKey(exe, true);
                    var current = k.GetValue("Debugger") as string;
                    if (current is not null && k.GetValue(Marker) is null)
                    {
                        errors.Add($"Blocarea pornirii {exe}: există deja un „Debugger” IFEO străin ({current}) – nu îl suprascriu");
                        continue;
                    }
                    if (current != debugger)
                    {
                        k.SetValue("Debugger", debugger, RegistryValueKind.String);
                        k.SetValue(Marker, 1, RegistryValueKind.DWord);
                        log.LogInformation("Pornirea lui {Exe} este interzisă", exe);
                    }
                    applied.Add(exe);
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
                {
                    errors.Add($"Blocarea pornirii {exe}: acces refuzat la registry ({ex.Message})");
                }
            }
        }
        Active = applied;
        return errors;
    }

    /// <summary>Elimină toate blocările NetGuard (dezinstalare / --cleanup).</summary>
    public void RemoveAll() => Apply([]);

    private static IEnumerable<RegistryView> Views() =>
        Environment.Is64BitOperatingSystem ? [RegistryView.Registry64, RegistryView.Registry32] : [RegistryView.Default];

    // ───────────────────────── Modul „--ifeo-blocked” ─────────────────────────

    /// <summary>Linia de comandă originală, din linia de comandă a agentului pornit ca debugger IFEO.</summary>
    public static bool TryParseBlocked(string agentCommandLine, out string original)
    {
        var i = agentCommandLine.IndexOf(Switch, StringComparison.OrdinalIgnoreCase);
        original = i < 0 ? "" : agentCommandLine[(i + Switch.Length)..].Trim();
        return original.Length > 0;
    }

    /// <summary>Calea executabilului din linia de comandă (primul element, cu sau fără ghilimele).</summary>
    public static string ImagePath(string commandLine)
    {
        var c = commandLine.TrimStart();
        if (c.StartsWith('"'))
        {
            var end = c.IndexOf('"', 1);
            return end > 0 ? c[1..end] : c.Trim('"');
        }
        // Fără ghilimele: căutăm „.exe” (căile cu spații pot apărea neîncadrate)
        var exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0) return c[..(exe + 4)];
        var space = c.IndexOf(' ');
        return space > 0 ? c[..space] : c;
    }

    /// <summary>
    /// Rulat de Windows în locul programului interzis. Conturile de sistem pornesc programul real;
    /// utilizatorii văd mesajul de blocare. Întoarce codul de ieșire.
    /// </summary>
    public static int RunBlocked(string agentCommandLine)
    {
        if (!TryParseBlocked(agentCommandLine, out var original)) return 87;
        var exe = Path.GetFileName(ImagePath(original));
        if (IsSystemAccount()) return LaunchBypassingIfeo(original);

        var tool = LaunchControl.ToolForExe(exe);
        var title = tool is null ? exe : $"{tool.Name} ({exe})";
        var text = $"{title} a fost blocat de administratorul rețelei.\n\n" +
                   "Pornirea acestui program nu este permisă pe acest calculator. Încercarea a fost înregistrată.\n\n" +
                   "Dacă ai nevoie de el pentru lucru, contactează departamentul IT.";
        try { Console.Error.WriteLine("NetGuard: " + text.Replace("\n\n", " ")); } catch { }
        HideOwnConsole();
        try { MessageBoxTimeout(IntPtr.Zero, text, "NetGuard – program blocat", 0x10 | 0x40000 | 0x10000, 0, 60_000); }
        catch { /* fără desktop interactiv */ }
        return 1;
    }

    private static bool IsSystemAccount()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.User?.Value is "S-1-5-18" or "S-1-5-19" or "S-1-5-20";
    }

    /// <summary>Consola creată doar pentru noi (pornire din Explorer): o ascundem, rămâne doar mesajul.</summary>
    private static void HideOwnConsole()
    {
        try
        {
            var list = new uint[4];
            if (GetConsoleProcessList(list, (uint)list.Length) <= 1 && GetConsoleWindow() is var w && w != IntPtr.Zero) ShowWindow(w, 0);
        }
        catch { }
    }

    /// <summary>
    /// Pornește programul fără ca Windows să aplice din nou IFEO (procesul e creat „sub depanare” și detașat imediat),
    /// așteaptă terminarea lui și întoarce codul lui de ieșire. Folosit pentru conturile de sistem.
    /// </summary>
    public static int LaunchBypassingIfeo(string commandLine)
    {
        const uint DEBUG_ONLY_THIS_PROCESS = 0x2;
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        if (!CreateProcess(null, new System.Text.StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, true, DEBUG_ONLY_THIS_PROCESS,
                IntPtr.Zero, null, ref si, out var pi))
            return Marshal.GetLastWin32Error();
        try
        {
            DebugSetProcessKillOnExit(false);
            // Primul eveniment (crearea procesului) trebuie confirmat înainte de detașare
            var ev = Marshal.AllocHGlobal(256);
            try
            {
                if (WaitForDebugEvent(ev, 10_000))
                {
                    var code = Marshal.ReadInt32(ev);
                    var tid = Marshal.ReadInt32(ev, 8);
                    if (code == 3 /* CREATE_PROCESS_DEBUG_EVENT */)
                    {
                        var file = Marshal.ReadIntPtr(ev, IntPtr.Size == 8 ? 16 : 12);
                        if (file != IntPtr.Zero) CloseHandle(file);
                    }
                    ContinueDebugEvent(pi.dwProcessId, tid, 0x00010002 /* DBG_CONTINUE */);
                }
            }
            finally { Marshal.FreeHGlobal(ev); }
            DebugActiveProcessStop(pi.dwProcessId);
            WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
            return GetExitCodeProcess(pi.hProcess, out var exit) ? (int)exit : 1;
        }
        finally
        {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string? app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags,
        IntPtr env, string? cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

    [DllImport("kernel32.dll")] private static extern bool DebugSetProcessKillOnExit(bool kill);
    [DllImport("kernel32.dll")] private static extern bool DebugActiveProcessStop(int pid);
    [DllImport("kernel32.dll")] private static extern bool WaitForDebugEvent(IntPtr ev, uint ms);
    [DllImport("kernel32.dll")] private static extern bool ContinueDebugEvent(int pid, int tid, uint status);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] private static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] private static extern uint GetConsoleProcessList(uint[] list, uint count);
    [DllImport("kernel32.dll")] private static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr w, int cmd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "MessageBoxTimeoutW")]
    private static extern int MessageBoxTimeout(IntPtr hwnd, string text, string caption, uint type, ushort lang, int ms);
}
