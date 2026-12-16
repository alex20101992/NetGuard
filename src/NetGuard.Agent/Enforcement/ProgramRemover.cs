using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;
using NetGuard.Agent.Monitoring;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Dezinstalarea programelor la cererea administratorului (comenzi semnate de server):
///  • „uninstall”: programul de dezinstalare al aplicației, în mod silențios (MSI, Inno Setup, NSIS, QuietUninstallString);
///  • „remove”: eliminare completă, și când dezinstalarea nu reușește: procesele, serviciile, sarcinile programate și
///    intrările de pornire automată care rulează din dosarul programului, dosarul programului, scurtăturile, datele
///    aplicației din profiluri și cheile de registry ale programului.
/// Protecții: dosarele de sistem / rădăcinile (Windows, Program Files, profiluri, AppData…) nu sunt șterse niciodată,
/// un dosar e șters doar dacă numele lui corespunde programului (sau conține executabilul lui), iar cheile de registry
/// doar la potrivire exactă de nume; cheia unui producător e ștearsă doar dacă a rămas goală.
/// </summary>
public sealed partial class ProgramRemover(ILogger<ProgramRemover> log)
{
    public TimeSpan UninstallTimeout { get; init; } = TimeSpan.FromMinutes(5);
    /// <summary>Profilurile de utilizator scanate (date ale aplicației, scurtături); implicit toate din C:\Users.</summary>
    public Func<IEnumerable<string>> Profiles { get; init; } = DefaultProfiles;
    /// <summary>Dosare suplimentare cu scurtături (teste).</summary>
    public List<string> ExtraShortcutDirs { get; init; } = [];

    // ───────────────────────── Dezinstalare ─────────────────────────

    public CommandResult Uninstall(ProgramRef p)
    {
        var report = new StringBuilder();
        if (p.RegistryKey is null) return new("failed", "Programul nu are cheie de dezinstalare cunoscută – folosește Eliminare completă.");
        string? uninstall, quiet, location; bool msi;
        using (var key = InstalledPrograms.OpenUninstallKey(p.RegistryKey))
        {
            if (key is null) return new("done", "Programul nu mai este instalat (cheia de dezinstalare nu mai există).");
            if (!SameName(key.GetValue("DisplayName") as string, p.Name))
                return new("failed", $"Cheia {p.RegistryKey} aparține altui program („{key.GetValue("DisplayName")}”) – oprit din siguranță.");
            uninstall = key.GetValue("UninstallString") as string;
            quiet = key.GetValue("QuietUninstallString") as string;
            location = key.GetValue("InstallLocation") as string ?? p.InstallLocation;
            msi = key.GetValue("WindowsInstaller") is int wi && wi == 1;
        }
        var command = SilentCommand(p.RegistryKey, uninstall, quiet, msi, out var mode);
        if (command is null) return new("failed", "Programul nu are o comandă de dezinstalare – folosește Eliminare completă.");
        report.AppendLine($"Comandă ({mode}): {command}");

        var (file, args) = SplitCommand(Environment.ExpandEnvironmentVariables(command));
        int? exit = null;
        try
        {
            using var proc = Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true })!;
            if (!proc.WaitForExit(UninstallTimeout))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                report.AppendLine($"Programul de dezinstalare nu s-a terminat în {UninstallTimeout.TotalMinutes:0} minute (probabil așteaptă o confirmare) – oprit.");
            }
            else exit = proc.ExitCode;
        }
        catch (Exception ex)
        {
            return new("failed", report + $"Programul de dezinstalare nu a putut fi pornit: {ex.Message}");
        }
        if (exit is not null) report.AppendLine($"Cod de ieșire: {exit}" + (exit is 3010 or 1641 ? " (necesită repornire)" : ""));

        // Unele programe de dezinstalare (NSIS) se copiază în Temp și continuă după ce procesul inițial s-a terminat
        var deadline = DateTime.UtcNow.AddSeconds(exit is null ? 0 : 60);
        while (true)
        {
            if (!Installed(p.RegistryKey, location)) return new("done", report + "Programul a fost dezinstalat.");
            if (DateTime.UtcNow >= deadline) break;
            Thread.Sleep(2000);
        }
        return new("failed", report + "Programul pare încă instalat (cheia de dezinstalare există). Folosește Eliminare completă.");
    }

    /// <summary>
    /// Mai e instalat? Nu, dacă cheia de dezinstalare a dispărut sau dacă dosarul cunoscut al programului a fost șters
    /// (unele programe de dezinstalare lasă cheia în urmă).
    /// </summary>
    private static bool Installed(string registryKey, string? location)
    {
        using var key = InstalledPrograms.OpenUninstallKey(registryKey);
        if (key is null) return false;
        if (string.IsNullOrWhiteSpace(location)) return true;
        return Directory.Exists(Environment.ExpandEnvironmentVariables(location.Trim().Trim('"')));
    }

    [GeneratedRegex(@"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")]
    private static partial Regex GuidRegex();

    /// <summary>Comanda de dezinstalare fără interacțiune: QuietUninstallString, MSI, Inno Setup, NSIS.</summary>
    public static string? SilentCommand(string registryKey, string? uninstall, string? quiet, bool msi, out string mode)
    {
        mode = "silențios";
        if (!string.IsNullOrWhiteSpace(quiet)) { mode = "QuietUninstallString"; return quiet.Trim(); }
        var keyName = registryKey[(registryKey.LastIndexOf('\\') + 1)..];
        if (msi || (uninstall?.Contains("msiexec", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            var guid = GuidRegex().Match(keyName) is { Success: true } k ? k.Value : uninstall is null ? null : GuidRegex().Match(uninstall) is { Success: true } u ? u.Value : null;
            if (guid is not null) { mode = "Windows Installer"; return $"msiexec.exe /x {guid} /qn /norestart"; }
        }
        if (string.IsNullOrWhiteSpace(uninstall)) return null;
        var (file, _) = SplitCommand(uninstall);
        var exe = Path.GetFileName(file).ToLowerInvariant();
        if (Regex.IsMatch(exe, @"^unins\d{3}\.exe$")) { mode = "Inno Setup"; return $"{uninstall.Trim()} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"; }
        if (exe.Contains("uninst")) { mode = "NSIS"; return uninstall.Contains(" /S", StringComparison.Ordinal) ? uninstall.Trim() : $"{uninstall.Trim()} /S"; }
        mode = "fără mod silențios cunoscut – poate aștepta confirmare";
        return uninstall.Trim();
    }

    /// <summary>„"C:\A B\u.exe" /x” sau „C:\A B\u.exe /x” → (fișier, argumente).</summary>
    public static (string File, string Args) SplitCommand(string command)
    {
        var c = command.Trim();
        if (c.StartsWith('"'))
        {
            var end = c.IndexOf('"', 1);
            return end > 0 ? (c[1..end], c[(end + 1)..].Trim()) : (c.Trim('"'), "");
        }
        var exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0) return (c[..(exe + 4)], c[(exe + 4)..].Trim());
        var space = c.IndexOf(' ');
        return space > 0 ? (c[..space], c[(space + 1)..]) : (c, "");
    }

    // ───────────────────────── Eliminare completă ─────────────────────────

    public CommandResult Remove(ProgramRef p)
    {
        var report = new List<string>();
        var problems = 0;
        void Ok(string s) => report.Add("✓ " + s);
        void Fail(string s) { report.Add("✗ " + s); problems++; }

        // Informațiile actuale din cheia de dezinstalare (dacă mai există)
        string? location = p.InstallLocation, icon = null, uninstallString = null;
        if (p.RegistryKey is not null)
        {
            using var key = InstalledPrograms.OpenUninstallKey(p.RegistryKey);
            if (key is not null)
            {
                if (!SameName(key.GetValue("DisplayName") as string, p.Name))
                    return new("failed", $"Cheia {p.RegistryKey} aparține altui program („{key.GetValue("DisplayName")}”) – oprit din siguranță.");
                location = key.GetValue("InstallLocation") as string ?? location;
                icon = key.GetValue("DisplayIcon") as string;
                uninstallString = key.GetValue("UninstallString") as string;
            }
        }
        var folder = Folder(location) ?? Folder(ExeDir(p.MainExe)) ?? Folder(ExeDir(icon));
        var product = ProductBase(p.Name);
        var publisher = PublisherBase(p.Publisher);
        string? safeFolder = null;
        if (folder is not null)
        {
            if (UnsafeFolder(folder, product, publisher, p.MainExe) is { } why) Fail($"Dosarul {folder} NU e șters: {why}");
            else safeFolder = folder;
        }
        else report.Add("• Dosarul programului nu e cunoscut sau nu mai există.");

        if (safeFolder is not null)
        {
            // 1. Procesele care rulează din dosar
            var killed = 0;
            foreach (var proc in Process.GetProcesses())
                using (proc)
                {
                    string? path = null;
                    try { path = Native.NativeMethods.GetProcessPath(proc.Id); } catch { }
                    if (path is null || !path.StartsWith(safeFolder, StringComparison.OrdinalIgnoreCase)) continue;
                    try { proc.Kill(entireProcessTree: true); proc.WaitForExit(5000); killed++; }
                    catch (Exception ex) { Fail($"Procesul {Path.GetFileName(path)} ({proc.Id}) nu a putut fi oprit: {ex.Message}"); }
                }
            if (killed > 0) Ok($"{killed} procese oprite");

            // 2. Serviciile, 3. sarcinile programate, 4. pornirea automată care rulează din dosar
            foreach (var r in RemoveServices(safeFolder)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);
            foreach (var r in RemoveTasks(safeFolder)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);
        }
        foreach (var r in RemoveRunEntries(safeFolder, product)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);

        // 5. Scurtăturile (meniul Start, desktop) către dosar
        if (safeFolder is not null)
            foreach (var r in RemoveShortcuts(safeFolder)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);

        // 6. Dosarul programului
        if (safeFolder is not null) foreach (var r in DeleteFolder(safeFolder)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);

        // 7. Datele aplicației din profiluri și ProgramData (doar dosare cu numele exact al programului)
        foreach (var dir in DataFolders(product, publisher))
            if (UnsafeFolder(dir, product, publisher, null) is null)
                foreach (var r in DeleteFolder(dir)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);

        // 8. Registry: cheia de dezinstalare, App Paths, cheile programului (Software\Producător\Program)
        foreach (var r in CleanRegistry(p, safeFolder, product, publisher)) (r.Ok ? (Action<string>)Ok : Fail)(r.Text);

        if (report.Count == 0) report.Add("Nu a fost găsit nimic de eliminat.");
        var status = problems == 0 ? "done" : "failed";
        log.LogInformation("Eliminare completă {Name}: {Status}\n{Report}", p.Name, status, string.Join("\n", report));
        return new(status, string.Join("\n", report));
    }

    private sealed record Step(bool Ok, string Text);

    private IEnumerable<Step> RemoveServices(string folder)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        using var services = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services is null) yield break;
        var found = new List<string>();
        foreach (var name in services.GetSubKeyNames())
        {
            try
            {
                using var s = services.OpenSubKey(name);
                if (s?.GetValue("ImagePath") is string image && Inside(SplitCommand(Environment.ExpandEnvironmentVariables(image)).File, folder))
                    found.Add(name);
            }
            catch { }
        }
        foreach (var name in found)
        {
            string? error = null;
            try
            {
                using var sc = new ServiceController(name);
                if (sc.Status != ServiceControllerStatus.Stopped)
                {
                    sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
            }
            catch (Exception ex) { error = ex.Message; }
            var (code, output) = Run("sc.exe", $"delete \"{name}\"");
            yield return code == 0 ? new(true, $"Serviciul „{name}” oprit și șters") : new(false, $"Serviciul „{name}” nu a putut fi șters: {output}{(error is null ? "" : " / " + error)}");
        }
    }

    private IEnumerable<Step> RemoveTasks(string folder)
    {
        var root = Path.Combine(Environment.SystemDirectory, "Tasks");
        if (!Directory.Exists(root)) yield break;
        var found = new List<string>();
        foreach (var file in Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
        {
            try
            {
                var doc = new XmlDocument { XmlResolver = null };
                using (var r = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })) doc.Load(r);
                var ns = new XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                foreach (XmlNode cmd in doc.SelectNodes("//t:Actions/t:Exec/t:Command", ns)!)
                    if (Inside(Environment.ExpandEnvironmentVariables(cmd.InnerText.Trim().Trim('"')), folder)) { found.Add(file[root.Length..]); break; }
            }
            catch { }
        }
        foreach (var task in found)
        {
            var (code, output) = Run("schtasks.exe", $"/Delete /TN \"{task}\" /F");
            yield return code == 0 ? new(true, $"Sarcina programată „{task}” ștearsă") : new(false, $"Sarcina „{task}” nu a putut fi ștearsă: {output}");
        }
    }

    private static readonly string[] RunKeys =
        [@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"];

    private IEnumerable<Step> RemoveRunEntries(string? folder, string product)
    {
        foreach (var (root, label) in Hives())
            using (root)
                foreach (var path in RunKeys)
                {
                    RegistryKey? k = null;
                    try { k = root.OpenSubKey(path, true); } catch { }
                    if (k is null) continue;
                    using (k)
                        foreach (var name in k.GetValueNames())
                        {
                            var cmd = k.GetValue(name) as string ?? "";
                            var match = (folder is not null && Inside(SplitCommand(Environment.ExpandEnvironmentVariables(cmd)).File, folder))
                                        || (product.Length >= 4 && name.Equals(product, StringComparison.OrdinalIgnoreCase));
                            if (!match) continue;
                            Step step;
                            try { k.DeleteValue(name); step = new(true, $"Pornire automată „{name}” eliminată ({label}\\{Path.GetFileName(path)})"); }
                            catch (Exception ex) { step = new(false, $"Pornirea automată „{name}” nu a putut fi eliminată: {ex.Message}"); }
                            yield return step;
                        }
                }
    }

    private IEnumerable<Step> RemoveShortcuts(string folder)
    {
        var dirs = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
        };
        foreach (var profile in Profiles())
        {
            dirs.Add(Path.Combine(profile, "Desktop"));
            dirs.Add(Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Start Menu"));
            dirs.Add(Path.Combine(profile, @"AppData\Roaming\Microsoft\Internet Explorer\Quick Launch"));
        }
        dirs.AddRange(ExtraShortcutDirs);
        var needles = new[] { Encoding.Unicode.GetBytes(folder.TrimEnd('\\').ToLowerInvariant()), Encoding.Default.GetBytes(folder.TrimEnd('\\').ToLowerInvariant()) };
        var emptied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var count = 0;
        foreach (var dir in dirs.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase))
            foreach (var lnk in Directory.EnumerateFiles(dir, "*.lnk", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).Take(5000))
            {
                byte[] bytes;
                try { bytes = File.ReadAllBytes(lnk); } catch { continue; }
                var lower = Lower(bytes);
                if (!needles.Any(n => lower.AsSpan().IndexOf(n) >= 0)) continue;
                Step? fail = null;
                try { File.Delete(lnk); count++; emptied.Add(Path.GetDirectoryName(lnk)!); }
                catch (Exception ex) { fail = new(false, $"Scurtătura {lnk} nu a putut fi ștearsă: {ex.Message}"); }
                if (fail is not null) yield return fail;
            }
        // Dosarele din meniul Start rămase goale
        foreach (var d in emptied)
            try { if (!dirs.Contains(d, StringComparer.OrdinalIgnoreCase) && !Directory.EnumerateFileSystemEntries(d).Any()) Directory.Delete(d); } catch { }
        if (count > 0) yield return new(true, $"{count} scurtături șterse (meniul Start, desktop)");
    }

    /// <summary>Litere mici ASCII (pentru căutarea căii în fișierele .lnk, UTF-16 sau ANSI).</summary>
    private static byte[] Lower(byte[] b)
    {
        var r = new byte[b.Length];
        for (var i = 0; i < b.Length; i++) r[i] = b[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(b[i] + 32) : b[i];
        return r;
    }

    private IEnumerable<Step> DeleteFolder(string dir)
    {
        if (!Directory.Exists(dir)) yield break;
        Exception? last = null;
        for (var i = 0; i < 3; i++)
        {
            try { ClearReadOnly(dir); Directory.Delete(dir, recursive: true); last = null; break; }
            catch (Exception ex) { last = ex; Thread.Sleep(1000); }
        }
        if (last is null) { yield return new(true, $"Dosarul {dir} șters"); yield break; }
        // Fișiere blocate: ștergere la următoarea repornire
        var pending = 0;
        foreach (var f in SafeEnumerate(dir, files: true))
            try { File.Delete(f); } catch { if (MoveFileEx(f, null, 4)) pending++; }
        foreach (var d in SafeEnumerate(dir, files: false).OrderByDescending(d => d.Length).Append(dir))
            try { Directory.Delete(d); } catch { MoveFileEx(d, null, 4); }
        yield return Directory.Exists(dir)
            ? new(pending > 0, pending > 0 ? $"Dosarul {dir}: {pending} fișiere folosite vor fi șterse la repornirea calculatorului" : $"Dosarul {dir} nu a putut fi șters complet: {last.Message}")
            : new(true, $"Dosarul {dir} șters");
    }

    private static IEnumerable<string> SafeEnumerate(string dir, bool files)
    {
        var o = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        try { return files ? Directory.EnumerateFiles(dir, "*", o).ToList() : Directory.EnumerateDirectories(dir, "*", o).ToList(); }
        catch { return []; }
    }

    private static void ClearReadOnly(string dir)
    {
        foreach (var f in SafeEnumerate(dir, files: true))
            try { var a = File.GetAttributes(f); if ((a & FileAttributes.ReadOnly) != 0) File.SetAttributes(f, a & ~FileAttributes.ReadOnly); } catch { }
    }

    private IEnumerable<string> DataFolders(string product, string publisher)
    {
        if (product.Length < 3) yield break;
        var roots = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) };
        foreach (var profile in Profiles())
        {
            roots.Add(Path.Combine(profile, @"AppData\Roaming"));
            roots.Add(Path.Combine(profile, @"AppData\Local"));
            roots.Add(Path.Combine(profile, @"AppData\LocalLow"));
        }
        foreach (var root in roots.Where(Directory.Exists))
        {
            foreach (var name in Candidates(product, publisher))
            {
                var direct = Path.Combine(root, name);
                if (Directory.Exists(direct)) yield return direct + "\\";
                if (publisher.Length >= 2)
                {
                    var nested = Path.Combine(root, publisher, name);
                    if (Directory.Exists(nested)) yield return nested + "\\";
                }
            }
        }
    }

    /// <summary>Numele sub care programul își ține datele / cheile: „Mozilla Firefox”, „Firefox” (fără producător).</summary>
    private static IEnumerable<string> Candidates(string product, string publisher)
    {
        yield return product;
        if (publisher.Length >= 2 && product.StartsWith(publisher + " ", StringComparison.OrdinalIgnoreCase) && product.Length - publisher.Length > 4)
            yield return product[(publisher.Length + 1)..];
    }

    private static readonly HashSet<string> RegistryDenylist = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Windows", "Classes", "Clients", "Policies", "WOW6432Node", "RegisteredApplications", "Intel", "ODBC",
        "Partner", "DefaultUserEnvironment", "Khronos", "Wow6432Node", "AppDataLow", "System", "Software", "NetGuard",
    };

    private IEnumerable<Step> CleanRegistry(ProgramRef p, string? folder, string product, string publisher)
    {
        // Cheia de dezinstalare a programului și alte chei de dezinstalare care indică spre același dosar
        if (p.RegistryKey is not null)
        {
            Step step;
            try
            {
                var parent = p.RegistryKey[..p.RegistryKey.LastIndexOf('\\')];
                var id = p.RegistryKey[(p.RegistryKey.LastIndexOf('\\') + 1)..];
                using var probe = InstalledPrograms.OpenUninstallKey(p.RegistryKey);
                if (probe is null) step = new(true, "Cheia de dezinstalare nu mai există");
                else
                {
                    probe.Dispose();
                    using var hive = OpenHive(parent);
                    hive!.DeleteSubKeyTree($@"{InstalledPrograms.UninstallPath}\{id}", false);
                    step = new(true, $"Cheia de dezinstalare {p.RegistryKey} ștearsă");
                }
            }
            catch (Exception ex) { step = new(false, $"Cheia de dezinstalare nu a putut fi ștearsă: {ex.Message}"); }
            yield return step;
        }
        foreach (var (root, label) in Hives())
            using (root)
            {
                // Alte chei de dezinstalare și App Paths care indică spre dosarul programului
                if (folder is not null)
                    foreach (var path in new[] { InstalledPrograms.UninstallPath, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" })
                    {
                        RegistryKey? k = null;
                        try { k = root.OpenSubKey(path, true); } catch { }
                        if (k is null) continue;
                        using (k)
                            foreach (var sub in k.GetSubKeyNames())
                            {
                                string? hit = null;
                                try
                                {
                                    using var s = k.OpenSubKey(sub);
                                    if (s is null) continue;
                                    foreach (var v in new[] { "InstallLocation", "DisplayIcon", "UninstallString", "", "Path" })
                                        if (s.GetValue(v) is string val && Inside(SplitCommand(Environment.ExpandEnvironmentVariables(val.Split(',')[0])).File, folder)
                                            || s.GetValue(v) is string loc && v is "InstallLocation" or "Path" && Inside(Environment.ExpandEnvironmentVariables(loc), folder))
                                        { hit = v; break; }
                                }
                                catch { }
                                if (hit is null) continue;
                                Step step;
                                try { k.DeleteSubKeyTree(sub, false); step = new(true, $"Cheia {label}\\{Path.GetFileName(path)}\\{sub} ștearsă"); }
                                catch (Exception ex) { step = new(false, $"Cheia {sub} nu a putut fi ștearsă: {ex.Message}"); }
                                yield return step;
                            }
                    }

                // Cheile programului: Software\Producător\Program și Software\Program (potrivire exactă)
                foreach (var software in label.StartsWith("HKLM") ? new[] { "SOFTWARE", @"SOFTWARE\WOW6432Node" } : ["Software"])
                {
                    RegistryKey? sw = null;
                    try { sw = root.OpenSubKey(software, true); } catch { }
                    if (sw is null) continue;
                    using (sw)
                    {
                        foreach (var name in Candidates(product, publisher))
                        {
                            if (name.Length < 4 || RegistryDenylist.Contains(name)) continue;
                            if (publisher.Length >= 2 && !RegistryDenylist.Contains(publisher))
                            {
                                Step? step = null;
                                try
                                {
                                    using var pub = sw.OpenSubKey(publisher, true);
                                    if (pub?.OpenSubKey(name) is { } existing)
                                    {
                                        existing.Dispose();
                                        pub.DeleteSubKeyTree(name, false);
                                        step = new(true, $"Cheia {label}\\{software}\\{publisher}\\{name} ștearsă");
                                    }
                                    var empty = pub is not null && pub.SubKeyCount == 0 && pub.ValueCount == 0;
                                    pub?.Dispose();
                                    if (empty) sw.DeleteSubKey(publisher, false);
                                }
                                catch (Exception ex) { step = new(false, $"Cheia {publisher}\\{name} nu a putut fi ștearsă: {ex.Message}"); }
                                if (step is not null) yield return step;
                            }
                            if (name == product)
                            {
                                Step? step = null;
                                try
                                {
                                    if (sw.OpenSubKey(name) is { } existing)
                                    {
                                        existing.Dispose();
                                        sw.DeleteSubKeyTree(name, false);
                                        step = new(true, $"Cheia {label}\\{software}\\{name} ștearsă");
                                    }
                                }
                                catch (Exception ex) { step = new(false, $"Cheia {name} nu a putut fi ștearsă: {ex.Message}"); }
                                if (step is not null) yield return step;
                            }
                        }
                    }
                }
            }
    }

    /// <summary>HKLM (64 și 32 de biți) și hive-ul fiecărui utilizator încărcat (HKU\SID).</summary>
    private static IEnumerable<(RegistryKey Root, string Label)> Hives()
    {
        yield return (RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64), "HKLM");
        RegistryKey? users = null;
        try { users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default); } catch { }
        if (users is null) yield break;
        using (users)
            foreach (var sid in users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
            {
                RegistryKey? hive = null;
                try { hive = users.OpenSubKey(sid, true); } catch { }
                if (hive is not null) yield return (hive, $@"HKU\{sid}");
            }
    }

    private static RegistryKey? OpenHive(string prefix) => prefix switch
    {
        "HKLM64" => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
        "HKLM32" => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32),
        _ when prefix.StartsWith(@"HKU\") => RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default).OpenSubKey(prefix[4..], true),
        _ => null
    };

    // ───────────────────────── Siguranță ─────────────────────────

    /// <summary>Motivul pentru care dosarul NU poate fi șters (sau null dacă se poate).</summary>
    public static string? UnsafeFolder(string folder, string product, string publisher, string? mainExe)
    {
        var f = folder.TrimEnd('\\') + "\\";
        if (f.Length < 6 || !Path.IsPathRooted(f)) return "cale invalidă";
        if (f.Contains("netguard", StringComparison.OrdinalIgnoreCase)) return "dosarul NetGuard";
        if (RuleValidator.ProtectedAppPath(f) is { } p) return p;
        var special = new[]
        {
            Environment.SpecialFolder.Windows, Environment.SpecialFolder.System, Environment.SpecialFolder.SystemX86,
            Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonProgramFiles,
            Environment.SpecialFolder.CommonProgramFilesX86, Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.UserProfile,
            Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.Desktop,
            Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.CommonDocuments,
            Environment.SpecialFolder.StartMenu, Environment.SpecialFolder.CommonStartMenu,
        }.Select(Environment.GetFolderPath).Where(s => s.Length > 0).Select(s => s.TrimEnd('\\') + "\\");
        foreach (var s in special)
            if (s.StartsWith(f, StringComparison.OrdinalIgnoreCase)) return "e un dosar de sistem (sau conține unul)";
        if (f.Contains(@"\windows\", StringComparison.OrdinalIgnoreCase) && f.StartsWith(Path.GetPathRoot(Environment.SystemDirectory)! + "Windows\\", StringComparison.OrdinalIgnoreCase))
            return "dosarul Windows";
        var segments = f.TrimEnd('\\').Split('\\');
        if (segments.Length < 3 && !(mainExe is not null && Inside(mainExe, f))) return "dosar direct la rădăcina discului";
        // Numele dosarului trebuie să corespundă programului (sau dosarul să conțină executabilul lui)
        if (mainExe is not null && Inside(mainExe, f) && File.Exists(mainExe)) return null;
        var words = Words(product).Concat(Words(publisher)).ToList();
        var last = segments[^1].ToLowerInvariant();
        var parent = segments.Length >= 2 ? segments[^2].ToLowerInvariant() : "";
        if (words.Any(w => last.Contains(w) || (parent.Contains(w) && last.Length <= 12))) return null;
        return $"numele dosarului nu corespunde programului „{product}”";
    }

    private static IEnumerable<string> Words(string s) =>
        Regex.Split(s.ToLowerInvariant(), @"[^\p{L}\p{N}+]+").Where(w => w.Length >= 3 && w is not ("the" or "and" or "for" or "pro" or "app" or "inc" or "llc" or "ltd" or "corporation"));

    /// <summary>Numele programului fără versiune, arhitectură și paranteze: „7-Zip 23.01 (x64)” → „7-Zip”.</summary>
    public static string ProductBase(string name)
    {
        var s = Regex.Replace(name, @"\([^)]*\)|\[[^\]]*\]", " ");
        s = Regex.Replace(s, @"\b[vV]?\d+(\.\d+)+\S*", " ");
        s = Regex.Replace(s, @"\b(x64|x86|64-bit|32-bit|amd64|arm64|win64|win32)\b", " ", RegexOptions.IgnoreCase);
        return Regex.Replace(s, @"\s+", " ").Trim(' ', '-', '–', ',');
    }

    /// <summary>Producătorul fără forma juridică: „Google LLC” → „Google”, „Mozilla Corporation” → „Mozilla”.</summary>
    public static string PublisherBase(string? publisher)
    {
        if (string.IsNullOrWhiteSpace(publisher)) return "";
        var s = Regex.Replace(publisher, @"[,.]?\s*\b(LLC|Inc|Ltd|Limited|Corporation|Corp|GmbH|S\.?R\.?L|SRL|S\.?A|AG|Co|Company|Foundation|B\.?V)\b\.?", " ", RegexOptions.IgnoreCase);
        return Regex.Replace(s, @"\s+", " ").Trim(' ', ',', '.');
    }

    private static bool SameName(string? a, string b) => string.Equals(a?.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    private static bool Inside(string? path, string folder) =>
        path is not null && path.Trim().Trim('"').StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    private static string? ExeDir(string? exe)
    {
        if (string.IsNullOrWhiteSpace(exe)) return null;
        var p = Environment.ExpandEnvironmentVariables(exe.Split(',')[0].Trim().Trim('"'));
        return p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(p) : null;
    }

    private static string? Folder(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')).TrimEnd('\\') + "\\";
        return p.Length > 3 && Directory.Exists(p) ? p : null;
    }

    private static IEnumerable<string> DefaultProfiles()
    {
        var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
        try
        {
            return Directory.GetDirectories(users).Where(d => Path.GetFileName(d) is not ("Public" or "Default" or "Default User" or "All Users")
                                                              && Directory.Exists(Path.Combine(d, "AppData"))).ToList();
        }
        catch { return []; }
    }

    private static (int Code, string Output) Run(string file, string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(file, args)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            })!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(30_000);
            return (p.ExitCode, output.Trim());
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existing, string? replacement, int flags);
}
