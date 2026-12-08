using System.Text.RegularExpressions;
using Microsoft.Win32;
using PrivacyWindows.Core.Persistence;

namespace PrivacyWindows.Service.Persistence;

/// <summary>
/// Bilgisayardaki kalıcılık girdilerinin anlık görüntüsünü çıkarır (salt-okur): Run/RunOnce anahtarları, Başlangıç klasörleri,
/// zamanlanmış görevler ve otomatik başlayan servis/sürücüler. Windows'un kendi girdileri de dahildir
/// ("Microsoft imzalı = güvenli" varsayımı yok); değişiklik analizi fark (diff) ile yapıldığı için kararlı girdiler gürültü üretmez.
/// </summary>
public static partial class PersistenceScanner
{
    /// <summary>Taranan Run anahtarları (kovan köküne göre).</summary>
    public static readonly string[] RunKeys =
    [
        @"Software\Microsoft\Windows\CurrentVersion\Run",
        @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    ];

    /// <summary>Zamanlanmış görev dosyalarının klasörü.</summary>
    public static string TasksDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");

    [GeneratedRegex(@"<Command>(?<c>.*?)</Command>", RegexOptions.Singleline | RegexOptions.IgnoreCase)]
    private static partial Regex CommandRx();
    [GeneratedRegex(@"<Arguments>(?<a>.*?)</Arguments>", RegexOptions.Singleline | RegexOptions.IgnoreCase)]
    private static partial Regex ArgsRx();

    /// <summary>Tüm kaynakları tarar. Bir kaynak okunamazsa o kaynak atlanır, diğerleri etkilenmez.</summary>
    public static List<PersistenceItem> Scan()
    {
        var items = new List<PersistenceItem>();
        Safe(() => ScanRun(items));
        Safe(() => ScanStartupFolders(items));
        Safe(() => ScanTasks(items));
        Safe(() => ScanServices(items));
        return items;
    }

    /// <summary>İzlenecek Run anahtarlarının tam yolları (HKLM ve yüklü kullanıcı kovanları).</summary>
    public static IEnumerable<(RegistryKey Root, string Hive, string Path)> RunKeyTargets()
    {
        foreach (var p in RunKeys) yield return (Registry.LocalMachine, "HKLM", p);
        foreach (var sid in Registry.Users.GetSubKeyNames().Where(n => n.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !n.EndsWith("_Classes", StringComparison.Ordinal)))
            foreach (var p in RunKeys.Take(2)) yield return (Registry.Users, sid, sid + "\\" + p);
    }

    private static void ScanRun(List<PersistenceItem> items)
    {
        foreach (var (root, hive, path) in RunKeyTargets())
        {
            using var k = root.OpenSubKey(path);
            if (k is null) continue;
            foreach (var name in k.GetValueNames())
                items.Add(new PersistenceItem("run", $"{hive}\\{Short(path)}\\{name}", Convert.ToString(k.GetValue(name)) ?? ""));
        }
    }

    private static string Short(string path) => path.Contains("RunOnce", StringComparison.OrdinalIgnoreCase) ? "RunOnce" : path.Contains("WOW6432", StringComparison.OrdinalIgnoreCase) ? "Run(32)" : "Run";

    /// <summary>İzlenecek Başlangıç klasörleri (herkes için ve her kullanıcı profili için).</summary>
    public static IEnumerable<string> StartupFolders()
    {
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs\StartUp");
        var users = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)) is { } sysDrive
            ? Path.Combine(sysDrive, "Users") : @"C:\Users";
        if (!Directory.Exists(users)) yield break;
        foreach (var u in Directory.GetDirectories(users))
            yield return Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
    }

    private static void ScanStartupFolders(List<PersistenceItem> items)
    {
        foreach (var dir in StartupFolders().Where(Directory.Exists))
            foreach (var f in Directory.EnumerateFiles(dir).Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
            {
                var fi = new FileInfo(f);
                items.Add(new PersistenceItem("startup", f, f, $"{fi.Length}|{fi.LastWriteTimeUtc.Ticks}"));
            }
    }

    private static void ScanTasks(List<PersistenceItem> items)
    {
        if (!Directory.Exists(TasksDir)) return;
        foreach (var f in Directory.EnumerateFiles(TasksDir, "*", SearchOption.AllDirectories))
        {
            try
            {
                var fi = new FileInfo(f);
                var xml = File.ReadAllText(f);
                var cmd = CommandRx().Match(xml) is { Success: true } m ? m.Groups["c"].Value.Trim() : "";
                var args = ArgsRx().Match(xml) is { Success: true } a ? a.Groups["a"].Value.Trim() : "";
                items.Add(new PersistenceItem("task", Path.GetRelativePath(TasksDir, f), (cmd + " " + args).Trim(), $"{fi.Length}|{fi.LastWriteTimeUtc.Ticks}"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* görev dosyası o an okunamadı */ }
        }
    }

    private static void ScanServices(List<PersistenceItem> items)
    {
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (root is null) return;
        foreach (var name in root.GetSubKeyNames())
        {
            try
            {
                using var k = root.OpenSubKey(name);
                if (k?.GetValue("ImagePath") is not string image) continue;
                // 0=boot, 1=system, 2=otomatik: bilgisayar açılışında kendiliğinden başlayanlar.
                if (k.GetValue("Start") is not int start || start > 2) continue;
                items.Add(new PersistenceItem("service", name, image.Trim()));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
    }

    private static void Safe(Action a)
    {
        try { a(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
    }
}
