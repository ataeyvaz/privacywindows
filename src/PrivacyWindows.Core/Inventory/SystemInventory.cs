using Microsoft.Win32;
using PrivacyWindows.Core.Capability;

namespace PrivacyWindows.Core.Inventory;

/// <summary>Bir programın bir yetenek için izin durumu (ConsentStore).</summary>
/// <param name="Capability">Ham yetenek adı (webcam, microphone…).</param>
/// <param name="App">Paket adı ya da exe yolu.</param>
/// <param name="Packaged">Mağaza paketi mi.</param>
/// <param name="Allowed">İzinli mi (Allow); Deny ya da bilinmiyorsa false.</param>
/// <param name="LastUsedUtc">Son kullanım başlangıcı; hiç yoksa null.</param>
public sealed record PermissionRow(string Capability, string App, bool Packaged, bool Allowed, DateTime? LastUsedUtc)
{
    /// <summary>Yeteneğin Türkçe adı.</summary>
    public string CapabilityName => CapabilityCatalog.Name(Capability);
}

/// <summary>Kurulu bir yazılım (Programlar ve Özellikler kaydı).</summary>
/// <param name="Name">Görünen ad.</param>
/// <param name="Publisher">Yayımcı (yoksa boş).</param>
/// <param name="Version">Sürüm (yoksa boş).</param>
/// <param name="InstallDate">Kurulum tarihi (kayıtta varsa).</param>
/// <param name="Location">Kurulum klasörü (yoksa boş).</param>
public sealed record InstalledProgram(string Name, string Publisher, string Version, DateTime? InstallDate, string Location);

/// <summary>
/// Bilgisayardaki kurulu yazılımları ve yetenek izinlerini kayıt defterinden okur (salt-okur; hiçbir şey değiştirilmez).
/// Veri yalnızca bu bilgisayardan okunur, hiçbir yere gönderilmez.
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public static class SystemInventory
{
    private const string ConsentPath = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
    private static readonly string[] UninstallPaths =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ];

    /// <summary>
    /// Geçerli kullanıcının tüm yetenek izinlerini okar (paketli ve paketsiz programlar). Anahtar okunamazsa o yetenek atlanır.
    /// </summary>
    public static List<PermissionRow> ReadPermissions()
    {
        var rows = new List<PermissionRow>();
        using var root = Registry.CurrentUser.OpenSubKey(ConsentPath);
        if (root is null) return rows;
        foreach (var cap in Safe(() => root.GetSubKeyNames()))
        {
            using var ck = Safe(() => root.OpenSubKey(cap));
            if (ck is null) continue;
            foreach (var name in Safe(() => ck.GetSubKeyNames()))
            {
                if (name.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                {
                    using var np = Safe(() => ck.OpenSubKey(name));
                    if (np is null) continue;
                    foreach (var exe in Safe(() => np.GetSubKeyNames()))
                        using (var k = Safe(() => np.OpenSubKey(exe)))
                            if (k is not null) rows.Add(Row(cap, ConsentEntry.DecodeNonPackagedName(exe), false, k));
                }
                else
                    using (var k = Safe(() => ck.OpenSubKey(name)))
                        if (k is not null) rows.Add(Row(cap, name, true, k));
            }
        }
        return rows;
    }

    private static PermissionRow Row(string cap, string app, bool packaged, RegistryKey k)
    {
        var v = k.GetValue("Value") as string;
        long start = k.GetValue("LastUsedTimeStart") switch { long l => l, byte[] { Length: 8 } b => BitConverter.ToInt64(b), _ => 0 };
        return new PermissionRow(cap, app, packaged, string.Equals(v, "Allow", StringComparison.OrdinalIgnoreCase), ConsentEntry.ToUtc(start));
    }

    /// <summary>
    /// Kurulu yazılımları okur (HKLM 64/32 bit ve geçerli kullanıcı). Güncellemeler ve sistem bileşenleri hariç tutulur;
    /// aynı ad+sürüm bir kez gelir.
    /// </summary>
    public static List<InstalledProgram> ReadInstalledPrograms()
    {
        var list = new List<InstalledProgram>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Scan(RegistryKey hive, string path)
        {
            using var root = Safe(() => hive.OpenSubKey(path));
            if (root is null) return;
            foreach (var sub in Safe(() => root.GetSubKeyNames()))
            {
                using var k = Safe(() => root.OpenSubKey(sub));
                if (k?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                if (k.GetValue("SystemComponent") is int sc && sc == 1) continue;
                if (k.GetValue("ParentKeyName") is string) continue; // güncelleme/yama
                if (sub.StartsWith("KB", StringComparison.OrdinalIgnoreCase)) continue;
                var version = k.GetValue("DisplayVersion") as string ?? "";
                if (!seen.Add(name + "|" + version)) continue;
                list.Add(new InstalledProgram(name.Trim(), (k.GetValue("Publisher") as string ?? "").Trim(), version,
                    ParseDate(k.GetValue("InstallDate") as string), (k.GetValue("InstallLocation") as string ?? "").Trim()));
            }
        }
        foreach (var p in UninstallPaths) Scan(Registry.LocalMachine, p);
        Scan(Registry.CurrentUser, UninstallPaths[0]);
        return list.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>
    /// Kurulu yazılımların kurulum klasörlerindeki (klasörün kendisi ve bir alt düzey) .exe dosyalarını listeler:
    /// henüz çalışmamış programların da panelde görünmesi için. Kaldırıcılar (unins*, uninstall*) ve Windows klasörü atlanır;
    /// yazılım başına en çok 40 exe alınır.
    /// </summary>
    public static List<(string Exe, string Software)> FindExecutables(IEnumerable<InstalledProgram> programs)
    {
        var result = new List<(string, string)>();
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        foreach (var p in programs)
        {
            var dir = p.Location.Trim('"', ' ');
            if (dir.Length == 0 || !Path.IsPathFullyQualified(dir) || !Directory.Exists(dir) || dir.StartsWith(win, StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir, "*.exe", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 1, IgnoreInaccessible = true }).Take(40))
                {
                    var n = Path.GetFileName(f);
                    if (n.StartsWith("unins", StringComparison.OrdinalIgnoreCase) || n.StartsWith("uninstall", StringComparison.OrdinalIgnoreCase)) continue;
                    result.Add((f, p.Name));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return result;
    }

    /// <summary>"yyyyMMdd" biçimindeki kurulum tarihini çözer; geçersizse null.</summary>
    public static DateTime? ParseDate(string? s) =>
        s is { Length: 8 } && DateTime.TryParseExact(s, "yyyyMMdd", null, System.Globalization.DateTimeStyles.None, out var d) ? d : null;

    private static T Safe<T>(Func<T> f) where T : class? =>
        TrySafe(f) ?? default!;

    private static string[] Safe(Func<string[]> f) => TrySafe(f) ?? [];

    private static T? TrySafe<T>(Func<T> f)
    {
        try { return f(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return default; }
    }
}
