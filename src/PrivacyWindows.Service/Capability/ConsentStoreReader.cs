using System.Text.RegularExpressions;
using Microsoft.Win32;
using PrivacyWindows.Core.Capability;

namespace PrivacyWindows.Service.Capability;

/// <summary>
/// Windows kayıt defterindeki CapabilityAccessManager\ConsentStore anahtarlarını okur.
/// Kullanım bilgisi kullanıcı başına HKU\&lt;SID&gt; altında, makine geneli ayarlar HKLM altında durur.
/// Servis LocalSystem olarak çalıştığı için oturumu açık tüm kullanıcıların kovanlarını görebilir.
/// </summary>
public static partial class ConsentStoreReader
{
    /// <summary>ConsentStore'un kovan köküne göre yolu.</summary>
    public const string StorePath = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    /// <summary>Makine geneli kovanın adı.</summary>
    public const string MachineHive = "HKLM";

    /// <summary>İzlenen yetenekler: kamera, mikrofon, konum ve diğer duyarlı yetenekler (<see cref="CapabilityCatalog.Monitored"/>).</summary>
    public static readonly string[] Capabilities = CapabilityCatalog.Monitored;

    [GeneratedRegex(@"^S-1-5-21-[\d-]+$")]
    private static partial Regex UserSidPattern();

    /// <summary>
    /// İzlenecek kovanları döndürür: HKLM ve şu an yüklü gerçek kullanıcı kovanları
    /// (S-1-5-21-…; sistem hesapları ve "_Classes" kovanları hariç).
    /// </summary>
    public static List<string> LoadedHives()
    {
        var hives = new List<string> { MachineHive };
        hives.AddRange(Registry.Users.GetSubKeyNames().Where(n => UserSidPattern().IsMatch(n)));
        return hives;
    }

    /// <summary>
    /// Bir kovandaki bir yeteneğin anahtarını salt-okur açar; yoksa null.
    /// </summary>
    public static RegistryKey? OpenCapabilityKey(string hive, string capability)
    {
        try
        {
            return hive == MachineHive
                ? Registry.LocalMachine.OpenSubKey($@"{StorePath}\{capability}")
                : Registry.Users.OpenSubKey($@"{hive}\{StorePath}\{capability}");
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Bir kovandaki tüm izlenen yeteneklerin girdilerini okur.
    /// </summary>
    /// <returns>Anahtar (<see cref="ConsentEntry.Key"/>) → girdi.</returns>
    public static Dictionary<string, ConsentEntry> ReadHive(string hive)
    {
        var result = new Dictionary<string, ConsentEntry>();
        foreach (var capability in Capabilities)
        {
            using var capKey = OpenCapabilityKey(hive, capability);
            if (capKey is null) continue;

            Add(result, ReadEntry(capKey, hive, capability, app: "", packaged: false));

            foreach (var name in SafeSubKeyNames(capKey))
            {
                if (name.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                {
                    using var np = SafeOpen(capKey, name);
                    if (np is null) continue;
                    foreach (var exeName in SafeSubKeyNames(np))
                    {
                        using var exeKey = SafeOpen(np, exeName);
                        if (exeKey is not null)
                            Add(result, ReadEntry(exeKey, hive, capability, ConsentEntry.DecodeNonPackagedName(exeName), packaged: false));
                    }
                }
                else
                {
                    using var appKey = SafeOpen(capKey, name);
                    if (appKey is not null)
                        Add(result, ReadEntry(appKey, hive, capability, name, packaged: true));
                }
            }
        }
        return result;
    }

    private static void Add(Dictionary<string, ConsentEntry> map, ConsentEntry e) => map[e.Key] = e;

    private static ConsentEntry ReadEntry(RegistryKey key, string hive, string capability, string app, bool packaged) =>
        new(hive, capability, app, packaged,
            key.GetValue("Value") as string,
            ReadFileTime(key, "LastUsedTimeStart"),
            ReadFileTime(key, "LastUsedTimeStop"));

    private static long ReadFileTime(RegistryKey key, string name) => key.GetValue(name) switch
    {
        long l => l,
        int i => i,
        byte[] { Length: 8 } b => BitConverter.ToInt64(b),
        _ => 0
    };

    private static string[] SafeSubKeyNames(RegistryKey key)
    {
        try { return key.GetSubKeyNames(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return []; }
    }

    private static RegistryKey? SafeOpen(RegistryKey parent, string name)
    {
        try { return parent.OpenSubKey(name); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return null; }
    }
}
