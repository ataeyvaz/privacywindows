using System.Text.Json;

namespace PrivacyWindows.Core.Persistence;

/// <summary>
/// Bir "kalıcılık" girdisi: bilgisayar açıldığında/oturum açıldığında programın kendiliğinden çalışmasını sağlayan kayıt
/// (Run anahtarı, Başlangıç klasörü, zamanlanmış görev, otomatik başlayan servis/sürücü). Zararlılar tutunmak için bunu kullanır.
/// </summary>
/// <param name="Type">"run" | "startup" | "task" | "service".</param>
/// <param name="Name">Girdinin adı (Run değer adı, dosya adı, görev yolu, servis adı); hangi anahtardan geldiği öneki olarak yer alır.</param>
/// <param name="Target">Çalıştırılan komut/dosya.</param>
/// <param name="Stamp">Hedef aynı kalsa da içeriğin değiştiğini göstermek için ek damga (görevlerde dosya boyutu+zamanı); yoksa boş.</param>
public sealed record PersistenceItem(string Type, string Name, string Target, string Stamp = "")
{
    /// <summary>Tür+ad: girdiyi tekil tanımlar.</summary>
    public string Key => Type + "|" + Name;
}

/// <summary>Bir kalıcılık değişikliği.</summary>
/// <param name="Kind">"persistence.added" | "persistence.changed" | "persistence.removed".</param>
/// <param name="Item">Yeni (ya da silinen) girdi.</param>
/// <param name="PreviousTarget">Değişen girdinin önceki hedefi; aksi halde null.</param>
public sealed record PersistenceChange(string Kind, PersistenceItem Item, string? PreviousTarget)
{
    /// <summary>Deftere yazılan JSON içeriği.</summary>
    public string ToPayload() => JsonSerializer.Serialize(new
    {
        type = Item.Type, name = Item.Name, target = Item.Target, previousTarget = PreviousTarget
    });
}

/// <summary>Kalıcılık anlık görüntüleri arasındaki farkı hesaplayan saf mantık.</summary>
public static class PersistenceDiff
{
    /// <summary>İki anlık görüntüyü karşılaştırır: eklenen, hedefi/damgası değişen ve silinen girdiler.</summary>
    public static List<PersistenceChange> Compute(IEnumerable<PersistenceItem> previous, IEnumerable<PersistenceItem> current)
    {
        var old = previous.GroupBy(i => i.Key).ToDictionary(g => g.Key, g => g.First());
        var cur = current.GroupBy(i => i.Key).ToDictionary(g => g.Key, g => g.First());
        var changes = new List<PersistenceChange>();
        foreach (var (key, item) in cur)
        {
            if (!old.TryGetValue(key, out var was)) changes.Add(new PersistenceChange("persistence.added", item, null));
            else if (!string.Equals(was.Target, item.Target, StringComparison.OrdinalIgnoreCase))
                changes.Add(new PersistenceChange("persistence.changed", item, was.Target));
            else if (was.Stamp != item.Stamp && !IsRoutineWindowsTaskRewrite(item))
                changes.Add(new PersistenceChange("persistence.changed", item, was.Target));
        }
        foreach (var (key, item) in old)
            if (!cur.ContainsKey(key)) changes.Add(new PersistenceChange("persistence.removed", item, null));
        return changes;
    }

    /// <summary>
    /// Windows'un kendi zamanlanmış görevi (Microsoft\Windows\ altında) yalnızca dosya damgasını değiştirdi mi, hedef aynı ve güvenli mi?
    /// Windows bu görevleri (örn. SvcRestartTask) kendi kendine yeniden yazar; hedef değişmediği sürece uyarı üretmek gürültüdür.
    /// Hedef kullanıcının yazabildiği bir konumdaysa ya da betik çalıştırıcıysa yine bildirilir.
    /// </summary>
    public static bool IsRoutineWindowsTaskRewrite(PersistenceItem item) =>
        item.Type == "task" && item.Name.StartsWith(@"Microsoft\Windows\",StringComparison.OrdinalIgnoreCase)
        && !IsUserWritableLocation(item.Target) && !IsScriptHost(item.Target);

    /// <summary>Hedef yol kullanıcının yazabildiği/geçici bir konumda mı (AppData, Temp, İndirilenler, ProgramData, Public)?</summary>
    public static bool IsUserWritableLocation(string target)
    {
        var t = target.Replace('/', '\\');
        string[] marks = ["\\AppData\\", "\\Temp\\", "\\Downloads\\", "\\Users\\Public\\", "\\ProgramData\\", "%TEMP%", "%APPDATA%", "%LOCALAPPDATA%"];
        return marks.Any(m => t.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Hedef bir komut yorumlayıcı/betik çalıştırıcı mı (powershell, cmd, mshta, wscript…)?</summary>
    public static bool IsScriptHost(string target)
    {
        string[] hosts = ["powershell", "pwsh", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin"];
        return hosts.Any(h => target.Contains(h, StringComparison.OrdinalIgnoreCase));
    }
}
