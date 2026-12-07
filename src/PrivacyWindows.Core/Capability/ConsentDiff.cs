using System.Text.Json;

namespace PrivacyWindows.Core.Capability;

/// <summary>
/// İki ConsentStore anlık görüntüsünü karşılaştırıp deftere yazılacak olayları üretir.
/// Windows yalnızca "son kullanım" zamanını tuttuğu için geçmişi biz biriktiririz:
/// her değişiklik ayrı bir kanıt kaydı olur.
/// </summary>
public static class ConsentDiff
{
    /// <summary>Program yeteneği kullanmaya başladı.</summary>
    public const string KindStart = "privacy.access.start";
    /// <summary>Program yeteneği kullanmayı bıraktı (süre bilgisiyle).</summary>
    public const string KindStop = "privacy.access.stop";
    /// <summary>İzin (Allow/Deny) değişti — kullanıcı ya da bir program ayarı değiştirdi.</summary>
    public const string KindPermission = "privacy.permission.change";
    /// <summary>Kullanım geçmişi olan bir girdi silindi (program kaldırma ya da iz silme).</summary>
    public const string KindRemoved = "privacy.access.removed";
    /// <summary>İlk kurulumda mevcut son kullanım bilgisinin deftere alınması.</summary>
    public const string KindBaseline = "privacy.access.baseline";

    /// <summary>
    /// Eski ve yeni görüntü arasındaki farkları olay listesi olarak döndürür.
    /// </summary>
    /// <param name="previous">Önceki görüntü (anahtar → girdi).</param>
    /// <param name="current">Yeni görüntü.</param>
    public static List<ConsentChange> Compare(
        IReadOnlyDictionary<string, ConsentEntry> previous,
        IReadOnlyDictionary<string, ConsentEntry> current)
    {
        var changes = new List<ConsentChange>();
        foreach (var (key, now) in current)
        {
            previous.TryGetValue(key, out var before);

            if (now.LastUsedStart > 0 && now.LastUsedStart != before?.LastUsedStart)
                changes.Add(new ConsentChange(KindStart, now, before, CatchUp: false));

            // Kısa kullanımda başlangıç ve bitiş aynı taramada görülebilir: ikisi de yazılır.
            if (!now.InUse && now.LastUsedStop > 0 && now.LastUsedStop != before?.LastUsedStop)
                changes.Add(new ConsentChange(KindStop, now, before, CatchUp: false));

            if (before is not null && now.Permission != before.Permission)
                changes.Add(new ConsentChange(KindPermission, now, before, CatchUp: false));
        }

        foreach (var (key, before) in previous)
        {
            if (!current.ContainsKey(key) && before.LastUsedStart > 0)
                changes.Add(new ConsentChange(KindRemoved, before, before, CatchUp: false));
        }
        return changes;
    }

    /// <summary>
    /// Servis kapalıyken olan kullanımları bulur: başlangıcı ya da bitişi verilen zamandan sonra olan girdiler.
    /// Bu kayıtlar "izlenmeyen sürede oldu" işaretiyle (<see cref="ConsentChange.CatchUp"/>) yazılır.
    /// </summary>
    /// <param name="current">Servis açılışındaki görüntü.</param>
    /// <param name="sinceUtc">Defterdeki son kaydın zamanı (servisin son görüldüğü an).</param>
    public static List<ConsentChange> CatchUp(IReadOnlyDictionary<string, ConsentEntry> current, DateTime sinceUtc)
    {
        var since = sinceUtc.ToFileTimeUtc();
        var changes = new List<ConsentChange>();
        foreach (var now in current.Values)
        {
            if (now.LastUsedStart > since)
                changes.Add(new ConsentChange(KindStart, now, null, CatchUp: true));
            if (!now.InUse && now.LastUsedStop > since)
                changes.Add(new ConsentChange(KindStop, now, null, CatchUp: true));
        }
        return changes;
    }

    /// <summary>
    /// Defter boşken (ilk kurulum) Windows'un sakladığı son kullanım bilgilerini temel kayıt olarak döndürür.
    /// </summary>
    public static List<ConsentChange> Baseline(IReadOnlyDictionary<string, ConsentEntry> current) =>
        current.Values
            .Where(e => e.LastUsedStart > 0)
            .Select(e => new ConsentChange(KindBaseline, e, null, CatchUp: false))
            .ToList();
}

/// <summary>
/// Deftere yazılacak tek bir yetenek erişim olayı.
/// </summary>
/// <param name="Kind">Olay türü (<see cref="ConsentDiff"/> sabitleri).</param>
/// <param name="Entry">Olayın ait olduğu güncel girdi.</param>
/// <param name="Previous">Önceki durum (yoksa null).</param>
/// <param name="CatchUp">Olay servis kapalıyken mi oldu (açılışta geriye dönük tespit).</param>
public sealed record ConsentChange(string Kind, ConsentEntry Entry, ConsentEntry? Previous, bool CatchUp)
{
    /// <summary>Defterdeki "source" alanı: olayı yapan program (exe yolu ya da paket adı).</summary>
    public string Source => Entry.App.Length > 0 ? Entry.App : $"(genel ayar: {Entry.Capability})";

    /// <summary>
    /// Olay ayrıntısını JSON olarak üretir.
    /// </summary>
    /// <param name="userName">Kovanın okunabilir kullanıcı adı (bulunamazsa null).</param>
    public string ToPayload(string? userName = null)
    {
        var e = Entry;
        double? durationSec = e.StartUtc is { } s && e.StopUtc is { } t && t >= s ? (t - s).TotalSeconds : null;
        return JsonSerializer.Serialize(new
        {
            capability = e.Capability,
            app = e.App,
            packaged = e.IsPackaged,
            hive = e.Hive,
            user = userName,
            permission = e.Permission,
            previousPermission = Kind == ConsentDiff.KindPermission ? Previous?.Permission : null,
            startUtc = e.StartUtc,
            stopUtc = e.StopUtc,
            durationSec,
            inUse = e.InUse,
            catchUp = CatchUp
        });
    }
}
