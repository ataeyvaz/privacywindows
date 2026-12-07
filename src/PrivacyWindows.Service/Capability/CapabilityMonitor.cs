using System.Security.Principal;
using System.Text.Json;
using System.Threading.Channels;
using PrivacyWindows.Core.Capability;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Service.Capability;

/// <summary>
/// Kamera, mikrofon ve konum erişimlerini izleyip kanıt defterine yazar.
/// Kaynak: Windows'un ConsentStore kayıtları (her programın son kullanım başlangıç/bitiş zamanı).
/// Çalışma şekli:
/// 1. Açılışta tüm kovanları okur; servis kapalıyken olan kullanımları "catchUp" işaretiyle yazar
///    (defter boşsa, yani ilk kurulumda, mevcut bilgileri "baseline" olarak alır).
/// 2. Kayıt defteri değişiklik bildirimiyle (polling yok) değişiklikleri yakalar, önceki görüntüyle farkını yazar.
/// 3. Güvenlik ağı olarak 5 dakikada bir yeniden tarar; yeni oturum açan kullanıcıları da böyle fark eder.
/// </summary>
public sealed class CapabilityMonitor(EvidenceLog log, ILogger<CapabilityMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(300);
    private static readonly TimeSpan Resync = TimeSpan.FromMinutes(5);

    private readonly Channel<bool> _changed = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    /// <summary>Kovan → son bilinen görüntü. Oturumu kapanan kullanıcının görüntüsü saklanır,
    /// böylece tekrar oturum açınca eski kullanımlar yeniymiş gibi yazılmaz.</summary>
    private readonly Dictionary<string, Dictionary<string, ConsentEntry>> _known = [];
    private readonly Dictionary<string, List<RegistryChangeWatcher>> _watchers = [];
    private readonly Dictionary<string, string?> _userNames = [];

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield(); // Servis başlangıcını kayıt defteri okumasıyla bekletme.

        var lastSeen = log.LastTimestampAtOpenUtc;
        try
        {
            var hives = ScanAndRecord(lastSeen);
            log.Append("monitor.capability.start", nameof(CapabilityMonitor), JsonSerializer.Serialize(new
            {
                hives,
                entries = _known.Values.Sum(h => h.Count),
                watchers = _watchers.Values.Sum(w => w.Count),
                mode = lastSeen is null ? "baseline" : "catchUp",
                sinceUtc = lastSeen
            }));
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Kamera/mikrofon/konum ilk taraması başarısız");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            using (var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                wait.CancelAfter(Resync);
                try { await _changed.Reader.WaitToReadAsync(wait.Token); }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { /* periyodik tarama */ }
                catch (OperationCanceledException) { break; }
            }

            // Bir kullanım genelde birkaç değer yazar (Start, sonra Stop): kısa bekleyip tek taramada topla.
            try { await Task.Delay(Debounce, stoppingToken); }
            catch (OperationCanceledException) { break; }
            _changed.Reader.TryRead(out _);

            try { ScanAndRecord(lastSeen); }
            catch (Exception ex) { logger.LogError(ex, "Kamera/mikrofon/konum taraması başarısız"); }
        }

        foreach (var list in _watchers.Values)
            foreach (var w in list) w.Dispose();
        _watchers.Clear();
    }

    /// <summary>
    /// Yüklü kovanları tarar, farkları deftere yazar, izleyicileri günceller.
    /// </summary>
    /// <param name="lastSeen">Defterin bu açılıştan önceki son kayıt zamanı (yoksa ilk kurulum).</param>
    /// <returns>Taranan kovan sayısı.</returns>
    private int ScanAndRecord(DateTime? lastSeen)
    {
        var hives = ConsentStoreReader.LoadedHives();
        RefreshWatchers(hives);

        foreach (var hive in hives)
        {
            var current = ConsentStoreReader.ReadHive(hive);
            List<ConsentChange> changes;
            if (_known.TryGetValue(hive, out var previous))
                changes = ConsentDiff.Compare(previous, current);
            else
                changes = lastSeen is { } since ? ConsentDiff.CatchUp(current, since) : ConsentDiff.Baseline(current);

            _known[hive] = current;

            var user = UserName(hive);
            foreach (var c in changes)
            {
                log.Append(c.Kind, c.Source, c.ToPayload(user));
                if (c.Kind == ConsentDiff.KindStart && c.Entry.InUse)
                    logger.LogInformation("{App} {Capability} kullanıyor", c.Source, c.Entry.Capability);
            }
        }
        return hives.Count;
    }

    /// <summary>
    /// Yeni yüklenen kovanlar için izleyici kurar; boşaltılan kovanların ya da bozulan izleyicilerin tutamaçlarını bırakır.
    /// </summary>
    private void RefreshWatchers(List<string> hives)
    {
        foreach (var hive in _watchers.Keys.ToList())
        {
            var list = _watchers[hive];
            if (hives.Contains(hive) && !list.Any(w => w.Failed)) continue;
            foreach (var w in list) w.Dispose();
            _watchers.Remove(hive);
        }

        foreach (var hive in hives)
        {
            if (_watchers.ContainsKey(hive)) continue;
            var list = new List<RegistryChangeWatcher>();
            foreach (var capability in ConsentStoreReader.Capabilities)
            {
                var key = ConsentStoreReader.OpenCapabilityKey(hive, capability);
                if (key is not null)
                    list.Add(RegistryChangeWatcher.Start(key, () => _changed.Writer.TryWrite(true)));
            }
            _watchers[hive] = list;
        }
    }

    /// <summary>Kovan SID'ini okunabilir hesap adına çevirir (önbellekli).</summary>
    private string? UserName(string hive)
    {
        if (hive == ConsentStoreReader.MachineHive) return "(makine geneli)";
        if (_userNames.TryGetValue(hive, out var cached)) return cached;
        string? name;
        try { name = new SecurityIdentifier(hive).Translate(typeof(NTAccount)).Value; }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException) { name = null; }
        _userNames[hive] = name;
        return name;
    }
}
