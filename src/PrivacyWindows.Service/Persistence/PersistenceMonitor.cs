using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Win32;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Persistence;
using PrivacyWindows.Service.Capability;

namespace PrivacyWindows.Service.Persistence;

/// <summary>
/// Kalıcılık girdilerini (Run anahtarları, Başlangıç klasörleri, zamanlanmış görevler, otomatik başlayan servisler) izler;
/// yeni eklenen, değişen ve silinen girdileri "persistence.added/changed/removed" olarak deftere yazar.
/// Olay tabanlıdır: kayıt defteri değişim bildirimi (RegNotifyChangeKeyValue) ve dosya sistemi izleyicileri; değişiklikten
/// 3 sn sonra (art arda olaylar birleşsin diye) yeniden tarar ve önceki görüntüyle farkını yazar. Güvenlik ağı olarak 10 dakikada
/// bir de tarar (yeni oturum açan kullanıcılar, kaçan olaylar). Görüntü, servis yeniden başlayınca da fark üretilebilsin diye
/// ProgramData\PrivacyWindows\persistence.json'a yazılır; dosya yoksa ilk görüntü "persistence.baseline" olarak deftere de yazılır.
/// Yalnızca ad ve hedef komut kaydedilir; dosya içeriği okunup gönderilmez.
/// </summary>
public sealed class PersistenceMonitor(EvidenceLog log, ILogger<PersistenceMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Resync = TimeSpan.FromMinutes(10);

    private readonly Channel<bool> _changed = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private readonly List<RegistryChangeWatcher> _regWatchers = [];
    private readonly List<FileSystemWatcher> _fsWatchers = [];
    private string SnapshotPath => Path.Combine(Path.GetDirectoryName(log.DatabasePath)!, "persistence.json");

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        try
        {
            var current = PersistenceScanner.Scan();
            var previous = LoadSnapshot();
            if (previous is null)
            {
                log.Append("persistence.baseline", nameof(PersistenceMonitor), JsonSerializer.Serialize(new
                {
                    count = current.Count,
                    items = current.Select(i => new { type = i.Type, name = i.Name, target = i.Target })
                }));
            }
            else Write(PersistenceDiff.Compute(previous, current));
            SaveSnapshot(current);
            Arm();
            log.Append("monitor.persistence.start", nameof(PersistenceMonitor), JsonSerializer.Serialize(new
            {
                items = current.Count, registryWatchers = _regWatchers.Count, folderWatchers = _fsWatchers.Count, baseline = previous is null
            }));

            var known = current;
            while (!stoppingToken.IsCancellationRequested)
            {
                using (var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                {
                    wait.CancelAfter(Resync);
                    try { await _changed.Reader.WaitToReadAsync(wait.Token); }
                    catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { /* güvenlik ağı taraması */ }
                }
                if (stoppingToken.IsCancellationRequested) break;
                await Task.Delay(Debounce, stoppingToken);
                while (_changed.Reader.TryRead(out _)) { }

                try
                {
                    var now = PersistenceScanner.Scan();
                    Write(PersistenceDiff.Compute(known, now));
                    known = now;
                    SaveSnapshot(now);
                    Arm(); // yeni oturum açan kullanıcıların Run anahtarları için izleyicileri tazele
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Kalıcılık taraması başarısız");
                }
            }
        }
        catch (OperationCanceledException) { /* kapanıyor */ }
        catch (Exception ex) { logger.LogError(ex, "Kalıcılık izleyici başlatılamadı"); }
        finally
        {
            foreach (var w in _regWatchers) w.Dispose();
            foreach (var w in _fsWatchers) w.Dispose();
        }
    }

    private void Write(List<PersistenceChange> changes)
    {
        foreach (var c in changes)
            log.Append(c.Kind, c.Item.Name, c.ToPayload());
    }

    /// <summary>İzleyicileri (yeniden) kurar: eskileri bırakır, güncel anahtar/klasör listesine göre yenisini açar.</summary>
    private void Arm()
    {
        foreach (var w in _regWatchers) w.Dispose();
        foreach (var w in _fsWatchers) w.Dispose();
        _regWatchers.Clear();
        _fsWatchers.Clear();
        void Signal() => _changed.Writer.TryWrite(true);

        foreach (var (root, _, path) in PersistenceScanner.RunKeyTargets())
            if (root.OpenSubKey(path) is { } k) _regWatchers.Add(RegistryChangeWatcher.Start(k, Signal));
        if (Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services") is { } svc)
            _regWatchers.Add(RegistryChangeWatcher.Start(svc, Signal));

        foreach (var dir in PersistenceScanner.StartupFolders().Append(PersistenceScanner.TasksDir).Where(Directory.Exists))
            try
            {
                var w = new FileSystemWatcher(dir) { IncludeSubdirectories = dir == PersistenceScanner.TasksDir, EnableRaisingEvents = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.DirectoryName };
                w.Created += (_, _) => Signal(); w.Changed += (_, _) => Signal(); w.Deleted += (_, _) => Signal(); w.Renamed += (_, _) => Signal();
                _fsWatchers.Add(w);
            }
            catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException) { /* klasör o an izlenemedi; 10 dk taraması yakalar */ }
    }

    private List<PersistenceItem>? LoadSnapshot()
    {
        try
        {
            return File.Exists(SnapshotPath) ? JsonSerializer.Deserialize<List<PersistenceItem>>(File.ReadAllText(SnapshotPath)) : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException) { return null; }
    }

    private void SaveSnapshot(List<PersistenceItem> items)
    {
        try { File.WriteAllText(SnapshotPath, JsonSerializer.Serialize(items)); }
        catch (IOException ex) { logger.LogWarning(ex, "Kalıcılık görüntüsü yazılamadı"); }
    }
}
