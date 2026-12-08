using System.Text.Json;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Service.Alerts;

/// <summary>
/// Yeni süreç başlatma kayıtlarını tarar; şüpheli zincir (ör. explorer → cmd → curl + powershell = ClickFix)
/// bulursa deftere "alert.chain" kaydı yazar. Tepsi uygulaması bu kaydı balonla gösterir.
/// Kendi defterini ikinci, salt-okur bağlantıyla okur (WAL; yazarı engellemez). 5 saniyede bir çalışır, olay tabanlı
/// yazıcıya dokunmaz. Aynı bulgu bir kez yazılır; servis yeniden başlarsa eski bulgular tekrar yazılmaz.
/// </summary>
public sealed class AlertMonitor(EvidenceLog log, ILogger<AlertMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);
    /// <summary>Zincir penceresi + pay: bu kadar eski süreç kayıtları bellekte tutulur.</summary>
    private static readonly TimeSpan Keep = ChainDetector.Window + TimeSpan.FromMinutes(1);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        EvidenceReader? reader = null;
        var buffer = new List<EvidenceEvent>();
        var written = new HashSet<string>();
        long lastId = 0;
        try
        {
            using var timer = new PeriodicTimer(Interval);
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    if (reader is null)
                    {
                        reader = new EvidenceReader(log.DatabasePath);
                        foreach (var a in reader.ReadRecent(2000, ["alert.chain"]))
                            if (KeyOf(a) is { } k) written.Add(k);
                        lastId = reader.Last()?.Id ?? 0; // geçmişi yeniden değerlendirme; yalnızca bundan sonrası
                        logger.LogInformation("Uyarı izleyicisi başladı (son kayıt {Id})", lastId);
                        continue;
                    }

                    var fresh = reader.ReadAfter(lastId, 5000);
                    if (fresh.Count == 0) continue;
                    lastId = fresh[^1].Id;
                    var newStarts = fresh.Where(e => e.Kind == "process.start").ToList();
                    if (newStarts.Count == 0) continue;

                    buffer.AddRange(newStarts);
                    var cutoff = DateTime.UtcNow - Keep;
                    buffer.RemoveAll(e => e.TimestampUtcTicks < cutoff.Ticks);

                    foreach (var f in ChainDetector.Detect(buffer))
                    {
                        if (!written.Add(f.Key)) continue;
                        log.Append("alert.chain", f.SourceImage, JsonSerializer.Serialize(new
                        {
                            key = f.Key, severity = f.Severity, rule = f.Rule, title = f.Title, detail = f.Detail,
                            chain = f.Chain, pids = f.Pids
                        }));
                        logger.LogWarning("Şüpheli zincir: {Title} ({Chain})", f.Title, string.Join(" → ", f.Chain));
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Uyarı izleyicisi hatası");
                    reader?.Dispose();
                    reader = null;
                }
            }
        }
        catch (OperationCanceledException) { }
        finally { reader?.Dispose(); }
    }

    private static string? KeyOf(EvidenceEvent e)
    {
        try { return JsonDocument.Parse(e.Payload).RootElement.GetProperty("key").GetString(); }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { return null; }
    }
}
