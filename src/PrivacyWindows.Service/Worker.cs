using System.Text.Json;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Service;

/// <summary>
/// Servis yaşam döngüsünü deftere yazar: başlama, durma ve periyodik "hayattayım" kaydı.
/// Kalp atışı kayıtları arasındaki boşluk, servisin durdurulduğu ya da bilgisayarın
/// kapalı kaldığı süreyi sonradan kanıtlar.
/// İzleme modülleri ayrı hosted service olarak çalışır (ör. Capability.CapabilityMonitor).
/// </summary>
public sealed class Worker(EvidenceLog log, ILogger<Worker> logger) : BackgroundService
{
    private static readonly TimeSpan HeartbeatInterval = TimeSpan.FromMinutes(1);
    private const string Source = "PrivacyWindows.Service";

    /// <summary>Kaldırma betiğinin veri klasörüne bıraktığı işaret dosyasının adı.</summary>
    public const string UninstallMarkerName = "uninstall-requested";

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        log.Append("service.start", Source, JsonSerializer.Serialize(new
        {
            machine = Environment.MachineName,
            bootUptimeMs = Environment.TickCount64,
            version = typeof(Worker).Assembly.GetName().Version?.ToString()
        }));
        logger.LogInformation("PrivacyWindows izleme başladı");

        using var timer = new PeriodicTimer(HeartbeatInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
                log.Append("service.heartbeat", Source, "{}");
        }
        catch (OperationCanceledException)
        {
            // Normal kapanış.
        }
    }

    /// <inheritdoc />
    public override Task StopAsync(CancellationToken cancellationToken)
    {
        // Kaldırma betiği durdurmadan önce bu işaret dosyasını bırakır: kaldırma da kanıttır,
        // sıradan bir durmadan ayırt edilebilsin.
        var marker = Path.Combine(Path.GetDirectoryName(log.DatabasePath)!, UninstallMarkerName);
        if (File.Exists(marker))
        {
            string requestedBy;
            try { requestedBy = File.ReadAllText(marker).Trim(); } catch { requestedBy = "?"; }
            log.Append("service.uninstall", Source, JsonSerializer.Serialize(new { requestedBy }));
            try { File.Delete(marker); } catch { /* bir sonraki kurulum betiği temizler */ }
        }
        log.Append("service.stop", Source, "{}");
        return base.StopAsync(cancellationToken);
    }
}
