using System.Text.Json;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Service.Retention;

/// <summary>
/// Defterin şişmesini önler: eski kayıtları <b>silmeden</b> sıkıştırılmış arşive taşır ve zinciri mühürler
/// (<see cref="EvidenceLog.ArchiveBefore"/>). İki tetikleyici vardır:
/// (1) otomatik — en eski kayıt 37 günden eskiyse ya da defter 500 MB'ı aşarsa (6 saatte bir kontrol),
/// (2) elle — arayüz "requests" klasörüne istek dosyası bırakır (dosya sistemi bildirimiyle, polling yok).
/// Servis hiçbir şeyi kalıcı silmez; sonuç her zaman deftere yazılır (archive.seal / archive.skipped / archive.error).
/// </summary>
public sealed class RetentionService(EvidenceLog log, ILogger<RetentionService> logger) : BackgroundService
{
    private static readonly TimeSpan AutoCheckInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(5);
    private const string Source = "PrivacyWindows.Service";

    private readonly SemaphoreSlim _signal = new(0);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        var dataDir = Path.GetDirectoryName(log.DatabasePath)!;
        var archiveDir = RetentionPolicy.ArchiveDir(dataDir);
        var requestsDir = RetentionPolicy.RequestsDir(dataDir);
        Directory.CreateDirectory(requestsDir);

        using var watcher = new FileSystemWatcher(requestsDir, RetentionPolicy.RequestPrefix + "*") { EnableRaisingEvents = true };
        watcher.Created += (_, _) => _signal.Release();
        watcher.Renamed += (_, _) => _signal.Release();
        if (Directory.EnumerateFiles(requestsDir, RetentionPolicy.RequestPrefix + "*").Any()) _signal.Release(); // servis kapalıyken bırakılmış istek

        try
        {
            await Task.Delay(StartupDelay, stoppingToken); // açılışı yavaşlatma
            var nextAuto = DateTime.UtcNow;
            while (!stoppingToken.IsCancellationRequested)
            {
                var wait = nextAuto - DateTime.UtcNow;
                var signalled = await _signal.WaitAsync(wait > TimeSpan.Zero ? wait : TimeSpan.Zero, stoppingToken);
                if (signalled) await Task.Run(() => HandleRequests(requestsDir, archiveDir), stoppingToken);
                if (DateTime.UtcNow >= nextAuto)
                {
                    await Task.Run(() => AutoArchive(archiveDir), stoppingToken);
                    nextAuto = DateTime.UtcNow + AutoCheckInterval;
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private void HandleRequests(string requestsDir, string archiveDir)
    {
        Thread.Sleep(300); // yazan dosyayı kapatsın
        foreach (var file in Directory.EnumerateFiles(requestsDir, RetentionPolicy.RequestPrefix + "*").ToList())
        {
            (int KeepDays, string By) req = (RetentionPolicy.DefaultKeepDays, "?");
            try { req = RetentionPolicy.ParseRequest(File.ReadAllText(file)); }
            catch (IOException) { continue; } // henüz yazılıyor; sonraki sinyalde
            try { File.Delete(file); } catch (IOException) { }
            Run(archiveDir, req.KeepDays, "manual", req.By);
        }
    }

    private void AutoArchive(string archiveDir)
    {
        try
        {
            if (RetentionPolicy.AutoKeepDays(log.OldestTimestampUtc(), DateTime.UtcNow, log.FileBytes()) is { } keep)
                Run(archiveDir, keep, "auto", "service");
        }
        catch (Exception ex) { logger.LogError(ex, "Otomatik arşiv denetimi başarısız"); }
    }

    private void Run(string archiveDir, int keepDays, string trigger, string by)
    {
        try
        {
            var result = log.ArchiveBefore(archiveDir, DateTime.UtcNow.AddDays(-keepDays));
            if (result is null)
                log.Append("archive.skipped", Source, JsonSerializer.Serialize(new { keepDays, trigger, by, reason = "arşivlenecek kadar eski kayıt yok" }));
            else
                logger.LogInformation("Arşivlendi ({Trigger}): {Rows} kayıt → {File}, defter {Before:N0} → {After:N0} bayt",
                    trigger, result.Seal.Rows, result.Seal.File, result.DbBytesBefore, result.DbBytesAfter);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Arşivleme başarısız");
            try { log.Append("archive.error", Source, JsonSerializer.Serialize(new { keepDays, trigger, by, error = ex.Message })); }
            catch (Exception) { /* defter de yazılamıyorsa yapılacak bir şey yok */ }
        }
    }
}
