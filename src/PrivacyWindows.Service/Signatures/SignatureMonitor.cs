using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Service.Signatures;

/// <summary>
/// Çalışan programların exe dosyalarını imza açısından doğrular ve "image.signature" kaydı olarak deftere yazar:
/// kim imzalamış, imza geçerli mi, dosya imzadan sonra değiştirilmiş mi, dosyanın SHA-256 değeri.
/// Her dosya bir kez doğrulanır (boyut/zaman değişirse yeniden). Düşük öncelikli tek iş parçacığında çalışır;
/// süreç izlemeyi bekletmez. İnternete çıkmaz.
/// </summary>
public sealed class SignatureMonitor(EvidenceLog log, ILogger<SignatureMonitor> logger) : BackgroundService
{
    /// <summary>Bundan büyük dosyaların SHA-256'sı hesaplanmaz (disk/CPU yükü); imza yine doğrulanır.</summary>
    private const long MaxHashBytes = 512L * 1024 * 1024;
    private const string Kind = "image.signature";

    private readonly SignatureCatalog _catalog = new();
    private readonly Channel<string> _queue = Channel.CreateUnbounded<string>(new UnboundedChannelOptions { SingleReader = true });
    private readonly HashSet<string> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _pendingLock = new();

    /// <summary>
    /// Bir exe yolunu doğrulama kuyruğuna ekler. Hızlıdır ve bloklamaz; ETW iş parçacığından çağrılabilir.
    /// Doğrulanamayacak yollar ("pid:…" gibi) ve zaten kuyrukta olanlar atlanır.
    /// </summary>
    public void Enqueue(string path)
    {
        if (!SignatureCatalog.IsVerifiablePath(path)) return;
        lock (_pendingLock)
            if (!_pending.Add(path)) return;
        _queue.Writer.TryWrite(path);
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        try { _catalog.Load(log.ReadByKind(Kind)); }
        catch (Exception ex) { logger.LogError(ex, "Önceki imza kayıtları okunamadı"); }

        var thread = new Thread(() => Run(stoppingToken))
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = "PrivacyWindows-Signatures"
        };
        thread.Start();
        await Task.Run(() => thread.Join(), CancellationToken.None);
    }

    private void Run(CancellationToken ct)
    {
        var checkedCount = 0;
        try
        {
            while (_queue.Reader.WaitToReadAsync(ct).AsTask().GetAwaiter().GetResult())
            {
                while (_queue.Reader.TryRead(out var path))
                {
                    lock (_pendingLock) _pending.Remove(path);
                    try { if (Check(path)) checkedCount++; }
                    catch (Exception ex) { logger.LogWarning(ex, "İmza doğrulanamadı: {Path}", path); }
                }
            }
        }
        catch (OperationCanceledException) { /* normal kapanış */ }
        logger.LogInformation("İmza izleyici durdu ({Count} dosya doğrulandı)", checkedCount);
    }

    /// <summary>Dosyayı doğrular ve gerekiyorsa deftere yazar.</summary>
    /// <returns>Deftere kayıt yazıldıysa true.</returns>
    private bool Check(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists)
        {
            // Süreç başladı ama dosyası yok: başlar başlamaz kendini silen zararlılarda görülür. Kataloğa eklenmez.
            var missing = new ImageSignature(SignatureStatus.Missing, null, null, false, null, 0, default, null);
            log.Append(Kind, path, missing.ToPayload());
            return true;
        }

        var size = file.Length;
        var lastWrite = file.LastWriteTimeUtc;
        if (!_catalog.NeedsCheck(path, size, lastWrite)) return false;

        var result = AuthenticodeVerifier.Verify(path);
        var signature = new ImageSignature(
            SignatureStatus.Classify(result.HResult),
            result.Signer,
            result.Issuer,
            result.Catalog,
            size <= MaxHashBytes ? Sha256(path) : null,
            size,
            lastWrite,
            result.HResult == 0 ? null : $"0x{unchecked((uint)result.HResult):X8}");

        log.Append(Kind, path, signature.ToPayload());
        _catalog.MarkChecked(path, size, lastWrite);
        return true;
    }

    private static string? Sha256(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 81920, FileOptions.SequentialScan);
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }
}
