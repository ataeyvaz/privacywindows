using System.Runtime.InteropServices;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Service.Session;

/// <summary>
/// Konsol oturumunun ekranının kilitli olup olmadığını izler ve değişimleri deftere yazar
/// ("session.lock" / "session.unlock"). Analiz bunu "ekran kilitliyken kamera/mikrofon/konum kullanıldı"
/// kuralı için kullanır: kullanıcı başında değilken erişim, başındayken erişimden çok daha şüphelidir.
/// Windows servislere kilit olayını doğrudan bildirmediği için WTS bilgisi 10 saniyede bir okunur
/// (tek, çok hafif bir sistem çağrısı; yalnızca durum değişince kayıt yazılır).
/// Yazılan veri yalnızca "kilit/açıldı" bilgisidir; kullanıcı adı, ekran içeriği ya da tuş bilgisi içermez.
/// </summary>
public sealed class SessionMonitor(EvidenceLog log, ILogger<SessionMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);
    private const int WtsSessionInfoEx = 25;
    private const int LockedFlag = 0; // WTS_SESSIONSTATE_LOCK (Windows 8+)
    private const int UnlockedFlag = 1; // WTS_SESSIONSTATE_UNLOCK

    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);

    /// <summary>Konsol oturumu kilitli mi? true/false; okunamazsa (oturum yok vb.) null.</summary>
    public static bool? IsConsoleLocked()
    {
        var id = WTSGetActiveConsoleSessionId();
        if (id == 0xFFFFFFFF) return null;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, id, WtsSessionInfoEx, out var buf, out var bytes) || buf == IntPtr.Zero) return null;
        try
        {
            if (bytes < 20) return null;
            // WTSINFOEX: Level(4) + 4 bayt hizalama | SessionId(4) SessionState(4) SessionFlags(4) ... (canlı doğrulandı:
            // ofset 8 = oturum no, 12 = durum (0 = aktif), 16 = kilit bayrağı).
            var flags = Marshal.ReadInt32(buf, 16);
            return flags switch { LockedFlag => true, UnlockedFlag => false, _ => null };
        }
        finally { WTSFreeMemory(buf); }
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        // Başlangıç: defterdeki son oturum kaydı hâlâ geçerli sayılır; gerçek durum farklıysa aşağıda düzeltici kayıt yazılır
        // (ör. kilitliyken servis yeniden başladıysa ya da eski kayıt hatalıysa kilit sonsuza dek "açık" kalmasın).
        bool? last = null;
        try
        {
            using var reader = new EvidenceReader(log.DatabasePath);
            last = reader.ReadRecent(1, ["session."]).FirstOrDefault()?.Kind switch { "session.lock" => true, "session.unlock" => false, _ => null };
        }
        catch (Exception ex) { logger.LogWarning(ex, "Önceki oturum kaydı okunamadı"); }
        var first = true;
        using var timer = new PeriodicTimer(Interval);
        try
        {
            do
            {
                try
                {
                    var now = IsConsoleLocked();
                    if (now is { } state && state != last)
                    {
                        // İlk okumada kilitli değilse yazma: yalnızca kilitli başlangıç ve değişimler kayda değer.
                        if (last is not null || state)
                            log.Append(state ? "session.lock" : "session.unlock", "PrivacyWindows.Service",
                                System.Text.Json.JsonSerializer.Serialize(new { atStart = first, correction = first && last is not null }));
                        last = state;
                    }
                    if (now is not null) first = false;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Oturum kilit durumu okunamadı");
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) { /* kapanıyor */ }
    }
}
