namespace PrivacyWindows.Core.Processes;

/// <summary>
/// Çalışan bir sürecin bilinen bilgileri.
/// </summary>
/// <param name="Pid">Süreç kimliği.</param>
/// <param name="Image">Exe yolu (bulunamazsa "pid:1234").</param>
/// <param name="ParentPid">Üst süreç kimliği (bilinmiyorsa 0).</param>
/// <param name="StartUtc">Başlama zamanı (bilinmiyorsa null).</param>
/// <param name="PackageFullName">Mağaza uygulamasıysa paket adı.</param>
public sealed record ProcessInfo(int Pid, string Image, int ParentPid, DateTime? StartUtc, string? PackageFullName);

/// <summary>
/// PID → süreç bilgisi tablosu. Ağ ve DNS olayları yalnızca PID taşır; hangi programın
/// yaptığını bu tablodan buluruz. İş parçacığı güvenlidir.
/// Süreç bittikten sonra da kısa süre tutulur: geç gelen ağ olayları doğru programa yazılsın.
/// </summary>
public sealed class ProcessTable
{
    private const int MaxExited = 2048;

    private readonly Dictionary<int, ProcessInfo> _live = [];
    private readonly Dictionary<int, ProcessInfo> _exited = [];
    private readonly Lock _lock = new();

    /// <summary>Şu an tabloda bulunan canlı süreç sayısı.</summary>
    public int Count { get { lock (_lock) return _live.Count; } }

    /// <summary>Çalışan süreçlerin farklı exe yolları (ör. açılışta imza doğrulamaya göndermek için).</summary>
    public List<string> LiveImages() { lock (_lock) return [.. _live.Values.Select(p => p.Image).Distinct(StringComparer.OrdinalIgnoreCase)]; }

    /// <summary>Süreci ekler ya da (PID yeniden kullanıldıysa) günceller.</summary>
    public void Add(ProcessInfo info)
    {
        lock (_lock)
        {
            _exited.Remove(info.Pid);
            _live[info.Pid] = info;
        }
    }

    /// <summary>
    /// Süreci bitmiş olarak işaretler ve bilgisini döndürür (tabloda yoksa null).
    /// </summary>
    public ProcessInfo? Remove(int pid)
    {
        lock (_lock)
        {
            if (!_live.Remove(pid, out var info)) return null;
            if (_exited.Count >= MaxExited) _exited.Clear();
            _exited[pid] = info;
            return info;
        }
    }

    /// <summary>PID'in bilgisini döndürür; bilinmiyorsa null.</summary>
    public ProcessInfo? Get(int pid)
    {
        lock (_lock)
            return _live.TryGetValue(pid, out var p) ? p : _exited.GetValueOrDefault(pid);
    }

    /// <summary>PID'in exe yolunu döndürür; bilinmiyorsa "pid:1234" (0 ve 4 için "System").</summary>
    public string ImageOf(int pid) =>
        Get(pid)?.Image ?? (pid is 0 or 4 ? "System" : $"pid:{pid}");
}
