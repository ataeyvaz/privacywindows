using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace PrivacyWindows.Service.Capability;

/// <summary>
/// Bir kayıt defteri anahtarındaki (alt anahtarlar dahil) değişiklikleri Windows bildirimiyle izler.
/// Polling yapmaz: değişiklik olana kadar hiç CPU kullanmaz (RegNotifyChangeKeyValue).
/// Bildirim tek seferliktir; her tetiklenmede yeniden kurulur.
/// </summary>
public sealed class RegistryChangeWatcher : IDisposable
{
    private const uint RegNotifyChangeName = 0x1;
    private const uint RegNotifyChangeLastSet = 0x4;
    private const uint RegNotifyThreadAgnostic = 0x10000000;

    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(
        SafeRegistryHandle hKey, bool bWatchSubtree, uint dwNotifyFilter, SafeWaitHandle hEvent, bool fAsynchronous);

    private readonly RegistryKey _key;
    private readonly AutoResetEvent _signal = new(false);
    private readonly Action _onChange;
    private readonly Lock _lock = new();
    private RegisteredWaitHandle? _wait;
    private bool _disposed;

    /// <summary>
    /// İzleme kurulamadıysa ya da anahtar artık yoksa (ör. kullanıcı oturumu kapandı) true.
    /// Sahibi bu durumda nesneyi atıp gerekirse yenisini oluşturur.
    /// </summary>
    public bool Failed { get; private set; }

    private RegistryChangeWatcher(RegistryKey key, Action onChange)
    {
        _key = key;
        _onChange = onChange;
    }

    /// <summary>
    /// Verilen anahtar için izlemeyi başlatır. Anahtarın sahipliği bu nesneye geçer.
    /// </summary>
    /// <param name="key">İzlenecek açık anahtar.</param>
    /// <param name="onChange">Değişiklikte çağrılır (iş parçacığı havuzundan; kısa tutulmalı).</param>
    public static RegistryChangeWatcher Start(RegistryKey key, Action onChange)
    {
        var w = new RegistryChangeWatcher(key, onChange);
        w.Arm();
        return w;
    }

    private void Arm()
    {
        lock (_lock)
        {
            if (_disposed) return;
            int rc;
            try
            {
                rc = RegNotifyChangeKeyValue(_key.Handle, bWatchSubtree: true,
                    RegNotifyChangeName | RegNotifyChangeLastSet | RegNotifyThreadAgnostic,
                    _signal.SafeWaitHandle, fAsynchronous: true);
            }
            catch (ObjectDisposedException) { rc = -1; }

            if (rc != 0) { Failed = true; return; }

            _wait = ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => OnSignaled(), null,
                Timeout.Infinite, executeOnlyOnce: true);
        }
    }

    private void OnSignaled()
    {
        // Önce yeniden kur, sonra haber ver: aradaki değişiklik kaçmasın.
        Arm();
        if (!_disposed) _onChange();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
            _wait?.Unregister(null);
            // Anahtarı kapatmak bekleyen bildirimi de iptal eder ve kovan tutamacını bırakır
            // (kullanıcı oturumu kapatırken profilin boşaltılmasını engellememek için önemli).
            _key.Dispose();
            _signal.Dispose();
        }
    }
}
