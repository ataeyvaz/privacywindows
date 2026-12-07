using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using PrivacyWindows.Core.Processes;

namespace PrivacyWindows.Service.Etw;

/// <summary>
/// Süreçlerin exe yolunu Windows API ile bulan yardımcılar.
/// Çekirdek olayları yolu "\Device\HarddiskVolume3\…" biçiminde verir; bunu "C:\…" biçimine çeviririz.
/// </summary>
public static class NativeProcess
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int QueryDosDevice(string deviceName, StringBuilder target, int max);

    private static Dictionary<string, string>? _deviceMap;

    /// <summary>
    /// Çalışan bir sürecin tam exe yolunu döndürür; erişilemezse null.
    /// </summary>
    public static string? ImagePath(int pid)
    {
        var h = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// "\Device\HarddiskVolume3\Windows\x.exe" → "C:\Windows\x.exe". Eşleşme yoksa olduğu gibi döner.
    /// </summary>
    public static string FromDevicePath(string path)
    {
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return path;
        _deviceMap ??= BuildDeviceMap();
        foreach (var (device, drive) in _deviceMap)
        {
            if (path.StartsWith(device + @"\", StringComparison.OrdinalIgnoreCase))
                return drive + path[device.Length..];
        }
        return path;
    }

    /// <summary>Sürücü harfi eşlemesini yeniden okur (yeni disk/USB takılınca çağrılabilir).</summary>
    public static void RefreshDeviceMap() => _deviceMap = BuildDeviceMap();

    private static Dictionary<string, string> BuildDeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(512);
        for (var c = 'A'; c <= 'Z'; c++)
        {
            var drive = $"{c}:";
            sb.Clear();
            if (QueryDosDevice(drive, sb, 512) > 0)
            {
                var device = sb.ToString().Split('\0')[0];
                if (device.Length > 0) map[device] = drive;
            }
        }
        return map;
    }

    /// <summary>
    /// Servis açıldığında zaten çalışan süreçleri tabloya doldurur (ETW yalnızca yeni başlayanları bildirir).
    /// </summary>
    /// <returns>Eklenen süreç sayısı.</returns>
    public static int Snapshot(ProcessTable table)
    {
        var n = 0;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                var image = ImagePath(p.Id) ?? (p.Id is 0 or 4 ? "System" : p.ProcessName);
                DateTime? start = null;
                try { start = p.StartTime.ToUniversalTime(); } catch { /* erişim yok */ }
                table.Add(new ProcessInfo(p.Id, image, 0, start, null));
                n++;
            }
        }
        return n;
    }
}
