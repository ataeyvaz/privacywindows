using System.Diagnostics;
using Microsoft.Win32;

namespace PrivacyWindows.Tray;

/// <summary>
/// İzin işlemleri: Mağaza (paketli) uygulamaların iznini kullanıcı kaydında kapatma/açma, programı kapatma, Windows gizlilik ayarlarını açma.
/// Yönetici gerekmez (yalnızca kullanıcının kendi kaydı ve kendi süreçleri). Klasik masaüstü programları için Windows program bazlı
/// izin tutmaz (tek genel anahtar vardır); bu yüzden onlar için yalnızca "programı kapat" ve "ayarları aç" sunulur.
/// </summary>
internal static class PermissionTools
{
    private const string Store = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    /// <summary>Mağaza uygulamasının (paket adı) iznini ayarlar; Value = "Allow"/"Deny". Başarılıysa true.</summary>
    public static bool SetPackagedPermission(string capability, string packageName, bool allow)
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey($@"{Store}\{capability}\{packageName}", writable: true);
            if (k is null) return false;
            k.SetValue("Value", allow ? "Allow" : "Deny", RegistryValueKind.String);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return false; }
    }

    /// <summary>Verilen exe yolundaki çalışan süreçleri kapatır (yalnızca bu kullanıcının erişebildikleri). Kapatılan süreç sayısı.</summary>
    public static int CloseProgram(string exePath)
    {
        var closed = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!string.Equals(p.MainModule?.FileName, exePath, StringComparison.OrdinalIgnoreCase)) continue;
                p.Kill(entireProcessTree: false);
                closed++;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException) { /* erişilemeyen süreç */ }
            finally { p.Dispose(); }
        }
        return closed;
    }

    /// <summary>Yeteneğin Windows gizlilik ayarları sayfasını açar.</summary>
    public static void OpenPrivacySettings(string capability)
    {
        var page = capability switch
        {
            "webcam" => "privacy-webcam",
            "microphone" => "privacy-microphone",
            "location" => "privacy-location",
            "broadFileSystemAccess" => "privacy-broadfilesystemaccess",
            "contacts" => "privacy-contacts",
            "userNotificationListener" => "privacy-notifications",
            _ => "privacy"
        };
        Process.Start(new ProcessStartInfo("ms-settings:" + page) { UseShellExecute = true });
    }
}
