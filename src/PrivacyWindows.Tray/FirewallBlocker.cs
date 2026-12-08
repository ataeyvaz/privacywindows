using System.Diagnostics;

namespace PrivacyWindows.Tray;

/// <summary>
/// Bir programın giden internet bağlantısını Windows Güvenlik Duvarı kuralıyla keser / yeniden açar.
/// Değişiklik her seferinde UAC (yönetici onayı) ister; servise yeni bir yetkili kanal AÇILMAZ, böylece standart bir kullanıcı
/// güvenlik duvarını izinsiz değiştiremez. Kural adı "PrivacyWindows Engel - &lt;yol&gt;" olduğundan Windows Güvenlik Duvarı
/// arayüzünden de görülüp silinebilir. Windows klasöründeki programlar ve PrivacyWindows'un kendisi engellenemez.
/// </summary>
internal static class FirewallBlocker
{
    private const string RulePrefix = "PrivacyWindows Engel - ";

    /// <summary>Program engellenebilir mi? Değilse nedenini verir.</summary>
    public static bool CanBlock(string exePath, out string reason)
    {
        reason = "";
        if (!Path.IsPathFullyQualified(exePath) || !exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(exePath))
        { reason = "Bu program engellenemez: tam yolu bilinen, var olan bir .exe değil."; return false; }
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (exePath.StartsWith(win + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        { reason = "Windows'un kendi programları engellenemez (sistem kararsız hale gelebilir)."; return false; }
        if (Path.GetFileName(exePath).StartsWith("PrivacyWindows.", StringComparison.OrdinalIgnoreCase))
        { reason = "PrivacyWindows kendini engelleyemez."; return false; }
        return true;
    }

    /// <summary>Bu program için PrivacyWindows engel kuralı var mı? (okuma yönetici istemez)</summary>
    public static bool IsBlocked(string exePath)
    {
        try
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t is null) return false;
            dynamic policy = Activator.CreateInstance(t)!;
            var name = RulePrefix + exePath;
            foreach (dynamic rule in policy.Rules)
                if (string.Equals((string)rule.Name, name, StringComparison.OrdinalIgnoreCase) && (bool)rule.Enabled) return true;
        }
        catch (Exception) { /* okunamadı: engelli değil say */ }
        return false;
    }

    /// <summary>
    /// Engeli ekler (block=true) ya da kaldırır (false). UAC penceresi çıkar; kullanıcı reddederse false döner.
    /// </summary>
    public static bool Apply(string exePath, bool block)
    {
        var name = RulePrefix + exePath;
        // Yol ve ad PowerShell'e tek tırnaklı değişmez dize olarak verilir (tek tırnak ikilenir): komut enjeksiyonu yok.
        static string Q(string s) => "'" + s.Replace("'", "''") + "'";
        var script = block
            ? $"New-NetFirewallRule -DisplayName {Q(name)} -Direction Outbound -Action Block -Program {Q(exePath)} -Profile Any | Out-Null"
            : $"Remove-NetFirewallRule -DisplayName {Q(name)}";
        try
        {
            var psi = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);
            using var p = Process.Start(psi);
            p?.WaitForExit(30_000);
            return p is { ExitCode: 0 };
        }
        catch (System.ComponentModel.Win32Exception) { return false; } // UAC reddedildi
    }
}
