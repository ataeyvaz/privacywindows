using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace PrivacyWindows.Tray;

/// <summary>
/// Alan adı engeli: Windows "hosts" dosyasında PrivacyWindows'a ait işaretli bir bölüm yönetir; engellenen alan adı
/// 0.0.0.0 / :: adresine yönlendirilir, böylece HİÇBİR program o adrese bağlanamaz (içerik okunmaz, yalnızca ad çözümü kesilir).
/// Dosyayı değiştirmek yönetici ister: her değişiklik UAC'li ayrı bir PowerShell ile yapılır, servise yetkili kanal açılmaz.
/// Sınırlar: hosts yalnızca TAM alan adını eşler (alt alan adları ayrı eklenmelidir); programın kendi içine gömülü IP ile
/// ya da şifreli DNS (DoH) ile bağlanması bu engeli aşar; güncelleme kategorisi ve yerel adlar engellenemez.
/// Bölüm hosts içinde görünür olduğundan Not Defteri ile de silinebilir.
/// </summary>
internal static class HostsBlocker
{
    private const string Begin = "# PrivacyWindows BEGIN (bu bölümü Programlar sekmesinden yönetin)";
    private const string End = "# PrivacyWindows END";
    private static readonly Regex Valid = new(@"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", RegexOptions.Compiled);

    private static string HostsPath => Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    /// <summary>Alan adı engellenebilir mi? Değilse nedenini verir.</summary>
    public static bool CanBlock(string domain, out string reason)
    {
        reason = "";
        var d = Normalize(domain);
        if (!Valid.IsMatch(d)) { reason = "Geçerli bir alan adı değil."; return false; }
        if (Core.Analysis.TrackerList.Classify(d) is { Category: Core.Analysis.TrackerCategory.Guncelleme })
        { reason = "Güncelleme sunucuları engellenemez (güvenlik yamaları kesilir)."; return false; }
        return true;
    }

    /// <summary>Alan adını küçük harfe çevirip boşluk ve sondaki noktayı atar.</summary>
    public static string Normalize(string d) => d.Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>Şu an engelli alan adları (okuma yönetici istemez).</summary>
    public static HashSet<string> Blocked()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            var inside = false;
            foreach (var line in File.ReadLines(HostsPath))
            {
                var t = line.Trim();
                if (t == Begin) { inside = true; continue; }
                if (t == End) { inside = false; continue; }
                if (!inside) continue;
                var parts = t.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && parts[0] == "0.0.0.0" && Valid.IsMatch(parts[1])) set.Add(parts[1]);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return set;
    }

    /// <summary>
    /// Engelli listesini verilen kümeyle değiştirir (UAC ister). Geçersiz/engellenemez adlar sessizce alınmaz.
    /// Kullanıcı UAC'yi reddederse ya da işlem başarısızsa false.
    /// </summary>
    public static bool Apply(IEnumerable<string> domains)
    {
        var list = domains.Select(Normalize).Where(d => CanBlock(d, out _)).Distinct().Order(StringComparer.Ordinal).ToList();
        // Alan adları yukarıdaki katı desenden geçti (yalnızca harf/rakam/nokta/tire); yine de tek tırnaklı değişmez dize olarak verilir.
        var arr = list.Count == 0 ? "@()" : "@(" + string.Join(",", list.Select(d => "'" + d + "'")) + ")";
        var script = $$"""
            $p = Join-Path $env:windir 'System32\drivers\etc\hosts'
            $b = '{{Begin}}'; $e = '{{End}}'; $d = {{arr}}
            $keep = New-Object System.Collections.Generic.List[string]; $in = $false
            foreach ($l in [IO.File]::ReadAllLines($p)) {
              if ($l.Trim() -eq $b) { $in = $true; continue }
              if ($l.Trim() -eq $e) { $in = $false; continue }
              if (-not $in) { $keep.Add($l) }
            }
            while ($keep.Count -gt 0 -and $keep[$keep.Count-1].Trim() -eq '') { $keep.RemoveAt($keep.Count-1) }
            if ($d.Count -gt 0) {
              $keep.Add(''); $keep.Add($b)
              foreach ($x in $d) { $keep.Add("0.0.0.0 $x"); $keep.Add(":: $x") }
              $keep.Add($e)
            }
            [IO.File]::WriteAllLines($p, $keep, (New-Object Text.UTF8Encoding($false)))
            ipconfig /flushdns | Out-Null
            """;
        try
        {
            var psi = new ProcessStartInfo("powershell.exe") { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-EncodedCommand");
            psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
            using var proc = Process.Start(psi);
            proc?.WaitForExit(30_000);
            return proc is { ExitCode: 0 } && Blocked().SetEquals(list);
        }
        catch (System.ComponentModel.Win32Exception) { return false; } // UAC reddedildi
    }
}
