using System.Buffers.Binary;
using System.Text;

namespace PrivacyWindows.Core.Processes;

/// <summary>
/// Microsoft-Windows-Kernel-Process ProcessStart (olay 1, sürüm 3) ham verisinden exe yolunu ve paket adını okur.
/// Neden gerekli: TraceEvent bu olayı MandatoryLabel (SID) alanında ayrıştırmayı bırakıyor; arkasındaki
/// ImageName hiç gelmiyor (2026-12-07 şema kaydıyla doğrulandı). Yol olmayınca süreç Windows'a soruluyordu,
/// ama kısa ömürlü süreçler o ana kadar kapanmış oluyor ve defterde "pid:1234" kalıyordu.
/// </summary>
/// <remarks>
/// Düzen (manifest ProcessStartArgs_V3): ProcessID u32, ProcessSequenceNumber u64, CreateTime u64 (FILETIME),
/// ParentProcessID u32, ParentProcessSequenceNumber u64, SessionID u32, Flags u32, ProcessTokenElevationType u32,
/// ProcessTokenIsElevated u32, MandatoryLabel SID, ImageName UTF-16 (sıfır sonlu), ImageChecksum u32,
/// TimeDateStamp u32, PackageFullName UTF-16, PackageRelativeAppId UTF-16.
/// </remarks>
public static class ProcessStartPayload
{
    /// <summary>SID'den önceki sabit alanların toplam uzunluğu (bayt).</summary>
    public const int FixedPrefixLength = 48;

    /// <summary>
    /// Ham olay verisinden exe yolunu (ve varsa paket adını) okur.
    /// Düzen beklenenden farklıysa (yanlış SID, yol yok, bozuk metin) null döner; çağıran eski yönteme düşer.
    /// </summary>
    /// <param name="data">Olayın ham kullanıcı verisi.</param>
    /// <param name="expectedPid">Olay başlığındaki/alanındaki PID; ilk alanla eşleşmesi doğrulama içindir.</param>
    public static (string Image, string? PackageFullName)? TryParse(ReadOnlySpan<byte> data, int expectedPid)
    {
        if (data.Length < FixedPrefixLength + 8) return null;
        if (BinaryPrimitives.ReadInt32LittleEndian(data) != expectedPid) return null;

        // SID: Revision(1) SubAuthorityCount(1) IdentifierAuthority(6) SubAuthority(4 × n)
        var sid = data[FixedPrefixLength..];
        if (sid[0] != 1 || sid[1] > 15) return null;
        var sidLength = 8 + 4 * sid[1];
        if (sid.Length < sidLength) return null;

        var rest = sid[sidLength..];
        var image = ReadUtf16Z(rest, out var used);
        if (image is null || !LooksLikePath(image)) return null;
        rest = rest[used..];

        string? package = null;
        if (rest.Length >= 8)
        {
            var pkg = ReadUtf16Z(rest[8..], out _); // ImageChecksum + TimeDateStamp atlanır
            if (!string.IsNullOrEmpty(pkg)) package = pkg;
        }
        return (image, package);
    }

    /// <summary>Sıfır sonlu UTF-16 metni okur; sonlandırıcı yoksa null. <paramref name="used"/> sonlandırıcı dahil bayt.</summary>
    private static string? ReadUtf16Z(ReadOnlySpan<byte> span, out int used)
    {
        for (var i = 0; i + 1 < span.Length; i += 2)
        {
            if (span[i] == 0 && span[i + 1] == 0)
            {
                used = i + 2;
                return Encoding.Unicode.GetString(span[..i]);
            }
        }
        used = 0;
        return null;
    }

    /// <summary>"\Device\…\x.exe" ya da "C:\…" biçiminde, kontrol karakteri içermeyen yol mu?</summary>
    private static bool LooksLikePath(string s) =>
        s.Length is > 3 and < 4096 && s.Contains('\\') && !s.Any(char.IsControl);
}
