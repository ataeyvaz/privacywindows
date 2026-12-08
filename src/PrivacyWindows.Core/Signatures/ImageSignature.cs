using System.Text.Json;
using System.Text.Json.Serialization;

namespace PrivacyWindows.Core.Signatures;

/// <summary>
/// Bir exe/dll dosyasının imza doğrulama sonucu. Deftere "image.signature" kaydı olarak yazılır
/// (kaynak = dosya yolu). "Microsoft imzalı = güvenli" varsayımı yoktur; bu yalnızca kimin yayımladığını söyler.
/// </summary>
/// <param name="Status">Durum: <see cref="SignatureStatus"/> sabitlerinden biri.</param>
/// <param name="Signer">İmzalayan (sertifikadaki ad, ör. "Google LLC"); imza yoksa null.</param>
/// <param name="Issuer">Sertifikayı veren kuruluş; imza yoksa null.</param>
/// <param name="Catalog">İmza dosyanın içinde değil, Windows katalog dosyasında mı (sistem dosyalarında yaygın).</param>
/// <param name="Sha256">Dosya içeriğinin SHA-256 değeri (çok büyükse ya da okunamazsa null).</param>
/// <param name="Size">Dosya boyutu (bayt).</param>
/// <param name="LastWriteUtc">Dosyanın son değişme zamanı.</param>
/// <param name="ErrorCode">Doğrulama sonucu ham kodu (ör. "0x800B0100"); başarılıysa null.</param>
public sealed record ImageSignature(
    string Status, string? Signer, string? Issuer, bool Catalog,
    string? Sha256, long Size, DateTime LastWriteUtc, string? ErrorCode)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    /// <summary>Defter kaydı için JSON.</summary>
    public string ToPayload() => JsonSerializer.Serialize(this, Json);

    /// <summary>Defterdeki JSON'dan geri okur; bozuksa null.</summary>
    public static ImageSignature? FromPayload(string payload)
    {
        try { return JsonSerializer.Deserialize<ImageSignature>(payload, Json); }
        catch (JsonException) { return null; }
    }
}

/// <summary>İmza durumu sabitleri ve Windows doğrulama kodlarının sınıflandırılması.</summary>
public static class SignatureStatus
{
    /// <summary>İmza geçerli, zincir güvenilir bir köke bağlı.</summary>
    public const string Valid = "valid";
    /// <summary>İmza yok (dosyada da katalogda da).</summary>
    public const string Unsigned = "unsigned";
    /// <summary>İmza var ama dosya imzalandıktan sonra değiştirilmiş: en şüpheli durum.</summary>
    public const string Tampered = "tampered";
    /// <summary>İmza var ama sertifika zinciri güvenilir değil ya da açıkça güvenilmez işaretli.</summary>
    public const string Untrusted = "untrusted";
    /// <summary>Sertifika süresi dolmuş ve zaman damgası yok.</summary>
    public const string Expired = "expired";
    /// <summary>Dosya bulunamadı: süreç başladıktan hemen sonra silinmiş olabilir (zararlılarda görülür).</summary>
    public const string Missing = "missing";
    /// <summary>Başka bir hata (kod ErrorCode alanında).</summary>
    public const string Error = "error";

    /// <summary>WinVerifyTrust dönüş kodunu duruma çevirir.</summary>
    public static string Classify(int hresult) => unchecked((uint)hresult) switch
    {
        0 => Valid,
        0x800B0100 or 0x800B0003 or 0x800B0001 => Unsigned,   // TRUST_E_NOSIGNATURE, SUBJECT_FORM_UNKNOWN, PROVIDER_UNKNOWN
        0x80096010 or 0x80096019 => Tampered,                 // TRUST_E_BAD_DIGEST, TRUST_E_BASIC_CONSTRAINTS
        0x800B0109 or 0x800B010A or 0x800B0111 or 0x800B010C or 0x80096004 => Untrusted, // UNTRUSTEDROOT, CHAINING, EXPLICIT_DISTRUST, REVOKED, CERT_SIGNATURE
        0x800B0101 => Expired,                                 // CERT_E_EXPIRED
        _ => Error
    };
}

/// <summary>
/// Hangi dosyaların zaten doğrulandığını tutar: her yol bir kez doğrulanır; boyut ya da değişme zamanı
/// farklıysa (güncelleme ya da kurcalama) yeniden doğrulanır. Servis yeniden başlayınca defterden doldurulur,
/// böylece her açılışta aynı kayıtlar tekrar yazılmaz. İş parçacığı güvenlidir.
/// </summary>
public sealed class SignatureCatalog
{
    private readonly Dictionary<string, (long Size, DateTime LastWriteUtc)> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    /// <summary>Kayıtlı dosya sayısı.</summary>
    public int Count { get { lock (_lock) return _seen.Count; } }

    /// <summary>Doğrulanabilecek bir yol mu? ("pid:…", "System", sürücüsüz adlar hariç.)</summary>
    public static bool IsVerifiablePath(string path) =>
        path.Length > 3 && path[1] == ':' && path[2] == '\\' && char.IsAsciiLetter(path[0]);

    /// <summary>Defterdeki eski "image.signature" kayıtlarıyla doldurur.</summary>
    public void Load(IEnumerable<(string Source, string Payload)> records)
    {
        foreach (var (source, payload) in records)
        {
            if (ImageSignature.FromPayload(payload) is { } s && s.Status != SignatureStatus.Missing)
                lock (_lock) _seen[source] = (s.Size, s.LastWriteUtc);
        }
    }

    /// <summary>Bu dosya (bu boyut ve zamanla) doğrulanmalı mı?</summary>
    public bool NeedsCheck(string path, long size, DateTime lastWriteUtc)
    {
        lock (_lock)
            return !_seen.TryGetValue(path, out var known) || known.Size != size || known.LastWriteUtc != lastWriteUtc;
    }

    /// <summary>Doğrulandı olarak işaretler.</summary>
    public void MarkChecked(string path, long size, DateTime lastWriteUtc)
    {
        lock (_lock) _seen[path] = (size, lastWriteUtc);
    }
}
