namespace PrivacyWindows.Core.Evidence;

/// <summary>
/// Kanıt defterine yazılan tek bir olay.
/// Hash, bir önceki kaydın hash'i ile bu kaydın içeriğinden hesaplanır;
/// böylece aradan kayıt silinmesi ya da değiştirilmesi zincirin kırılmasıyla fark edilir.
/// </summary>
/// <param name="Id">Defterdeki sıra numarası (1'den başlar).</param>
/// <param name="TimestampUtcTicks">Olay zamanı, UTC tick (100 ns hassasiyet).</param>
/// <param name="Kind">Olay türü, örn. "service.start", "camera.open", "net.connect".</param>
/// <param name="Source">Olayı üreten program/servis (exe yolu ya da paket adı).</param>
/// <param name="Payload">Olay ayrıntısı (JSON metni).</param>
/// <param name="PrevHash">Önceki kaydın hash'i (ilk kayıt için 64 sıfır).</param>
/// <param name="Hash">Bu kaydın SHA-256 hash'i (hex).</param>
public sealed record EvidenceEvent(
    long Id,
    long TimestampUtcTicks,
    string Kind,
    string Source,
    string Payload,
    string PrevHash,
    string Hash);
