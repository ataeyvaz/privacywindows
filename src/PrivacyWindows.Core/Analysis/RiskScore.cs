using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Core.Analysis;

/// <summary>Risk düzeyi (skorun aralığı).</summary>
public enum RiskLevel
{
    /// <summary>0–24: dikkat çeken bir şey yok.</summary>
    Dusuk,
    /// <summary>25–59: bazı noktalar gözden geçirilmeli.</summary>
    Orta,
    /// <summary>60–100: ciddi şüphe/çoklu belirti.</summary>
    Yuksek
}

/// <summary>Skora katkı yapan tek bir neden.</summary>
/// <param name="Points">Eklenen puan.</param>
/// <param name="Reason">Düz Türkçe neden.</param>
public sealed record RiskComponent(int Points, string Reason);

/// <summary>Bir programın 0–100 gizlilik risk skoru ve nedenleri (açıklanabilir; kara kutu değil).</summary>
public sealed class RiskScore
{
    /// <summary>0–100 arası toplam puan.</summary>
    public int Score { get; init; }
    /// <summary>Düzey.</summary>
    public RiskLevel Level => Score >= 60 ? RiskLevel.Yuksek : Score >= 25 ? RiskLevel.Orta : RiskLevel.Dusuk;
    /// <summary>Düzeyin Türkçe adı.</summary>
    public string LevelName => Level switch { RiskLevel.Yuksek => "Yüksek", RiskLevel.Orta => "Orta", _ => "Düşük" };
    /// <summary>Puanı oluşturan nedenler (büyükten küçüğe).</summary>
    public IReadOnlyList<RiskComponent> Components { get; init; } = [];
}

/// <summary>
/// Program başına risk skoru hesaplar. Skor, programa ait bulgulardan ve imza durumundan türetilir:
/// Uyarı = 25, Dikkat = 10 puan (bulgular toplamı en çok 70), imza sorunu ayrıca eklenir.
/// Bilgi düzeyindeki bulgular puan getirmez. "Güvenilir imzalı = risksiz" varsayımı yoktur ama
/// bulgusu olmayan program doğal olarak düşük çıkar.
/// </summary>
public static class RiskScorer
{
    /// <summary>Bulgulardan gelen puanın üst sınırı.</summary>
    public const int FindingCap = 70;

    /// <summary>Tek bir programın skorunu hesaplar.</summary>
    /// <param name="prog">Program etkinliği.</param>
    /// <param name="findings">Bu programa ait bulgular (Program alanı eşleşenler).</param>
    /// <param name="signatureIssue">Mağaza paketi/kendi programımız hariç, imzası sorunlu mu?</param>
    public static RiskScore Score(ProgramActivity prog, IEnumerable<Finding> findings, bool signatureIssue)
    {
        var parts = new List<RiskComponent>();
        var fromFindings = 0;
        foreach (var f in findings)
        {
            var pts = f.Severity switch { Severity.Uyari => 25, Severity.Dikkat => 10, _ => 0 };
            if (pts == 0) continue;
            parts.Add(new RiskComponent(pts, f.Title));
            fromFindings += pts;
        }
        if (fromFindings > FindingCap)
        {
            var excess = fromFindings - FindingCap;
            parts.Add(new RiskComponent(-excess, "(üst sınır uygulandı)"));
        }
        var total = Math.Min(fromFindings, FindingCap);

        var status = prog.Signature?.Status;
        if (signatureIssue && (prog.Starts > 0 || prog.Flows > 0))
        {
            var pts = status == SignatureStatus.Tampered ? 40 : 10;
            parts.Add(new RiskComponent(pts, status == SignatureStatus.Tampered ? "Dosya imzadan sonra değiştirilmiş" : "İmzasız/doğrulanamayan program"));
            total += pts;
        }

        return new RiskScore
        {
            Score = Math.Clamp(total, 0, 100),
            Components = parts.OrderByDescending(c => c.Points).ToList()
        };
    }
}
