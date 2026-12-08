namespace PrivacyWindows.Core.Analysis;

/// <summary>Günlük özet balonunun metnini üretir (saf mantık, testli).</summary>
public static class DailySummary
{
    /// <summary>
    /// Son dönemin analizinden kısa başlık + metin çıkarır.
    /// </summary>
    /// <param name="r">Analiz sonucu (genelde son 24 saat).</param>
    public static (string Title, string Text) Build(ActivityReport r)
    {
        var warn = r.Findings.Count(f => f.Severity == Severity.Uyari);
        var note = r.Findings.Count(f => f.Severity == Severity.Dikkat);
        var title = warn > 0 ? $"Günlük özet: {warn} UYARI" : note > 0 ? $"Günlük özet: {note} dikkat noktası" : "Günlük özet: sorun yok";
        var parts = new List<string>
        {
            $"Son 24 saat: {r.ProcessStarts:N0} program çalıştı, {Evidence.EventSummary.Bytes(r.TotalOut)} gönderildi."
        };
        if (r.Access.Count > 0) parts.Add($"Kamera/mikrofon/konum: {r.Access.Count} oturum.");
        if (r.Health.Gaps.Count > 0) parts.Add($"İzleme kesintisi: {ActivityAnalyzer.Dur(r.Health.Downtime)}.");
        var top = r.Programs.Values.Where(p => !p.Image.StartsWith("pid:", StringComparison.Ordinal))
            .OrderByDescending(p => p.Risk.Score).FirstOrDefault();
        if (top is { Risk.Score: > 0 }) parts.Add($"En yüksek risk: {top.Name} ({top.Risk.Score}/100).");
        return (title, string.Join(" ", parts));
    }
}
