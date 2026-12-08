using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tests;

public sealed class SignatureTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);
    private const string Curl = @"C:\Windows\System32\curl.exe";

    [Theory]
    [InlineData(0, SignatureStatus.Valid)]
    [InlineData(unchecked((int)0x800B0100), SignatureStatus.Unsigned)]
    [InlineData(unchecked((int)0x80096010), SignatureStatus.Tampered)]
    [InlineData(unchecked((int)0x800B0109), SignatureStatus.Untrusted)]
    [InlineData(unchecked((int)0x800B0111), SignatureStatus.Untrusted)]
    [InlineData(unchecked((int)0x800B0101), SignatureStatus.Expired)]
    [InlineData(unchecked((int)0x80070005), SignatureStatus.Error)]
    public void Dogrulama_kodu_siniflandirilir(int hr, string expected) =>
        Assert.Equal(expected, SignatureStatus.Classify(hr));

    [Theory]
    [InlineData(@"C:\Windows\System32\curl.exe", true)]
    [InlineData(@"d:\araclar\x.exe", true)]
    [InlineData("pid:13248", false)]
    [InlineData("System", false)]
    [InlineData("git.exe", false)]
    [InlineData(@"\Device\HarddiskVolume3\x.exe", false)]
    public void Yalnizca_tam_yollar_dogrulanir(string path, bool expected) =>
        Assert.Equal(expected, SignatureCatalog.IsVerifiablePath(path));

    [Fact]
    public void Ayni_dosya_bir_kez_degisirse_yeniden_dogrulanir()
    {
        var c = new SignatureCatalog();
        Assert.True(c.NeedsCheck(Curl, 100, T0));
        c.MarkChecked(Curl, 100, T0);
        Assert.False(c.NeedsCheck(Curl, 100, T0));
        Assert.False(c.NeedsCheck(Curl.ToUpperInvariant(), 100, T0)); // Windows yolları büyük/küçük harf duyarsız
        Assert.True(c.NeedsCheck(Curl, 101, T0));                     // boyut değişti
        Assert.True(c.NeedsCheck(Curl, 100, T0.AddSeconds(1)));       // dosya güncellendi/kurcalandı
    }

    [Fact]
    public void Kayit_json_gidis_donus()
    {
        var s = new ImageSignature(SignatureStatus.Valid, "Microsoft Windows", "Microsoft Windows Production PCA 2011",
            true, "ab12", 518713, T0, null);
        Assert.Equal(s, ImageSignature.FromPayload(s.ToPayload()));
        Assert.Contains("\"signer\":\"Microsoft Windows\"", s.ToPayload());
        Assert.Null(ImageSignature.FromPayload("{bozuk"));
    }

    [Fact]
    public void Katalog_defterden_doldurulur_eksik_dosyalar_haric()
    {
        var path = Path.Combine(Path.GetTempPath(), $"pw-sig-{Guid.NewGuid():N}.db");
        try
        {
            using (var log = new EvidenceLog(path))
            {
                log.Append("image.signature", Curl, new ImageSignature(SignatureStatus.Valid, "Microsoft Windows", null, true, null, 100, T0, null).ToPayload());
                log.Append("process.start", Curl, "{}");
                log.Append("image.signature", @"C:\x\silinen.exe", new ImageSignature(SignatureStatus.Missing, null, null, false, null, 0, default, null).ToPayload());

                Assert.Equal(2, log.ReadByKind("image.signature").Count);

                var c = new SignatureCatalog();
                c.Load(log.ReadByKind("image.signature"));
                Assert.Equal(1, c.Count);
                Assert.False(c.NeedsCheck(Curl, 100, T0));
                Assert.Null(log.Verify()); // okuma zinciri bozmaz
            }
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + "*")) File.Delete(f);
        }
    }
}
