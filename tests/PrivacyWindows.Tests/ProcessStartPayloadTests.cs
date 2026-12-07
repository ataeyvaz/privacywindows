using System.Text;
using PrivacyWindows.Core.Processes;

namespace PrivacyWindows.Tests;

public sealed class ProcessStartPayloadTests
{
    private const string Curl = @"\Device\HarddiskVolume3\Windows\System32\curl.exe";

    /// <summary>Manifest düzeninde (ProcessStartArgs_V3) sentetik olay verisi üretir.</summary>
    private static byte[] Build(int pid, string image, string package = "", byte sidRevision = 1, int subAuthorities = 4)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write(pid); w.Write(19218UL); w.Write(134411308697742891L);   // ProcessID, SeqNo, CreateTime
        w.Write(10784); w.Write(222UL);                                  // ParentProcessID, ParentSeqNo
        w.Write(1); w.Write(0); w.Write(1); w.Write(1);                  // SessionID, Flags, ElevationType, IsElevated
        w.Write(sidRevision); w.Write((byte)subAuthorities);             // SID: S-1-16-8192 benzeri
        w.Write(new byte[] { 0, 0, 0, 0, 0, 16 });
        for (var i = 0; i < subAuthorities; i++) w.Write(8192);
        w.Write(Encoding.Unicode.GetBytes(image + "\0"));
        w.Write(0x1234); w.Write(0x5678);                                // ImageChecksum, TimeDateStamp
        w.Write(Encoding.Unicode.GetBytes(package + "\0"));
        w.Write(Encoding.Unicode.GetBytes("\0"));                        // PackageRelativeAppId
        return ms.ToArray();
    }

    [Fact]
    public void Ham_veriden_exe_yolu_okunur()
    {
        var r = ProcessStartPayload.TryParse(Build(9640, Curl), 9640);
        Assert.NotNull(r);
        Assert.Equal(Curl, r.Value.Image);
        Assert.Null(r.Value.PackageFullName);
    }

    [Fact]
    public void Paket_adi_varsa_okunur()
    {
        var r = ProcessStartPayload.TryParse(Build(5, @"C:\Program Files\WindowsApps\x\app.exe", "Claude_1.0_x64__abc", subAuthorities: 1), 5);
        Assert.Equal("Claude_1.0_x64__abc", r?.PackageFullName);
    }

    [Fact]
    public void Pid_uyusmazsa_reddedilir() =>
        Assert.Null(ProcessStartPayload.TryParse(Build(9640, Curl), 1234));

    [Fact]
    public void Gecersiz_SID_reddedilir() =>
        Assert.Null(ProcessStartPayload.TryParse(Build(9640, Curl, sidRevision: 7), 9640));

    [Fact]
    public void Yol_gibi_gorunmeyen_metin_reddedilir() =>
        Assert.Null(ProcessStartPayload.TryParse(Build(9640, "abc"), 9640));

    [Fact]
    public void Kesik_veri_reddedilir()
    {
        var data = Build(9640, Curl);
        Assert.Null(ProcessStartPayload.TryParse(data.AsSpan(0, 60), 9640));
        Assert.Null(ProcessStartPayload.TryParse(ReadOnlySpan<byte>.Empty, 9640));
    }
}
