using System.Security.Cryptography;
using System.Text;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Service;
using PrivacyWindows.Service.Alerts;
using PrivacyWindows.Service.Capability;
using PrivacyWindows.Service.Etw;
using PrivacyWindows.Service.Persistence;
using PrivacyWindows.Service.Retention;
using PrivacyWindows.Service.Session;
using PrivacyWindows.Service.Signatures;

// Windows servisi olarak çalışır (LocalSystem, açılışta otomatik başlar).
// Konsoldan çalıştırılırsa (geliştirme, calistir.bat) normal uygulama gibi davranır.
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "PrivacyWindows");

// Kanıt defteri: varsayılan C:\ProgramData\PrivacyWindows\evidence.db — yalnızca yerel.
// Geliştirmede "--DataDir=<klasör> --Instance=dev" ile ayrı defter ve ayrı ETW oturumu kullanılır;
// böylece kurulu servisin defterine ikinci bir yazar karışmaz.
var dataDir = builder.Configuration["DataDir"]
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PrivacyWindows");
Directory.CreateDirectory(dataDir);
var dbPath = Path.GetFullPath(Path.Combine(dataDir, "evidence.db"));

// Aynı deftere iki süreç yazarsa hash zinciri dallanır. Defter başına tek yazar: sistem geneli kilit.
var lockName = @"Global\PrivacyWindows-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dbPath.ToUpperInvariant())))[..16];
using var singleWriter = new Mutex(initiallyOwned: true, lockName, out var acquired);
if (!acquired)
{
    Console.Error.WriteLine($"Bu deftere zaten başka bir PrivacyWindows yazıyor: {dbPath}");
    return 1;
}

builder.Services.AddSingleton(_ => new EvidenceLog(dbPath));
// İmza doğrulayıcı hem arka plan servisi hem de EtwMonitor'un kuyruğa eklediği tek örnek olmalı.
builder.Services.AddSingleton<SignatureMonitor>();

builder.Services.AddHostedService<Worker>();            // önce: service.start ilk kayıt olsun
builder.Services.AddHostedService<CapabilityMonitor>(); // kamera / mikrofon / konum
builder.Services.AddHostedService<EtwMonitor>();        // süreç / ağ / DNS
builder.Services.AddHostedService(sp => sp.GetRequiredService<SignatureMonitor>()); // exe imzaları
builder.Services.AddHostedService<RetentionService>();   // eski kayıtları arşivle + mühürle (silmez)
builder.Services.AddHostedService<PersistenceMonitor>(); // başlangıç/görev/servis kalıcılığı
builder.Services.AddHostedService<SessionMonitor>();    // ekran kilidi (session.lock/unlock)
builder.Services.AddHostedService<AlertMonitor>();      // şüpheli süreç zincirleri (alert.chain)

var host = builder.Build();
host.Run();
GC.KeepAlive(singleWriter);
return 0;
