using System.Security.Cryptography;
using System.Text;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Service;
using PrivacyWindows.Service.Capability;
using PrivacyWindows.Service.Etw;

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

builder.Services.AddHostedService<Worker>();            // önce: service.start ilk kayıt olsun
builder.Services.AddHostedService<CapabilityMonitor>(); // kamera / mikrofon / konum
builder.Services.AddHostedService<EtwMonitor>();        // süreç / ağ / DNS

var host = builder.Build();
host.Run();
GC.KeepAlive(singleWriter);
return 0;
