using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Service;
using PrivacyWindows.Service.Capability;

// Windows servisi olarak çalışır (LocalSystem, açılışta otomatik başlar).
// Konsoldan çalıştırılırsa (geliştirme) normal uygulama gibi davranır.
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "PrivacyWindows");

// Kanıt defteri: C:\ProgramData\PrivacyWindows\evidence.db — yalnızca yerel.
var dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PrivacyWindows");
Directory.CreateDirectory(dataDir);
builder.Services.AddSingleton(_ => new EvidenceLog(Path.Combine(dataDir, "evidence.db")));

builder.Services.AddHostedService<Worker>();          // önce: service.start ilk kayıt olsun
builder.Services.AddHostedService<CapabilityMonitor>(); // kamera / mikrofon / konum

var host = builder.Build();
host.Run();
