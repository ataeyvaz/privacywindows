# PrivacyWindows

Windows için açık kaynaklı gizlilik monitörü — [PrivacyDroid](https://github.com/ataeyvaz/privacydroid)'in kardeşi.

> Gözetlemeyi engelleyemiyorsan, görünür kıl.

Bilgisayar açıldığı andan itibaren hangi programın kamerayı, mikrofonu, konumu kullandığını;
hangi adrese bağlandığını ve ne kadar veri gönderdiğini izler ve **kurcalanamaz bir kanıt defterine** yazar.
Hiçbir veri bilgisayarınızdan çıkmaz.

## Durum
Erken geliştirme. Şu an: Windows servisi + hash zincirli kanıt defteri.

## Derleme
```powershell
dotnet build PrivacyWindows.slnx
dotnet test  PrivacyWindows.slnx
```

## Kurulum (yönetici PowerShell)
```powershell
.\scripts\install-service.ps1
```
