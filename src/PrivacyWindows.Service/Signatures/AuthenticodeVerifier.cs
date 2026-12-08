using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PrivacyWindows.Service.Signatures;

/// <summary>
/// Windows'un kendi imza doğrulamasını (WinVerifyTrust) çağırır: önce dosyaya gömülü imza,
/// yoksa Windows katalog imzası (cmd.exe, curl.exe gibi sistem dosyaları böyle imzalıdır).
/// İnternete çıkmaz: iptal listesi denetimi kapalı, yalnızca yerel önbellek kullanılır (kural 1).
/// </summary>
public static class AuthenticodeVerifier
{
    /// <summary>Doğrulama sonucu.</summary>
    /// <param name="HResult">WinVerifyTrust dönüş kodu (0 = geçerli).</param>
    /// <param name="Signer">İmzalayanın adı (bulunamazsa null).</param>
    /// <param name="Issuer">Sertifikayı verenin adı (bulunamazsa null).</param>
    /// <param name="Catalog">Katalog imzası mı.</param>
    public readonly record struct Result(int HResult, string? Signer, string? Issuer, bool Catalog);

    private const int TrustENoSignature = unchecked((int)0x800B0100);

    /// <summary>Dosyanın imzasını doğrular. Çağıran iş parçacığını bloklar (yavaş olabilir); ETW iş parçacığında çağırma.</summary>
    public static Result Verify(string path)
    {
        var embedded = VerifyEmbedded(path);
        if (embedded.HResult != TrustENoSignature) return embedded;
        return VerifyCatalog(path) ?? embedded;
    }

    private static Result VerifyEmbedded(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = path
        };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            return Run(WTD_CHOICE_FILE, pFile, catalog: false);
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    /// <summary>Dosyanın hash'ini Windows katalog veritabanında arar; bulunursa katalog imzasını doğrular.</summary>
    private static Result? VerifyCatalog(string path)
    {
        // Güncel kataloglar SHA-256, eskiler SHA-1 kullanır: ikisini de dene.
        foreach (var alg in new[] { "SHA256", null })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
            var catInfo = IntPtr.Zero;
            try
            {
                using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, null, 0);
                if (size == 0) continue;
                var hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) continue;

                var prev = IntPtr.Zero;
                catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref prev);
                if (catInfo == IntPtr.Zero) continue;

                var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(catInfo, ref ci, 0)) continue;

                var hHash = GCHandle.Alloc(hash, GCHandleType.Pinned);
                var info = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    pcwszCatalogFilePath = ci.wszCatalogFile,
                    pcwszMemberTag = Convert.ToHexString(hash),
                    pcwszMemberFilePath = path,
                    pbCalculatedFileHash = hHash.AddrOfPinnedObject(),
                    cbCalculatedFileHash = size,
                    hCatAdmin = admin
                };
                var pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                try
                {
                    Marshal.StructureToPtr(info, pInfo, false);
                    return Run(WTD_CHOICE_CATALOG, pInfo, catalog: true);
                }
                finally
                {
                    Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(pInfo);
                    Marshal.FreeHGlobal(pInfo);
                    hHash.Free();
                }
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            finally
            {
                if (catInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                CryptCATAdminReleaseContext(admin, 0);
            }
        }
        return null;
    }

    /// <summary>WinVerifyTrust'ı çalıştırır, imzalayan adını okur ve durumu kapatır.</summary>
    private static Result Run(uint unionChoice, IntPtr unionPtr, bool catalog)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = unionChoice,
            pUnion = unionPtr,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        };
        var action = WintrustActionGenericVerifyV2;
        var hr = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        string? signer = null, issuer = null;
        try
        {
            (signer, issuer) = ReadSigner(data.hWVTStateData);
        }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        }
        return new Result(hr, signer, issuer, catalog);
    }

    /// <summary>Doğrulama durumundan ilk imzalayanın sertifika adlarını okur.</summary>
    private static (string?, string?) ReadSigner(IntPtr state)
    {
        if (state == IntPtr.Zero) return (null, null);
        var provData = WTHelperProvDataFromStateData(state);
        if (provData == IntPtr.Zero) return (null, null);
        var sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (sgnr == IntPtr.Zero) return (null, null);

        // CRYPT_PROVIDER_SGNR: cbStruct(4) + FILETIME(8) + csCertChain(4) → pasCertChain 16. baytta.
        if (Marshal.ReadInt32(sgnr, 12) == 0) return (null, null);
        var chain = Marshal.ReadIntPtr(sgnr, 16);
        if (chain == IntPtr.Zero) return (null, null);
        // CRYPT_PROVIDER_CERT: cbStruct(4) + hizalama → pCert işaretçi boyutunda ofsette.
        var cert = Marshal.ReadIntPtr(chain, IntPtr.Size);
        if (cert == IntPtr.Zero) return (null, null);
        return (CertName(cert, 0), CertName(cert, CERT_NAME_ISSUER_FLAG));
    }

    private static string? CertName(IntPtr cert, uint flags)
    {
        var sb = new StringBuilder(256);
        var n = CertGetNameString(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, IntPtr.Zero, sb, (uint)sb.Capacity);
        return n > 1 ? sb.ToString() : null;
    }

    // --- Windows API ---
    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint CERT_NAME_SIMPLE_DISPLAY_TYPE = 4, CERT_NAME_ISSUER_FLAG = 1;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public string pcwszCatalogFilePath;
        public string pcwszMemberTag;
        public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("wintrust.dll")]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

    [DllImport("wintrust.dll")]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provData, uint signerIdx, bool counterSigner, uint counterSignerIdx);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string? hashAlgorithm, IntPtr policy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref uint hashSize, byte[]? hash, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint hashSize, uint flags, ref IntPtr prevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr catInfo, ref CATALOG_INFO info, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catInfo, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CertGetNameString(IntPtr cert, uint type, uint flags, IntPtr typePara, StringBuilder name, uint size);
}
