using System.Net;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Network;
using PrivacyWindows.Core.Processes;
using PrivacyWindows.Service.Signatures;

namespace PrivacyWindows.Service.Etw;

/// <summary>
/// Tek bir ETW (Windows olay izleme) oturumuyla üç şeyi izler:
/// süreç başlama/bitişleri, PID bazlı ağ trafiği ve PID bazlı DNS sorguları.
/// Olay tabanlıdır, polling yapmaz. Ağ ve DNS olayları paket başına gelir; bellekte toplanıp
/// 5 dakikalık pencereler halinde deftere özet olarak yazılır. Süreç olayları tek tek yazılır.
/// Yönetici/LocalSystem yetkisi gerekir.
/// </summary>
public sealed class EtwMonitor(EvidenceLog log, ILogger<EtwMonitor> logger, IConfiguration config, SignatureMonitor signatures) : BackgroundService
{
    private static readonly Guid KernelProcess = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    private static readonly Guid KernelNetwork = new("7dd42a49-5329-4832-8dfd-43d979153a88");
    private static readonly Guid DnsClient = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");

    // URL izleme (şifrelemeden önceki istek adresi): yalnızca WinINet ve WinHTTP/WebIO kullanan programlar görünür.
    // Canlı deneyle doğrulandı: WinINet 1007 = tam adres (AddressName); WebIO 205 = "sunucu/yol?sorgu" (HostName).
    private static readonly Guid WinInet = new("43d1a55c-76d6-4f7e-995c-64c711e5cafe");
    private static readonly Guid WebIo = new("50b3e73c-9370-461d-bb9f-26f32d68887d");
    private const int WinInetSendRequest = 1007, WebIoNameResolution = 205;

    // Kernel-Network olay kimlikleri (manifestten doğrulandı).
    private const int TcpSend4 = 10, TcpRecv4 = 11, TcpConnect4 = 12;
    private const int TcpSend6 = 26, TcpRecv6 = 27, TcpConnect6 = 28;
    private const int UdpSend4 = 42, UdpRecv4 = 43, UdpSend6 = 58, UdpRecv6 = 59;
    private static readonly int[] NetworkEventIds =
        [TcpSend4, TcpRecv4, TcpConnect4, TcpSend6, TcpRecv6, TcpConnect6, UdpSend4, UdpRecv4, UdpSend6, UdpRecv6];

    // DNS-Client: 3008 = sorgu tamamlandı (başlıktaki PID), 3020 = önbellek yanıtı (ClientPID alanı).
    private const int DnsCompleted = 3008, DnsCacheResponse = 3020;

    private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(30);
    private const string Source = nameof(EtwMonitor);

    private readonly ProcessTable _processes = new();
    private readonly FlowAggregator _flows = new();
    private readonly DnsAggregator _dns = new();
    private readonly UrlAggregator _urls = new();
    private readonly List<string> _urlProviders = [];
    private readonly Channel<(string Kind, string Source, string Payload)> _processRecords =
        Channel.CreateUnbounded<(string, string, string)>(new UnboundedChannelOptions { SingleReader = true });

    private long _eventCount;
    private readonly HashSet<(Guid, int, int)> _schemasSeen = [];
    private bool _diagnostics => string.Equals(config["Diagnostics"], "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Ağ/DNS özetlerinin deftere yazılma aralığı. Varsayılan 5 dk; geliştirmede "--FlushMinutes=1".</summary>
    private TimeSpan FlushInterval => TimeSpan.FromMinutes(
        double.TryParse(config["FlushMinutes"], System.Globalization.CultureInfo.InvariantCulture, out var m) && m > 0 ? m : 5);
    private long _parseErrors;
    private long _imageParseFailures; // ProcessStart ham verisinden yol okunamayan olay sayısı

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();

        if (TraceEventSession.IsElevated() != true)
        {
            log.Append("monitor.etw.error", Source, """{"error":"yonetici yetkisi yok, ag/DNS/surec izlenemiyor"}""");
            logger.LogError("ETW için yönetici yetkisi gerekli; ağ/DNS/süreç izleme kapalı");
            return;
        }

        var instance = config["Instance"];
        var sessionName = string.IsNullOrEmpty(instance) ? "PrivacyWindows-Monitor" : $"PrivacyWindows-Monitor-{instance}";

        TraceEventSession session;
        try
        {
            // Aynı adla kalmış eski oturum (ör. çökme sonrası) varsa devralınıp yeniden başlatılır.
            session = new TraceEventSession(sessionName) { StopOnDispose = true, BufferSizeMB = 4 };
            session.EnableProvider(KernelProcess, TraceEventLevel.Informational, 0x10);
            session.EnableProvider(KernelNetwork, TraceEventLevel.Informational, 0x10 | 0x20,
                new TraceEventProviderOptions { EventIDsToEnable = [.. NetworkEventIds] });
            session.EnableProvider(DnsClient, TraceEventLevel.Verbose, 0x8000000000000000,
                new TraceEventProviderOptions { EventIDsToEnable = [DnsCompleted, DnsCacheResponse] });
        }
        catch (Exception ex)
        {
            log.Append("monitor.etw.error", Source, JsonSerializer.Serialize(new { error = ex.Message }));
            logger.LogError(ex, "ETW oturumu açılamadı");
            return;
        }

        // URL sağlayıcıları isteğe bağlıdır: açılamazlarsa ağ/DNS/süreç izleme etkilenmesin.
        foreach (var (name, guid, ids) in new[] { ("WinINet", WinInet, WinInetSendRequest), ("WebIO", WebIo, WebIoNameResolution) })
        {
            try
            {
                session.EnableProvider(guid, TraceEventLevel.Informational, ulong.MaxValue,
                    new TraceEventProviderOptions { EventIDsToEnable = [ids] });
                _urlProviders.Add(name);
            }
            catch (Exception ex)
            {
                log.Append("monitor.etw.error", Source, JsonSerializer.Serialize(new { error = $"{name} URL sağlayıcısı açılamadı: {ex.Message}" }));
            }
        }

        using (session)
        {
            var existing = NativeProcess.Snapshot(_processes);
            foreach (var image in _processes.LiveImages()) signatures.Enqueue(image);
            var parser = new RegisteredTraceEventParser(session.Source);
            parser.All += OnEvent;

            var pump = Task.Factory.StartNew(() =>
            {
                try { session.Source.Process(); }
                catch (Exception ex) { logger.LogError(ex, "ETW olay döngüsü durdu"); }
            }, TaskCreationOptions.LongRunning);

            var writer = WriteProcessRecordsAsync(stoppingToken);

            log.Append("monitor.etw.start", Source, JsonSerializer.Serialize(new
            {
                session = sessionName,
                existingProcesses = existing,
                providers = new[] { "Kernel-Process", "Kernel-Network", "DNS-Client" }.Concat(_urlProviders.Select(p => p + " (URL)")).ToArray(),
                flushMinutes = FlushInterval.TotalMinutes
            }));
            logger.LogInformation("ETW izleme başladı ({Count} süreç mevcut)", existing);

            var lastFlush = DateTime.UtcNow;
            var lastLost = 0;
            using var timer = new PeriodicTimer(CheckInterval);
            try
            {
                while (await timer.WaitForNextTickAsync(stoppingToken))
                {
                    if (pump.IsCompleted)
                    {
                        log.Append("monitor.etw.error", Source, """{"error":"olay dongusu beklenmedik sekilde durdu"}""");
                        break; // Servis çöker gibi davranmasın; kalp atışı sürer, boşluk defterde görünür.
                    }
                    if (DateTime.UtcNow - lastFlush >= FlushInterval || _flows.IsFull || _dns.IsFull || _urls.IsFull)
                    {
                        lastLost = Flush(session, lastLost);
                        lastFlush = DateTime.UtcNow;
                    }
                }
            }
            catch (OperationCanceledException) { /* normal kapanış */ }

            session.Stop();
            await pump.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ContinueWith(_ => { });
            _processRecords.Writer.TryComplete();
            await writer.ContinueWith(_ => { });
            Flush(session, lastLost, final: true);
        }
    }

    /// <summary>Biriken ağ/DNS özetlerini ve izleme istatistiğini tek işlemde deftere yazar.</summary>
    /// <returns>Oturumun şu ana kadarki kayıp olay sayısı.</returns>
    private int Flush(TraceEventSession session, int lastLost, bool final = false)
    {
        try
        {
            var urlRecords = _urls.Drain(out var urlsDropped);
            var dnsRecords = NetworkRecords.Dns(_dns.Drain());
            var flowRecords = NetworkRecords.Flows(_flows.Drain(out var loopback), _dns);
            var lost = SafeEventsLost(session);

            var batch = new List<(string, string, string)>(dnsRecords.Count + flowRecords.Count + urlRecords.Count + 1);
            batch.AddRange(dnsRecords);
            batch.AddRange(urlRecords);
            batch.AddRange(flowRecords);
            batch.Add(("monitor.etw.stats", Source, JsonSerializer.Serialize(new
            {
                events = Interlocked.Exchange(ref _eventCount, 0),
                lostEvents = lost - lastLost,
                parseErrors = Interlocked.Exchange(ref _parseErrors, 0),
                imageParseFailures = Interlocked.Exchange(ref _imageParseFailures, 0),
                flows = flowRecords.Count,
                dnsNames = dnsRecords.Count,
                urls = urlRecords.Count,
                urlsDropped,
                loopbackBytes = loopback,
                liveProcesses = _processes.Count,
                final
            })));
            log.AppendBatch(batch);
            return lost;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Ağ/DNS özeti yazılamadı");
            return lastLost;
        }
    }

    private static int SafeEventsLost(TraceEventSession session)
    {
        try { return session.EventsLost; } catch { return 0; }
    }

    /// <summary>Süreç kayıtlarını ETW iş parçacığını bekletmeden, ayrı görevde deftere yazar.</summary>
    private async Task WriteProcessRecordsAsync(CancellationToken ct)
    {
        var batch = new List<(string, string, string)>();
        try
        {
            while (await _processRecords.Reader.WaitToReadAsync(CancellationToken.None))
            {
                // Kısa bekleme: derleme gibi süreç patlamalarında kayıtlar tek işlemde yazılsın.
                if (!ct.IsCancellationRequested) await Task.Delay(500, CancellationToken.None);
                while (_processRecords.Reader.TryRead(out var r)) batch.Add(r);
                try { log.AppendBatch(batch); }
                catch (Exception ex) { logger.LogError(ex, "Süreç kayıtları yazılamadı"); }
                batch.Clear();
            }
        }
        catch (ChannelClosedException) { }
    }

    /// <summary>ETW iş parçacığında her olay için çağrılır; kısa ve hatasız kalmalı.</summary>
    private void OnEvent(TraceEvent e)
    {
        Interlocked.Increment(ref _eventCount);
        try
        {
            if (_diagnostics) RecordSchemaOnce(e);
            if (e.ProviderGuid == KernelNetwork) OnNetwork(e);
            else if (e.ProviderGuid == DnsClient) OnDns(e);
            else if (e.ProviderGuid == KernelProcess) OnProcess(e);
            else if (e.ProviderGuid == WinInet) OnUrl(e, e.PayloadByName("AddressName") as string, "wininet");
            else if (e.ProviderGuid == WebIo) OnUrl(e, (e.PayloadByName("HostName") as string) is { } h && h.Contains('/') ? h : null, "winhttp");
        }
        catch
        {
            Interlocked.Increment(ref _parseErrors);
        }
    }

    private void OnNetwork(TraceEvent e)
    {
        var id = (int)e.ID;
        var pid = ToInt(e.PayloadByName("PID"));
        var size = ToInt(e.PayloadByName("size"));
        // UDP alımında uzak taraf kaynak (saddr/sport) alanındadır; diğer tüm olaylarda hedef (daddr/dport).
        // Canlı denemede doğrulandı: UDP alımında daddr bilgisayarın kendi adresi geliyordu.
        var remoteIsSource = id is UdpRecv4 or UdpRecv6;
        var remote = ToIp(e.PayloadByName(remoteIsSource ? "saddr" : "daddr"));
        if (remote is null) return;
        var port = NetworkPort(e.PayloadByName(remoteIsSource ? "sport" : "dport"));
        var time = e.TimeStamp.ToUniversalTime();
        var image = _processes.ImageOf(pid);

        switch (id)
        {
            case TcpSend4 or TcpSend6:
                _flows.Add(image, pid, remote, port, Transport.Tcp, size, 0, false, time); break;
            case TcpRecv4 or TcpRecv6:
                _flows.Add(image, pid, remote, port, Transport.Tcp, 0, size, false, time); break;
            case TcpConnect4 or TcpConnect6:
                _flows.Add(image, pid, remote, port, Transport.Tcp, 0, 0, true, time); break;
            case UdpSend4 or UdpSend6:
                _flows.Add(image, pid, remote, port, Transport.Udp, size, 0, false, time); break;
            case UdpRecv4 or UdpRecv6:
                _flows.Add(image, pid, remote, port, Transport.Udp, 0, size, false, time); break;
        }
    }

    /// <summary>İstek adresini temizleyip toplar. Gövde/başlık okunmaz; sorgu değerleri ve gizli görünen yol parçaları atılır.</summary>
    private void OnUrl(TraceEvent e, string? raw, string via)
    {
        if (UrlSanitizer.Sanitize(raw) is not { } url) return;
        var pid = e.ProcessID;
        _urls.Add(_processes.ImageOf(pid), pid, via, url, e.TimeStamp.ToUniversalTime());
    }

    private void OnDns(TraceEvent e)
    {
        var id = (int)e.ID;
        var pid = id == DnsCacheResponse ? ToInt(e.PayloadByName("ClientPID")) : e.ProcessID;
        var status = ToInt(e.PayloadByName(id == DnsCacheResponse ? "Status" : "QueryStatus"));
        var name = e.PayloadByName("QueryName") as string;
        if (name is null) return;
        var results = status == 0 ? e.PayloadByName("QueryResults") as string : null;
        _dns.Add(_processes.ImageOf(pid), name, ToInt(e.PayloadByName("QueryType")), results, e.TimeStamp.ToUniversalTime());
    }

    private void OnProcess(TraceEvent e)
    {
        var pid = ToInt(e.PayloadByName("ProcessID"));
        if ((int)e.ID == 1)
        {
            var rawImage = e.PayloadByName("ImageName") as string ?? "";
            var package = e.PayloadByName("PackageFullName") as string;
            // TraceEvent v3'te SID alanında durup ImageName'i vermiyor: ham veriden kendimiz okuruz.
            if (rawImage.Length == 0 && ProcessStartPayload.TryParse(e.EventData(), pid) is { } parsed)
            {
                rawImage = parsed.Image;
                package ??= parsed.PackageFullName;
            }
            else if (rawImage.Length == 0)
            {
                Interlocked.Increment(ref _imageParseFailures);
            }
            // Son çare: süreç henüz yaşıyorsa Windows'a sor.
            var image = rawImage.Length > 0 ? NativeProcess.FromDevicePath(rawImage)
                : NativeProcess.ImagePath(pid) ?? $"pid:{pid}";
            var ppid = ToInt(e.PayloadByName("ParentProcessID"));
            var start = e.TimeStamp.ToUniversalTime();
            _processes.Add(new ProcessInfo(pid, image, ppid, start, string.IsNullOrEmpty(package) ? null : package));
            signatures.Enqueue(image);

            _processRecords.Writer.TryWrite(("process.start", image, JsonSerializer.Serialize(new
            {
                pid,
                parentPid = ppid,
                parent = _processes.ImageOf(ppid),
                sessionId = ToInt(e.PayloadByName("SessionID")),
                package = string.IsNullOrEmpty(package) ? null : package,
                startUtc = start
            })));
        }
        else if ((int)e.ID == 2)
        {
            var info = _processes.Remove(pid);
            // Stop olayı exe adını (yalnızca dosya adı) her zaman taşır: başlangıçta yol bulunamadıysa en azından ad yazılır.
            var stopName = e.PayloadByName("ImageName") as string;
            var image = info?.Image is { } known && !known.StartsWith("pid:", StringComparison.Ordinal) ? known
                : !string.IsNullOrEmpty(stopName) ? stopName : $"pid:{pid}";
            var stop = e.TimeStamp.ToUniversalTime();
            _processRecords.Writer.TryWrite(("process.stop", image, JsonSerializer.Serialize(new
            {
                pid,
                exitCode = ToLong(e.PayloadByName("ExitCode")),
                runtimeSec = info?.StartUtc is { } s ? Math.Round((stop - s).TotalSeconds, 1) : (double?)null,
                readKB = ToLong(e.PayloadByName("ReadTransferKiloBytes")),
                writeKB = ToLong(e.PayloadByName("WriteTransferKiloBytes"))
            })));
        }
    }

    /// <summary>Port alanı ağ bayt sırasında (big-endian) gelir: 0xBB01 → 443.</summary>
    private static int NetworkPort(object? v) => (ushort)IPAddress.NetworkToHostOrder(unchecked((short)ToInt(v)));

    /// <summary>
    /// Geliştirme modunda (--Diagnostics=true) her olay türünün ilk örneğinin alan adlarını ve değer tiplerini
    /// deftere yazar; manifest ile gerçekte gelen veriyi karşılaştırmak için.
    /// </summary>
    private void RecordSchemaOnce(TraceEvent e)
    {
        if (!_schemasSeen.Add((e.ProviderGuid, (int)e.ID, e.Version))) return;
        var fields = e.PayloadNames.Select(n =>
        {
            var v = e.PayloadByName(n);
            var text = v is byte[] b ? Convert.ToHexString(b) : v?.ToString();
            return new { name = n, type = v?.GetType().Name, value = text is { Length: > 80 } ? text[..80] : text };
        }).ToArray();
        _processRecords.Writer.TryWrite(("monitor.etw.schema", Source, JsonSerializer.Serialize(new
        {
            provider = e.ProviderName, id = (int)e.ID, version = e.Version, eventName = e.EventName, headerPid = e.ProcessID, fields
        })));
    }

    private static int ToInt(object? v) => v switch
    {
        int i => i,
        uint u => unchecked((int)u),
        long l => (int)l,
        ulong ul => (int)ul,
        short s => s,
        ushort us => us,
        _ => 0
    };

    private static long ToLong(object? v) => v switch
    {
        int i => i,
        uint u => u,
        long l => l,
        ulong ul => (long)ul,
        _ => 0
    };

    /// <summary>
    /// Olaydaki adres alanını IP'ye çevirir. IPv4 ağ bayt sırasında UInt32, IPv6 16 baytlık dizi gelir;
    /// TraceEvent sürümüne göre doğrudan IPAddress ya da metin de gelebilir.
    /// </summary>
    private static IPAddress? ToIp(object? v) => v switch
    {
        IPAddress ip => ip,
        int i => new IPAddress(unchecked((uint)i)),
        uint u => new IPAddress(u),
        byte[] { Length: 4 or 16 } b => new IPAddress(b),
        string s when IPAddress.TryParse(s, out var p) => p,
        _ => null
    };
}
