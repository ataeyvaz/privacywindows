using System.Text.Json;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tray;

/// <summary>
/// Olaylar: kanıt defterindeki ham kayıtlar (kategori + arama süzgeci, canlı akış). Seçilen kaydın altında
/// "Bu ne demek?" açıklaması, ham JSON ve hash'ler görünür. "Defteri doğrula" zinciri denetler.
/// </summary>
internal sealed class EventsPage : UserControl
{
    private const int PageSize = 500;

    private readonly EvidenceReader _reader;
    private readonly ComboBox _category = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
    private readonly TextBox _search = new() { Width = 240, PlaceholderText = "Ara: program, alan adı, IP…" };
    private readonly Button _older = new() { Text = "Daha eski 500 kayıt", AutoSize = true };
    private readonly ListView _list = Ui.NewList(("Zaman", 130), ("Tür", 70), ("Özet", 800));
    private readonly TextBox _detail = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = true,
        Font = new Font(FontFamily.GenericMonospace, 9f)
    };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 3000 };
    private readonly System.Windows.Forms.Timer _debounce = new() { Interval = 350 };
    private readonly Dictionary<long, EvidenceEvent> _byId = [];
    private long _newestId;
    private long _oldestId = long.MaxValue;

    /// <summary>Açıklamalarda kullanılacak imza sözlüğü (analizden gelir).</summary>
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public Func<IReadOnlyDictionary<string, ImageSignature>?>? Signatures { get; set; }

    public EventsPage(string dbPath)
    {
        _reader = new EvidenceReader(dbPath);
        foreach (var (name, _) in EventSummary.Categories) _category.Items.Add(name);
        _category.SelectedIndex = 0;

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = false };
        top.Controls.AddRange([new Label { Text = "Kategori:", AutoSize = true, Margin = new Padding(0, 7, 4, 0) }, _category, _search, _older]);
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 330 };
        split.Panel1.Controls.Add(_list);
        split.Panel2.Controls.Add(_detail);
        Controls.Add(split);
        Controls.Add(top);

        _category.SelectedIndexChanged += (_, _) => Reload();
        _search.TextChanged += (_, _) => { _debounce.Stop(); _debounce.Start(); };
        _debounce.Tick += (_, _) => { _debounce.Stop(); Reload(); };
        _older.Click += (_, _) => LoadOlder();
        _list.SelectedIndexChanged += (_, _) => ShowDetail();
        _timer.Tick += (_, _) => PollNew();
        VisibleChanged += (_, _) => { if (Visible) { PollNew(); _timer.Start(); } else _timer.Stop(); };
        Reload();
    }

    private string[] Prefixes() => EventSummary.Categories[Math.Max(0, _category.SelectedIndex)].Prefixes;

    /// <summary>Listeyi baştan yükler.</summary>
    public void Reload()
    {
        _list.BeginUpdate();
        _list.Items.Clear();
        _byId.Clear();
        _newestId = 0;
        _oldestId = long.MaxValue;
        _detail.Clear();
        try
        {
            var events = _reader.ReadRecent(PageSize, Prefixes(), _search.Text);
            AddRange(events, atTop: false);
            _older.Enabled = events.Count == PageSize;
            _newestId = events.Count > 0 ? events[0].Id : _reader.Last()?.Id ?? 0;
        }
        catch (Exception ex) { _detail.Text = "Defter okunamadı: " + ex.Message; }
        finally { _list.EndUpdate(); }
    }

    private void LoadOlder()
    {
        if (_oldestId == long.MaxValue) return;
        var events = _reader.ReadRecent(PageSize, Prefixes(), _search.Text, beforeId: _oldestId);
        _list.BeginUpdate();
        AddRange(events, atTop: false);
        _list.EndUpdate();
        _older.Enabled = events.Count == PageSize;
    }

    private void PollNew()
    {
        try
        {
            var last = _reader.Last();
            if (last is null || last.Value.Id <= _newestId) return;
            var prefixes = Prefixes();
            var search = _search.Text.Trim();
            var fresh = _reader.ReadAfter(_newestId, 500)
                .Where(e => prefixes.Length == 0 || prefixes.Any(p => e.Kind.StartsWith(p, StringComparison.Ordinal)))
                .Where(e => search.Length == 0 || e.Source.Contains(search, StringComparison.OrdinalIgnoreCase)
                    || e.Kind.Contains(search, StringComparison.OrdinalIgnoreCase) || e.Payload.Contains(search, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(e => e.Id).ToList();
            _newestId = last.Value.Id;
            if (fresh.Count == 0) return;
            _list.BeginUpdate();
            AddRange(fresh, atTop: true);
            _list.EndUpdate();
        }
        catch (Exception ex) { _detail.Text = "Defter okunamadı: " + ex.Message; }
    }

    private void AddRange(List<EvidenceEvent> events, bool atTop)
    {
        var items = new List<ListViewItem>(events.Count);
        foreach (var e in events)
        {
            _byId[e.Id] = e;
            _oldestId = Math.Min(_oldestId, e.Id);
            var local = new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc).ToLocalTime();
            var item = new ListViewItem(local.ToString("dd.MM HH:mm:ss")) { Tag = e.Id };
            if (EventSummary.IsAlert(e)) item.ForeColor = Ui.Red;
            if (e.Kind.StartsWith("alert.", StringComparison.Ordinal)) item.BackColor = Ui.RowColor(Severity.Uyari);
            item.SubItems.Add(EventSummary.CategoryOf(e.Kind));
            item.SubItems.Add(EventSummary.Describe(e));
            items.Add(item);
        }
        if (atTop) for (var i = items.Count - 1; i >= 0; i--) _list.Items.Insert(0, items[i]);
        else _list.Items.AddRange(items.ToArray());
    }

    private void ShowDetail()
    {
        if (_list.SelectedItems.Count == 0 || !_byId.TryGetValue((long)_list.SelectedItems[0].Tag!, out var e)) return;
        string pretty;
        try { pretty = JsonSerializer.Serialize(JsonDocument.Parse(e.Payload).RootElement, new JsonSerializerOptions { WriteIndented = true }); }
        catch (JsonException) { pretty = e.Payload; }
        var explain = EventExplainer.Explain(e, Signatures?.Invoke());
        _detail.Text = (explain.Length > 0 ? "NE DEMEK?\r\n" + explain + "\r\n\r\n" : "")
            + string.Join("\r\n",
                "HAM KAYIT",
                $"id:        {e.Id}",
                $"zaman:     {new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc):yyyy-MM-dd HH:mm:ss.fff} UTC",
                $"tür:       {e.Kind}",
                $"kaynak:    {e.Source}",
                $"önceki:    {e.PrevHash}",
                $"hash:      {e.Hash}",
                "", pretty.Replace("\n", "\r\n"));
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing) { _timer.Dispose(); _debounce.Dispose(); _reader.Dispose(); }
        base.Dispose(disposing);
    }
}
