using System.Drawing.Drawing2D;

namespace PrivacyWindows.Tray;

/// <summary>Tepsi simgeleri: dosya gerektirmez, çalışma anında çizilir (kalkan + durum rengi).</summary>
internal static class Icons
{
    /// <summary>Durum rengine göre kalkan simgesi üretir.</summary>
    public static Icon Shield(Color fill)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using var path = new GraphicsPath();
            path.AddLines([new PointF(16, 2), new PointF(28, 6), new PointF(28, 16), new PointF(16, 30), new PointF(4, 16), new PointF(4, 6)]);
            path.CloseFigure();
            using var brush = new SolidBrush(fill);
            using var pen = new Pen(Color.White, 2f);
            g.FillPath(brush, path);
            g.DrawPath(pen, path);
            using var eye = new Pen(Color.White, 2.5f);
            g.DrawEllipse(eye, 10, 10, 12, 8);
            g.FillEllipse(Brushes.White, 14, 12, 4, 4);
        }
        var h = bmp.GetHicon();
        try { return (Icon)Icon.FromHandle(h).Clone(); }
        finally { NativeMethods.DestroyIcon(h); }
    }
}

internal static class NativeMethods
{
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool DestroyIcon(IntPtr handle);
}
