using System.Windows;
using MediaColor = System.Windows.Media.Color;
using MediaColorConverter = System.Windows.Media.ColorConverter;
using SolidColorBrush = System.Windows.Media.SolidColorBrush;

namespace McpAgent.App;

public static class ThemeManager
{
    private static readonly (string Key, string Light, string Dark)[] Palette =
    {
        ("BgCanvas",      "#F7F5EF", "#1A1918"),
        ("BgCard",        "#FFFDF9", "#232220"),
        ("BgSurface",     "#F0EEE6", "#2C2A27"),
        ("BgSubtle",      "#F5F3EC", "#262522"),
        ("BgChart",       "#FCFBF7", "#1F1E1C"),
        ("Border",        "#E5E0D5", "#3B3833"),
        ("BorderWeak",    "#EEEAE1", "#2F2D29"),
        ("TextPrimary",   "#1F1E1D", "#F0EDE6"),
        ("TextSecondary", "#4B4842", "#C2BCB0"),
        ("TextMuted",     "#7A756B", "#8E887C"),
        ("Accent",        "#D97757", "#D97757"),
        ("AccentHover",   "#C6613F", "#E08668"),
        ("AccentPressed", "#B55034", "#C6613F"),
        ("AccentSoft",    "#FBEEE7", "#3A261F"),
        ("Success",       "#3F7D5A", "#65B083"),
        ("SuccessSoft",   "#EAF2EC", "#1F3328"),
        ("Warning",       "#B7791F", "#E0A64A"),
        ("WarningSoft",   "#FAF0DF", "#382B19"),
        ("Error",         "#B4473F", "#DF6B63"),
        ("ErrorSoft",     "#F7E9E6", "#3A2220"),
        ("Neutral",       "#6B665C", "#9E988C"),
        ("NeutralSoft",   "#ECEAE3", "#2F2D29"),
        ("BorderStrong",  "#CFC8B9", "#555047"),
        ("ErrorBorder",   "#E4C6C2", "#5A2F2C"),
        ("ErrorHover",    "#F0D9D5", "#4A2A26"),
        ("ErrorPressed",  "#E8C9C4", "#57312D"),
    };

    public static void Apply(bool dark)
    {
        var app = System.Windows.Application.Current;
        if (app is null) return;
        var res = app.Resources;
        foreach (var (key, lightHex, darkHex) in Palette)
        {
            var color = (MediaColor)MediaColorConverter.ConvertFromString(dark ? darkHex : lightHex);
            res["Color" + key] = color;
            var brush = new SolidColorBrush(color);
            brush.Freeze();
            res["Brush" + key] = brush;
        }
    }
}
