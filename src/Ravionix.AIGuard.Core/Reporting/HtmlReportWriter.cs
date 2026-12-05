using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;

namespace Ravionix.AIGuard.Core.Reporting;

/// <summary>
/// The HTML export (M6): one self-contained file. It loads nothing (no fonts, images, scripts or
/// links), runs nothing, and a Content-Security-Policy allows only its own inline style block, by hash.
/// Every value, including text from the scanned machine and our own wording, is HTML-encoded, and no
/// machine value is ever written into an attribute. Web addresses in advice appear as plain text.
/// </summary>
public static class HtmlReportWriter
{
    private const string Css =
        "body{font-family:Segoe UI,Arial,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1b1b1b;line-height:1.45}" +
        "h1{font-size:1.6rem;margin-bottom:.2rem}h2{font-size:1.2rem;margin-top:2rem}h3{font-size:1.05rem;margin:0 0 .5rem}" +
        ".meta{color:#555;margin-top:0}.rating{border-radius:6px;padding:1rem 1.2rem;margin:1rem 0}" +
        ".act{background:#fde8e8;border:1px solid #c62828}.check{background:#fff4e0;border:1px solid #ef8f00}.none{background:#eef4fb;border:1px solid #2f6db3}" +
        ".label{font-size:1.4rem;font-weight:600;margin:0}.limits{background:#f5f5f5;border:1px solid #bbb;border-radius:6px;padding:.6rem 1.2rem}" +
        ".item{border:1px solid #ccc;border-left-width:6px;border-radius:4px;padding:.8rem 1rem;margin:1rem 0}" +
        ".High{border-left-color:#c62828}.Medium{border-left-color:#ef8f00}.Info{border-left-color:#2f6db3}" +
        ".sev{font-size:.8rem;font-weight:700;text-transform:uppercase;margin-right:.5rem}" +
        "dt{font-weight:600;margin-top:.5rem}dd{margin-left:0}code{font-family:Consolas,monospace;font-size:.9em;word-break:break-all}" +
        "ul{margin:.2rem 0;padding-left:1.2rem}.small{color:#555;font-size:.9em}";

    public static void Write(TextWriter output, MachineScanResult result, DateTimeOffset generatedAt)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        var report = RiskEngine.Build(result);
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Css)));
        var html = new StringBuilder();

        html.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        html.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-").Append(hash)
            .Append("'; img-src 'none'; script-src 'none'; font-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'\">\n");
        html.Append("<meta name=\"referrer\" content=\"no-referrer\">\n");
        html.Append("<title>").Append(E(Product.DisplayName + " scan report")).Append("</title>\n");
        html.Append("<style>").Append(Css).Append("</style>\n</head>\n<body>\n");

        html.Append("<h1>").Append(E(Product.DisplayName + " scan report")).Append("</h1>\n");
        html.Append("<p class=\"meta\">").Append(E("Generated " + generatedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC. Made on this PC; nothing was sent anywhere."))
            .Append("</p>\n");

        var css = report.Rating switch { MachineRating.ActNow => "act", MachineRating.CheckSoon => "check", _ => "none" };
        html.Append("<section class=\"rating ").Append(css).Append("\">\n<p class=\"label\">").Append(E("Overall: " + report.RatingLabel)).Append("</p>\n");
        html.Append("<p>").Append(E(report.RatingReason)).Append("</p>\n<p class=\"small\">").Append(E(RatingLabels.Rule)).Append("</p>\n</section>\n");

        // F25: what this scan covered: its type, when, how long, and what it searched and did not.
        if (result.Scope.IsKnown)
        {
            var scope = result.Scope;
            html.Append("<section class=\"limits\">\n<h2>").Append(E("What this scan covered")).Append("</h2>\n<p>")
                .Append(E($"{scope.TypeName}, started {scope.Started.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC, {scope.TookText}."))
                .Append("</p>\n<p><strong>").Append(E("Searched")).Append("</strong></p>\n<ul>\n");
            foreach (var searched in scope.Searched)
            {
                html.Append("<li>").Append(E(searched)).Append("</li>\n");
            }

            html.Append("</ul>\n");
            if (scope.Left.Count > 0)
            {
                html.Append("<p><strong>").Append(E("Not searched")).Append("</strong></p>\n<ul>\n");
                foreach (var left in scope.Left)
                {
                    html.Append("<li><code>").Append(E(left.What)).Append("</code>: ").Append(E(left.Why)).Append("</li>\n");
                }

                html.Append("</ul>\n");
            }

            html.Append("</section>\n");
        }

        html.Append("<section class=\"limits\">\n<h2>").Append(E("What this scan can't see")).Append("</h2>\n<ul>\n");
        foreach (var limit in report.CannotSee)
        {
            html.Append("<li><strong>").Append(E(limit.Area)).Append("</strong>: ").Append(E(limit.Text)).Append("</li>\n");
        }

        html.Append("</ul>\n</section>\n");

        var counts = report.Items.GroupBy(i => i.Severity).ToDictionary(g => g.Key, g => g.Count());
        html.Append("<h2>").Append(E($"Findings: {counts.GetValueOrDefault(Severity.High)} High, {counts.GetValueOrDefault(Severity.Medium)} Medium, {counts.GetValueOrDefault(Severity.Info)} Info")).Append("</h2>\n");
        if (report.Items.Count == 0)
        {
            html.Append("<p>").Append(E("No findings.")).Append("</p>\n");
        }

        foreach (var item in report.Items)
        {
            html.Append("<article class=\"item ").Append(item.Severity.ToString()).Append("\">\n<h3><span class=\"sev\">")
                .Append(E(item.Severity.ToString())).Append("</span>").Append(E(item.Title)).Append("</h3>\n<dl>\n");
            Field(html, "What we found", item.WhatWeFound);
            html.Append("<dt>").Append(E("Where")).Append("</dt>\n<dd><ul>\n");
            foreach (var source in item.Sources)
            {
                html.Append("<li><code>").Append(E(source.Location.ToString())).Append("</code> <span class=\"small\">")
                    .Append(E($"({source.Agent}, {source.RuleId})")).Append("</span>");
                if (!string.IsNullOrEmpty(source.Evidence) && source.Evidence != item.WhatWeFound)
                {
                    html.Append("<br>").Append(E(source.Evidence));
                }

                html.Append("</li>\n");
            }

            html.Append("</ul></dd>\n");
            Field(html, "Why it matters", item.WhyItMatters);

            // F10 (Advisor, on F9): how sure the finding is goes with the detail, not into the plain why.
            var detail = string.Join(" ", new[] { item.Background, item.Confidence == Confidence.Inferred ? "Likely: based on an undocumented file or a pattern, not a documented setting." : null }.Where(t => t is not null));
            if (detail.Length > 0)
            {
                Field(html, "More detail", detail);
            }

            if (item.Project is not null)
            {
                Field(html, "Project folder", item.Project);
            }

            if (item.CopyFolders.Count > 0)
            {
                Field(html, "Also in copies", string.Join("; ", item.CopyFolders));
            }

            if (item.ProgramNotInstalled)
            {
                Field(html, "Program not installed", "The program is not installed, so these settings do nothing until it is installed again.");
            }

            Field(html, "What you can do", item.WhatYouCanDo);
            var guided = GuidedFixes.For(item);
            html.Append("<dt>").Append(E("How to fix it by hand")).Append("</dt>\n<dd><ol>\n");
            foreach (var step in guided.Steps)
            {
                html.Append("<li>").Append(E(step)).Append("</li>\n");
            }

            html.Append("</ol>");
            if (guided.CopyText is { } copy)
            {
                html.Append(E("To copy: ")).Append("<code>").Append(E(copy)).Append("</code>");
            }

            html.Append("</dd>\n");
            Field(html, "File location", item.CopyPath);
            if (item.AlsoFound.Count > 0)
            {
                Field(html, "Also found about this", string.Join("; ", item.AlsoFound));
            }

            html.Append("</dl>\n</article>\n");
        }

        html.Append("</body>\n</html>\n");
        // The user's folder is written as %USERPROFILE% (F8 step 2).
        output.Write(ExportPaths.Rewrite(html.ToString(), result.ClaudeCode.Model.Environment.UserProfile));
    }

    private static void Field(StringBuilder html, string name, string value) =>
        html.Append("<dt>").Append(E(name)).Append("</dt>\n<dd>").Append(E(value)).Append("</dd>\n");

    private static string E(string? value) => HtmlEncoder.Default.Encode(value ?? string.Empty);
}
