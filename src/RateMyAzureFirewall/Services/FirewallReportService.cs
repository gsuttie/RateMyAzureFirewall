using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services.Reports;

namespace RateMyAzureFirewall.Services;

/// <summary>Everything the reports need that isn't in the scan / log analysis results themselves.</summary>
public sealed class FirewallReportContext
{
    public FirewallFlowKind Flow { get; init; }
    public string CustomerName { get; init; } = "";
    public string TenantName { get; init; } = "";
    public string ReportAuthor { get; init; } = "";
    public DateTime ScanDate { get; init; } = DateTime.Now;
    public List<string> SubscriptionLines { get; init; } = new();
    public FirewallScanResult? Scan { get; init; }
    public FirewallLogAnalysis? LogAnalysis { get; init; }
}

/// <summary>Builds the summary and detailed-findings reports (as a ReportDoc) for one flow.</summary>
public static class FirewallReportService
{
    public static byte[] SummaryDocx(FirewallReportContext ctx) => DocxReportRenderer.Render(BuildSummary(ctx));
    public static byte[] FindingsDocx(FirewallReportContext ctx) => DocxReportRenderer.Render(BuildFindings(ctx));
    public static string SummaryHtml(FirewallReportContext ctx) => HtmlReportRenderer.Render(BuildSummary(ctx));
    public static string FindingsHtml(FirewallReportContext ctx) => HtmlReportRenderer.Render(BuildFindings(ctx));

    public static string FileName(FirewallReportContext ctx, bool findings)
    {
        var scope = ctx.Flow == FirewallFlowKind.VirtualNetwork ? "VNetFirewall" : "HubFirewall";
        var customer = string.Concat((ctx.CustomerName ?? "").Where(c => char.IsLetterOrDigit(c) || c is '-' or '_'));
        if (string.IsNullOrEmpty(customer)) customer = "Firewall";
        return $"{customer}-{scope}-AzureFirewall-{(findings ? "Findings" : "Summary")}-{ctx.ScanDate:yyyyMMdd}.docx";
    }

    // ── Summary report ───────────────────────────────────────────────────────

    public static ReportDoc BuildSummary(FirewallReportContext ctx)
    {
        var product = ctx.Flow.Label();
        var scan = ctx.Scan;
        var la = ctx.LogAnalysis;
        var policies = scan?.Policies ?? [];
        var findings = scan?.Findings ?? [];

        int tiDeny = policies.Count(p => p.ThreatIntelDenies);
        int tiWeak = policies.Count(p => !p.ThreatIntelDenies);
        int permissive = policies.Sum(p => p.PermissiveRuleCount + p.WildcardFqdnRuleCount + p.ExposedManagementPortCount);
        int unprotected = scan?.Firewalls.Count(f => !f.HasPolicy) ?? 0;
        int loggingGaps = scan?.Firewalls.Count(f => f.FirewallLogsEnabled == false) ?? 0;
        int nonPremium = scan?.Firewalls.Count(f => !f.IsPremium) ?? 0;

        var doc = new ReportDoc { Title = $"{product} — Azure Firewall Summary Report" };

        doc.H1("1. Document information");
        DocInfo(doc, ctx);

        doc.H1("2. Executive summary");
        if (scan is null)
        {
            doc.P("No scan data was available when this report was generated — run a scan to populate the estate sections.");
        }
        else
        {
            var high = findings.Count(f => f.Severity == "High");
            var medium = findings.Count(f => f.Severity == "Medium");
            var info = findings.Count(f => f.Severity == "Info");
            doc.P($"The scan covered {ctx.SubscriptionLines.Count} subscription(s) and found {scan.EdgeCount} {ctx.Flow.PluralLabel()} " +
                  $"and {policies.Count} Firewall Polic{(policies.Count == 1 ? "y" : "ies")}. " +
                  $"It produced {findings.Count} finding(s): {high} High, {medium} Medium and {info} Info.");
            var concerns = new List<string>();
            if (unprotected > 0) concerns.Add($"{unprotected} firewall(s) have no policy or rules");
            if (tiWeak > 0) concerns.Add($"{tiWeak} polic{(tiWeak == 1 ? "y does" : "ies do")} not deny known-malicious traffic (threat intelligence alert-only or off)");
            if (permissive > 0) concerns.Add($"{permissive} overly permissive or risky rule(s)");
            if (loggingGaps > 0) concerns.Add($"{loggingGaps} firewall(s) do not ship logs to any destination");
            if (concerns.Count > 0) doc.P($"The most significant gaps: {string.Join("; ", concerns)}.");
        }
        if (la is { LogsQueryable: true })
            doc.P($"Firewall logs for {product} '{la.TargetName}' ({string.Join(", ", la.PolicyNames)}) were analysed over the {la.TimeRangeLabel}: " +
                  $"{la.TotalEvents} firewall event(s) across {la.DistinctRules} rule(s) — {la.DeniedCount} denied, {la.AllowedCount} allowed, " +
                  $"{la.AlertedCount} alerted, {la.TranslatedCount} translated. {Classified(la)}");
        doc.Note("This report is the output of a read-only scan; no changes were made to any Azure resource.");

        doc.H1($"3. {product} security rating");
        RatingSection(doc, ctx);

        doc.H1("4. Firewall estate overview");
        doc.Table(["Metric", "Value"],
        [
            [ctx.Flow.PluralLabel(), Count(scan, scan?.EdgeCount ?? 0)],
            ["Firewall Policies", Count(scan, policies.Count)],
            ["Policies denying known-malicious traffic (threat intelligence Deny)", Count(scan, tiDeny)],
            ["Policies with threat intelligence alert-only or off", Count(scan, tiWeak)],
            ["Overly permissive or risky rules", Count(scan, permissive)],
            ["Firewalls without a policy or rules", Count(scan, unprotected)],
            ["Firewalls below the Premium tier", Count(scan, nonPremium)],
            ["Firewalls without logging", Count(scan, loggingGaps)],
            ["Total findings", Count(scan, findings.Count)],
        ], "No scan data available.");

        doc.H1("5. Findings summary");
        doc.Table(["Severity", "Category", "Finding", "Resource"],
            findings.OrderBy(f => FirewallFindingsBuilder.SeverityOrder(f.Severity)).Select(f => new[] { f.Severity, f.Category, f.Message, f.ResourceName }).ToList(),
            scan is null ? "No scan data available." : "No findings — the firewall estate matches the checks performed.",
            findings.Select(f => new string?[] { SeverityColor(f.Severity), null, null, null }).ToList());

        doc.H1("6. Policy feature compliance");
        doc.Table(["Policy", "Tier", "Threat intelligence", "IDPS", "TLS inspection", "DNS proxy", "Rules"],
            policies.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Select(p => new[]
            {
                p.Name, p.TierLabel, p.EffectiveThreatIntelMode, p.IdpsLabel,
                p.IsPremium ? (p.TlsInspectionEnabled ? "Configured" : "Not configured") : "n/a",
                p.DnsProxyEnabled ? "Enabled" : "Disabled",
                p.RuleCollectionGroupsLoaded ? $"{p.NetworkRuleCount} network · {p.ApplicationRuleCount} application · {p.NatRuleCount} DNAT" : "Unknown"
            }).ToList(),
            scan is null ? "No scan data available." : "No Firewall Policies found.");

        doc.H1("7. Firewall logging");
        var loggingRows = scan?.Firewalls.Select(fw => new[]
        {
            fw.Name, $"{fw.Kind.Label()} ({fw.TierLabel})", LogState(fw.FirewallLogsEnabled) + (fw.FirewallLogsEnabled == true ? (fw.StructuredLogs ? " (structured)" : " (legacy)") : ""), Destinations(fw.LogDestinations)
        }).ToList() ?? [];
        doc.Table(["Firewall", "Type", "Firewall logs", "Destination(s)"], loggingRows,
            scan is null ? "No scan data available." : $"No {ctx.Flow.PluralLabel()} in scope.");

        doc.H1("8. Recommendations");
        var recs = new List<string>();
        foreach (var f in findings.Where(f => f.Severity == "High").Take(5))
            recs.Add($"{f.Message} ({f.ResourceName})");
        if (tiWeak > 0)
            recs.Add($"Switch threat intelligence to Deny on the {tiWeak} polic{(tiWeak == 1 ? "y" : "ies")} that only alert (or have it off), after reviewing the alerts for false positives.");
        if (permissive > 0)
            recs.Add($"Tighten the {permissive} overly permissive or risky rule(s): name destinations and ports explicitly, scope wildcard FQDN rules and restrict DNAT to management ports.");
        if (loggingGaps > 0)
            recs.Add($"Enable structured firewall diagnostic logging on the {loggingGaps} firewall(s) currently not shipping logs, so denied traffic and threats become visible.");
        if (unprotected > 0)
            recs.Add($"Attach a Firewall Policy to the {unprotected} firewall(s) that have none.");
        if (nonPremium > 0)
            recs.Add($"Plan a Premium upgrade for the {nonPremium} firewall(s) below Premium to gain IDPS and TLS inspection.");
        if (la is not null)
            recs.AddRange(la.RuleActivities
                .OrderBy(r => FirewallLogAnalysisService.ClassificationOrder(r.Classification))
                .SelectMany(r => r.Recommendations).Distinct().Take(5));
        if (recs.Count == 0)
            recs.Add("No immediate actions required — continue periodic scans and log reviews to maintain the current posture.");
        doc.Bullets(recs.Distinct().Take(10));
        doc.Note("All recommendations are advisory. RateMyAzureFirewall does not modify firewalls, policies, rules or diagnostic settings.");

        return doc;
    }

    // ── Detailed findings report ─────────────────────────────────────────────

    public static ReportDoc BuildFindings(FirewallReportContext ctx)
    {
        var product = ctx.Flow.Label();
        var scan = ctx.Scan;
        var la = ctx.LogAnalysis;
        var doc = new ReportDoc { Title = $"{product} — Azure Firewall Detailed Findings" };

        doc.H1("1. Document information");
        DocInfo(doc, ctx);

        doc.H1($"2. {product} security rating");
        RatingSection(doc, ctx);

        doc.H1("3. Detailed findings");
        if (scan is null)
            doc.P("No scan data was available when this report was generated.");
        else if (scan.Findings.Count == 0)
            doc.P("No findings — the firewall estate matches the checks performed.");
        else
            foreach (var group in scan.Findings.GroupBy(f => f.Severity).OrderBy(g => FirewallFindingsBuilder.SeverityOrder(g.Key)))
            {
                doc.P($"{group.Key} ({group.Count()})", bold: true, color: SeverityColor(group.Key));
                doc.Bullets(group.Select(f => $"{f.Category}: {f.Message} — {f.ResourceName}. Fix: {f.Fix}"));
            }

        doc.H1("4. Firewall Policy inventory");
        if (scan is null) doc.P("No scan data available.");
        else if (scan.Policies.Count == 0) doc.P("No Firewall Policies in scope.");
        else
            foreach (var p in scan.Policies.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
            {
                doc.P($"{p.Name} ({(p.IsLegacyClassic ? "classic rules" : p.TierLabel)})", bold: true);
                var settings = new List<string>
                {
                    $"Threat intelligence: {p.EffectiveThreatIntelMode}{(p.InheritsFromBase ? " (inherited)" : "")}",
                    $"IDPS: {p.IdpsLabel}",
                    $"TLS inspection: {(p.IsPremium ? (p.TlsInspectionEnabled ? "configured" : "not configured") : "n/a")}",
                    $"DNS proxy: {(p.DnsProxyEnabled ? "enabled" : "disabled")}"
                };
                if (p.ThreatIntelAllowlistCount > 0) settings.Add($"Threat-intel allow list: {p.ThreatIntelAllowlistCount}");
                if (p.BasePolicyId is not null) settings.Add($"Base policy: {Azure.Json.LastSegment(p.BasePolicyId)}");
                if (p.ChildPolicyIds.Count > 0) settings.Add($"Child policies: {p.ChildPolicyIds.Count}");
                doc.P(string.Join(" • ", settings));

                if (p.EffectiveRuleCollectionGroups.Any())
                    doc.Bullets(p.EffectiveRuleCollectionGroups.OrderBy(g => g.Priority).Select(g =>
                    {
                        var risks = new List<string>();
                        if (g.PermissiveRuleCount > 0) risks.Add($"{g.PermissiveRuleCount} any/any rule(s)");
                        if (g.WildcardFqdnRuleCount > 0) risks.Add($"{g.WildcardFqdnRuleCount} wildcard FQDN rule(s)");
                        if (g.ExposedManagementPortCount > 0) risks.Add($"{g.ExposedManagementPortCount} exposed management port(s)");
                        return $"Rule collection group {g.Name} (priority {g.Priority}{(g.Inherited ? ", inherited" : "")}) — {g.Summary}" +
                               (risks.Count > 0 ? $" ({string.Join(", ", risks)})" : "");
                    }));
                else
                    doc.P(p.RuleCollectionGroupsLoaded ? "No rule collection groups." : "Rule collection groups could not be read.");

                doc.P(p.Associations.Count > 0
                    ? $"Protects: {string.Join(", ", p.Associations.Select(a => a.Display).Distinct())}"
                    : p.ChildPolicyIds.Count > 0 ? "Base policy — not attached directly to a firewall." : "Not attached to any firewall.");
            }

        doc.H1("5. Firewalls");
        if (scan is null) doc.P("No scan data available.");
        else
        {
            var items = scan.Firewalls.OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Select(fw =>
            {
                var policy = FirewallRatingService.PolicyFor(fw, scan.Policies);
                var protection = policy is null
                    ? (fw.FirewallPolicyId is not null ? $"policy {Azure.Json.LastSegment(fw.FirewallPolicyId)} (out of scope)" : "NO POLICY OR RULES")
                    : policy.IsLegacyClassic ? "classic rules" : $"policy {policy.Name}";
                var zones = fw.Zones.Count > 0 ? $"zones {string.Join(",", fw.Zones)}" : "no zones";
                return $"{fw.Name} ({fw.Kind.Label()}, {fw.TierLabel}, {zones}) — {protection} — firewall logs {LogState(fw.FirewallLogsEnabled)}{DestSuffix(fw.LogDestinations)}";
            }).ToList();
            if (items.Count == 0) doc.P($"No {ctx.Flow.PluralLabel()} in scope.");
            else doc.Bullets(items);
        }

        doc.H1("6. Firewall log analysis");
        doc.P("Scope: " + (la is null
            ? "no log analysis has been run"
            : $"{product} '{la.TargetName}', polic{(la.PolicyNames.Count == 1 ? "y" : "ies")} {string.Join(", ", la.PolicyNames)}, {la.TimeRangeLabel}"));

        doc.H2("6.1 Activity summary");
        if (la is null) doc.P("No log analysis available — run one from the Logs step.");
        else if (!la.LogsQueryable) doc.P($"Firewall logs could not be queried: {la.QueryError}");
        else
        {
            doc.P($"{la.TotalEvents} firewall event(s) in the {la.TimeRangeLabel}: {la.DeniedCount} denied, {la.AllowedCount} allowed, " +
                  $"{la.AlertedCount} alerted and {la.TranslatedCount} translated, across {la.DistinctRules} distinct rule(s). {Classified(la)}");
            foreach (var w in la.Warnings) doc.P($"Warning: {w}");
        }

        doc.H2("6.2 Changes versus the previous period");
        if (la is not { LogsQueryable: true }) doc.P("Not available.");
        else if (la.Changes.Count == 0) doc.P("No significant changes — the same rules triggered at similar volumes in both periods.");
        else doc.Bullets(la.Changes.Select(c => $"{c.ChangeType}: {c.RuleName} — {c.Description}"));

        doc.H2("6.3 Alert assessment");
        if (la is not { LogsQueryable: true } || la.RuleActivities.Count == 0)
            doc.P(la is { LogsQueryable: true } ? "No rule activity was recorded in the analysis window." : "Not available.");
        else
            foreach (var r in la.RuleActivities)
            {
                doc.P($"{r.Classification} — {r.RuleName} ({r.Source}{(string.IsNullOrEmpty(r.PolicyName) ? "" : $", policy {r.PolicyName}")})", bold: true, color: ClassificationColor(r.Classification));
                doc.P(r.Explanation);
                var evidence = new List<string>();
                if (r.SampleIps.Count > 0) evidence.Add($"Sample sources: {string.Join(", ", r.SampleIps)}");
                if (r.SampleTargets.Count > 0) evidence.Add($"Sample destinations: {string.Join(" ; ", r.SampleTargets.Take(3))}");
                if (!string.IsNullOrEmpty(r.SampleMessage)) evidence.Add($"Detail: {r.SampleMessage}");
                if (evidence.Count > 0) doc.Bullets(evidence);
            }

        doc.H2("6.4 Rule and mode recommendations");
        var withRecs = la is { LogsQueryable: true } ? la.RuleActivities.Where(r => r.Recommendations.Count > 0).ToList() : [];
        if (withRecs.Count == 0)
            doc.P(la is { LogsQueryable: true } ? "No rule or mode recommendations arose from the analysed window." : "Not available.");
        else
            foreach (var r in withRecs)
            {
                doc.P($"{r.RuleName} ({r.Classification})", bold: true);
                doc.Bullets(r.Recommendations);
            }

        return doc;
    }

    // ── Shared sections ──────────────────────────────────────────────────────

    private static void DocInfo(ReportDoc doc, FirewallReportContext ctx) =>
        doc.Table(null,
        [
            ["Customer", Fallback(ctx.CustomerName, "Unknown")],
            ["Prepared by", Fallback(ctx.ReportAuthor, "RateMyAzureFirewall")],
            ["Scan date", ctx.ScanDate.ToString("yyyy-MM-dd HH:mm")],
            ["Tenant", Fallback(ctx.TenantName, "Unknown")],
            ["Subscriptions in scope", ctx.SubscriptionLines.Count > 0 ? string.Join("\n", ctx.SubscriptionLines) : "None"],
            ["Generated by", $"RateMyAzureFirewall — {ctx.Flow.Label()} assessment (read-only)"],
        ], "", firstColHeader: true);

    private static void RatingSection(ReportDoc doc, FirewallReportContext ctx)
    {
        var ratings = ctx.Scan?.Ratings ?? [];
        var product = ctx.Flow.Label();
        if (ratings.Count == 0)
        {
            doc.P(ctx.Scan is null ? "No scan data available." : $"No {ctx.Flow.PluralLabel()} in scope — no rating produced.");
            doc.Legend();
            return;
        }

        var worst = FirewallRatingService.Worst(ratings)!;
        var avg = (int)Math.Round(ratings.Average(r => r.Score));
        doc.Grade(worst.Grade, worst.GradeLabel, ratings.Count == 1
            ? $"{product} '{worst.TargetName}' scores {worst.Score}/100." + (worst.CapReason is null ? "" : $" Grade capped: {worst.CapReason}")
            : $"Set by the weakest {product} '{worst.TargetName}' ({worst.Score}/100). Average score {avg}/100 across {ratings.Count} {ctx.Flow.PluralLabel()}.");

        var rows = new List<string[]>();
        var colors = new List<string?[]>();
        foreach (var r in ratings.OrderBy(r => r.TargetName, StringComparer.OrdinalIgnoreCase))
        {
            rows.Add([r.TargetName, $"{r.Grade} — {r.GradeLabel}", $"{r.Score}/100", r.CapReason ?? r.Improvements.FirstOrDefault()?.Action ?? "No gaps identified."]);
            var c = FirewallRatingService.ColorForGrade(r.Grade);
            colors.Add([null, c, c, null]);
        }
        doc.Table([product, "Grade", "Score", "Biggest gap"], rows, "", colors);

        doc.P("Scoring model: Policy & rule coverage 30 · Threat intelligence 20 · IDPS & TLS inspection 20 · Logging & monitoring 15 · Rule hygiene 10 · Hardening extras 5. " +
              "Grade bands: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 45, E ≥ 30, F < 30. Caps: no policy or rules = F; empty policy = max D; threat intelligence off = max D; threat intelligence alert-only = max C; no IDPS = max B; logging off = max B.");
        doc.Legend();

        var any = false;
        foreach (var r in ratings.OrderByDescending(r => r.Grade, StringComparer.Ordinal).ThenBy(r => r.TargetName, StringComparer.OrdinalIgnoreCase))
        {
            if (r.Improvements.Count == 0) continue;
            any = true;
            doc.P($"{r.TargetName} (grade {r.Grade}, {r.Score}/100)", bold: true, color: FirewallRatingService.ColorForGrade(r.Grade));
            doc.Bullets(r.Improvements.Select(i => $"+{i.PointsGained} pts — {i.Action}" +
                (FirewallRatingService.WorstGrade(i.ResultingGrade, r.Grade) != i.ResultingGrade ? $" (raises the grade to {i.ResultingGrade})" : "")));
        }
        if (!any) doc.P($"No improvements required — every {product} in scope earns full marks.");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static string Fallback(string value, string fallback) => string.IsNullOrWhiteSpace(value) ? fallback : value;
    private static string Count(FirewallScanResult? scan, int count) => scan is null ? "—" : count.ToString();
    private static string LogState(bool? enabled) => enabled switch { true => "enabled", false => "disabled", null => "unknown" };
    private static string Destinations(List<string> d) => d.Count > 0 ? string.Join(", ", d) : "None";
    private static string DestSuffix(List<string> d) => d.Count > 0 ? $" → {string.Join(", ", d)}" : "";

    public static string SeverityColor(string severity) => severity switch
    {
        "High" => "#D32F2F",
        "Medium" => "#F57C00",
        _ => "#1976D2"
    };

    public static string ClassificationColor(string classification) => classification switch
    {
        "Likely real attack" => "#D32F2F",
        "Possible false positive" => "#F57C00",
        _ => "#1976D2"
    };

    private static string Classified(FirewallLogAnalysis la)
    {
        if (la.RuleActivities.Count == 0) return "";
        var parts = la.RuleActivities.GroupBy(r => r.Classification)
            .OrderBy(g => FirewallLogAnalysisService.ClassificationOrder(g.Key))
            .Select(g => $"{g.Count()} rule(s) classified '{g.Key}'");
        return $"Assessment: {string.Join(", ", parts)}.";
    }
}
