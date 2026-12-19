using System.Text;
using System.Text.Json;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services.Azure;
using static RateMyAzureFirewall.Services.Azure.Json;

namespace RateMyAzureFirewall.Services;

/// <summary>
/// Queries the logs of an Azure Firewall (resource-scoped Log Analytics or a chosen workspace), compares the
/// window against the preceding one, classifies rule / threat-intel / IDPS activity as likely real attack,
/// legitimate traffic being denied (false positive) or needs review, and produces report-only recommendations.
/// </summary>
public sealed class FirewallLogAnalysisService
{
    /// <summary>Supported analysis windows: key (valid KQL timespan) to display label.</summary>
    public static readonly IReadOnlyList<(string Key, string Label)> TimeRanges =
    [
        ("1h", "Last hour"),
        ("6h", "Last 6 hours"),
        ("24h", "Last 24 hours"),
        ("3d", "Last 3 days"),
        ("7d", "Last 7 days"),
        ("14d", "Last 14 days"),
        ("30d", "Last 30 days"),
    ];

    private static readonly Dictionary<string, string> DoubledTimeRanges = new()
    {
        ["1h"] = "2h", ["6h"] = "12h", ["24h"] = "48h", ["3d"] = "6d",
        ["7d"] = "14d", ["14d"] = "28d", ["30d"] = "60d"
    };

    public const string NoRuleMatched = "(no rule matched)";

    /// <summary>Destination ports associated with remote access, lateral movement, C2 or unencrypted legacy protocols.</summary>
    internal static readonly HashSet<string> SuspiciousPorts = new(StringComparer.Ordinal)
    {
        "23", "135", "137", "138", "139", "445", "1433", "1434", "3306", "3389", "4444", "5900", "5901", "6667", "1337", "31337", "25", "69", "161"
    };

    /// <summary>Destination patterns that usually mean exfiltration, tunnelling, crypto-mining or anonymisation.</summary>
    internal static readonly string[] SuspiciousTargetPatterns =
    [
        "pastebin", "ngrok", ".onion", "torproject", "xmr", "minexmr", "nanopool", "coinhive", "cryptonight", "stratum",
        "duckdns", "no-ip", "dyndns", "hopto.org", "serveo", "transfer.sh", "anonfiles", "mega.nz", "discordapp.com/api/webhooks"
    ];

    /// <summary>Destinations that are almost always legitimate platform / update / package traffic.</summary>
    internal static readonly string[] LegitimateTargetPatterns =
    [
        "microsoft.com", "windowsupdate.com", "windows.net", "windows.com", "office.com", "office365.com", "office.net", "azure.com", "azure.net",
        "azureedge.net", "msftconnecttest.com", "msecnd.net", "digicert.com", "verisign.com", "ubuntu.com", "debian.org", "redhat.com",
        "github.com", "githubusercontent.com", "nuget.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "docker.io", "docker.com",
        "mcr.microsoft.com", "googleapis.com", "gstatic.com", "apple.com", "akamai", "cloudfront.net", "snapcraft.io", "ntp.org", "aka.ms"
    ];

    internal static readonly HashSet<string> StandardPorts = new(StringComparer.Ordinal) { "80", "443", "53", "123" };

    private readonly IAzureApi _azure;
    private readonly ILogger<FirewallLogAnalysisService> _logger;

    public FirewallLogAnalysisService(IAzureApi azure, ILogger<FirewallLogAnalysisService> logger)
    {
        _azure = azure;
        _logger = logger;
    }

    public static string LabelFor(string timeRange) =>
        TimeRanges.FirstOrDefault(t => t.Key == timeRange).Label ?? timeRange;

    /// <param name="workspace">
    /// Workspace to query. When given, the query runs against that workspace filtered to the firewall
    /// (the reliable choice when logs are split across several workspaces); when null the
    /// resource-centric query lets Azure find the workspace(s).
    /// </param>
    public async Task<FirewallLogAnalysis> AnalyzeAsync(
        FirewallFlowKind flow, string targetId, string targetName,
        IReadOnlyCollection<FirewallPolicyInfo> policies, string timeRange, string? tenantId,
        LogWorkspaceInfo? workspace = null, CancellationToken ct = default)
    {
        if (!DoubledTimeRanges.ContainsKey(timeRange))
            throw new ArgumentException($"Unsupported time range '{timeRange}'.");

        var analysis = new FirewallLogAnalysis
        {
            Flow = flow,
            TargetId = targetId,
            TargetName = targetName,
            WorkspaceName = workspace?.Name ?? string.Empty,
            PolicyNames = policies.Select(p => p.Name).ToList(),
            TimeRangeKey = timeRange,
            TimeRangeLabel = LabelFor(timeRange).ToLowerInvariant()
        };

        var (evidenceQuery, changesQuery) = BuildQueries(policies, timeRange, workspace is null ? null : targetId);

        List<Dictionary<string, JsonElement>> evidenceRows, changeRows;
        try
        {
            if (workspace is not null && string.IsNullOrEmpty(workspace.CustomerId))
                throw new InvalidOperationException($"Workspace '{workspace.Name}' has no workspace ID (customerId) — it may not be readable with the current credential.");

            var evidenceTask = workspace is null
                ? _azure.QueryLogAnalyticsAsync(targetId, evidenceQuery, tenantId, ct)
                : _azure.QueryLogAnalyticsWorkspaceAsync(workspace.CustomerId, evidenceQuery, tenantId, ct);
            var changesTask = workspace is null
                ? _azure.QueryLogAnalyticsAsync(targetId, changesQuery, tenantId, ct)
                : _azure.QueryLogAnalyticsWorkspaceAsync(workspace.CustomerId, changesQuery, tenantId, ct);
            await Task.WhenAll(evidenceTask, changesTask);
            evidenceRows = evidenceTask.Result;
            changeRows = changesTask.Result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Firewall log query failed for {Target}.", targetName);
            analysis.LogsQueryable = false;
            analysis.QueryError = ex.Message;
            return analysis;
        }

        Populate(analysis, policies, evidenceRows, changeRows);

        // Nothing matched: check whether the workspace holds firewall events for this resource at all,
        // so the user can tell "quiet firewall" from "wrong workspace / policy name".
        if (analysis.TotalEvents == 0)
            await AddEmptyResultDiagnosticAsync(analysis, targetId, timeRange, tenantId, workspace, ct);

        return analysis;
    }

    private async Task AddEmptyResultDiagnosticAsync(FirewallLogAnalysis analysis, string targetId,
        string timeRange, string? tenantId, LogWorkspaceInfo? workspace, CancellationToken ct)
    {
        try
        {
            var probe = BuildProbeQuery(timeRange, workspace is null ? null : targetId);
            var rows = workspace is null
                ? await _azure.QueryLogAnalyticsAsync(targetId, probe, tenantId, ct)
                : await _azure.QueryLogAnalyticsWorkspaceAsync(workspace.CustomerId, probe, tenantId, ct);

            var seen = rows.Select(r => (Policy: Cell(r, "PolicyOut"), Count: CellInt(r, "Count"))).Where(r => r.Count > 0).ToList();
            if (seen.Count == 0)
            {
                analysis.Warnings.Add(
                    $"No firewall log rows exist for this firewall in the {analysis.TimeRangeLabel}" +
                    (workspace is null ? "" : $" in workspace '{workspace.Name}'") +
                    ". Either the firewall saw nothing, or the logs land in a different workspace — widen the time range or pick another workspace.");
            }
            else
            {
                var summary = string.Join(", ", seen.Select(s => $"'{(string.IsNullOrEmpty(s.Policy) ? "(no policy name)" : s.Policy)}' ({s.Count})"));
                analysis.Warnings.Add(
                    $"The logs do contain {seen.Sum(s => s.Count)} firewall event(s) for this firewall in the {analysis.TimeRangeLabel}, " +
                    $"but under other policy name(s): {summary}. Tick the matching policy, or untick all to analyse everything.");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Empty-result probe failed for {Target}.", targetId);
        }
    }

    /// <summary>Counts firewall events per policy name, without any policy filter.</summary>
    internal static string BuildProbeQuery(string timeRange, string? resourceIdFilter)
    {
        var union = ScopedUnion(resourceIdFilter);
        return $"{union}\n| where TimeGenerated > ago({timeRange})\n| summarize Count=count() by PolicyOut";
    }

    private static readonly string[] UnionTables = ["AZFWNetworkRule", "AZFWApplicationRule", "AZFWThreatIntel", "AZFWIdpsSignature", "AZFWNatRule", "AzureDiagnostics"];

    private static string ScopedUnion(string? resourceIdFilter)
    {
        if (string.IsNullOrEmpty(resourceIdFilter)) return FirewallLogUnionQuery;

        // _ResourceId is present on AzureDiagnostics and on the resource-specific tables alike.
        var filter = $"| where _ResourceId =~ '{resourceIdFilter.Replace("'", "\\'")}'\n";
        var union = FirewallLogUnionQuery;
        foreach (var table in UnionTables)
            union = union.Replace($"({table}\n", $"({table}\n{filter}");
        return union;
    }

    /// <summary>
    /// Builds the two KQL queries (aggregated evidence, and current-vs-previous period counts).
    /// <paramref name="resourceIdFilter"/> restricts a workspace-wide query to one firewall; the
    /// resource-centric query needs no filter.
    /// </summary>
    internal static (string Evidence, string Changes) BuildQueries(
        IReadOnlyCollection<FirewallPolicyInfo> policies, string timeRange, string? resourceIdFilter = null)
    {
        // Classic rules have no policy name in the logs, so do not filter on them. Threat-intel and IDPS rows carry
        // no policy name either, so they are always kept.
        var namedPolicies = policies.Where(p => !p.IsLegacyClassic).ToList();
        var policyFilter = namedPolicies.Count > 0 && namedPolicies.Count == policies.Count
            ? $"| where CategoryOut in ('ThreatIntel','IDPS') or PolicyOut in~ ({string.Join(", ", namedPolicies.Select(p => $"'{p.Name.Replace("'", "\\'")}'"))})"
            : string.Empty;

        var union = ScopedUnion(resourceIdFilter);

        var evidence =
            $"{union}\n{policyFilter}\n" +
            $"| where TimeGenerated > ago({timeRange})\n" +
            "| summarize Count=count(), DistinctIps=dcount(IpOut), DistinctTargets=dcount(TargetOut),\n" +
            "    SampleIps=make_set(IpOut, 5), SampleTargets=make_set(TargetOut, 5),\n" +
            "    SamplePort=take_any(PortOut), SampleMsg=take_any(MsgOut),\n" +
            "    Denied=countif(ActionOut =~ 'Deny'), Allowed=countif(ActionOut =~ 'Allow'),\n" +
            "    Alerted=countif(ActionOut =~ 'Alert'), Translated=countif(ActionOut =~ 'DNAT')\n" +
            "    by RuleOut, PolicyOut, CategoryOut\n" +
            "| order by Count desc\n" +
            "| take 100";

        var changes =
            $"{union}\n{policyFilter}\n" +
            $"| where TimeGenerated > ago({DoubledTimeRanges[timeRange]})\n" +
            $"| extend Period = iff(TimeGenerated > ago({timeRange}), 'current', 'previous')\n" +
            "| summarize Count=count() by RuleOut, ActionOut, Period";

        return (evidence, changes);
    }

    /// <summary>Pure aggregation + classification (testable without Azure).</summary>
    internal static void Populate(FirewallLogAnalysis analysis, IReadOnlyCollection<FirewallPolicyInfo> policies,
        List<Dictionary<string, JsonElement>> evidenceRows, List<Dictionary<string, JsonElement>> changeRows)
    {
        var tiModes = policies
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().EffectiveThreatIntelMode, StringComparer.OrdinalIgnoreCase);
        // Threat-intel / IDPS / classic rows carry no policy name; fall back to the single mode when unambiguous.
        var fallbackMode = policies.Select(p => p.EffectiveThreatIntelMode).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1
            ? policies.First().EffectiveThreatIntelMode : "";

        foreach (var row in evidenceRows)
        {
            var activity = new FirewallRuleActivity
            {
                RuleName = Cell(row, "RuleOut"),
                PolicyName = Cell(row, "PolicyOut"),
                Source = Cell(row, "CategoryOut"),
                Count = CellInt(row, "Count"),
                DistinctIps = CellInt(row, "DistinctIps"),
                DistinctTargets = CellInt(row, "DistinctTargets"),
                SampleIps = CellList(row, "SampleIps"),
                SampleTargets = CellList(row, "SampleTargets"),
                SamplePort = Cell(row, "SamplePort"),
                SampleMessage = Cell(row, "SampleMsg"),
                Denied = CellInt(row, "Denied"),
                Allowed = CellInt(row, "Allowed"),
                Alerted = CellInt(row, "Alerted"),
                Translated = CellInt(row, "Translated")
            };
            if (string.IsNullOrEmpty(activity.RuleName) || activity.RuleName == "/") activity.RuleName = NoRuleMatched;
            var mode = tiModes.TryGetValue(activity.PolicyName, out var m) ? m : fallbackMode;
            Classify(activity, mode);
            analysis.RuleActivities.Add(activity);
        }

        analysis.TotalEvents = analysis.RuleActivities.Sum(a => a.Count);
        analysis.DeniedCount = analysis.RuleActivities.Sum(a => a.Denied);
        analysis.AllowedCount = analysis.RuleActivities.Sum(a => a.Allowed);
        analysis.AlertedCount = analysis.RuleActivities.Sum(a => a.Alerted);
        analysis.TranslatedCount = analysis.RuleActivities.Sum(a => a.Translated);
        analysis.DistinctRules = analysis.RuleActivities.Count;
        analysis.Changes = BuildChanges(changeRows);

        if (evidenceRows.Count == 100)
            analysis.Warnings.Add("Only the 100 most active rules are shown — narrow the time range for full coverage.");

        analysis.RuleActivities = analysis.RuleActivities
            .OrderBy(a => ClassificationOrder(a.Classification))
            .ThenByDescending(a => a.Count)
            .ToList();
    }

    public static int ClassificationOrder(string classification) => classification switch
    {
        "Likely real attack" => 0,
        "Possible false positive" => 1,
        _ => 2
    };

    // Normalises the structured AZFW* tables and the legacy AzureDiagnostics rows into one schema.
    internal const string FirewallLogUnionQuery =
        "union isfuzzy=true\n" +
        "(AZFWNetworkRule\n" +
        "| project TimeGenerated, CategoryOut = 'Network',\n" +
        "    PolicyOut = tostring(column_ifexists('Policy','')),\n" +
        "    RuleOut = iff(isempty(tostring(column_ifexists('Rule',''))), '(no rule matched)', strcat(tostring(column_ifexists('RuleCollection','')), '/', tostring(column_ifexists('Rule','')))),\n" +
        "    ActionOut = tostring(column_ifexists('Action','')),\n" +
        "    IpOut = tostring(column_ifexists('SourceIp','')),\n" +
        "    TargetOut = strcat(tostring(column_ifexists('DestinationIp','')), ':', tostring(column_ifexists('DestinationPort',''))),\n" +
        "    PortOut = tostring(column_ifexists('DestinationPort','')),\n" +
        "    MsgOut = tostring(column_ifexists('ActionReason',''))),\n" +
        "(AZFWApplicationRule\n" +
        "| project TimeGenerated, CategoryOut = 'Application',\n" +
        "    PolicyOut = tostring(column_ifexists('Policy','')),\n" +
        "    RuleOut = iff(isempty(tostring(column_ifexists('Rule',''))), '(no rule matched)', strcat(tostring(column_ifexists('RuleCollection','')), '/', tostring(column_ifexists('Rule','')))),\n" +
        "    ActionOut = tostring(column_ifexists('Action','')),\n" +
        "    IpOut = tostring(column_ifexists('SourceIp','')),\n" +
        "    TargetOut = strcat(tostring(column_ifexists('Fqdn','')), ':', tostring(column_ifexists('DestinationPort',''))),\n" +
        "    PortOut = tostring(column_ifexists('DestinationPort','')),\n" +
        "    MsgOut = tostring(column_ifexists('ActionReason',''))),\n" +
        "(AZFWThreatIntel\n" +
        "| project TimeGenerated, CategoryOut = 'ThreatIntel',\n" +
        "    PolicyOut = '',\n" +
        "    RuleOut = strcat('Threat intelligence: ', tostring(column_ifexists('ThreatDescription',''))),\n" +
        "    ActionOut = tostring(column_ifexists('Action','')),\n" +
        "    IpOut = tostring(column_ifexists('SourceIp','')),\n" +
        "    TargetOut = strcat(iff(isempty(tostring(column_ifexists('Fqdn',''))), tostring(column_ifexists('DestinationIp','')), tostring(column_ifexists('Fqdn',''))), ':', tostring(column_ifexists('DestinationPort',''))),\n" +
        "    PortOut = tostring(column_ifexists('DestinationPort','')),\n" +
        "    MsgOut = tostring(column_ifexists('ThreatDescription',''))),\n" +
        "(AZFWIdpsSignature\n" +
        "| project TimeGenerated, CategoryOut = 'IDPS',\n" +
        "    PolicyOut = '',\n" +
        "    RuleOut = strcat('IDPS ', tostring(column_ifexists('SignatureId','')), ': ', tostring(column_ifexists('Description',''))),\n" +
        "    ActionOut = tostring(column_ifexists('Action','')),\n" +
        "    IpOut = tostring(column_ifexists('SourceIp','')),\n" +
        "    TargetOut = strcat(tostring(column_ifexists('DestinationIp','')), ':', tostring(column_ifexists('DestinationPort',''))),\n" +
        "    PortOut = tostring(column_ifexists('DestinationPort','')),\n" +
        "    MsgOut = strcat(tostring(column_ifexists('Category','')), ' · severity ', tostring(column_ifexists('Severity','')))),\n" +
        "(AZFWNatRule\n" +
        "| project TimeGenerated, CategoryOut = 'NAT',\n" +
        "    PolicyOut = tostring(column_ifexists('Policy','')),\n" +
        "    RuleOut = strcat(tostring(column_ifexists('RuleCollection','')), '/', tostring(column_ifexists('Rule',''))),\n" +
        "    ActionOut = 'DNAT',\n" +
        "    IpOut = tostring(column_ifexists('SourceIp','')),\n" +
        "    TargetOut = strcat(tostring(column_ifexists('DestinationIp','')), ':', tostring(column_ifexists('DestinationPort','')), ' → ', tostring(column_ifexists('TranslatedIp','')), ':', tostring(column_ifexists('TranslatedPort',''))),\n" +
        "    PortOut = tostring(column_ifexists('DestinationPort','')),\n" +
        "    MsgOut = ''),\n" +
        "(AzureDiagnostics\n" +
        "| where Category in ('AzureFirewallNetworkRule','AzureFirewallApplicationRule')\n" +
        "| extend m = tostring(column_ifexists('msg_s',''))\n" +
        "| project TimeGenerated, CategoryOut = iff(Category == 'AzureFirewallNetworkRule', 'Network', 'Application'),\n" +
        "    PolicyOut = '',\n" +
        "    RuleOut = iff(m has 'Rule Collection:', strcat(extract(@'Rule Collection: ([^.]+)', 1, m), '/', extract(@'Rule: ([^.]+)', 1, m)), '(no rule matched)'),\n" +
        "    ActionOut = extract(@'Action: (\\w+)', 1, m),\n" +
        "    IpOut = extract(@'from ([0-9a-fA-F\\.:]+):\\d+', 1, m),\n" +
        "    TargetOut = extract(@' to (\\S+?)\\.? Action:', 1, m),\n" +
        "    PortOut = extract(@' to \\S+:(\\d+)', 1, m),\n" +
        "    MsgOut = iff(m has 'No rule matched', 'No rule matched', ''))";

    // ── Classification ───────────────────────────────────────────────────────

    internal static void Classify(FirewallRuleActivity activity, string threatIntelMode)
    {
        var fpScore = 0;
        var attackScore = 0;
        var fpReasons = new List<string>();
        var attackReasons = new List<string>();

        var targets = (string.Join(' ', activity.SampleTargets) + " " + activity.SampleMessage).ToLowerInvariant();
        var ports = activity.SampleTargets.Select(PortOf).Append(activity.SamplePort).Where(p => !string.IsNullOrEmpty(p)).Distinct().ToList();
        var privateSources = activity.SampleIps.Count > 0 && activity.SampleIps.All(IsPrivateIp);
        var isSignature = activity.Source is "ThreatIntel" or "IDPS";

        if (isSignature)
        {
            attackScore += 3;
            attackReasons.Add(activity.Source == "IDPS"
                ? "an IDPS signature identified the traffic as known malicious"
                : "Microsoft threat intelligence identified the destination or source as known malicious");
        }
        var suspiciousPorts = ports.Where(SuspiciousPorts.Contains).Take(4).ToList();
        if (suspiciousPorts.Count > 0 && (activity.Denied > 0 || activity.Alerted > 0))
        {
            attackScore += 1;
            attackReasons.Add($"the destination ports ({string.Join(", ", suspiciousPorts)}) are associated with remote access, lateral movement or command-and-control");
        }
        var suspiciousHits = SuspiciousTargetPatterns.Where(targets.Contains).Take(4).ToList();
        if (suspiciousHits.Count > 0)
        {
            attackScore += 2;
            attackReasons.Add($"the destinations match exfiltration, tunnelling or crypto-mining patterns ({string.Join(", ", suspiciousHits)})");
        }
        if (activity.DistinctTargets >= 15)
        {
            attackScore += 1;
            attackReasons.Add($"{activity.DistinctTargets} distinct destinations were contacted, consistent with scanning or enumeration");
        }
        if (activity.DistinctIps >= 10 && !privateSources)
        {
            attackScore += 1;
            attackReasons.Add($"{activity.DistinctIps} distinct source IPs are involved, consistent with a distributed scan");
        }

        // A "false positive" here means legitimate traffic being denied, so these signals only apply to denied flows.
        var legitHits = LegitimateTargetPatterns.Where(targets.Contains).Take(3).ToList();
        if (legitHits.Count > 0 && !isSignature && activity.Denied > 0)
        {
            fpScore += 2;
            fpReasons.Add($"the destinations are well-known platform, update or package services ({string.Join(", ", legitHits)})");
        }
        if (ports.Count > 0 && ports.All(StandardPorts.Contains) && activity.Denied > 0 && !isSignature)
        {
            fpScore += 1;
            fpReasons.Add($"the traffic uses standard ports ({string.Join(", ", ports.Take(3))}) typical of web, DNS or NTP");
        }
        if (activity.DistinctIps <= 3 && activity.Count >= 10 && activity.Denied > 0)
        {
            fpScore += 1;
            fpReasons.Add($"only {activity.DistinctIps} source IP(s) produced {activity.Count} events, which points to a recurring workload flow rather than an attack");
        }
        if (activity.RuleName == NoRuleMatched && activity.Denied > 0 && (privateSources || activity.SampleIps.Count == 0))
        {
            fpScore += 1;
            fpReasons.Add("the flows hit the default deny with no explicit rule, which usually means a missing allow rule for an internal workload");
        }

        activity.Classification = attackScore >= fpScore + 2 ? "Likely real attack"
            : fpScore >= attackScore + 2 ? "Possible false positive"
            : "Needs review";

        var sb = new StringBuilder();
        sb.Append($"{activity.Count} event(s) from {activity.DistinctIps} source IP(s) to {activity.DistinctTargets} destination(s) — ");
        sb.Append($"{activity.Denied} denied, {activity.Allowed} allowed");
        if (activity.Alerted > 0) sb.Append($", {activity.Alerted} alerted");
        if (activity.Translated > 0) sb.Append($", {activity.Translated} translated (DNAT)");
        sb.Append(". ");
        switch (activity.Classification)
        {
            case "Likely real attack":
                sb.Append("Assessed as a likely real attack because ").Append(JoinReasons(attackReasons)).Append('.');
                break;
            case "Possible false positive":
                sb.Append("Assessed as legitimate traffic being denied (a possible false positive) because ").Append(JoinReasons(fpReasons)).Append('.');
                break;
            default:
                if (attackReasons.Count == 0 && fpReasons.Count == 0)
                    sb.Append("No strong indicators either way — the volume and pattern look unremarkable, but the destinations should be reviewed to be sure.");
                else
                {
                    sb.Append("The signals are mixed: ");
                    if (attackReasons.Count > 0) sb.Append("suggesting an attack, ").Append(JoinReasons(attackReasons));
                    if (attackReasons.Count > 0 && fpReasons.Count > 0) sb.Append("; suggesting legitimate traffic, ");
                    if (fpReasons.Count > 0) sb.Append(JoinReasons(fpReasons));
                    sb.Append('.');
                }
                break;
        }
        activity.Explanation = sb.ToString();

        var recs = activity.Recommendations;
        var sampleTarget = activity.SampleTargets.FirstOrDefault();
        switch (activity.Classification)
        {
            case "Possible false positive":
                recs.Add(sampleTarget is not null
                    ? $"Consider an explicit {(activity.Source == "Application" ? "application" : "network")} allow rule for {HostOf(sampleTarget)} scoped to the source hosts — a narrow allow rule is much safer than loosening an existing one."
                    : "Consider an explicit allow rule for the denied destination scoped to the source hosts rather than loosening an existing rule.");
                recs.Add("Confirm with the workload owner that the destination is genuinely required before adding the rule.");
                if (activity.Denied > 0)
                    recs.Add("These flows are currently denied — if the workload reports connectivity errors to this destination, this is the cause.");
                break;

            case "Likely real attack":
                if (isSignature && activity.Denied == 0)
                    recs.Add(activity.Source == "IDPS"
                        ? "IDPS is only alerting on this signature — switch IDPS to Deny once false positives are ruled out."
                        : $"Threat intelligence is in {threatIntelMode} mode, so this traffic is only being logged — switch it to Deny.");
                else if (activity.Allowed > 0 && activity.Denied == 0)
                    recs.Add("The traffic was allowed — review the matching allow rule and add a deny rule for these destinations ahead of it.");
                else if (activity.Denied > 0)
                    recs.Add("The firewall is denying this traffic correctly — no rule change needed, but the source hosts warrant investigation.");
                if (activity.DistinctIps is >= 1 and <= 5 && activity.SampleIps.Count > 0)
                    recs.Add($"A small set of sources is responsible ({string.Join(", ", activity.SampleIps.Take(3))}) — " +
                             (privateSources ? "repeated outbound attempts to malicious destinations from internal hosts indicate possible compromise; isolate and investigate them." : "a deny rule or IP Group for these sources would cut the noise."));
                break;

            default:
                recs.Add($"Inspect raw log entries for this rule (AZFW{(activity.Source == "Application" ? "ApplicationRule" : "NetworkRule")} table) to see which process or workload initiates the flows.");
                recs.Add("If the traffic is legitimate, add a scoped allow rule; if not, keep the deny in place and investigate the source hosts.");
                break;
        }
    }

    private static string JoinReasons(List<string> reasons) => reasons.Count switch
    {
        0 => "of the observed pattern",
        1 => reasons[0],
        _ => string.Join("; ", reasons.Take(reasons.Count - 1)) + "; and " + reasons[^1]
    };

    /// <summary>"host:port" → "port"; tolerates IPv6 and DNAT "a:b → c:d" samples.</summary>
    internal static string PortOf(string target)
    {
        var t = target.Contains(" → ") ? target[..target.IndexOf(" → ", StringComparison.Ordinal)] : target;
        var idx = t.LastIndexOf(':');
        if (idx < 0 || idx == t.Length - 1) return "";
        var port = t[(idx + 1)..];
        return port.All(char.IsDigit) ? port : "";
    }

    /// <summary>"host:port" → "host".</summary>
    internal static string HostOf(string target)
    {
        var t = target.Contains(" → ") ? target[..target.IndexOf(" → ", StringComparison.Ordinal)] : target;
        var idx = t.LastIndexOf(':');
        return idx > 0 && t[(idx + 1)..].All(char.IsDigit) ? t[..idx] : t;
    }

    internal static bool IsPrivateIp(string ip)
    {
        if (!System.Net.IPAddress.TryParse(ip, out var addr) || addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var b = addr.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
    }

    /// <summary>Extracts a numeric identifier from a rule or signature name ("IDPS 2024897: …" → "2024897").</summary>
    internal static string ExtractRuleId(string ruleName)
    {
        var parts = ruleName.Split([' ', ':', '-', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
            if (part.Length >= 3 && part.All(char.IsDigit))
                return part;
        return ruleName;
    }

    internal static List<FirewallLogChange> BuildChanges(List<Dictionary<string, JsonElement>> rows)
    {
        var perRule = new Dictionary<string, Dictionary<string, (int Denied, int Allowed, int Total)>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows)
        {
            var rule = Cell(row, "RuleOut");
            var action = Cell(row, "ActionOut");
            var period = Cell(row, "Period");
            var count = CellInt(row, "Count");
            if (string.IsNullOrEmpty(rule) || string.IsNullOrEmpty(period)) continue;

            if (!perRule.TryGetValue(rule, out var periods))
                perRule[rule] = periods = new Dictionary<string, (int, int, int)>(StringComparer.OrdinalIgnoreCase);

            periods.TryGetValue(period, out var agg);
            var isDeny = action.Equals("Deny", StringComparison.OrdinalIgnoreCase);
            var isAllow = action.Equals("Allow", StringComparison.OrdinalIgnoreCase) || action.Equals("Alert", StringComparison.OrdinalIgnoreCase);
            periods[period] = (agg.Denied + (isDeny ? count : 0), agg.Allowed + (isAllow ? count : 0), agg.Total + count);
        }

        var changes = new List<FirewallLogChange>();
        foreach (var (rule, periods) in perRule)
        {
            periods.TryGetValue("current", out var cur);
            periods.TryGetValue("previous", out var prev);

            if (prev.Total == 0 && cur.Total > 0)
            {
                changes.Add(new FirewallLogChange { ChangeType = "New", RuleName = rule,
                    Description = $"Started triggering this period ({cur.Total} events; none in the previous period) — new traffic, a workload change, or a policy change." });
                continue;
            }
            if (cur.Total == 0 && prev.Total > 0)
            {
                changes.Add(new FirewallLogChange { ChangeType = "Stopped", RuleName = rule,
                    Description = $"No events this period ({prev.Total} in the previous period) — the traffic stopped, or a rule change now matches it elsewhere." });
                continue;
            }

            if (cur.Denied > 0 && prev.Denied == 0 && prev.Allowed > 0)
                changes.Add(new FirewallLogChange { ChangeType = "Now denying", RuleName = rule,
                    Description = $"Was allowed or alert-only in the previous period, now denied ({cur.Denied} denied) — a rule or threat-intelligence mode was tightened." });
            else if (prev.Denied > 0 && cur.Denied == 0 && cur.Allowed > 0)
                changes.Add(new FirewallLogChange { ChangeType = "Now allowing", RuleName = rule,
                    Description = $"Was denied in the previous period ({prev.Denied} denied), now allowed or alert-only — a rule was added or a mode was relaxed." });

            if (cur.Total >= prev.Total * 2 && cur.Total - prev.Total >= 10)
                changes.Add(new FirewallLogChange { ChangeType = "Increased", RuleName = rule,
                    Description = $"Activity increased from {prev.Total} to {cur.Total} events versus the previous period." });
            else if (prev.Total >= cur.Total * 2 && prev.Total - cur.Total >= 10)
                changes.Add(new FirewallLogChange { ChangeType = "Decreased", RuleName = rule,
                    Description = $"Activity decreased from {prev.Total} to {cur.Total} events versus the previous period." });
        }

        return changes
            .OrderBy(c => c.ChangeType switch { "New" => 0, "Now denying" => 1, "Now allowing" => 2, "Stopped" => 3, "Increased" => 4, _ => 5 })
            .ThenBy(c => c.RuleName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
