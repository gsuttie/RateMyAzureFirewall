using System.Text.Json;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services.Azure;
using static RateMyAzureFirewall.Services.Azure.Json;

namespace RateMyAzureFirewall.Services;

/// <summary>
/// Discovers the firewall estate of one flow (VNet or secured-hub Azure Firewalls plus their Firewall Policies)
/// via Azure Resource Graph and ARM, reads rule collection groups, resolves policy inheritance, checks
/// diagnostic settings, produces findings and rates every firewall A-F.
/// Strictly read-only: nothing here ever modifies an Azure resource.
/// </summary>
public sealed class FirewallDiscoveryService
{
    internal const string TypeFirewall = "microsoft.network/azurefirewalls";
    internal const string TypePolicy = "microsoft.network/firewallpolicies";

    private static readonly string SummaryQuery =
        $"Resources | where type in~ ('{TypeFirewall}','{TypePolicy}') " +
        "| summarize cnt = count() by subscriptionId, type, skuName = tostring(properties.sku.name)";

    private static string FirewallQuery(FirewallFlowKind flow) => flow == FirewallFlowKind.VirtualNetwork
        // Very old firewalls may lack a SKU name; they are VNet firewalls.
        ? $"Resources | where type =~ '{TypeFirewall}' | where isempty(tostring(properties.sku.name)) or tostring(properties.sku.name) =~ 'AZFW_VNet' | project id, name, type, location, resourceGroup, subscriptionId, zones, properties"
        : $"Resources | where type =~ '{TypeFirewall}' | where tostring(properties.sku.name) =~ 'AZFW_Hub' | project id, name, type, location, resourceGroup, subscriptionId, zones, properties";

    private const string PolicyQuery =
        $"Resources | where type =~ '{TypePolicy}' | project id, name, type, location, resourceGroup, subscriptionId, properties";

    private readonly IAzureApi _azure;
    private readonly ILogger<FirewallDiscoveryService> _logger;

    public FirewallDiscoveryService(IAzureApi azure, ILogger<FirewallDiscoveryService> logger)
    {
        _azure = azure;
        _logger = logger;
    }

    // ── Public API ───────────────────────────────────────────────────────────

    /// <summary>Counts of firewall-related resources per subscription, so the scope step can highlight the relevant ones.</summary>
    public async Task<Dictionary<string, FirewallSubscriptionSummary>> GetSummariesAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
    {
        var result = subscriptionIds.ToDictionary(
            id => id, id => new FirewallSubscriptionSummary { SubscriptionId = id }, StringComparer.OrdinalIgnoreCase);
        if (subscriptionIds.Count == 0) return result;

        var rows = await _azure.QueryResourceGraphAsync(SummaryQuery, subscriptionIds, tenantId, ct);
        foreach (var row in rows)
        {
            if (!result.TryGetValue(Str(row, "subscriptionId"), out var summary)) continue;
            var cnt = row.TryGetProperty("cnt", out var c) && c.TryGetInt32(out var n) ? n : 0;
            switch (Str(row, "type").ToLowerInvariant())
            {
                case TypeFirewall:
                    if (Str(row, "skuName").Equals("AZFW_Hub", StringComparison.OrdinalIgnoreCase)) summary.HubFirewallCount += cnt;
                    else summary.VnetFirewallCount += cnt;
                    break;
                default: summary.PolicyCount += cnt; break;
            }
        }
        return result;
    }

    private const string WorkspacesQuery =
        "Resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id, name, location, resourceGroup, subscriptionId, customerId = tostring(properties.customerId)";

    /// <summary>Every Log Analytics workspace in the given subscriptions (used to pick where firewall logs are queried from).</summary>
    public async Task<List<LogWorkspaceInfo>> GetWorkspacesAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
    {
        if (subscriptionIds.Count == 0) return [];
        var rows = await _azure.QueryResourceGraphAsync(WorkspacesQuery, subscriptionIds, tenantId, ct);
        return rows.Select(ParseWorkspace)
            .Where(w => !string.IsNullOrEmpty(w.Id))
            .OrderBy(w => w.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static LogWorkspaceInfo ParseWorkspace(JsonElement row) => new()
    {
        Id = Str(row, "id"),
        Name = Str(row, "name"),
        Location = Str(row, "location"),
        ResourceGroup = Str(row, "resourceGroup"),
        SubscriptionId = Str(row, "subscriptionId"),
        CustomerId = Str(row, "customerId")
    };

    /// <summary>Full read-only scan of one flow across the supplied subscriptions (which must share a tenant).</summary>
    public async Task<FirewallScanResult> ScanAsync(
        FirewallFlowKind flow, IReadOnlyCollection<string> subscriptionIds, string? tenantId,
        IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var result = new FirewallScanResult { Flow = flow, SubscriptionIds = subscriptionIds.ToList() };
        if (subscriptionIds.Count == 0) return result;

        progress?.Report("Querying Azure Resource Graph…");
        var firewallTask = _azure.QueryResourceGraphAsync(FirewallQuery(flow), subscriptionIds, tenantId, ct);
        var policyTask = _azure.QueryResourceGraphAsync(PolicyQuery, subscriptionIds, tenantId, ct);
        await Task.WhenAll(firewallTask, policyTask);

        foreach (var row in firewallTask.Result)
            result.Firewalls.Add(ParseFirewall(row));
        foreach (var row in policyTask.Result)
            result.Policies.Add(ParseFirewallPolicy(row));

        progress?.Report("Reading rule collection groups…");
        await ReadRuleCollectionGroupsAsync(result, tenantId, ct);

        progress?.Report("Resolving policy inheritance and classic rules…");
        ApplyPolicyInheritance(result);
        ApplyClassicRules(result);
        FilterPoliciesForFlow(result);

        progress?.Report("Reading diagnostic settings…");
        await ApplyDiagnosticsAsync(result, tenantId, ct);

        progress?.Report("Rating…");
        Finalize(result);
        return result;
    }

    /// <summary>Findings + ratings. Split out so demo data and tests can reuse it on an already-populated result.</summary>
    public static void Finalize(FirewallScanResult result)
    {
        result.Findings = FirewallFindingsBuilder.Build(result);
        FirewallRatingService.RateAll(result);
        result.CompletedAt = DateTime.Now;
    }

    // ── Parsing ──────────────────────────────────────────────────────────────

    internal static AzureFirewallInfo ParseFirewall(JsonElement row)
    {
        var info = new AzureFirewallInfo
        {
            Id = Str(row, "id"),
            Name = Str(row, "name"),
            ResourceGroup = Str(row, "resourceGroup"),
            SubscriptionId = Str(row, "subscriptionId"),
            Location = Str(row, "location")
        };

        foreach (var z in Arr(row, "zones"))
            if (z.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(z.GetString())) info.Zones.Add(z.GetString()!);
        info.Zones.Sort(StringComparer.Ordinal);

        var props = Obj(row, "properties");
        if (props.ValueKind != JsonValueKind.Object) return info;

        var sku = Obj(props, "sku");
        info.SkuName = FirstNonEmpty(Str(sku, "name"), "AZFW_VNet");
        info.Tier = FirstNonEmpty(Str(sku, "tier"), "Standard");
        info.ProvisioningState = Str(props, "provisioningState");
        info.FirewallPolicyId = NullIfEmpty(Str(Obj(props, "firewallPolicy"), "id"));
        info.VirtualHubId = NullIfEmpty(Str(Obj(props, "virtualHub"), "id"));
        info.ForcedTunnelling = Obj(props, "managementIpConfiguration").ValueKind == JsonValueKind.Object;
        info.ClassicThreatIntelMode = Str(props, "threatIntelMode");

        foreach (var ipc in Arr(props, "ipConfigurations"))
        {
            var ipp = Obj(ipc, "properties");
            if (Obj(ipp, "publicIPAddress").ValueKind == JsonValueKind.Object) info.PublicIpCount++;
            if (string.IsNullOrEmpty(info.PrivateIp)) info.PrivateIp = Str(ipp, "privateIPAddress");
        }
        var hubIps = Obj(Obj(props, "hubIPAddresses"), "publicIPs");
        if (hubIps.ValueKind == JsonValueKind.Object)
            info.PublicIpCount = Math.Max(info.PublicIpCount, Int(hubIps, "count") ?? ArrLen(hubIps, "addresses"));

        var additional = Obj(props, "additionalProperties");
        if (additional.ValueKind == JsonValueKind.Object)
        {
            var proxy = Str(additional, "Network.DNS.EnableProxy");
            if (!string.IsNullOrEmpty(proxy)) info.ClassicDnsProxyEnabled = proxy.Equals("true", StringComparison.OrdinalIgnoreCase);
        }

        // Classic (inline) rule collections.
        var classicNetwork = ParseClassicCollections(Arr(props, "networkRuleCollections"), "NetworkRule");
        var classicApplication = ParseClassicCollections(Arr(props, "applicationRuleCollections"), "ApplicationRule");
        var classicNat = ParseClassicCollections(Arr(props, "natRuleCollections"), "NatRule");
        var groups = new[]
        {
            ("Network rule collections", 200, classicNetwork),
            ("Application rule collections", 300, classicApplication),
            ("NAT rule collections", 100, classicNat),
        };
        foreach (var (name, priority, collections) in groups)
            if (collections.Count > 0)
                info.ClassicRuleCollectionGroups.Add(new RuleCollectionGroupInfo
                {
                    Id = $"{info.Id}/classicRules/{name.Replace(' ', '-')}",
                    Name = name,
                    Priority = priority,
                    Collections = collections
                });
        info.ClassicRulesPresent = info.ClassicRuleCollectionGroups.Count > 0;

        return info;
    }

    private static List<RuleCollectionInfo> ParseClassicCollections(IEnumerable<JsonElement> collections, string ruleType)
    {
        var list = new List<RuleCollectionInfo>();
        foreach (var c in collections)
        {
            var cp = Obj(c, "properties");
            var collection = new RuleCollectionInfo
            {
                Name = Str(c, "name"),
                CollectionType = ruleType == "NatRule" ? "NAT" : "Filter",
                Action = FirstNonEmpty(Str(Obj(cp, "action"), "type"), ruleType == "NatRule" ? "Dnat" : ""),
                Priority = Int(cp, "priority") ?? 0
            };
            foreach (var rule in Arr(cp, "rules"))
                collection.Rules.Add(ParseRule(rule, collection.Name, collection.Action, ruleType));
            list.Add(collection);
        }
        return list;
    }

    internal static FirewallPolicyInfo ParseFirewallPolicy(JsonElement row)
    {
        var info = new FirewallPolicyInfo
        {
            Id = Str(row, "id"),
            Name = Str(row, "name"),
            ResourceGroup = Str(row, "resourceGroup"),
            SubscriptionId = Str(row, "subscriptionId"),
            Location = Str(row, "location")
        };

        var props = Obj(row, "properties");
        if (props.ValueKind != JsonValueKind.Object) return info;

        info.Tier = FirstNonEmpty(Str(Obj(props, "sku"), "tier"), "Standard");
        info.ProvisioningState = Str(props, "provisioningState");
        info.ThreatIntelMode = Str(props, "threatIntelMode");
        var allowlist = Obj(props, "threatIntelWhitelist");
        info.ThreatIntelAllowlistCount = ArrLen(allowlist, "ipAddresses") + ArrLen(allowlist, "fqdns");

        var idps = Obj(props, "intrusionDetection");
        if (idps.ValueKind == JsonValueKind.Object)
        {
            info.IdpsMode = Str(idps, "mode");
            var cfg = Obj(idps, "configuration");
            info.IdpsBypassCount = ArrLen(cfg, "bypassTrafficSettings");
            info.IdpsSignatureOverrideCount = ArrLen(cfg, "signatureOverrides");
        }

        var ca = Obj(Obj(props, "transportSecurity"), "certificateAuthority");
        if (ca.ValueKind == JsonValueKind.Object && !string.IsNullOrEmpty(Str(ca, "keyVaultSecretId")))
        {
            info.TlsInspectionEnabled = true;
            info.TlsCertificateName = Str(ca, "name");
        }

        var dns = Obj(props, "dnsSettings");
        info.DnsProxyEnabled = Bool(dns, "enableProxy") == true;
        foreach (var s in Arr(dns, "servers"))
            if (s.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(s.GetString())) info.DnsServers.Add(s.GetString()!);

        info.SqlRedirect = Bool(Obj(props, "sql"), "allowSqlRedirect") == true;
        info.ExplicitProxy = Bool(Obj(props, "explicitProxy"), "enableExplicitProxy") == true;
        info.BasePolicyId = NullIfEmpty(Str(Obj(props, "basePolicy"), "id"));

        foreach (var child in Arr(props, "childPolicies"))
        {
            var id = Str(child, "id");
            if (!string.IsNullOrEmpty(id)) info.ChildPolicyIds.Add(id);
        }
        foreach (var fw in Arr(props, "firewalls"))
        {
            var id = Str(fw, "id");
            if (string.IsNullOrEmpty(id)) continue;
            info.AssociationIds.Add(id);
            info.Associations.Add(ParseAssociation(id));
        }
        return info;
    }

    internal static RuleCollectionGroupInfo ParseRuleCollectionGroup(JsonElement item)
    {
        var props = Obj(item, "properties");
        var group = new RuleCollectionGroupInfo
        {
            Id = Str(item, "id"),
            Name = Str(item, "name"),
            Priority = Int(props, "priority") ?? 0
        };

        foreach (var c in Arr(props, "ruleCollections"))
        {
            var type = Str(c, "ruleCollectionType");
            var collection = new RuleCollectionInfo
            {
                Name = Str(c, "name"),
                CollectionType = type.Contains("Nat", StringComparison.OrdinalIgnoreCase) ? "NAT" : "Filter",
                Action = Str(Obj(c, "action"), "type"),
                Priority = Int(c, "priority") ?? 0
            };
            foreach (var rule in Arr(c, "rules"))
                collection.Rules.Add(ParseRule(rule, collection.Name, collection.Action, Str(rule, "ruleType")));
            group.Collections.Add(collection);
        }
        group.Collections.Sort((a, b) => a.Priority.CompareTo(b.Priority));
        return group;
    }

    private static readonly string[] ManagementPorts = ["3389", "22"];

    /// <summary>Parses one rule of either API shape (policy rule or classic rule) and flags the risky patterns.</summary>
    internal static FirewallRuleInfo ParseRule(JsonElement rule, string collectionName, string collectionAction, string ruleType)
    {
        var info = new FirewallRuleInfo
        {
            Name = Str(rule, "name"),
            RuleType = string.IsNullOrEmpty(ruleType) ? "NetworkRule" : ruleType,
            Collection = collectionName,
            Action = collectionAction
        };

        var sources = Strings(rule, "sourceAddresses");
        var sourceGroups = Strings(rule, "sourceIpGroups");
        var destinations = Strings(rule, "destinationAddresses");
        var destinationGroups = Strings(rule, "destinationIpGroups");
        var destinationFqdns = Strings(rule, "destinationFqdns");
        var ports = Strings(rule, "destinationPorts");
        var allow = collectionAction.Equals("Allow", StringComparison.OrdinalIgnoreCase);

        var sourceText = sources.Count + sourceGroups.Count == 0 ? "*" : string.Join(", ", sources.Concat(sourceGroups.Select(LastSegment)));
        var sourceAny = sources.Count + sourceGroups.Count == 0 || sources.Any(IsAny);

        switch (info.RuleType)
        {
            case "ApplicationRule":
            {
                var protocols = Arr(rule, "protocols").Select(p => $"{Str(p, "protocolType")}:{Int(p, "port")}").ToList();
                var targets = Strings(rule, "targetFqdns");
                var tags = Strings(rule, "fqdnTags");
                var categories = Strings(rule, "webCategories");
                var urls = Strings(rule, "targetUrls");
                var targetText = string.Join(", ", targets.Concat(tags.Select(t => $"tag:{t}")).Concat(categories.Select(c => $"category:{c}")).Concat(urls));
                info.IsWildcardFqdn = allow && targets.Any(t => t == "*");
                info.UsesWebCategoriesOrUrls = categories.Count > 0 || urls.Count > 0;
                info.Text = $"{sourceText} → {Short(targetText)} ({(protocols.Count > 0 ? string.Join(", ", protocols) : "any")})" +
                            (Bool(rule, "terminateTLS") == true ? " · TLS inspected" : "");
                break;
            }
            case "NatRule":
            {
                // Policy rules use ipProtocols; classic rules use protocols (a plain string array for network/NAT rules).
                var protocols = Strings(rule, "ipProtocols") is { Count: > 0 } ipp ? ipp : Strings(rule, "protocols");
                var translated = FirstNonEmpty(Str(rule, "translatedAddress"), Str(rule, "translatedFqdn"));
                info.ExposesManagementPort = sourceAny &&
                    (ports.Any(p => ManagementPorts.Contains(p)) || ManagementPorts.Contains(Str(rule, "translatedPort")));
                info.Text = $"{sourceText} → {string.Join(", ", destinations)}:{string.Join(", ", ports)} ⇒ {translated}:{Str(rule, "translatedPort")} ({string.Join(", ", protocols)})";
                break;
            }
            default:
            {
                var protocols = Strings(rule, "ipProtocols") is { Count: > 0 } ipp ? ipp : Strings(rule, "protocols");
                var destAny = destinations.Any(IsAny) && destinationGroups.Count == 0 && destinationFqdns.Count == 0;
                var portAny = ports.Count == 0 || ports.Any(p => p == "*");
                info.IsPermissive = allow && destAny && portAny;
                info.UsesFqdnInNetworkRule = destinationFqdns.Count > 0;
                var destText = string.Join(", ", destinations.Concat(destinationGroups.Select(LastSegment)).Concat(destinationFqdns));
                info.Text = $"{sourceText} → {Short(destText)} : {(ports.Count > 0 ? string.Join(", ", ports) : "*")} ({(protocols.Count > 0 ? string.Join(", ", protocols) : "any")})";
                break;
            }
        }
        return info;

        static bool IsAny(string s) => s == "*" || s == "0.0.0.0/0" || s.Equals("Internet", StringComparison.OrdinalIgnoreCase);
        static string Short(string s) => s.Length <= 90 ? s : s[..87] + "…";
    }

    private static List<string> Strings(JsonElement el, string name) =>
        Arr(el, name).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString() ?? "").Where(s => s.Length > 0).ToList();

    internal static FirewallAssociation ParseAssociation(string id)
    {
        var assoc = new FirewallAssociation { Id = id, TargetName = id, TargetType = "Resource" };
        var segments = id.Split('/', StringSplitOptions.RemoveEmptyEntries);

        var providerIdx = Array.FindIndex(segments, s => s.Equals("providers", StringComparison.OrdinalIgnoreCase));
        if (providerIdx < 0 || segments.Length < providerIdx + 4) return assoc;

        var resourceType = segments[providerIdx + 2].ToLowerInvariant();
        assoc.TargetName = segments[providerIdx + 3];
        assoc.TargetType = resourceType switch
        {
            "azurefirewalls" => "Azure Firewall",
            "firewallpolicies" => "Firewall Policy",
            "virtualhubs" => "Virtual hub",
            _ => "Resource"
        };
        return assoc;
    }

    // ── Rule collection groups (ARM) ─────────────────────────────────────────

    private async Task ReadRuleCollectionGroupsAsync(FirewallScanResult result, string? tenantId, CancellationToken ct)
    {
        if (result.Policies.Count == 0) return;
        var outcomes = await Task.WhenAll(result.Policies.Select(p => ReadRuleCollectionGroupsAsync(p, tenantId, ct)));
        var failures = outcomes.Count(ok => !ok);
        if (failures > 0)
            result.Warnings.Add($"Rule collection groups could not be read for {failures} Firewall Polic{(failures == 1 ? "y" : "ies")} — their rule-based checks are skipped.");
    }

    private async Task<bool> ReadRuleCollectionGroupsAsync(FirewallPolicyInfo policy, string? tenantId, CancellationToken ct)
    {
        try
        {
            var items = await _azure.GetArmListAsync($"{AzureApi.ArmBase}{policy.Id}/ruleCollectionGroups?api-version=2023-09-01", tenantId, ct);
            policy.RuleCollectionGroups = items.Select(ParseRuleCollectionGroup).OrderBy(g => g.Priority).ToList();
            policy.RuleCollectionGroupsLoaded = true;
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not list rule collection groups for policy {PolicyId}.", policy.Id);
            policy.RuleCollectionGroupsLoaded = false;
            return false;
        }
    }

    // ── Inheritance, classic rules and flow filtering ────────────────────────

    /// <summary>
    /// A child policy inherits the base policy's rule collection groups, threat intelligence and IDPS
    /// settings (TLS inspection and DNS settings are not inherited). Copies them onto the child so the
    /// rating engine sees the effective configuration.
    /// </summary>
    internal static void ApplyPolicyInheritance(FirewallScanResult result)
    {
        var byId = result.Policies.ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);
        foreach (var policy in result.Policies)
        {
            if (policy.BasePolicyId is null || !byId.TryGetValue(policy.BasePolicyId, out var basePolicy)) continue;

            policy.InheritsFromBase = true;
            policy.ThreatIntelMode = basePolicy.ThreatIntelMode;
            policy.ThreatIntelAllowlistCount = basePolicy.ThreatIntelAllowlistCount;
            policy.IdpsMode = basePolicy.IdpsMode;
            policy.IdpsBypassCount = basePolicy.IdpsBypassCount;
            policy.IdpsSignatureOverrideCount = basePolicy.IdpsSignatureOverrideCount;

            if (!basePolicy.RuleCollectionGroupsLoaded) policy.RuleCollectionGroupsLoaded = false;
            policy.InheritedRuleCollectionGroups = basePolicy.RuleCollectionGroups
                .Select(g => new RuleCollectionGroupInfo { Id = g.Id, Name = g.Name, Priority = g.Priority, Inherited = true, Collections = g.Collections })
                .ToList();

            if (!basePolicy.ChildPolicyIds.Contains(policy.Id, StringComparer.OrdinalIgnoreCase))
                basePolicy.ChildPolicyIds.Add(policy.Id);
        }

        // Make sure an attached policy also lists the firewall as an association (Resource Graph usually has it, but be safe).
        foreach (var fw in result.Firewalls)
        {
            if (fw.FirewallPolicyId is null || !byId.TryGetValue(fw.FirewallPolicyId, out var policy)) continue;
            if (!policy.AssociationIds.Any(a => FirewallRatingService.MatchesResource(a, fw.Id)))
            {
                policy.AssociationIds.Add(fw.Id);
                policy.Associations.Add(ParseAssociation(fw.Id));
            }
        }
    }

    /// <summary>Turns a firewall's classic rule collections into a synthetic policy so it can be rated with the same engine.</summary>
    internal static void ApplyClassicRules(FirewallScanResult result)
    {
        foreach (var fw in result.Firewalls)
        {
            if (!fw.ClassicRulesPresent || fw.FirewallPolicyId is not null) continue;
            result.Policies.Add(new FirewallPolicyInfo
            {
                Id = fw.ClassicPolicyId,
                Name = $"{fw.Name} (classic rules)",
                ResourceGroup = fw.ResourceGroup,
                SubscriptionId = fw.SubscriptionId,
                Location = fw.Location,
                Tier = fw.Tier,
                IsLegacyClassic = true,
                ThreatIntelMode = fw.ClassicThreatIntelMode,
                DnsProxyEnabled = fw.ClassicDnsProxyEnabled == true,
                RuleCollectionGroups = fw.ClassicRuleCollectionGroups,
                AssociationIds = [fw.Id],
                Associations = [ParseAssociation(fw.Id)]
            });
        }
    }

    /// <summary>
    /// Firewall Policies are not tied to a deployment model. Keep the ones that matter to this flow: attached to
    /// one of its firewalls, a base of such a policy, or attached to no firewall at all (orphans need a finding).
    /// </summary>
    internal static void FilterPoliciesForFlow(FirewallScanResult result)
    {
        var byId = result.Policies.ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);
        var keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Keep(FirewallPolicyInfo p)
        {
            var guard = 0;
            FirewallPolicyInfo? current = p;
            while (current is not null && keep.Add(current.Id) && guard++ < 5)
                current = current.BasePolicyId is not null && byId.TryGetValue(current.BasePolicyId, out var b) ? b : null;
        }

        foreach (var fw in result.Firewalls)
        {
            var policy = FirewallRatingService.PolicyFor(fw, result.Policies);
            if (policy is not null) Keep(policy);
        }
        foreach (var p in result.Policies.Where(p => p.AssociationIds.Count == 0 && p.ChildPolicyIds.Count == 0))
            keep.Add(p.Id);

        result.Policies = result.Policies.Where(p => keep.Contains(p.Id)).ToList();
    }

    // ── Diagnostic settings (firewall logging) ───────────────────────────────

    private async Task ApplyDiagnosticsAsync(FirewallScanResult result, string? tenantId, CancellationToken ct)
    {
        if (result.Firewalls.Count == 0) return;
        var outcomes = await Task.WhenAll(result.Firewalls.Select(fw => ReadDiagnosticsAsync(fw, tenantId, ct)));
        var failures = outcomes.Count(ok => !ok);
        if (failures > 0)
            result.Warnings.Add($"Diagnostic settings could not be read for {failures} firewall(s) — their logging status is shown as Unknown.");
    }

    private async Task<bool> ReadDiagnosticsAsync(AzureFirewallInfo fw, string? tenantId, CancellationToken ct)
    {
        try
        {
            var settings = await _azure.GetArmListAsync(
                $"{AzureApi.ArmBase}{fw.Id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview", tenantId, ct);
            var d = ParseDiagnosticSettings(settings);
            fw.FirewallLogsEnabled = d.Enabled;
            fw.StructuredLogs = d.Structured;
            fw.LogDestinations = d.Destinations;
            fw.LogWorkspaceIds = d.WorkspaceIds;
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not read diagnostic settings for {ResourceId}.", fw.Id);
            fw.FirewallLogsEnabled = null;
            return false;
        }
    }

    /// <summary>What the diagnostic settings say about a firewall's logs.</summary>
    internal sealed record DiagnosticsInfo(bool Enabled, bool Structured, List<string> Destinations, List<string> WorkspaceIds);

    internal static DiagnosticsInfo ParseDiagnosticSettings(IEnumerable<JsonElement> settings)
    {
        var enabled = false;
        var structured = false;
        var destinations = new List<string>();
        var workspaceIds = new List<string>();

        foreach (var setting in settings)
        {
            var props = Obj(setting, "properties");
            if (props.ValueKind != JsonValueKind.Object) continue;

            var firewallLogOn = false;
            var dedicated = Str(props, "logAnalyticsDestinationType").Equals("Dedicated", StringComparison.OrdinalIgnoreCase);
            foreach (var log in Arr(props, "logs"))
            {
                if (Bool(log, "enabled") != true) continue;
                var category = Str(log, "category");
                var group = Str(log, "categoryGroup");
                // Legacy: AzureFirewallApplicationRule / AzureFirewallNetworkRule / AzureFirewallDnsProxy.
                // Structured: AZFWNetworkRule, AZFWApplicationRule, AZFWThreatIntel, AZFWIdpsSignature, …
                var isFirewallLog = category.StartsWith("AZFW", StringComparison.OrdinalIgnoreCase) ||
                                    category.StartsWith("AzureFirewall", StringComparison.OrdinalIgnoreCase) ||
                                    group.Equals("allLogs", StringComparison.OrdinalIgnoreCase);
                if (!isFirewallLog) continue;
                firewallLogOn = true;
                if (category.StartsWith("AZFW", StringComparison.OrdinalIgnoreCase) || (group.Equals("allLogs", StringComparison.OrdinalIgnoreCase) && dedicated))
                    structured = true;
            }
            if (!firewallLogOn) continue;

            enabled = true;
            var workspaceId = Str(props, "workspaceId");
            if (!string.IsNullOrEmpty(workspaceId) && !workspaceIds.Contains(workspaceId, StringComparer.OrdinalIgnoreCase))
                workspaceIds.Add(workspaceId);
            AddDestination(destinations, "Log Analytics", workspaceId);
            AddDestination(destinations, "Storage", Str(props, "storageAccountId"));
            AddDestination(destinations, "Event Hub", FirstNonEmpty(Str(props, "eventHubName"), Str(props, "eventHubAuthorizationRuleId")));
            AddDestination(destinations, "Partner solution", Str(props, "marketplacePartnerId"));
        }
        return new DiagnosticsInfo(enabled, structured, destinations.Distinct().ToList(), workspaceIds);

        static void AddDestination(List<string> list, string label, string idOrName)
        {
            if (string.IsNullOrEmpty(idOrName)) return;
            list.Add($"{label}: {LastSegment(idOrName)}");
        }
    }
}
