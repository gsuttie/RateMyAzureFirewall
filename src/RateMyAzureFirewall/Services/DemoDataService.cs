using RateMyAzureFirewall.Models;

namespace RateMyAzureFirewall.Services;

/// <summary>
/// A realistic sample estate for each flow so the app can be explored (and tested end to end)
/// without Azure credentials. Every grade band from A to F appears somewhere.
/// </summary>
public static class DemoDataService
{
    public const string TenantId = "00000000-0000-0000-0000-00000000demo";
    public const string SubProd = "11111111-1111-1111-1111-111111111111";
    public const string SubShared = "22222222-2222-2222-2222-222222222222";

    public static List<SubscriptionInfo> Subscriptions() =>
    [
        new() { SubscriptionId = SubProd, DisplayName = "Contoso Production", State = "Enabled", TenantId = TenantId },
        new() { SubscriptionId = SubShared, DisplayName = "Contoso Shared Services", State = "Enabled", TenantId = TenantId },
    ];

    public static Dictionary<string, TenantInfo> Tenants() => new(StringComparer.OrdinalIgnoreCase)
    {
        [TenantId] = new TenantInfo { TenantId = TenantId, DisplayName = "Contoso Ltd (demo)", DefaultDomain = "contoso.onmicrosoft.com" }
    };

    public static Dictionary<string, FirewallSubscriptionSummary> Summaries() => new(StringComparer.OrdinalIgnoreCase)
    {
        [SubProd] = new() { SubscriptionId = SubProd, VnetFirewallCount = 2, HubFirewallCount = 1, PolicyCount = 4 },
        [SubShared] = new() { SubscriptionId = SubShared, VnetFirewallCount = 2, HubFirewallCount = 1, PolicyCount = 2 },
    };

    private static string Rg(string sub, string rg) => $"/subscriptions/{sub}/resourceGroups/{rg}/providers";

    public static readonly string LawProdId = $"{Rg(SubProd, "rg-monitoring")}/Microsoft.OperationalInsights/workspaces/law-contoso-prod";
    public static readonly string LawSecurityId = $"{Rg(SubShared, "rg-security")}/Microsoft.OperationalInsights/workspaces/law-contoso-security";

    /// <summary>Workspaces across both sample subscriptions; the security one lives in a different subscription from the hub firewall.</summary>
    public static List<LogWorkspaceInfo> Workspaces() =>
    [
        new() { Id = LawProdId, Name = "law-contoso-prod", ResourceGroup = "rg-monitoring", SubscriptionId = SubProd, Location = "westeurope", CustomerId = "aaaaaaaa-0000-0000-0000-000000000001" },
        new() { Id = LawSecurityId, Name = "law-contoso-security", ResourceGroup = "rg-security", SubscriptionId = SubShared, Location = "westeurope", CustomerId = "aaaaaaaa-0000-0000-0000-000000000002" },
        new() { Id = $"{Rg(SubShared, "rg-platform")}/Microsoft.OperationalInsights/workspaces/law-contoso-platform", Name = "law-contoso-platform", ResourceGroup = "rg-platform", SubscriptionId = SubShared, Location = "northeurope", CustomerId = "aaaaaaaa-0000-0000-0000-000000000003" },
    ];

    public static FirewallScanResult Scan(FirewallFlowKind flow, IReadOnlyCollection<string> subscriptionIds)
    {
        var result = flow == FirewallFlowKind.VirtualNetwork ? VnetEstate() : HubEstate();
        result.SubscriptionIds = subscriptionIds.ToList();
        var subs = new HashSet<string>(subscriptionIds, StringComparer.OrdinalIgnoreCase);
        result.Firewalls = result.Firewalls.Where(f => subs.Contains(f.SubscriptionId)).ToList();
        result.Policies = result.Policies.Where(p => subs.Contains(p.SubscriptionId)).ToList();
        FirewallDiscoveryService.Finalize(result);
        return result;
    }

    // ── Rule builders ────────────────────────────────────────────────────────

    private static RuleCollectionGroupInfo Group(string policyId, string name, int priority, params RuleCollectionInfo[] collections) => new()
    {
        Id = $"{policyId}/ruleCollectionGroups/{name}", Name = name, Priority = priority, Collections = collections.ToList()
    };

    private static RuleCollectionInfo Collection(string name, string action, int priority, params FirewallRuleInfo[] rules)
    {
        var c = new RuleCollectionInfo { Name = name, CollectionType = action == "Dnat" ? "NAT" : "Filter", Action = action, Priority = priority, Rules = rules.ToList() };
        foreach (var r in c.Rules) { r.Collection = name; r.Action = action; }
        return c;
    }

    private static FirewallRuleInfo Net(string name, string text, bool permissive = false, bool fqdn = false) =>
        new() { Name = name, RuleType = "NetworkRule", Text = text, IsPermissive = permissive, UsesFqdnInNetworkRule = fqdn };

    private static FirewallRuleInfo App(string name, string text, bool wildcard = false, bool categories = false) =>
        new() { Name = name, RuleType = "ApplicationRule", Text = text, IsWildcardFqdn = wildcard, UsesWebCategoriesOrUrls = categories };

    private static FirewallRuleInfo Nat(string name, string text, bool exposesManagement = false) =>
        new() { Name = name, RuleType = "NatRule", Text = text, ExposesManagementPort = exposesManagement };

    // ── VNet firewalls ───────────────────────────────────────────────────────

    public static FirewallScanResult VnetEstate()
    {
        var result = new FirewallScanResult { Flow = FirewallFlowKind.VirtualNetwork };

        // 1. Premium hub firewall, everything right → A
        var hubId = $"{Rg(SubProd, "rg-network-hub")}/Microsoft.Network/azureFirewalls/azfw-contoso-hub";
        var prodPolicyId = $"{Rg(SubProd, "rg-network-hub")}/Microsoft.Network/firewallPolicies/afwp-contoso-prod";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = hubId, Name = "azfw-contoso-hub", ResourceGroup = "rg-network-hub", SubscriptionId = SubProd, Location = "westeurope",
            SkuName = "AZFW_VNet", Tier = "Premium", ProvisioningState = "Succeeded", FirewallPolicyId = prodPolicyId,
            Zones = ["1", "2", "3"], PublicIpCount = 2, PrivateIp = "10.0.0.4",
            // Two diagnostic settings: the firewall logs go to the security workspace (other subscription).
            FirewallLogsEnabled = true, StructuredLogs = true, LogDestinations = ["Log Analytics: law-contoso-security"], LogWorkspaceIds = [LawSecurityId]
        });
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = prodPolicyId, Name = "afwp-contoso-prod", ResourceGroup = "rg-network-hub", SubscriptionId = SubProd, Location = "westeurope",
            Tier = "Premium", ProvisioningState = "Succeeded", ThreatIntelMode = "Deny", IdpsMode = "Deny", IdpsSignatureOverrideCount = 2,
            TlsInspectionEnabled = true, TlsCertificateName = "contoso-intermediate-ca", DnsProxyEnabled = true, DnsServers = ["10.0.0.10"],
            RuleCollectionGroups =
            [
                Group(prodPolicyId, "DefaultDnatRuleCollectionGroup", 100,
                    Collection("Publish-Web", "Dnat", 100,
                        Nat("publish-portal", "* → 20.50.1.10:443 ⇒ 10.0.1.10:443 (TCP)"))),
                Group(prodPolicyId, "DefaultNetworkRuleCollectionGroup", 200,
                    Collection("Allow-Core", "Allow", 100,
                        Net("allow-dns", "10.0.0.0/8 → 168.63.129.16 : 53 (UDP)"),
                        Net("allow-ntp", "10.0.0.0/8 → time.windows.com : 123 (UDP)", fqdn: true),
                        Net("allow-sql", "10.0.2.0/24 → 10.0.50.0/24 : 1433 (TCP)"))),
                Group(prodPolicyId, "DefaultApplicationRuleCollectionGroup", 300,
                    Collection("Allow-Web", "Allow", 100,
                        App("allow-m365", "10.0.0.0/8 → *.office.com, *.microsoft.com (Https:443)"),
                        App("allow-business", "10.0.0.0/8 → category:Business, category:ComputersAndTechnology (Https:443, Http:80) · TLS inspected", categories: true)),
                    Collection("Deny-Risky", "Deny", 200,
                        App("deny-risky-categories", "* → category:Gambling, category:Hacking, category:Malware (Https:443, Http:80)", categories: true))),
            ],
            AssociationIds = [hubId],
            Associations = [FirewallDiscoveryService.ParseAssociation(hubId)]
        });

        // 2. Standard dev firewall: threat intel alert-only, any/any and wildcard rules, no DNS proxy → C
        var devId = $"{Rg(SubProd, "rg-network-dev")}/Microsoft.Network/azureFirewalls/azfw-contoso-dev";
        var devPolicyId = $"{Rg(SubProd, "rg-network-dev")}/Microsoft.Network/firewallPolicies/afwp-contoso-dev";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = devId, Name = "azfw-contoso-dev", ResourceGroup = "rg-network-dev", SubscriptionId = SubProd, Location = "westeurope",
            SkuName = "AZFW_VNet", Tier = "Standard", ProvisioningState = "Succeeded", FirewallPolicyId = devPolicyId,
            PublicIpCount = 1, PrivateIp = "10.1.0.4",
            FirewallLogsEnabled = true, StructuredLogs = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId]
        });
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = devPolicyId, Name = "afwp-contoso-dev", ResourceGroup = "rg-network-dev", SubscriptionId = SubProd, Location = "westeurope",
            Tier = "Standard", ProvisioningState = "Succeeded", ThreatIntelMode = "Alert",
            RuleCollectionGroups =
            [
                Group(devPolicyId, "dev-rules", 200,
                    Collection("Allow-All-Outbound", "Allow", 100,
                        Net("allow-any", "10.1.0.0/16 → * : * (Any)", permissive: true)),
                    Collection("Allow-Web", "Allow", 200,
                        App("allow-everything", "10.1.0.0/16 → * (Https:443, Http:80)", wildcard: true))),
            ],
            AssociationIds = [devId],
            Associations = [FirewallDiscoveryService.ParseAssociation(devId)]
        });

        // 3. Classic rules, threat intel off, logging off → E
        var legacyId = $"{Rg(SubShared, "rg-shared-network")}/Microsoft.Network/azureFirewalls/azfw-contoso-legacy";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = legacyId, Name = "azfw-contoso-legacy", ResourceGroup = "rg-shared-network", SubscriptionId = SubShared, Location = "northeurope",
            SkuName = "AZFW_VNet", Tier = "Standard", ProvisioningState = "Succeeded",
            PublicIpCount = 1, PrivateIp = "10.2.0.4",
            ClassicRulesPresent = true, ClassicThreatIntelMode = "Off", ClassicDnsProxyEnabled = false,
            ClassicRuleCollectionGroups =
            [
                Group(legacyId + "/classicRules", "Network rule collections", 200,
                    Collection("allow-outbound", "Allow", 100,
                        Net("allow-all", "10.2.0.0/16 → * : * (Any)", permissive: true),
                        Net("allow-dns", "10.2.0.0/16 → 8.8.8.8 : 53 (UDP)"))),
                Group(legacyId + "/classicRules", "Application rule collections", 300,
                    Collection("allow-updates", "Allow", 100,
                        App("windows-update", "10.2.0.0/16 → tag:WindowsUpdate (Https:443, Http:80)"),
                        App("allow-ubuntu", "10.2.0.0/16 → *.ubuntu.com (Https:443, Http:80)"))),
            ],
            FirewallLogsEnabled = false, LogDestinations = []
        });

        // 4. A firewall with neither a policy nor classic rules → F
        var sandboxId = $"{Rg(SubShared, "rg-sandbox")}/Microsoft.Network/azureFirewalls/azfw-contoso-sandbox";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = sandboxId, Name = "azfw-contoso-sandbox", ResourceGroup = "rg-sandbox", SubscriptionId = SubShared, Location = "northeurope",
            SkuName = "AZFW_VNet", Tier = "Standard", ProvisioningState = "Succeeded",
            PublicIpCount = 1, PrivateIp = "10.3.0.4",
            FirewallLogsEnabled = true, StructuredLogs = false, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId]
        });

        // 5. An orphaned policy
        var orphanId = $"{Rg(SubShared, "rg-shared-network")}/Microsoft.Network/firewallPolicies/afwp-contoso-unused";
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = orphanId, Name = "afwp-contoso-unused", ResourceGroup = "rg-shared-network", SubscriptionId = SubShared, Location = "northeurope",
            Tier = "Standard", ProvisioningState = "Succeeded", ThreatIntelMode = "Alert",
            RuleCollectionGroups =
            [
                Group(orphanId, "old-rules", 200,
                    Collection("Allow-Legacy", "Allow", 100,
                        Net("allow-smb", "10.9.0.0/16 → 10.9.10.0/24 : 445 (TCP)"))),
            ]
        });

        Prepare(result);
        return result;
    }

    // ── Secured hub firewalls ────────────────────────────────────────────────

    public static FirewallScanResult HubEstate()
    {
        var result = new FirewallScanResult { Flow = FirewallFlowKind.SecuredHub };

        // Base policy: Premium, threat intel Deny, IDPS Alert; inherited by the West Europe hub policy.
        var baseId = $"{Rg(SubProd, "rg-vwan")}/Microsoft.Network/firewallPolicies/afwp-contoso-base";
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = baseId, Name = "afwp-contoso-base", ResourceGroup = "rg-vwan", SubscriptionId = SubProd, Location = "westeurope",
            Tier = "Premium", ProvisioningState = "Succeeded", ThreatIntelMode = "Deny", IdpsMode = "Alert", IdpsBypassCount = 1,
            RuleCollectionGroups =
            [
                Group(baseId, "Base-Network", 100,
                    Collection("Allow-Platform", "Allow", 100,
                        Net("allow-dns", "* → 168.63.129.16 : 53 (UDP)"),
                        Net("allow-ntp", "* → time.windows.com : 123 (UDP)", fqdn: true))),
                Group(baseId, "Base-Application", 300,
                    Collection("Deny-Risky", "Deny", 100,
                        App("deny-hacking", "* → category:Hacking, category:Malware (Https:443, Http:80)", categories: true))),
            ]
        });

        // 1. Premium hub firewall with an inherited policy: IDPS alert-only, no TLS inspection, no DNS proxy → B
        var weuId = $"{Rg(SubProd, "rg-vwan")}/Microsoft.Network/azureFirewalls/azfw-vwan-weu";
        var weuPolicyId = $"{Rg(SubProd, "rg-vwan")}/Microsoft.Network/firewallPolicies/afwp-vwan-weu";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = weuId, Name = "azfw-vwan-weu", ResourceGroup = "rg-vwan", SubscriptionId = SubProd, Location = "westeurope",
            SkuName = "AZFW_Hub", Tier = "Premium", ProvisioningState = "Succeeded", FirewallPolicyId = weuPolicyId,
            VirtualHubId = $"{Rg(SubProd, "rg-vwan")}/Microsoft.Network/virtualHubs/vhub-weu",
            Zones = ["1", "2", "3"], PublicIpCount = 2,
            FirewallLogsEnabled = true, StructuredLogs = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId]
        });
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = weuPolicyId, Name = "afwp-vwan-weu", ResourceGroup = "rg-vwan", SubscriptionId = SubProd, Location = "westeurope",
            Tier = "Premium", ProvisioningState = "Succeeded", BasePolicyId = baseId,
            RuleCollectionGroups =
            [
                Group(weuPolicyId, "Spoke-Rules", 200,
                    Collection("Allow-Web", "Allow", 100,
                        App("allow-saas", "10.20.0.0/16 → *.salesforce.com, *.office.com (Https:443)"),
                        App("allow-business", "10.20.0.0/16 → category:Business (Https:443)", categories: true))),
            ],
            AssociationIds = [weuId],
            Associations = [FirewallDiscoveryService.ParseAssociation(weuId)]
        });

        // 2. Standard hub firewall: alert-only threat intel, any/any rules, RDP published to the Internet → D
        var neuId = $"{Rg(SubShared, "rg-vwan-neu")}/Microsoft.Network/azureFirewalls/azfw-vwan-neu";
        var neuPolicyId = $"{Rg(SubShared, "rg-vwan-neu")}/Microsoft.Network/firewallPolicies/afwp-vwan-neu";
        result.Firewalls.Add(new AzureFirewallInfo
        {
            Id = neuId, Name = "azfw-vwan-neu", ResourceGroup = "rg-vwan-neu", SubscriptionId = SubShared, Location = "northeurope",
            SkuName = "AZFW_Hub", Tier = "Standard", ProvisioningState = "Succeeded", FirewallPolicyId = neuPolicyId,
            VirtualHubId = $"{Rg(SubShared, "rg-vwan-neu")}/Microsoft.Network/virtualHubs/vhub-neu",
            PublicIpCount = 1,
            FirewallLogsEnabled = true, StructuredLogs = false, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId]
        });
        result.Policies.Add(new FirewallPolicyInfo
        {
            Id = neuPolicyId, Name = "afwp-vwan-neu", ResourceGroup = "rg-vwan-neu", SubscriptionId = SubShared, Location = "northeurope",
            Tier = "Standard", ProvisioningState = "Succeeded", ThreatIntelMode = "Alert", DnsProxyEnabled = true,
            RuleCollectionGroups =
            [
                Group(neuPolicyId, "Hub-Dnat", 100,
                    Collection("Publish", "Dnat", 100,
                        Nat("rdp-jump", "* → 20.1.2.3:3389 ⇒ 10.10.0.4:3389 (TCP)", exposesManagement: true))),
                Group(neuPolicyId, "Hub-Network", 200,
                    Collection("Allow-Outbound", "Allow", 100,
                        Net("allow-all-tcp", "10.10.0.0/16 → * : * (TCP)", permissive: true),
                        Net("allow-all-udp", "10.10.0.0/16 → * : * (UDP)", permissive: true))),
            ],
            AssociationIds = [neuId],
            Associations = [FirewallDiscoveryService.ParseAssociation(neuId)]
        });

        Prepare(result);
        return result;
    }

    /// <summary>The same post-processing the live scan applies after Resource Graph / ARM reads.</summary>
    private static void Prepare(FirewallScanResult result)
    {
        FirewallDiscoveryService.ApplyPolicyInheritance(result);
        FirewallDiscoveryService.ApplyClassicRules(result);
        FirewallDiscoveryService.FilterPoliciesForFlow(result);
    }

    // ── Log analysis ─────────────────────────────────────────────────────────

    public static FirewallLogAnalysis LogAnalysis(FirewallFlowKind flow, string targetId, string targetName, IReadOnlyCollection<FirewallPolicyInfo> policies, string timeRange)
    {
        var policy = policies.FirstOrDefault();
        var policyName = policy is null || policy.IsLegacyClassic ? "" : policy.Name;
        var tiMode = policy?.EffectiveThreatIntelMode ?? "Alert";
        var tiDenies = tiMode.Equals("Deny", StringComparison.OrdinalIgnoreCase);
        var idps = policy is { IsPremium: true, IdpsOn: true } ? policy.IdpsMode : null;

        var analysis = new FirewallLogAnalysis
        {
            Flow = flow, TargetId = targetId, TargetName = targetName,
            PolicyNames = policies.Select(p => p.Name).ToList(),
            TimeRangeKey = timeRange, TimeRangeLabel = FirewallLogAnalysisService.LabelFor(timeRange).ToLowerInvariant()
        };

        var activities = new List<FirewallRuleActivity>
        {
            new()
            {
                RuleName = "Threat intelligence: Botnet C2 node (known malicious IP)", Source = "ThreatIntel", PolicyName = "",
                Count = 1240, Denied = tiDenies ? 1240 : 0, Alerted = tiDenies ? 0 : 1240, DistinctIps = 3, DistinctTargets = 2,
                SampleIps = ["10.0.2.14", "10.0.2.15", "10.0.3.7"], SampleTargets = ["185.220.101.4:443", "45.155.205.233:8080"],
                SamplePort = "443", SampleMessage = "Botnet C2 node"
            },
            new()
            {
                RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Network", PolicyName = policyName,
                Count = 412, Denied = 412, DistinctIps = 2, DistinctTargets = 1,
                SampleIps = ["10.0.4.10", "10.0.4.11"], SampleTargets = ["52.168.112.66:443"], SamplePort = "443", SampleMessage = "No rule matched"
            },
            new()
            {
                RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Application", PolicyName = policyName,
                Count = 2210, Denied = 2210, DistinctIps = 18, DistinctTargets = 3,
                SampleIps = ["10.0.5.21", "10.0.5.22", "10.0.5.23", "10.0.5.24", "10.0.5.25"],
                SampleTargets = ["settings-win.data.microsoft.com:443", "ctldl.windowsupdate.com:80", "v10.events.data.microsoft.com:443"],
                SamplePort = "443", SampleMessage = "No rule matched"
            },
            new()
            {
                RuleName = "Deny-Legacy/deny-telnet-irc", Source = "Network", PolicyName = policyName,
                Count = 96, Denied = 96, DistinctIps = 1, DistinctTargets = 14,
                SampleIps = ["10.0.6.9"], SampleTargets = ["198.51.100.23:23", "198.51.100.24:23", "203.0.113.5:4444", "203.0.113.6:4444", "198.51.100.30:23"],
                SamplePort = "23", SampleMessage = ""
            },
            new()
            {
                RuleName = "Allow-Core/allow-dns", Source = "Network", PolicyName = policyName,
                Count = 15400, Allowed = 15400, DistinctIps = 42, DistinctTargets = 1,
                SampleIps = ["10.0.1.4", "10.0.1.5", "10.0.2.14", "10.0.4.10", "10.0.5.21"], SampleTargets = ["168.63.129.16:53"], SamplePort = "53"
            },
        };
        if (idps is not null)
            activities.Insert(1, new FirewallRuleActivity
            {
                RuleName = "IDPS 2024897: ET MALWARE Cobalt Strike Beacon Activity", Source = "IDPS", PolicyName = "",
                Count = 86, Denied = idps == "Deny" ? 86 : 0, Alerted = idps == "Deny" ? 0 : 86, DistinctIps = 1, DistinctTargets = 1,
                SampleIps = ["10.0.2.14"], SampleTargets = ["203.0.113.77:443"], SamplePort = "443", SampleMessage = "Malware · severity 1"
            });

        foreach (var a in activities)
        {
            FirewallLogAnalysisService.Classify(a, tiMode);
            analysis.RuleActivities.Add(a);
        }

        analysis.TotalEvents = activities.Sum(a => a.Count);
        analysis.DeniedCount = activities.Sum(a => a.Denied);
        analysis.AllowedCount = activities.Sum(a => a.Allowed);
        analysis.AlertedCount = activities.Sum(a => a.Alerted);
        analysis.TranslatedCount = activities.Sum(a => a.Translated);
        analysis.DistinctRules = activities.Count;
        analysis.RuleActivities = analysis.RuleActivities
            .OrderBy(a => FirewallLogAnalysisService.ClassificationOrder(a.Classification)).ThenByDescending(a => a.Count).ToList();

        var newRule = activities.First(a => a.Source == "Application");
        var spike = activities[0];
        var drop = activities.First(a => a.RuleName.StartsWith("Deny-Legacy", StringComparison.Ordinal));
        analysis.Changes =
        [
            new() { ChangeType = "New", RuleName = newRule.RuleName + " (application)", Description = $"Started triggering this period ({newRule.Count} events; none in the previous period) — new traffic, a workload change, or a policy change." },
            new() { ChangeType = "Increased", RuleName = spike.RuleName, Description = $"Activity increased from 310 to {spike.Count} events versus the previous period." },
            new() { ChangeType = "Decreased", RuleName = drop.RuleName, Description = $"Activity decreased from 640 to {drop.Count} events versus the previous period." },
        ];
        return analysis;
    }
}
