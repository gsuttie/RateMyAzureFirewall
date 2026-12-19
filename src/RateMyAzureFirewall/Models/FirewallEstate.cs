namespace RateMyAzureFirewall.Models;

/// <summary>One Azure Firewall resource (either deployment model).</summary>
public sealed class AzureFirewallInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ResourceGroup { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;

    /// <summary>"AZFW_VNet" or "AZFW_Hub".</summary>
    public string SkuName { get; set; } = string.Empty;

    /// <summary>"Basic", "Standard" or "Premium".</summary>
    public string Tier { get; set; } = string.Empty;
    public string ProvisioningState { get; set; } = string.Empty;

    /// <summary>Resource ID of the attached Firewall Policy, if any.</summary>
    public string? FirewallPolicyId { get; set; }

    /// <summary>Secured virtual hub this firewall lives in (hub deployment model only).</summary>
    public string? VirtualHubId { get; set; }

    public List<string> Zones { get; set; } = new();
    public int PublicIpCount { get; set; }
    public string PrivateIp { get; set; } = string.Empty;

    /// <summary>True when a management IP configuration exists (forced tunnelling).</summary>
    public bool ForcedTunnelling { get; set; }

    // Classic (inline) rules: the pre-policy configuration model.
    public bool ClassicRulesPresent { get; set; }
    public string ClassicThreatIntelMode { get; set; } = string.Empty;
    public bool? ClassicDnsProxyEnabled { get; set; }
    public List<RuleCollectionGroupInfo> ClassicRuleCollectionGroups { get; set; } = new();

    public FirewallFlowKind Kind => SkuName.Equals("AZFW_Hub", StringComparison.OrdinalIgnoreCase) ? FirewallFlowKind.SecuredHub : FirewallFlowKind.VirtualNetwork;
    public bool IsPremium => Tier.Equals("Premium", StringComparison.OrdinalIgnoreCase);
    public string TierLabel => string.IsNullOrEmpty(Tier) ? "Standard" : Tier;

    /// <summary>True when something (a Firewall Policy or classic rules) defines what this firewall allows.</summary>
    public bool HasPolicy => FirewallPolicyId is not null || ClassicRulesPresent;

    public bool? FirewallLogsEnabled { get; set; }

    /// <summary>True when at least one enabled firewall log category is a resource-specific (AZFW*) one.</summary>
    public bool StructuredLogs { get; set; }
    public List<string> LogDestinations { get; set; } = new();

    /// <summary>ARM IDs of the Log Analytics workspaces that receive this firewall's logs.</summary>
    public List<string> LogWorkspaceIds { get; set; } = new();

    /// <summary>Synthetic ID used for the classic rule configuration when it is rated as a policy.</summary>
    public string ClassicPolicyId => Id + "/classicRules";
}

public sealed class FirewallPolicyInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ResourceGroup { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;

    /// <summary>"Basic", "Standard" or "Premium".</summary>
    public string Tier { get; set; } = string.Empty;
    public string ProvisioningState { get; set; } = string.Empty;

    /// <summary>"Alert", "Deny" or "Off". Empty means the Azure default (Alert).</summary>
    public string ThreatIntelMode { get; set; } = string.Empty;
    public int ThreatIntelAllowlistCount { get; set; }

    /// <summary>"Alert", "Deny" or "Off"; empty when IDPS is not configured (non-Premium).</summary>
    public string IdpsMode { get; set; } = string.Empty;
    public int IdpsBypassCount { get; set; }
    public int IdpsSignatureOverrideCount { get; set; }

    public bool TlsInspectionEnabled { get; set; }
    public string TlsCertificateName { get; set; } = string.Empty;

    public bool DnsProxyEnabled { get; set; }
    public List<string> DnsServers { get; set; } = new();
    public bool SqlRedirect { get; set; }
    public bool ExplicitProxy { get; set; }

    /// <summary>Parent policy this one inherits rules, threat intelligence and IDPS from.</summary>
    public string? BasePolicyId { get; set; }
    public List<string> ChildPolicyIds { get; set; } = new();

    /// <summary>True once <see cref="ThreatIntelMode"/> / <see cref="IdpsMode"/> were copied from the base policy.</summary>
    public bool InheritsFromBase { get; set; }

    public List<RuleCollectionGroupInfo> RuleCollectionGroups { get; set; } = new();

    /// <summary>Rule collection groups coming from the base policy (effective, but not editable here).</summary>
    public List<RuleCollectionGroupInfo> InheritedRuleCollectionGroups { get; set; } = new();

    public IEnumerable<RuleCollectionGroupInfo> EffectiveRuleCollectionGroups =>
        InheritedRuleCollectionGroups.Concat(RuleCollectionGroups);

    /// <summary>Raw IDs of the firewalls this policy is attached to.</summary>
    public List<string> AssociationIds { get; set; } = new();
    public List<FirewallAssociation> Associations { get; set; } = new();

    /// <summary>True for the synthetic policy built from a firewall's classic (inline) rule collections.</summary>
    public bool IsLegacyClassic { get; set; }

    /// <summary>False when the rule collection groups could not be read (rule-based checks are then skipped).</summary>
    public bool RuleCollectionGroupsLoaded { get; set; } = true;

    public IEnumerable<string> ProtectedResourceNames =>
        Associations.Select(a => a.TargetName).Distinct(StringComparer.OrdinalIgnoreCase);

    public string TierLabel => string.IsNullOrEmpty(Tier) ? "Standard" : Tier;
    public bool IsPremium => Tier.Equals("Premium", StringComparison.OrdinalIgnoreCase);
    public string EffectiveThreatIntelMode => string.IsNullOrEmpty(ThreatIntelMode) ? "Alert" : ThreatIntelMode;
    public bool ThreatIntelDenies => EffectiveThreatIntelMode.Equals("Deny", StringComparison.OrdinalIgnoreCase);
    public bool ThreatIntelOff => EffectiveThreatIntelMode.Equals("Off", StringComparison.OrdinalIgnoreCase);
    public bool IdpsDenies => IdpsMode.Equals("Deny", StringComparison.OrdinalIgnoreCase);
    public bool IdpsAlerts => IdpsMode.Equals("Alert", StringComparison.OrdinalIgnoreCase);
    public bool IdpsOn => IdpsDenies || IdpsAlerts;
    public string IdpsLabel => IdpsOn ? IdpsMode : IsPremium ? "Off" : "n/a";

    public int NetworkRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.NetworkRuleCount);
    public int ApplicationRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.ApplicationRuleCount);
    public int NatRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.NatRuleCount);
    public int RuleCount => NetworkRuleCount + ApplicationRuleCount + NatRuleCount;
    public int PermissiveRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.PermissiveRuleCount);
    public int WildcardFqdnRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.WildcardFqdnRuleCount);
    public int ExposedManagementPortCount => EffectiveRuleCollectionGroups.Sum(g => g.ExposedManagementPortCount);
    public int WebCategoryOrUrlRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.WebCategoryOrUrlRuleCount);
    public int FqdnNetworkRuleCount => EffectiveRuleCollectionGroups.Sum(g => g.FqdnNetworkRuleCount);
}

/// <summary>A rule collection group: the unit of priority inside a Firewall Policy (or, for classic firewalls, one synthetic group per rule type).</summary>
public sealed class RuleCollectionGroupInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public int Priority { get; set; }

    /// <summary>True when the group belongs to the base policy and is inherited.</summary>
    public bool Inherited { get; set; }

    public List<RuleCollectionInfo> Collections { get; set; } = new();

    public IEnumerable<FirewallRuleInfo> Rules => Collections.SelectMany(c => c.Rules);
    public int NetworkRuleCount => Rules.Count(r => r.RuleType == "NetworkRule");
    public int ApplicationRuleCount => Rules.Count(r => r.RuleType == "ApplicationRule");
    public int NatRuleCount => Rules.Count(r => r.RuleType == "NatRule");
    public int RuleCount => Rules.Count();
    public int PermissiveRuleCount => Rules.Count(r => r.IsPermissive);
    public int WildcardFqdnRuleCount => Rules.Count(r => r.IsWildcardFqdn);
    public int ExposedManagementPortCount => Rules.Count(r => r.ExposesManagementPort);
    public int WebCategoryOrUrlRuleCount => Rules.Count(r => r.UsesWebCategoriesOrUrls);
    public int FqdnNetworkRuleCount => Rules.Count(r => r.UsesFqdnInNetworkRule);
    public bool HasRisk => PermissiveRuleCount + WildcardFqdnRuleCount + ExposedManagementPortCount > 0;

    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (NetworkRuleCount > 0) parts.Add($"{NetworkRuleCount} network");
            if (ApplicationRuleCount > 0) parts.Add($"{ApplicationRuleCount} application");
            if (NatRuleCount > 0) parts.Add($"{NatRuleCount} DNAT");
            return parts.Count == 0 ? "no rules" : string.Join(" · ", parts);
        }
    }
}

public sealed class RuleCollectionInfo
{
    public string Name { get; set; } = string.Empty;

    /// <summary>"Filter" or "NAT".</summary>
    public string CollectionType { get; set; } = string.Empty;

    /// <summary>"Allow", "Deny" or "Dnat".</summary>
    public string Action { get; set; } = string.Empty;
    public int Priority { get; set; }
    public List<FirewallRuleInfo> Rules { get; set; } = new();
}

public sealed class FirewallRuleInfo
{
    public string Name { get; set; } = string.Empty;

    /// <summary>"NetworkRule", "ApplicationRule" or "NatRule".</summary>
    public string RuleType { get; set; } = string.Empty;
    public string Collection { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;

    /// <summary>Readable one-line rendering of the rule.</summary>
    public string Text { get; set; } = string.Empty;

    /// <summary>Allow network rule to any destination on any port.</summary>
    public bool IsPermissive { get; set; }

    /// <summary>Allow application rule whose target FQDN is '*'.</summary>
    public bool IsWildcardFqdn { get; set; }

    /// <summary>DNAT rule that publishes RDP/SSH (3389/22) from any source.</summary>
    public bool ExposesManagementPort { get; set; }

    public bool UsesWebCategoriesOrUrls { get; set; }
    public bool UsesFqdnInNetworkRule { get; set; }

    public string TypeLabel => RuleType switch
    {
        "NetworkRule" => "Network",
        "ApplicationRule" => "Application",
        "NatRule" => "DNAT",
        _ => RuleType
    };

    public IEnumerable<string> Flags
    {
        get
        {
            if (IsPermissive) yield return "any destination, any port";
            if (IsWildcardFqdn) yield return "wildcard FQDN";
            if (ExposesManagementPort) yield return "management port exposed";
        }
    }
}

public sealed class FirewallAssociation
{
    public string Id { get; set; } = string.Empty;
    public string TargetType { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
    public string Display => string.IsNullOrEmpty(Detail) ? TargetName : $"{TargetName} — {Detail}";
}

public sealed class FirewallFinding
{
    /// <summary>"High", "Medium" or "Info".</summary>
    public string Severity { get; set; } = "Info";
    public string Category { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string ResourceName { get; set; } = string.Empty;
    public string ResourceId { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;

    /// <summary>Concrete guidance on how to fix the finding.</summary>
    public string Fix { get; set; } = string.Empty;
}

/// <summary>Complete result of a firewall estate scan for one flow across one or more subscriptions.</summary>
public sealed class FirewallScanResult
{
    public FirewallFlowKind Flow { get; set; }
    public List<AzureFirewallInfo> Firewalls { get; set; } = new();
    public List<FirewallPolicyInfo> Policies { get; set; } = new();
    public List<FirewallFinding> Findings { get; set; } = new();
    public List<FirewallRating> Ratings { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public List<string> SubscriptionIds { get; set; } = new();
    public DateTime CompletedAt { get; set; } = DateTime.Now;

    public int EdgeCount => Firewalls.Count;

    public void Merge(FirewallScanResult other)
    {
        Firewalls.AddRange(other.Firewalls);
        Policies.AddRange(other.Policies);
        Findings.AddRange(other.Findings);
        Ratings.AddRange(other.Ratings);
        Warnings.AddRange(other.Warnings);
        SubscriptionIds.AddRange(other.SubscriptionIds);
    }
}
