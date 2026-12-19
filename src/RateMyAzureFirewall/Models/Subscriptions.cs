namespace RateMyAzureFirewall.Models;

public sealed class SubscriptionInfo
{
    public string SubscriptionId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
}

public sealed class TenantInfo
{
    public string TenantId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string DefaultDomain { get; set; } = string.Empty;

    public string BestName => string.IsNullOrWhiteSpace(DisplayName) ? TenantId : DisplayName;
}

/// <summary>Which of the two deployment-model flows the user is in: firewalls in a hub VNet, or in a secured virtual hub (Virtual WAN).</summary>
public enum FirewallFlowKind { VirtualNetwork, SecuredHub }

public static class FirewallFlowKindExtensions
{
    public static string Label(this FirewallFlowKind kind) => kind == FirewallFlowKind.VirtualNetwork ? "VNet Firewall" : "Secured Hub Firewall";
    public static string PluralLabel(this FirewallFlowKind kind) => kind == FirewallFlowKind.VirtualNetwork ? "VNet Firewalls" : "Secured Hub Firewalls";
    public static string Route(this FirewallFlowKind kind) => kind == FirewallFlowKind.VirtualNetwork ? "vnet-firewall" : "hub-firewall";

    /// <summary>The Azure Firewall SKU name that identifies the deployment model.</summary>
    public static string SkuName(this FirewallFlowKind kind) => kind == FirewallFlowKind.VirtualNetwork ? "AZFW_VNet" : "AZFW_Hub";
}

/// <summary>Counts of flow-relevant resources in one subscription (from Azure Resource Graph).</summary>
public sealed class FirewallSubscriptionSummary
{
    public string SubscriptionId { get; set; } = string.Empty;
    public int VnetFirewallCount { get; set; }
    public int HubFirewallCount { get; set; }

    /// <summary>Firewall Policies are not tied to a deployment model, so the same count applies to both flows.</summary>
    public int PolicyCount { get; set; }

    public int EdgeCount(FirewallFlowKind kind) => kind == FirewallFlowKind.VirtualNetwork ? VnetFirewallCount : HubFirewallCount;
    public int PolicyCountFor(FirewallFlowKind kind) => PolicyCount;
    public bool IsRelevant(FirewallFlowKind kind) => EdgeCount(kind) + PolicyCount > 0;
}
