using System.Text.Json;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using Xunit;

namespace RateMyAzureFirewall.Tests;

/// <summary>Parsing of the raw Azure Resource Graph / ARM JSON shapes into the estate model.</summary>
public class FirewallDiscoveryParsingTests
{
    private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private const string FwId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/azfw1";
    private const string PolicyId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/afwp1";
    private const string BaseId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/afwp-base";

    [Fact]
    public void ParseFirewall_ReadsSkuPolicyZonesIpsAndDnsProxy()
    {
        var row = J($$"""
        {
          "id": "{{FwId}}", "name": "azfw1", "type": "microsoft.network/azurefirewalls",
          "location": "westeurope", "resourceGroup": "rg", "subscriptionId": "s1", "zones": ["3", "1", "2"],
          "properties": {
            "provisioningState": "Succeeded",
            "sku": { "name": "AZFW_VNet", "tier": "Premium" },
            "threatIntelMode": "Alert",
            "firewallPolicy": { "id": "{{PolicyId}}" },
            "additionalProperties": { "Network.DNS.EnableProxy": "true" },
            "ipConfigurations": [
              { "name": "ipc1", "properties": { "privateIPAddress": "10.0.0.4", "publicIPAddress": { "id": "/pip/1" }, "subnet": { "id": "/subnet" } } },
              { "name": "ipc2", "properties": { "publicIPAddress": { "id": "/pip/2" } } }
            ],
            "managementIpConfiguration": { "name": "mgmt", "properties": { "publicIPAddress": { "id": "/pip/m" } } }
          }
        }
        """);

        var fw = FirewallDiscoveryService.ParseFirewall(row);

        Assert.Equal("AZFW_VNet", fw.SkuName);
        Assert.Equal(FirewallFlowKind.VirtualNetwork, fw.Kind);
        Assert.Equal("Premium", fw.Tier);
        Assert.True(fw.IsPremium);
        Assert.Equal(PolicyId, fw.FirewallPolicyId);
        Assert.Equal(["1", "2", "3"], fw.Zones);
        Assert.Equal(2, fw.PublicIpCount);
        Assert.Equal("10.0.0.4", fw.PrivateIp);
        Assert.True(fw.ForcedTunnelling);
        Assert.True(fw.ClassicDnsProxyEnabled);
        Assert.False(fw.ClassicRulesPresent);
        Assert.True(fw.HasPolicy);
    }

    [Fact]
    public void ParseFirewall_HubSku_ReadsVirtualHubAndPublicIpCount()
    {
        var row = J($$"""
        {
          "id": "{{FwId}}", "name": "azfw1", "resourceGroup": "rg", "subscriptionId": "s1",
          "properties": {
            "sku": { "name": "AZFW_Hub", "tier": "Standard" },
            "virtualHub": { "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/virtualHubs/vhub1" },
            "hubIPAddresses": { "publicIPs": { "count": 3, "addresses": [ { "address": "20.0.0.1" } ] } }
          }
        }
        """);

        var fw = FirewallDiscoveryService.ParseFirewall(row);

        Assert.Equal(FirewallFlowKind.SecuredHub, fw.Kind);
        Assert.EndsWith("/vhub1", fw.VirtualHubId);
        Assert.Equal(3, fw.PublicIpCount);
        Assert.Empty(fw.Zones);
        Assert.False(fw.HasPolicy);
    }

    [Fact]
    public void ParseFirewall_ReadsClassicRuleCollections_AndFlagsRiskyRules()
    {
        var row = J($$"""
        {
          "id": "{{FwId}}", "name": "azfw1", "resourceGroup": "rg", "subscriptionId": "s1",
          "properties": {
            "sku": { "tier": "Standard" },
            "threatIntelMode": "Off",
            "networkRuleCollections": [
              { "name": "allow-out", "properties": { "priority": 100, "action": { "type": "Allow" }, "rules": [
                { "name": "any", "protocols": ["Any"], "sourceAddresses": ["10.0.0.0/8"], "destinationAddresses": ["*"], "destinationPorts": ["*"] },
                { "name": "dns", "protocols": ["UDP"], "sourceAddresses": ["10.0.0.0/8"], "destinationAddresses": ["8.8.8.8"], "destinationPorts": ["53"] }
              ] } }
            ],
            "applicationRuleCollections": [
              { "name": "allow-web", "properties": { "priority": 200, "action": { "type": "Allow" }, "rules": [
                { "name": "all", "sourceAddresses": ["*"], "protocols": [ { "protocolType": "Https", "port": 443 } ], "targetFqdns": ["*"] },
                { "name": "updates", "sourceAddresses": ["*"], "protocols": [ { "protocolType": "Https", "port": 443 } ], "fqdnTags": ["WindowsUpdate"] }
              ] } }
            ],
            "natRuleCollections": [
              { "name": "publish", "properties": { "priority": 300, "action": { "type": "Dnat" }, "rules": [
                { "name": "rdp", "protocols": ["TCP"], "sourceAddresses": ["*"], "destinationAddresses": ["20.0.0.1"], "destinationPorts": ["3389"], "translatedAddress": "10.0.1.4", "translatedPort": "3389" }
              ] } }
            ]
          }
        }
        """);

        var fw = FirewallDiscoveryService.ParseFirewall(row);

        Assert.True(fw.ClassicRulesPresent);
        Assert.Equal("Off", fw.ClassicThreatIntelMode);
        Assert.Equal(3, fw.ClassicRuleCollectionGroups.Count);
        var net = fw.ClassicRuleCollectionGroups.Single(g => g.Name == "Network rule collections");
        Assert.Equal(2, net.NetworkRuleCount);
        Assert.Equal(1, net.PermissiveRuleCount);
        Assert.Equal("10.0.0.0/8 → * : * (Any)", net.Rules.First().Text);
        var app = fw.ClassicRuleCollectionGroups.Single(g => g.Name == "Application rule collections");
        Assert.Equal(1, app.WildcardFqdnRuleCount);
        Assert.Contains("tag:WindowsUpdate", app.Rules.Last().Text);
        var nat = fw.ClassicRuleCollectionGroups.Single(g => g.Name == "NAT rule collections");
        Assert.Equal(1, nat.ExposedManagementPortCount);
        Assert.Equal("Dnat", nat.Rules.Single().Action);
    }

    [Fact]
    public void ParseFirewallPolicy_ReadsEverySetting()
    {
        var row = J($$"""
        {
          "id": "{{PolicyId}}", "name": "afwp1", "type": "microsoft.network/firewallpolicies", "location": "westeurope", "resourceGroup": "rg", "subscriptionId": "s1",
          "properties": {
            "provisioningState": "Succeeded",
            "sku": { "tier": "Premium" },
            "threatIntelMode": "Deny",
            "threatIntelWhitelist": { "ipAddresses": ["1.2.3.4"], "fqdns": ["trusted.contoso.com", "other.contoso.com"] },
            "intrusionDetection": { "mode": "Alert", "configuration": { "signatureOverrides": [ { "id": "2024897", "mode": "Deny" } ], "bypassTrafficSettings": [ { "name": "b1" }, { "name": "b2" } ] } },
            "transportSecurity": { "certificateAuthority": { "name": "contoso-ca", "keyVaultSecretId": "https://kv.vault.azure.net/secrets/ca" } },
            "dnsSettings": { "servers": ["10.0.0.10", "10.0.0.11"], "enableProxy": true },
            "sql": { "allowSqlRedirect": true },
            "explicitProxy": { "enableExplicitProxy": false },
            "basePolicy": { "id": "{{BaseId}}" },
            "childPolicies": [],
            "firewalls": [ { "id": "{{FwId}}" } ],
            "ruleCollectionGroups": [ { "id": "{{PolicyId}}/ruleCollectionGroups/rcg1" } ]
          }
        }
        """);

        var p = FirewallDiscoveryService.ParseFirewallPolicy(row);

        Assert.Equal("Premium", p.Tier);
        Assert.Equal("Deny", p.ThreatIntelMode);
        Assert.True(p.ThreatIntelDenies);
        Assert.Equal(3, p.ThreatIntelAllowlistCount);
        Assert.Equal("Alert", p.IdpsMode);
        Assert.True(p.IdpsAlerts);
        Assert.Equal(1, p.IdpsSignatureOverrideCount);
        Assert.Equal(2, p.IdpsBypassCount);
        Assert.True(p.TlsInspectionEnabled);
        Assert.Equal("contoso-ca", p.TlsCertificateName);
        Assert.True(p.DnsProxyEnabled);
        Assert.Equal(2, p.DnsServers.Count);
        Assert.True(p.SqlRedirect);
        Assert.False(p.ExplicitProxy);
        Assert.Equal(BaseId, p.BasePolicyId);
        var assoc = Assert.Single(p.Associations);
        Assert.Equal("Azure Firewall", assoc.TargetType);
        Assert.Equal("azfw1", assoc.Display);
    }

    [Fact]
    public void ParseFirewallPolicy_MinimalShape_DefaultsToStandardAndAlert()
    {
        var p = FirewallDiscoveryService.ParseFirewallPolicy(J($$"""{ "id": "{{PolicyId}}", "name": "afwp1", "properties": { } }"""));

        Assert.Equal("Standard", p.Tier);
        Assert.Equal("", p.ThreatIntelMode);
        Assert.Equal("Alert", p.EffectiveThreatIntelMode);
        Assert.False(p.IdpsOn);
        Assert.False(p.TlsInspectionEnabled);
        Assert.False(p.DnsProxyEnabled);
        Assert.Null(p.BasePolicyId);
    }

    [Fact]
    public void ParseRuleCollectionGroup_ReadsCollectionsRulesAndFlags()
    {
        var item = J($$"""
        {
          "id": "{{PolicyId}}/ruleCollectionGroups/rcg1", "name": "rcg1",
          "properties": { "priority": 200, "ruleCollections": [
            { "ruleCollectionType": "FirewallPolicyNatRuleCollection", "name": "Publish", "priority": 100, "action": { "type": "Dnat" }, "rules": [
              { "ruleType": "NatRule", "name": "rdp-any", "ipProtocols": ["TCP"], "sourceAddresses": ["*"], "destinationAddresses": ["20.0.0.1"], "destinationPorts": ["3389"], "translatedAddress": "10.0.1.4", "translatedPort": "3389" },
              { "ruleType": "NatRule", "name": "rdp-office", "ipProtocols": ["TCP"], "sourceAddresses": ["203.0.113.0/24"], "destinationAddresses": ["20.0.0.1"], "destinationPorts": ["3390"], "translatedFqdn": "jump.contoso.local", "translatedPort": "3389" },
              { "ruleType": "NatRule", "name": "web", "ipProtocols": ["TCP"], "sourceAddresses": ["*"], "destinationAddresses": ["20.0.0.2"], "destinationPorts": ["443"], "translatedAddress": "10.0.1.5", "translatedPort": "443" }
            ] },
            { "ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": "Allow-Net", "priority": 300, "action": { "type": "Allow" }, "rules": [
              { "ruleType": "NetworkRule", "name": "any-any", "ipProtocols": ["Any"], "sourceAddresses": ["10.0.0.0/8"], "destinationAddresses": ["0.0.0.0/0"], "destinationPorts": ["*"] },
              { "ruleType": "NetworkRule", "name": "ntp", "ipProtocols": ["UDP"], "sourceIpGroups": ["/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/ipGroups/ipg-servers"], "destinationFqdns": ["time.windows.com"], "destinationPorts": ["123"] },
              { "ruleType": "NetworkRule", "name": "all-ports-specific-dest", "ipProtocols": ["TCP"], "sourceAddresses": ["10.0.0.0/8"], "destinationAddresses": ["10.1.0.0/16"], "destinationPorts": ["*"] }
            ] },
            { "ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": "Deny-Net", "priority": 250, "action": { "type": "Deny" }, "rules": [
              { "ruleType": "NetworkRule", "name": "deny-any", "ipProtocols": ["Any"], "sourceAddresses": ["*"], "destinationAddresses": ["*"], "destinationPorts": ["*"] }
            ] },
            { "ruleCollectionType": "FirewallPolicyFilterRuleCollection", "name": "Allow-App", "priority": 400, "action": { "type": "Allow" }, "rules": [
              { "ruleType": "ApplicationRule", "name": "star", "sourceAddresses": ["10.0.0.0/8"], "protocols": [ { "protocolType": "Https", "port": 443 } ], "targetFqdns": ["*"] },
              { "ruleType": "ApplicationRule", "name": "cats", "sourceAddresses": ["10.0.0.0/8"], "protocols": [ { "protocolType": "Https", "port": 443 } ], "webCategories": ["Business"], "terminateTLS": true },
              { "ruleType": "ApplicationRule", "name": "urls", "sourceAddresses": ["10.0.0.0/8"], "protocols": [ { "protocolType": "Https", "port": 443 } ], "targetUrls": ["www.contoso.com/api/*"] }
            ] }
          ] }
        }
        """);

        var g = FirewallDiscoveryService.ParseRuleCollectionGroup(item);

        Assert.Equal("rcg1", g.Name);
        Assert.Equal(200, g.Priority);
        Assert.Equal(["Publish", "Deny-Net", "Allow-Net", "Allow-App"], g.Collections.Select(c => c.Name).ToList()); // sorted by priority
        Assert.Equal(3, g.NatRuleCount);
        Assert.Equal(4, g.NetworkRuleCount);
        Assert.Equal(3, g.ApplicationRuleCount);

        Assert.Equal(1, g.ExposedManagementPortCount);                          // only rdp-any (any source, 3389)
        Assert.Equal(1, g.PermissiveRuleCount);                                 // any-any only: deny-any is a Deny, the third names a destination
        Assert.Equal(1, g.WildcardFqdnRuleCount);
        Assert.Equal(2, g.WebCategoryOrUrlRuleCount);
        Assert.Equal(1, g.FqdnNetworkRuleCount);
        Assert.True(g.HasRisk);

        var ntp = g.Rules.Single(r => r.Name == "ntp");
        Assert.Equal("ipg-servers → time.windows.com : 123 (UDP)", ntp.Text);
        Assert.Contains("TLS inspected", g.Rules.Single(r => r.Name == "cats").Text);
        Assert.Equal("Allow", g.Rules.Single(r => r.Name == "star").Action);
        Assert.Equal("Allow-App", g.Rules.Single(r => r.Name == "star").Collection);
        Assert.Contains("⇒ jump.contoso.local:3389", g.Rules.Single(r => r.Name == "rdp-office").Text);
    }

    [Fact]
    public void ApplyPolicyInheritance_CopiesThreatIntelIdpsAndRules_AndFixesAssociations()
    {
        var basePolicy = new FirewallPolicyInfo
        {
            Id = BaseId, Name = "base", Tier = "Premium", ThreatIntelMode = "Deny", ThreatIntelAllowlistCount = 2, IdpsMode = "Deny", IdpsBypassCount = 1,
            RuleCollectionGroups = [new RuleCollectionGroupInfo { Id = BaseId + "/ruleCollectionGroups/b", Name = "b", Priority = 100 }]
        };
        var child = new FirewallPolicyInfo
        {
            Id = PolicyId, Name = "child", Tier = "Premium", BasePolicyId = BaseId, ThreatIntelMode = "Off",
            RuleCollectionGroups = [new RuleCollectionGroupInfo { Id = PolicyId + "/ruleCollectionGroups/c", Name = "c", Priority = 200 }]
        };
        var fw = new AzureFirewallInfo { Id = FwId, Name = "azfw1", FirewallPolicyId = PolicyId };
        var result = new FirewallScanResult { Firewalls = [fw], Policies = [basePolicy, child] };

        FirewallDiscoveryService.ApplyPolicyInheritance(result);

        Assert.True(child.InheritsFromBase);
        Assert.Equal("Deny", child.ThreatIntelMode);
        Assert.Equal(2, child.ThreatIntelAllowlistCount);
        Assert.Equal("Deny", child.IdpsMode);
        Assert.Equal(1, child.IdpsBypassCount);
        var inherited = Assert.Single(child.InheritedRuleCollectionGroups);
        Assert.True(inherited.Inherited);
        Assert.Equal(["b", "c"], child.EffectiveRuleCollectionGroups.Select(g => g.Name).ToList());
        Assert.Contains(PolicyId, basePolicy.ChildPolicyIds);
        // The firewall is recorded as an association even though Resource Graph did not list it.
        Assert.Contains(FwId, child.AssociationIds);
        Assert.Equal("azfw1", child.Associations.Single().TargetName);
    }

    [Fact]
    public void ApplyClassicRules_SynthesisesAPolicy_OnlyWhenNoPolicyIsAttached()
    {
        var classic = new AzureFirewallInfo
        {
            Id = FwId, Name = "azfw1", Tier = "Standard", ResourceGroup = "rg", SubscriptionId = "s1",
            ClassicRulesPresent = true, ClassicThreatIntelMode = "Alert", ClassicDnsProxyEnabled = true,
            ClassicRuleCollectionGroups = [new RuleCollectionGroupInfo { Name = "Network rule collections", Priority = 200 }]
        };
        var both = new AzureFirewallInfo { Id = FwId + "-2", Name = "azfw2", FirewallPolicyId = PolicyId, ClassicRulesPresent = true };
        var result = new FirewallScanResult { Firewalls = [classic, both] };

        FirewallDiscoveryService.ApplyClassicRules(result);

        var legacy = Assert.Single(result.Policies);
        Assert.True(legacy.IsLegacyClassic);
        Assert.Equal(classic.ClassicPolicyId, legacy.Id);
        Assert.Equal("azfw1 (classic rules)", legacy.Name);
        Assert.Equal("Alert", legacy.ThreatIntelMode);
        Assert.True(legacy.DnsProxyEnabled);
        Assert.Equal("Standard", legacy.Tier);
        Assert.Single(legacy.RuleCollectionGroups);
        Assert.Equal("azfw1", legacy.Associations.Single().TargetName);
        Assert.Same(legacy, FirewallRatingService.PolicyFor(classic, result.Policies));
    }

    [Fact]
    public void FilterPoliciesForFlow_KeepsAttachedBaseAndOrphanPolicies()
    {
        var attached = new FirewallPolicyInfo { Id = PolicyId, Name = "attached", BasePolicyId = BaseId, AssociationIds = [FwId] };
        var basePolicy = new FirewallPolicyInfo { Id = BaseId, Name = "base", ChildPolicyIds = [PolicyId, "/other-child"] };
        var orphan = new FirewallPolicyInfo { Id = "/p/orphan", Name = "orphan" };
        var otherFlow = new FirewallPolicyInfo { Id = "/p/hub", Name = "hub-only", AssociationIds = ["/fw/hub"] };
        var result = new FirewallScanResult
        {
            Firewalls = [new AzureFirewallInfo { Id = FwId, Name = "azfw1", FirewallPolicyId = PolicyId }],
            Policies = [attached, basePolicy, orphan, otherFlow]
        };

        FirewallDiscoveryService.FilterPoliciesForFlow(result);

        Assert.Equal(["attached", "base", "orphan"], result.Policies.Select(p => p.Name).ToList());
    }

    [Fact]
    public void ParseDiagnosticSettings_DetectsFirewallLogsFormatAndDestinations()
    {
        var settings = new List<JsonElement>
        {
            J("""{ "name": "metrics-only", "properties": { "metrics": [ { "category": "AllMetrics", "enabled": true } ], "logs": [ { "category": "AZFWNetworkRule", "enabled": false } ], "workspaceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-a" } }"""),
            J("""{ "name": "structured", "properties": { "logAnalyticsDestinationType": "Dedicated", "logs": [ { "category": "AZFWNetworkRule", "enabled": true }, { "category": "AZFWThreatIntel", "enabled": true } ], "workspaceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-b", "storageAccountId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stlogs" } }"""),
            J("""{ "name": "all", "properties": { "logs": [ { "categoryGroup": "allLogs", "enabled": true } ], "eventHubName": "hub1" } }"""),
        };

        var (enabled, structured, destinations, workspaceIds) = FirewallDiscoveryService.ParseDiagnosticSettings(settings);

        Assert.True(enabled);
        Assert.True(structured);
        Assert.Equal(["Log Analytics: law-b", "Storage: stlogs", "Event Hub: hub1"], destinations);
        // Only the workspace that actually receives firewall logs is offered for querying.
        Assert.Equal(["/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-b"], workspaceIds);
    }

    [Fact]
    public void ParseDiagnosticSettings_LegacyCategoriesOnly_IsNotStructured()
    {
        var settings = new List<JsonElement>
        {
            J("""{ "properties": { "logs": [ { "category": "AzureFirewallNetworkRule", "enabled": true }, { "category": "AzureFirewallApplicationRule", "enabled": true } ], "workspaceId": "/w/law" } }"""),
        };
        var (enabled, structured, _, workspaceIds) = FirewallDiscoveryService.ParseDiagnosticSettings(settings);
        Assert.True(enabled);
        Assert.False(structured);
        Assert.Equal(["/w/law"], workspaceIds);
    }

    [Fact]
    public void ParseDiagnosticSettings_NoFirewallLog_IsDisabled()
    {
        var settings = new List<JsonElement>
        {
            J("""{ "properties": { "logs": [ { "category": "AZFWNetworkRule", "enabled": false } ], "workspaceId": "/w/law" } }"""),
        };
        var (enabled, structured, destinations, workspaceIds) = FirewallDiscoveryService.ParseDiagnosticSettings(settings);
        Assert.False(enabled);
        Assert.False(structured);
        Assert.Empty(destinations);
        Assert.Empty(workspaceIds);
    }

    [Theory]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw1", "Azure Firewall", "fw1")]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualHubs/hub1", "Virtual hub", "hub1")]
    [InlineData("/nonsense", "Resource", "/nonsense")]
    public void ParseAssociation_ReadsTypeAndName(string id, string type, string name)
    {
        var a = FirewallDiscoveryService.ParseAssociation(id);
        Assert.Equal(type, a.TargetType);
        Assert.Equal(name, a.TargetName);
    }
}
