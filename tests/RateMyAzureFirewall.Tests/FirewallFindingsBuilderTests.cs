using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using Xunit;

namespace RateMyAzureFirewall.Tests;

public class FirewallFindingsBuilderTests
{
    [Fact]
    public void EveryFindingHasAFix_AndIsOrderedBySeverity()
    {
        var vnet = DemoDataService.VnetEstate();
        var hub = DemoDataService.HubEstate();
        var findings = FirewallFindingsBuilder.Build(vnet).Concat(FirewallFindingsBuilder.Build(hub)).ToList();

        Assert.NotEmpty(findings);
        Assert.All(findings, f => Assert.False(string.IsNullOrWhiteSpace(f.Fix)));
        Assert.All(findings, f => Assert.NotEqual(FirewallFindingsBuilder.FixFor("nonexistent"), f.Fix));

        var vnetFindings = FirewallFindingsBuilder.Build(vnet);
        var order = vnetFindings.Select(f => FirewallFindingsBuilder.SeverityOrder(f.Severity)).ToList();
        Assert.Equal(order.OrderBy(o => o), order);
    }

    [Fact]
    public void VnetEstate_ProducesExpectedCategories()
    {
        var findings = FirewallFindingsBuilder.Build(DemoDataService.VnetEstate());
        var categories = findings.Select(f => f.Category).ToHashSet();

        Assert.Contains("No firewall policy", categories);         // sandbox
        Assert.Contains("Classic rules", categories);              // legacy
        Assert.Contains("Threat intel off", categories);           // legacy classic rules
        Assert.Contains("Threat intel alert-only", categories);    // dev, unused
        Assert.Contains("Permissive network rules", categories);   // dev, legacy
        Assert.Contains("Wildcard application rules", categories); // dev
        Assert.Contains("Firewall logging disabled", categories);  // legacy
        Assert.Contains("Legacy log format", categories);          // sandbox
        Assert.Contains("Unassociated policy", categories);        // afwp-contoso-unused
        Assert.Contains("No Premium tier", categories);
        Assert.Contains("No availability zones", categories);

        Assert.Equal("High", findings.Single(f => f.Category == "No firewall policy").Severity);
        Assert.Equal("High", findings.Single(f => f.Category == "Threat intel off").Severity);
        Assert.DoesNotContain(findings, f => f.Category == "Unassociated policy" && f.ResourceName.Contains("classic"));
        Assert.DoesNotContain(findings, f => f.ResourceName == "azfw-contoso-hub" && f.Severity != "Info");
    }

    [Fact]
    public void HubEstate_ProducesExpectedCategories_AndRespectsInheritance()
    {
        var findings = FirewallFindingsBuilder.Build(DemoDataService.HubEstate());
        var categories = findings.Select(f => f.Category).ToHashSet();

        Assert.Contains("Exposed management ports", categories);      // afwp-vwan-neu DNAT 3389 from *
        Assert.Contains("Permissive network rules", categories);      // afwp-vwan-neu
        Assert.Contains("IDPS alert-only", categories);               // base policy (inherited setting) and child
        Assert.Contains("No TLS inspection", categories);             // child only: TLS is not inherited
        Assert.Contains("FQDN rules without DNS proxy", categories);  // child inherits an FQDN rule but has DNS proxy off
        Assert.Equal("High", findings.Single(f => f.Category == "Exposed management ports").Severity);

        Assert.DoesNotContain(findings, f => f.Category == "Unassociated policy");                                   // the base policy has children
        Assert.DoesNotContain(findings, f => f.Category == "No TLS inspection" && f.ResourceName == "afwp-contoso-base");
        Assert.DoesNotContain(findings, f => f.Category == "FQDN rules without DNS proxy" && f.ResourceName == "afwp-contoso-base");
    }

    [Fact]
    public void EmptyAttachedPolicy_IsMedium()
    {
        const string fwId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw";
        var result = new FirewallScanResult
        {
            Firewalls = [new AzureFirewallInfo { Id = fwId, Name = "fw", Tier = "Premium", FirewallPolicyId = "/p", Zones = ["1", "2"], FirewallLogsEnabled = true, StructuredLogs = true }],
            Policies = [new FirewallPolicyInfo { Id = "/p", Name = "p", Tier = "Premium", ThreatIntelMode = "Deny", IdpsMode = "Deny", TlsInspectionEnabled = true, AssociationIds = [fwId] }]
        };

        var f = Assert.Single(FirewallFindingsBuilder.Build(result));
        Assert.Equal("No rules", f.Category);
        Assert.Equal("Medium", f.Severity);
    }

    [Fact]
    public void CleanEstate_HasNoFindings()
    {
        const string fwId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw";
        var result = new FirewallScanResult
        {
            Firewalls = [new AzureFirewallInfo { Id = fwId, Name = "fw", Tier = "Premium", FirewallPolicyId = "/p", Zones = ["1", "2"], FirewallLogsEnabled = true, StructuredLogs = true, ProvisioningState = "Succeeded" }],
            Policies =
            [
                new FirewallPolicyInfo
                {
                    Id = "/p", Name = "p", Tier = "Premium", ThreatIntelMode = "Deny", IdpsMode = "Deny", TlsInspectionEnabled = true, DnsProxyEnabled = true, AssociationIds = [fwId],
                    RuleCollectionGroups =
                    [
                        new RuleCollectionGroupInfo
                        {
                            Name = "g", Priority = 100,
                            Collections = [new RuleCollectionInfo { Name = "c", Action = "Allow", Rules = [new FirewallRuleInfo { Name = "r", RuleType = "ApplicationRule", Collection = "c", Action = "Allow" }] }]
                        }
                    ]
                }
            ]
        };
        Assert.Empty(FirewallFindingsBuilder.Build(result));
    }
}
