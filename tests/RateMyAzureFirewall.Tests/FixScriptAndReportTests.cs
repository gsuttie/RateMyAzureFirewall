using System.IO.Compression;
using System.Text.RegularExpressions;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using Xunit;

namespace RateMyAzureFirewall.Tests;

public class FixScriptTests
{
    private static FirewallRuleActivity Attack() => new()
    {
        RuleName = "Threat intelligence: Botnet C2 node", Source = "ThreatIntel", PolicyName = "afwp-prod", Classification = "Likely real attack",
        SampleIps = ["10.0.2.14", "10.0.2.15"], SampleTargets = ["185.220.101.4:443"]
    };

    private static FirewallRuleActivity IdpsAttack() => new()
    {
        RuleName = "IDPS 2024897: ET MALWARE Cobalt Strike", Source = "IDPS", PolicyName = "afwp-prod", Classification = "Likely real attack",
        SampleIps = ["10.0.2.14"], SampleTargets = ["203.0.113.77:443"]
    };

    private static FirewallRuleActivity DeniedFqdn() => new()
    {
        RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Application", PolicyName = "afwp-dev", Classification = "Possible false positive",
        SampleIps = ["10.0.5.21", "10.0.5.22"], SampleTargets = ["settings-win.data.microsoft.com:443", "ctldl.windowsupdate.com:80"]
    };

    private static FirewallRuleActivity DeniedIp() => new()
    {
        RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Network", PolicyName = "afwp-dev", Classification = "Possible false positive",
        SampleIps = ["10.0.4.10"], SampleTargets = ["52.168.112.66:443"], SamplePort = "443"
    };

    [Fact]
    public void Attack_DeniesSourcesAndSwitchesThreatIntelToDeny()
    {
        var (explanation, options) = FixScriptService.Describe(Attack(), FirewallFlowKind.VirtualNetwork);
        Assert.Contains("deny rule", explanation);
        var script = FixScriptService.Generate(Attack(), FirewallFlowKind.VirtualNetwork, options);

        Assert.Contains("New-AzFirewallPolicyNetworkRule", script);
        Assert.Contains("\"10.0.2.14\", \"10.0.2.15\"", script);
        Assert.Contains("-ActionType Deny", script);
        Assert.Contains("-ThreatIntelMode Deny", script);
        Assert.Contains("$policyName = \"afwp-prod\"", script);
        Assert.DoesNotContain("New-AzFirewallPolicyIntrusionDetection", script);
        Assert.DoesNotContain("Firewall Manager", script);
    }

    [Fact]
    public void IdpsAttack_AlsoSwitchesIdpsToDeny_HubHeaderMentionsFirewallManager()
    {
        var (_, options) = FixScriptService.Describe(IdpsAttack(), FirewallFlowKind.SecuredHub);
        Assert.Contains(options, o => o.Key == "idpsDeny" && o.Enabled);
        var script = FixScriptService.Generate(IdpsAttack(), FirewallFlowKind.SecuredHub, options);

        Assert.Contains("New-AzFirewallPolicyIntrusionDetection -Mode Deny", script);
        Assert.Contains("Firewall Manager", script);
        Assert.Contains("Deny_2024897", script);
    }

    [Fact]
    public void DeniedFqdn_AddsScopedApplicationAllowRule()
    {
        var (explanation, options) = FixScriptService.Describe(DeniedFqdn(), FirewallFlowKind.VirtualNetwork);
        Assert.Contains("allow rule", explanation);
        var script = FixScriptService.Generate(DeniedFqdn(), FirewallFlowKind.VirtualNetwork, options);

        Assert.Contains("New-AzFirewallPolicyApplicationRule", script);
        Assert.Contains("-TargetFqdn $targetFqdns", script);
        Assert.Contains("\"settings-win.data.microsoft.com\", \"ctldl.windowsupdate.com\"", script);
        Assert.Contains("\"Https:443\", \"Http:80\"", script);
        Assert.Contains("$sourceAddresses = @(\"10.0.5.21\", \"10.0.5.22\")", script);
        Assert.Contains("-ActionType Allow", script);
        Assert.Contains("Set-AzFirewallPolicyRuleCollectionGroup", script);
    }

    [Fact]
    public void DeniedIp_AddsNetworkAllowRule_UnscopedWhenSourceOptionOff()
    {
        var (_, options) = FixScriptService.Describe(DeniedIp(), FirewallFlowKind.VirtualNetwork);
        var unscoped = options.Select(o => o.Key == "scopeSource" ? o with { Enabled = false } : o);
        var script = FixScriptService.Generate(DeniedIp(), FirewallFlowKind.VirtualNetwork, unscoped);

        Assert.Contains("New-AzFirewallPolicyNetworkRule", script);
        Assert.Contains("-DestinationAddress $destinations", script);
        Assert.Contains("$destinations = @(\"52.168.112.66\")", script);
        Assert.Contains("$ports = @(\"443\")", script);
        Assert.Contains("<SOURCE-RANGE>", script);
        Assert.DoesNotContain("10.0.4.10", script.Split("$sourceAddresses =")[1].Split('\n')[0]);
    }

    [Fact]
    public void NoOptions_ProducesPlaceholderScript()
    {
        var (_, options) = FixScriptService.Describe(Attack(), FirewallFlowKind.VirtualNetwork);
        var none = options.Select(o => o with { Enabled = false });
        var script = FixScriptService.Generate(Attack(), FirewallFlowKind.VirtualNetwork, none);
        Assert.Contains("No options selected", script);
        Assert.DoesNotContain("Set-AzFirewallPolicy -InputObject", script);
    }

    [Fact]
    public void NeedsReview_OffersAlertMode()
    {
        var a = new FirewallRuleActivity { RuleName = "Deny-Legacy/deny-telnet", Source = "Network", PolicyName = "p", Classification = "Needs review" };
        var (_, options) = FixScriptService.Describe(a, FirewallFlowKind.VirtualNetwork);
        Assert.Contains(options, o => o.Key == "alertMode" && o.Enabled);
        Assert.Contains(options, o => o.Key == "allowRule" && !o.Enabled);
        var script = FixScriptService.Generate(a, FirewallFlowKind.VirtualNetwork, options);
        Assert.Contains("-ThreatIntelMode Alert", script);
        Assert.Contains("New-AzFirewallPolicyIntrusionDetection -Mode Alert", script);
    }
}

public class ReportTests
{
    private static FirewallReportContext Context(FirewallFlowKind flow, bool withLogs)
    {
        var scan = DemoDataService.Scan(flow, [DemoDataService.SubProd, DemoDataService.SubShared]);
        var target = scan.Firewalls[0];
        return new FirewallReportContext
        {
            Flow = flow,
            CustomerName = "Contoso",
            TenantName = "Contoso Ltd",
            ReportAuthor = "tester",
            ScanDate = new DateTime(2026, 9, 7, 10, 30, 0),
            SubscriptionLines = ["Contoso Production (1111)"],
            Scan = scan,
            LogAnalysis = withLogs ? DemoDataService.LogAnalysis(flow, target.Id, target.Name, FirewallFlowService.LinkedPolicies(scan, target.Id), "24h") : null
        };
    }

    private static string DocxText(byte[] bytes)
    {
        using var zip = new ZipArchive(new MemoryStream(bytes));
        using var reader = new StreamReader(zip.GetEntry("word/document.xml")!.Open());
        return Regex.Replace(reader.ReadToEnd(), "<[^>]+>", " ");
    }

    [Theory]
    [InlineData(FirewallFlowKind.VirtualNetwork)]
    [InlineData(FirewallFlowKind.SecuredHub)]
    public void SummaryReport_ContainsGradesFindingsAndRecommendations(FirewallFlowKind flow)
    {
        var ctx = Context(flow, withLogs: true);

        var html = FirewallReportService.SummaryHtml(ctx);
        var docx = DocxText(FirewallReportService.SummaryDocx(ctx));

        foreach (var text in new[] { flow.Label() + " — Azure Firewall Summary Report", "Executive summary", "security rating", "Policy feature compliance", "Recommendations", "Contoso Ltd", "EXCELLENT", "UNACCEPTABLE" })
        {
            Assert.Contains(text, html);
            Assert.Contains(text, docx);
        }
        foreach (var r in ctx.Scan!.Ratings)
        {
            Assert.Contains(r.TargetName, html);
            Assert.Contains(r.TargetName, docx);
        }
        Assert.Contains("firewall event(s) across", docx);
    }

    [Theory]
    [InlineData(FirewallFlowKind.VirtualNetwork)]
    [InlineData(FirewallFlowKind.SecuredHub)]
    public void FindingsReport_ContainsInventoryAndLogSections(FirewallFlowKind flow)
    {
        var ctx = Context(flow, withLogs: true);

        var html = FirewallReportService.FindingsHtml(ctx);
        var docx = DocxText(FirewallReportService.FindingsDocx(ctx));

        foreach (var text in new[] { "Detailed Findings", "Firewall Policy inventory", "Firewalls", "Alert assessment", "Rule and mode recommendations", "Likely real attack", "Possible false positive" })
        {
            Assert.Contains(text, html);
            Assert.Contains(text, docx);
        }
        foreach (var p in ctx.Scan!.Policies)
            Assert.Contains(p.Name, docx);
        foreach (var f in ctx.Scan.Findings)
            Assert.Contains(System.Net.WebUtility.HtmlEncode(f.Fix), html);
    }

    [Fact]
    public void Reports_WithoutScan_StillRender()
    {
        var ctx = new FirewallReportContext { Flow = FirewallFlowKind.VirtualNetwork };
        Assert.Contains("No scan data", FirewallReportService.SummaryHtml(ctx));
        Assert.Contains("No scan data", DocxText(FirewallReportService.FindingsDocx(ctx)));
        Assert.Contains("no log analysis has been run", FirewallReportService.FindingsHtml(ctx));
    }

    [Fact]
    public void HtmlPreview_EncodesUserContent()
    {
        var scan = new FirewallScanResult { Flow = FirewallFlowKind.VirtualNetwork };
        scan.Firewalls.Add(new AzureFirewallInfo { Id = "/fw", Name = "<script>alert(1)</script>", Tier = "Premium" });
        FirewallDiscoveryService.Finalize(scan);
        var html = FirewallReportService.SummaryHtml(new FirewallReportContext { Flow = FirewallFlowKind.VirtualNetwork, Scan = scan });
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Fact]
    public void FileName_IsSafeAndDescriptive()
    {
        var ctx = new FirewallReportContext { Flow = FirewallFlowKind.SecuredHub, CustomerName = "Contoso Ltd / EU", ScanDate = new DateTime(2026, 9, 7) };
        Assert.Equal("ContosoLtdEU-HubFirewall-AzureFirewall-Findings-20260907.docx", FirewallReportService.FileName(ctx, findings: true));
        Assert.Equal("Firewall-VNetFirewall-AzureFirewall-Summary-20260907.docx", FirewallReportService.FileName(new FirewallReportContext { Flow = FirewallFlowKind.VirtualNetwork, ScanDate = new DateTime(2026, 9, 7) }, false));
    }
}

public class DemoDataTests
{
    [Fact]
    public void VnetEstate_CoversEveryGradeBandFromAToF()
    {
        var scan = DemoDataService.Scan(FirewallFlowKind.VirtualNetwork, [DemoDataService.SubProd, DemoDataService.SubShared]);
        var ratings = scan.Ratings.ToDictionary(r => r.TargetName);

        Assert.Equal("A", ratings["azfw-contoso-hub"].Grade);
        Assert.Equal(100, ratings["azfw-contoso-hub"].Score);
        Assert.Equal("C", ratings["azfw-contoso-dev"].Grade);       // 63 points; threat intel alert-only caps at C anyway
        Assert.Equal("E", ratings["azfw-contoso-legacy"].Grade);    // 39 points: classic rules, threat intel off, logging off
        Assert.Equal("F", ratings["azfw-contoso-sandbox"].Grade);   // no policy at all
        Assert.Equal(4, scan.Ratings.Count);
        Assert.Contains(scan.Policies, p => p.IsLegacyClassic);
        Assert.NotEmpty(scan.Findings);
    }

    [Fact]
    public void HubEstate_ResolvesBasePolicyInheritance()
    {
        var scan = DemoDataService.Scan(FirewallFlowKind.SecuredHub, [DemoDataService.SubProd, DemoDataService.SubShared]);
        var ratings = scan.Ratings.ToDictionary(r => r.TargetName);

        Assert.Equal("B", ratings["azfw-vwan-weu"].Grade);          // 88 points: IDPS alert-only, no TLS, no DNS proxy
        Assert.Equal("D", ratings["azfw-vwan-neu"].Grade);          // 55 points, capped by alert-only threat intel and no IDPS
        Assert.Equal(2, scan.Ratings.Count);

        var child = scan.Policies.Single(p => p.Name == "afwp-vwan-weu");
        var basePolicy = scan.Policies.Single(p => p.Name == "afwp-contoso-base");
        Assert.True(child.InheritsFromBase);
        Assert.Equal("Deny", child.EffectiveThreatIntelMode);
        Assert.Equal("Alert", child.IdpsMode);
        Assert.Contains(child.Id, basePolicy.ChildPolicyIds);
        Assert.Equal(2, child.InheritedRuleCollectionGroups.Count);
        Assert.Equal(["afwp-vwan-weu", "afwp-contoso-base"], FirewallFlowService.LinkedPolicies(scan, scan.Firewalls.Single(f => f.Name == "azfw-vwan-weu").Id).Select(p => p.Name).ToList());
    }

    [Fact]
    public void Scan_FiltersBySubscription()
    {
        var scan = DemoDataService.Scan(FirewallFlowKind.VirtualNetwork, [DemoDataService.SubProd]);
        Assert.All(scan.Firewalls, f => Assert.Equal(DemoDataService.SubProd, f.SubscriptionId));
        Assert.All(scan.Policies, p => Assert.Equal(DemoDataService.SubProd, p.SubscriptionId));
        Assert.Equal(2, scan.Ratings.Count);
    }

    [Fact]
    public void LogAnalysis_ProducesAllThreeClassifications()
    {
        var scan = DemoDataService.Scan(FirewallFlowKind.VirtualNetwork, [DemoDataService.SubProd]);
        var fw = scan.Firewalls.Single(f => f.Name == "azfw-contoso-hub");
        var la = DemoDataService.LogAnalysis(FirewallFlowKind.VirtualNetwork, fw.Id, fw.Name, FirewallFlowService.LinkedPolicies(scan, fw.Id), "24h");

        Assert.True(la.LogsQueryable);
        Assert.Equal(la.RuleActivities.Sum(a => a.Count), la.TotalEvents);
        Assert.Contains(la.RuleActivities, a => a.Classification == "Likely real attack");
        Assert.Contains(la.RuleActivities, a => a.Classification == "Possible false positive");
        Assert.Contains(la.RuleActivities, a => a.Classification == "Needs review");
        Assert.Contains(la.RuleActivities, a => a.Source == "IDPS");          // Premium with IDPS on
        Assert.All(la.RuleActivities, a => Assert.NotEmpty(a.Recommendations));
        Assert.Equal(3, la.Changes.Count);

        // A Standard firewall has no IDPS rows.
        var dev = scan.Firewalls.Single(f => f.Name == "azfw-contoso-dev");
        var devLa = DemoDataService.LogAnalysis(FirewallFlowKind.VirtualNetwork, dev.Id, dev.Name, FirewallFlowService.LinkedPolicies(scan, dev.Id), "24h");
        Assert.DoesNotContain(devLa.RuleActivities, a => a.Source == "IDPS");
        Assert.True(devLa.AlertedCount > 0);                                   // alert-only threat intel
    }
}
