using System.Text.Json;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using Xunit;

namespace RateMyAzureFirewall.Tests;

public class FirewallLogAnalysisServiceTests
{
    private static Dictionary<string, JsonElement> Row(params (string Key, object Value)[] cells)
    {
        var dict = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in cells)
            dict[k] = JsonSerializer.SerializeToElement(v);
        return dict;
    }

    [Fact]
    public void Classify_ThreatIntelHit_IsLikelyRealAttack()
    {
        var a = new FirewallRuleActivity
        {
            RuleName = "Threat intelligence: Botnet C2 node", Source = "ThreatIntel", Count = 500, Denied = 500, DistinctIps = 2, DistinctTargets = 1,
            SampleIps = ["10.0.2.14", "10.0.2.15"], SampleTargets = ["185.220.101.4:443"]
        };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Likely real attack", a.Classification);
        Assert.Contains("threat intelligence identified", a.Explanation);
        Assert.Contains(a.Recommendations, r => r.Contains("denying this traffic correctly"));
        Assert.Contains(a.Recommendations, r => r.Contains("possible compromise"));
    }

    [Fact]
    public void Classify_DefaultDenyToStandardPortFromFewInternalHosts_IsPossibleFalsePositive()
    {
        var a = new FirewallRuleActivity
        {
            RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Network", Count = 120, Denied = 120, DistinctIps = 2, DistinctTargets = 1,
            SampleIps = ["10.0.4.10", "10.0.4.11"], SampleTargets = ["52.168.112.66:443"], SamplePort = "443"
        };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Possible false positive", a.Classification);
        Assert.Contains("default deny", a.Explanation);
        Assert.Contains(a.Recommendations, r => r.Contains("network allow rule for 52.168.112.66"));
        Assert.Contains(a.Recommendations, r => r.Contains("currently denied"));
    }

    [Fact]
    public void Classify_DeniedPlatformFqdns_IsPossibleFalsePositive_EvenFromManyHosts()
    {
        var a = new FirewallRuleActivity
        {
            RuleName = FirewallLogAnalysisService.NoRuleMatched, Source = "Application", Count = 2000, Denied = 2000, DistinctIps = 40, DistinctTargets = 2,
            SampleIps = ["10.0.5.21", "10.0.5.22"], SampleTargets = ["ctldl.windowsupdate.com:80", "settings-win.data.microsoft.com:443"]
        };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Possible false positive", a.Classification);
        Assert.Contains(a.Recommendations, r => r.Contains("application allow rule for ctldl.windowsupdate.com"));
    }

    [Fact]
    public void Classify_NoSignals_NeedsReview()
    {
        var a = new FirewallRuleActivity { RuleName = "Allow-Core/allow-dns", Source = "Network", Count = 3, Allowed = 3, DistinctIps = 5, DistinctTargets = 5 };
        FirewallLogAnalysisService.Classify(a, "Alert");

        Assert.Equal("Needs review", a.Classification);
        Assert.Contains("No strong indicators", a.Explanation);
        Assert.Equal(2, a.Recommendations.Count);
    }

    [Fact]
    public void Classify_SuspiciousPortsFromOneHost_IsMixed_NeedsReview()
    {
        var a = new FirewallRuleActivity
        {
            RuleName = "Deny-Legacy/deny-telnet", Source = "Network", Count = 96, Denied = 96, DistinctIps = 1, DistinctTargets = 14,
            SampleIps = ["10.0.6.9"], SampleTargets = ["198.51.100.23:23", "203.0.113.5:4444"]
        };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Needs review", a.Classification);
        Assert.Contains("signals are mixed", a.Explanation);
    }

    [Fact]
    public void Classify_ThreatIntelAlertOnly_RecommendsDeny()
    {
        var a = new FirewallRuleActivity { RuleName = "Threat intelligence: Malware host", Source = "ThreatIntel", Count = 900, Alerted = 900, DistinctIps = 30, DistinctTargets = 4, SampleTargets = ["203.0.113.9:443"] };
        FirewallLogAnalysisService.Classify(a, "Alert");

        Assert.Equal("Likely real attack", a.Classification);
        Assert.Contains(a.Recommendations, r => r.Contains("switch it to Deny"));
    }

    [Fact]
    public void Classify_IdpsAlertOnly_RecommendsIdpsDeny()
    {
        var a = new FirewallRuleActivity { RuleName = "IDPS 2024897: ET MALWARE Cobalt Strike", Source = "IDPS", Count = 50, Alerted = 50, DistinctIps = 1, DistinctTargets = 1, SampleIps = ["10.0.2.14"], SampleTargets = ["203.0.113.77:443"] };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Likely real attack", a.Classification);
        Assert.Contains(a.Recommendations, r => r.Contains("switch IDPS to Deny"));
    }

    [Fact]
    public void Classify_ExfiltrationPatternAllowed_RecommendsDenyRule()
    {
        var a = new FirewallRuleActivity { RuleName = "Allow-Web/allow-all", Source = "Application", Count = 40, Allowed = 40, DistinctIps = 1, DistinctTargets = 2, SampleIps = ["10.0.9.9"], SampleTargets = ["pastebin.com:443", "xyz.ngrok.io:443"] };
        FirewallLogAnalysisService.Classify(a, "Deny");

        Assert.Equal("Likely real attack", a.Classification);
        Assert.Contains("exfiltration, tunnelling", a.Explanation);
        Assert.Contains(a.Recommendations, r => r.Contains("traffic was allowed"));
    }

    [Theory]
    [InlineData("IDPS 2024897: ET MALWARE Cobalt Strike", "2024897")]
    [InlineData("Allow-Core/allow-dns", "Allow-Core/allow-dns")]
    [InlineData("(no rule matched)", "(no rule matched)")]
    public void ExtractRuleId_FindsNumericSegment(string ruleName, string expected) =>
        Assert.Equal(expected, FirewallLogAnalysisService.ExtractRuleId(ruleName));

    [Theory]
    [InlineData("52.168.112.66:443", "443", "52.168.112.66")]
    [InlineData("ctldl.windowsupdate.com:80", "80", "ctldl.windowsupdate.com")]
    [InlineData("20.0.0.1:3389 → 10.0.1.4:3389", "3389", "20.0.0.1")]
    [InlineData("nohost", "", "nohost")]
    public void PortOf_And_HostOf_SplitTargets(string target, string port, string host)
    {
        Assert.Equal(port, FirewallLogAnalysisService.PortOf(target));
        Assert.Equal(host, FirewallLogAnalysisService.HostOf(target));
    }

    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.168.1.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("not-an-ip", false)]
    public void IsPrivateIp_RecognisesRfc1918(string ip, bool expected) =>
        Assert.Equal(expected, FirewallLogAnalysisService.IsPrivateIp(ip));

    [Fact]
    public void BuildChanges_DetectsNewStoppedModeSwitchesAndVolumeShifts()
    {
        var rows = new List<Dictionary<string, JsonElement>>
        {
            Row(("RuleOut", "new"), ("ActionOut", "Deny"), ("Period", "current"), ("Count", 12)),
            Row(("RuleOut", "gone"), ("ActionOut", "Deny"), ("Period", "previous"), ("Count", 40)),
            Row(("RuleOut", "tightened"), ("ActionOut", "Alert"), ("Period", "previous"), ("Count", 30)),
            Row(("RuleOut", "tightened"), ("ActionOut", "Deny"), ("Period", "current"), ("Count", 30)),
            Row(("RuleOut", "relaxed"), ("ActionOut", "Deny"), ("Period", "previous"), ("Count", 30)),
            Row(("RuleOut", "relaxed"), ("ActionOut", "Allow"), ("Period", "current"), ("Count", 30)),
            Row(("RuleOut", "spike"), ("ActionOut", "Deny"), ("Period", "previous"), ("Count", 10)),
            Row(("RuleOut", "spike"), ("ActionOut", "Deny"), ("Period", "current"), ("Count", 100)),
            Row(("RuleOut", "drop"), ("ActionOut", "Deny"), ("Period", "previous"), ("Count", 100)),
            Row(("RuleOut", "drop"), ("ActionOut", "Deny"), ("Period", "current"), ("Count", 10)),
            Row(("RuleOut", "steady"), ("ActionOut", "Allow"), ("Period", "previous"), ("Count", 50)),
            Row(("RuleOut", "steady"), ("ActionOut", "Allow"), ("Period", "current"), ("Count", 55)),
        };

        var changes = FirewallLogAnalysisService.BuildChanges(rows);

        Assert.Equal(["New", "Now denying", "Now allowing", "Stopped", "Increased", "Decreased"], changes.Select(c => c.ChangeType).ToList());
        Assert.DoesNotContain(changes, c => c.RuleName == "steady");
    }

    [Fact]
    public void Populate_AggregatesTotals_AndSortsAttacksFirst()
    {
        var analysis = new FirewallLogAnalysis();
        var policies = new[] { new FirewallPolicyInfo { Name = "pol", ThreatIntelMode = "Deny" } };
        var evidence = new List<Dictionary<string, JsonElement>>
        {
            Row(("RuleOut", "(no rule matched)"), ("PolicyOut", "pol"), ("CategoryOut", "Network"), ("Count", 100), ("DistinctIps", 1), ("DistinctTargets", 1),
                ("SampleIps", new[] { "10.1.1.1" }), ("SampleTargets", "[\"52.1.1.1:443\"]"), ("SamplePort", "443"), ("SampleMsg", ""),
                ("Denied", 100), ("Allowed", 0), ("Alerted", 0), ("Translated", 0)),
            Row(("RuleOut", "Threat intelligence: Botnet"), ("PolicyOut", ""), ("CategoryOut", "ThreatIntel"), ("Count", 50), ("DistinctIps", 3), ("DistinctTargets", 2),
                ("SampleIps", new[] { "10.2.2.2" }), ("SampleTargets", new[] { "185.1.1.1:443" }), ("SamplePort", "443"), ("SampleMsg", "Botnet"),
                ("Denied", 40), ("Allowed", 0), ("Alerted", 10), ("Translated", 0)),
            Row(("RuleOut", ""), ("PolicyOut", "pol"), ("CategoryOut", "NAT"), ("Count", 7), ("DistinctIps", 7), ("DistinctTargets", 1),
                ("Denied", 0), ("Allowed", 0), ("Alerted", 0), ("Translated", 7)),
        };

        FirewallLogAnalysisService.Populate(analysis, policies, evidence, []);

        Assert.Equal(157, analysis.TotalEvents);
        Assert.Equal(140, analysis.DeniedCount);
        Assert.Equal(10, analysis.AlertedCount);
        Assert.Equal(7, analysis.TranslatedCount);
        Assert.Equal(3, analysis.DistinctRules);
        Assert.Equal("Threat intelligence: Botnet", analysis.RuleActivities[0].RuleName); // attack sorted first despite lower count
        Assert.Equal(["52.1.1.1:443"], analysis.RuleActivities[1].SampleTargets);        // encoded-string dynamic column parsed
        Assert.Equal(FirewallLogAnalysisService.NoRuleMatched, analysis.RuleActivities[2].RuleName); // empty rule name normalised
        Assert.Empty(analysis.Warnings);
    }

    [Fact]
    public void BuildQueries_UnionsEveryTable_KeepsThreatIntelAndIdps_AndScopesToTheResource()
    {
        var policies = new[] { new FirewallPolicyInfo { Name = "pol'1" } };

        var (evidence, changes) = FirewallLogAnalysisService.BuildQueries(policies, "24h");
        foreach (var table in new[] { "AZFWNetworkRule", "AZFWApplicationRule", "AZFWThreatIntel", "AZFWIdpsSignature", "AZFWNatRule", "AzureDiagnostics" })
            Assert.Contains($"({table}\n", evidence);
        Assert.Contains("CategoryOut in ('ThreatIntel','IDPS') or PolicyOut in~ ('pol\\'1')", evidence);
        Assert.Contains("ago(24h)", evidence);
        Assert.Contains("ago(48h)", changes);
        Assert.DoesNotContain("_ResourceId", evidence);

        // A workspace-wide query is pinned to the firewall in every branch of the union.
        const string fwId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/azfw";
        var (scoped, scopedChanges) = FirewallLogAnalysisService.BuildQueries(policies, "7d", fwId);
        Assert.Equal(6, scoped.Split($"| where _ResourceId =~ '{fwId}'").Length - 1);
        Assert.Contains($"_ResourceId =~ '{fwId}'", scopedChanges);
        Assert.Contains("ago(7d)", scoped);

        // Classic rules have no policy name in the logs: no filter.
        var (legacyEvidence, _) = FirewallLogAnalysisService.BuildQueries([new FirewallPolicyInfo { Name = "x", IsLegacyClassic = true }], "1h");
        Assert.DoesNotContain("PolicyOut in~", legacyEvidence);
    }

    [Fact]
    public void TimeRanges_AllHaveLabels()
    {
        foreach (var (key, label) in FirewallLogAnalysisService.TimeRanges)
        {
            Assert.False(string.IsNullOrEmpty(label));
            Assert.Equal(label, FirewallLogAnalysisService.LabelFor(key));
            var (e, c) = FirewallLogAnalysisService.BuildQueries([], key);
            Assert.Contains($"ago({key})", e);
            Assert.Contains("Period", c);
        }
    }
}
