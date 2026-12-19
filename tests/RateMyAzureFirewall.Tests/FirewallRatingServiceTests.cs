using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using Xunit;

namespace RateMyAzureFirewall.Tests;

/// <summary>
/// Scoring edge cases. These are the reference cases for the Azure Firewall model and must keep producing
/// identical scores, grades, caps and improvement points; the secured-hub cases prove the same engine applies
/// to both deployment models.
/// </summary>
public class FirewallRatingServiceTests
{
    private const string FwId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/azfw1";
    private const string PolicyId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/afwp1";
    private const string BaseId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/afwp-base";

    // ── Builders ─────────────────────────────────────────────────────────────

    private static AzureFirewallInfo PremiumFirewall(string sku = "AZFW_VNet") => new()
    {
        Id = FwId,
        Name = "azfw1",
        SubscriptionId = "s1",
        SkuName = sku,
        Tier = "Premium",
        ProvisioningState = "Succeeded",
        FirewallPolicyId = PolicyId,
        Zones = ["1", "2", "3"],
        FirewallLogsEnabled = true,
        StructuredLogs = true,
        LogDestinations = ["Log Analytics: la-workspace"]
    };

    private static RuleCollectionGroupInfo Group(string name, int priority, params RuleCollectionInfo[] collections) =>
        new() { Id = $"{PolicyId}/ruleCollectionGroups/{name}", Name = name, Priority = priority, Collections = collections.ToList() };

    private static RuleCollectionInfo Collection(string name, string action, params FirewallRuleInfo[] rules)
    {
        foreach (var r in rules) { r.Collection = name; r.Action = action; }
        return new RuleCollectionInfo { Name = name, Action = action, CollectionType = action == "Dnat" ? "NAT" : "Filter", Priority = 100, Rules = rules.ToList() };
    }

    /// <summary>A policy that earns full marks in every category.</summary>
    private static FirewallPolicyInfo PerfectPolicy(string id = PolicyId, string name = "afwp1", string association = FwId) => new()
    {
        Id = id,
        Name = name,
        SubscriptionId = "s1",
        Tier = "Premium",
        ThreatIntelMode = "Deny",
        IdpsMode = "Deny",
        TlsInspectionEnabled = true,
        DnsProxyEnabled = true,
        AssociationIds = [association],
        RuleCollectionGroups =
        [
            Group("net", 200, Collection("Allow-Core", "Allow",
                new FirewallRuleInfo { Name = "dns", RuleType = "NetworkRule", Text = "10.0.0.0/8 → 168.63.129.16 : 53 (UDP)" })),
            Group("app", 300, Collection("Allow-Web", "Allow",
                new FirewallRuleInfo { Name = "m365", RuleType = "ApplicationRule", Text = "10.0.0.0/8 → *.office.com (Https:443)" },
                new FirewallRuleInfo { Name = "business", RuleType = "ApplicationRule", Text = "10.0.0.0/8 → category:Business (Https:443)", UsesWebCategoriesOrUrls = true })),
        ]
    };

    private static FirewallRuleInfo Risky(string name, bool permissive = false, bool wildcard = false, bool exposed = false) => new()
    {
        Name = name, RuleType = permissive ? "NetworkRule" : wildcard ? "ApplicationRule" : "NatRule",
        IsPermissive = permissive, IsWildcardFqdn = wildcard, ExposesManagementPort = exposed
    };

    private static FirewallRatingCategory Cat(FirewallRating r, string name) => r.Categories.Single(c => c.Name == name);

    // ── Reference cases ──────────────────────────────────────────────────────

    [Fact]
    public void FullyConfiguredPremium_ScoresHundred_GradeA()
    {
        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [PerfectPolicy()]);

        Assert.Equal(100, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Equal("Excellent", rating.GradeLabel);
        Assert.Null(rating.CapReason);
        Assert.Empty(rating.Improvements);
        Assert.Equal(100, rating.Categories.Sum(c => c.Possible));
        Assert.Equal(FirewallFlowKind.VirtualNetwork, rating.TargetKind);
    }

    [Fact]
    public void NoPolicyAndNoRules_IsAutomaticF()
    {
        var fw = PremiumFirewall();
        fw.FirewallPolicyId = null;

        var rating = FirewallRatingService.RateFirewall(fw, []);

        Assert.Equal("F", rating.Grade);
        Assert.Equal(0, Cat(rating, FirewallRatingService.CoverageCategory).Earned);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 30 && i.Action.Contains("Attach a Firewall Policy"));
        // Logging (15), clean hygiene (10) and zones (1) still score.
        Assert.Equal(26, rating.Score);
    }

    [Fact]
    public void PolicyOutsideScope_GetsAttachmentPointsOnly_NoCap()
    {
        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), []);

        Assert.Equal(15, Cat(rating, FirewallRatingService.CoverageCategory).Earned);
        Assert.Contains("outside the scanned scope", Cat(rating, FirewallRatingService.CoverageCategory).Details[0]);
        Assert.Null(rating.CapReason);
        Assert.Equal(41, rating.Score);
        Assert.Equal("E", rating.Grade);
    }

    [Fact]
    public void ThreatIntelAlertOnly_IsCappedAtC()
    {
        var policy = PerfectPolicy();
        policy.ThreatIntelMode = "Alert";

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        // 100 - 10 threat intel points = 90 (grade A on score), capped to C.
        Assert.Equal(90, rating.Score);
        Assert.Equal("C", rating.Grade);
        Assert.NotNull(rating.CapReason);

        var fix = rating.Improvements.Single(i => i.Action.Contains("Alert to Deny"));
        Assert.Equal(10, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void ThreatIntelDefault_IsAlert()
    {
        var policy = PerfectPolicy();
        policy.ThreatIntelMode = "";

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal("C", rating.Grade);
        Assert.Equal(10, Cat(rating, FirewallRatingService.ThreatIntelCategory).Earned);
    }

    [Fact]
    public void ThreatIntelOff_IsCappedAtD()
    {
        var policy = PerfectPolicy();
        policy.ThreatIntelMode = "Off";

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(80, rating.Score);
        Assert.Equal("D", rating.Grade);
        var fix = rating.Improvements.Single(i => i.Action.Contains("threat intelligence in Deny mode"));
        Assert.Equal(20, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void StandardTier_HasNoIdps_IsCappedAtB()
    {
        var fw = PremiumFirewall();
        fw.Tier = "Standard";
        var policy = PerfectPolicy();
        policy.Tier = "Standard";
        policy.IdpsMode = "";
        policy.TlsInspectionEnabled = false;

        var rating = FirewallRatingService.RateFirewall(fw, [policy]);

        // 80 is already a B on score, so the B cap does not bind (and is therefore not reported); it exists all the same.
        Assert.Equal(80, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Null(rating.CapReason);
        var fix = rating.Improvements.Single(i => i.Action.Contains("Premium tier"));
        Assert.Equal(20, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void PremiumWithIdpsOff_IsCappedAtB()
    {
        var policy = PerfectPolicy();
        policy.IdpsMode = "Off";

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(90, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("Enable IDPS in Deny mode") && i.PointsGained == 10 && i.ResultingGrade == "A");
    }

    [Fact]
    public void IdpsAlertOnly_LosesFivePoints_NoCap()
    {
        var policy = PerfectPolicy();
        policy.IdpsMode = "Alert";

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(95, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Null(rating.CapReason);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("IDPS") && i.PointsGained == 5);
    }

    [Fact]
    public void NoTlsInspection_LosesFivePoints()
    {
        var policy = PerfectPolicy();
        policy.TlsInspectionEnabled = false;

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(95, rating.Score);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("TLS inspection") && i.PointsGained == 5);
    }

    [Fact]
    public void LoggingDisabled_LosesLoggingPoints_AndCannotExceedB()
    {
        var fw = PremiumFirewall();
        fw.FirewallLogsEnabled = false;
        fw.LogDestinations = [];

        var rating = FirewallRatingService.RateFirewall(fw, [PerfectPolicy()]);

        Assert.Equal(85, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 10);
    }

    [Fact]
    public void LoggingUnknown_AwardsHalfPoints_NoCap()
    {
        var fw = PremiumFirewall();
        fw.FirewallLogsEnabled = null;

        var rating = FirewallRatingService.RateFirewall(fw, [PerfectPolicy()]);

        Assert.Equal(95, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Null(rating.CapReason);
    }

    [Fact]
    public void NoApplicationRules_LosesTenCoveragePoints()
    {
        var policy = PerfectPolicy();
        policy.RuleCollectionGroups.RemoveAll(g => g.Name == "app");

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(20, Cat(rating, FirewallRatingService.CoverageCategory).Earned);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("application rules") && i.PointsGained == 10);
        // Web categories came from the application rules, so the extras point is gone too.
        Assert.Equal(88, rating.Score);
    }

    [Fact]
    public void EmptyPolicy_IsCappedAtD_AndBothRuleImprovementsLiftIt()
    {
        var policy = PerfectPolicy();
        policy.RuleCollectionGroups = [];

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(15, Cat(rating, FirewallRatingService.CoverageCategory).Earned);
        Assert.Equal("D", rating.Grade);
        Assert.Contains("no rules at all", rating.CapReason);
        var app = rating.Improvements.Single(i => i.Action.StartsWith("Add application rules"));
        var net = rating.Improvements.Single(i => i.Action.StartsWith("Add network rules"));
        Assert.Equal(10, app.PointsGained);
        Assert.Equal("A", app.ResultingGrade);
        Assert.Equal(5, net.PointsGained);
        Assert.Equal("B", net.ResultingGrade);   // 83 + 5 = 88 once the D cap is lifted
    }

    [Fact]
    public void RuleGroupsUnreadable_SkipsRuleChecks()
    {
        var policy = PerfectPolicy();
        policy.RuleCollectionGroups = [];
        policy.RuleCollectionGroupsLoaded = false;

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(30, Cat(rating, FirewallRatingService.CoverageCategory).Earned);
        Assert.Equal(100, rating.Score);
        Assert.Null(rating.CapReason);
    }

    [Fact]
    public void RiskyRules_ReduceHygieneScore()
    {
        var policy = PerfectPolicy();
        policy.RuleCollectionGroups.Add(Group("risky", 400,
            Collection("Allow-Any", "Allow", Risky("a1", permissive: true), Risky("a2", permissive: true), Risky("a3", permissive: true), Risky("a4", permissive: true)),   // -2
            Collection("Allow-Star", "Allow", Risky("w1", wildcard: true), Risky("w2", wildcard: true), Risky("w3", wildcard: true)),                                   // -1
            Collection("Publish", "Dnat", Risky("rdp", exposed: true))));                                                                                             // -1

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(6, Cat(rating, FirewallRatingService.HygieneCategory).Earned);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("Tighten the rule base") && i.PointsGained == 4);
    }

    [Fact]
    public void HygieneDeduction_IsCappedAtTenPoints()
    {
        var policy = PerfectPolicy();
        var rules = Enumerable.Range(0, 100).Select(i => Risky($"p{i}", permissive: true))
            .Concat(Enumerable.Range(0, 100).Select(i => Risky($"w{i}", wildcard: true)))
            .Concat(Enumerable.Range(0, 100).Select(i => Risky($"e{i}", exposed: true))).ToArray();
        policy.RuleCollectionGroups.Add(Group("risky", 400, Collection("Everything", "Allow", rules)));

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), [policy]);

        Assert.Equal(0, Cat(rating, FirewallRatingService.HygieneCategory).Earned);
        Assert.Equal(90, rating.Score);
    }

    [Fact]
    public void MissingExtras_LoseFivePoints()
    {
        var fw = PremiumFirewall();
        fw.Zones = [];
        var policy = PerfectPolicy();
        policy.DnsProxyEnabled = false;
        foreach (var r in policy.RuleCollectionGroups.SelectMany(g => g.Rules)) r.UsesWebCategoriesOrUrls = false;

        var rating = FirewallRatingService.RateFirewall(fw, [policy]);

        Assert.Equal(95, rating.Score);
        Assert.Equal(0, Cat(rating, FirewallRatingService.ExtrasCategory).Earned);
        Assert.Equal(3, rating.Improvements.Count);
    }

    [Fact]
    public void Improvements_AreSortedByPointsDescending()
    {
        var fw = PremiumFirewall();
        fw.FirewallLogsEnabled = false;
        fw.LogDestinations = [];
        var policy = PerfectPolicy();
        policy.ThreatIntelMode = "Alert";
        policy.IdpsMode = "Off";

        var rating = FirewallRatingService.RateFirewall(fw, [policy]);

        var points = rating.Improvements.Select(i => i.PointsGained).ToList();
        Assert.Equal(points.OrderByDescending(p => p), points);
        Assert.True(rating.Improvements.Count >= 3);
    }

    [Fact]
    public void RateAll_ProducesOneRatingPerFirewall_AndMergePreservesThem()
    {
        var hub = PremiumFirewall("AZFW_Hub");
        hub.Id = FwId + "-hub";
        hub.Name = "azfw-hub";
        var hubPolicy = PerfectPolicy(PolicyId + "-hub", "afwp-hub", hub.Id);
        hub.FirewallPolicyId = hubPolicy.Id;

        var result = new FirewallScanResult
        {
            Firewalls = [PremiumFirewall(), hub],
            Policies = [PerfectPolicy(), hubPolicy]
        };
        FirewallRatingService.RateAll(result);
        Assert.Equal(2, result.Ratings.Count);
        Assert.All(result.Ratings, r => Assert.Equal("A", r.Grade));
        Assert.Equal(FirewallFlowKind.SecuredHub, result.Ratings[1].TargetKind);

        var merged = new FirewallScanResult();
        merged.Merge(result);
        Assert.Equal(2, merged.Ratings.Count);
    }

    [Theory]
    [InlineData(95, "A")]
    [InlineData(90, "A")]
    [InlineData(89, "B")]
    [InlineData(75, "B")]
    [InlineData(60, "C")]
    [InlineData(45, "D")]
    [InlineData(30, "E")]
    [InlineData(29, "F")]
    [InlineData(0, "F")]
    public void GradeBands_MatchTheLegend(int score, string expected) =>
        Assert.Equal(expected, FirewallRatingService.GradeForScore(score));

    [Fact]
    public void Worst_PicksTheLowestGrade()
    {
        var a = new FirewallRating { Grade = "A", Score = 100 };
        var c = new FirewallRating { Grade = "C", Score = 80 };
        var c2 = new FirewallRating { Grade = "C", Score = 60 };
        Assert.Same(c2, FirewallRatingService.Worst([a, c, c2]));
        Assert.Null(FirewallRatingService.Worst([]));
    }

    // ── Classic rules, inheritance, isolation ────────────────────────────────

    [Fact]
    public void ClassicRules_AreRatedAsAPolicy_WithoutIdps()
    {
        var fw = PremiumFirewall();
        fw.Tier = "Standard";
        fw.FirewallPolicyId = null;
        fw.ClassicRulesPresent = true;
        fw.ClassicThreatIntelMode = "Deny";
        fw.ClassicDnsProxyEnabled = false;
        fw.ClassicRuleCollectionGroups =
        [
            Group("Network rule collections", 200, Collection("allow-dns", "Allow", new FirewallRuleInfo { Name = "dns", RuleType = "NetworkRule" })),
            Group("Application rule collections", 300, Collection("allow-web", "Allow", new FirewallRuleInfo { Name = "web", RuleType = "ApplicationRule" })),
        ];
        var result = new FirewallScanResult { Firewalls = [fw] };
        FirewallDiscoveryService.ApplyClassicRules(result);

        var rating = FirewallRatingService.RateFirewall(fw, result.Policies);

        // 30 coverage + 20 threat intel + 0 IDPS + 15 logging + 10 hygiene + 1 zones = 76: a B on score, and B is also the
        // cap for classic rules (no IDPS possible), so the cap does not need to be reported.
        Assert.Equal(76, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Null(rating.CapReason);
        Assert.Contains("Classic rules cannot use IDPS", Cat(rating, FirewallRatingService.AdvancedCategory).Details[0]);
        Assert.Contains("Classic (inline) rule collections", Cat(rating, FirewallRatingService.CoverageCategory).Details[0]);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("Premium Firewall Policy") && i.PointsGained == 20 && i.ResultingGrade == "A");
    }

    [Fact]
    public void ChildPolicy_IsRatedOnInheritedThreatIntelIdpsAndRules()
    {
        var basePolicy = PerfectPolicy(BaseId, "afwp-base", association: "");
        basePolicy.AssociationIds = [];
        basePolicy.IdpsMode = "Alert";
        var child = new FirewallPolicyInfo
        {
            Id = PolicyId, Name = "afwp1", SubscriptionId = "s1", Tier = "Premium", BasePolicyId = BaseId,
            TlsInspectionEnabled = true, DnsProxyEnabled = true, AssociationIds = [FwId]
        };
        var result = new FirewallScanResult { Firewalls = [PremiumFirewall()], Policies = [basePolicy, child] };
        FirewallDiscoveryService.ApplyPolicyInheritance(result);

        var rating = FirewallRatingService.RateFirewall(PremiumFirewall(), result.Policies);

        Assert.True(child.InheritsFromBase);
        Assert.Equal(20, Cat(rating, FirewallRatingService.ThreatIntelCategory).Earned);  // Deny inherited
        Assert.Equal(15, Cat(rating, FirewallRatingService.AdvancedCategory).Earned);     // Premium 5 + IDPS alert 5 + TLS 5
        Assert.Equal(30, Cat(rating, FirewallRatingService.CoverageCategory).Earned);     // rules inherited
        Assert.Contains("inherits from a base policy", Cat(rating, FirewallRatingService.CoverageCategory).Details[0]);
        Assert.Equal(95, rating.Score);
    }

    [Fact]
    public void UnrelatedPolicy_DoesNotLeakIntoFirewallRating()
    {
        var fw = PremiumFirewall();
        fw.FirewallPolicyId = null;

        var rating = FirewallRatingService.RateFirewall(fw, [PerfectPolicy()]);

        Assert.Equal("F", rating.Grade);
    }

    [Fact]
    public void HubFirewall_UsesTheSameEngine()
    {
        var rating = FirewallRatingService.RateFirewall(PremiumFirewall("AZFW_Hub"), [PerfectPolicy()]);

        Assert.Equal(100, rating.Score);
        Assert.Equal(FirewallFlowKind.SecuredHub, rating.TargetKind);
    }
}
