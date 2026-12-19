using RateMyAzureFirewall.Models;

namespace RateMyAzureFirewall.Services;

/// <summary>
/// Pure, deterministic A-F rating calculator for an Azure Firewall and the policy that drives it.
/// The weights follow Microsoft's Azure Firewall best practices, most important first:
/// having a policy that actually filters traffic, blocking known-malicious destinations, deep inspection
/// (IDPS / TLS), visibility, a tight rule base, hardening extras.
///
/// 100 points across six categories, mapped to grades
/// (A >= 90, B >= 75, C >= 60, D >= 45, E >= 30, F below), with hard caps:
/// no policy or rules at all = F; a policy with no rules = max D; threat intelligence off = max D;
/// threat intelligence alert-only = max C; no IDPS (non-Premium or IDPS off) = max B; firewall logging off = max B.
/// </summary>
public static class FirewallRatingService
{
    // Category weights (sum = 100).
    public const int CoveragePts    = 30; // policy attached 15 + application rules 10 + network rules 5
    public const int ThreatIntelPts = 20; // Deny 20, Alert 10, Off 0
    public const int AdvancedPts    = 20; // Premium 5 + IDPS 10 + TLS inspection 5
    public const int LoggingPts     = 15; // enabled 10 + Log Analytics 5
    public const int HygienePts     = 10;
    public const int ExtrasPts      = 5;  // DNS proxy 2 + availability zones 1 + web categories / URL filtering 2

    public const string CoverageCategory    = "Policy & rule coverage";
    public const string ThreatIntelCategory = "Threat intelligence";
    public const string AdvancedCategory    = "IDPS & TLS inspection";
    public const string LoggingCategory     = "Logging & monitoring";
    public const string HygieneCategory     = "Rule hygiene";
    public const string ExtrasCategory      = "Hardening extras";

    /// <summary>Computes and stores one rating per firewall on the scan result.</summary>
    public static void RateAll(FirewallScanResult result) =>
        result.Ratings = result.Firewalls.Select(fw => RateFirewall(fw, result.Policies)).ToList();

    /// <summary>Grade letter for a raw 0-100 score, before caps.</summary>
    public static string GradeForScore(int score) => score switch
    {
        >= 90 => "A",
        >= 75 => "B",
        >= 60 => "C",
        >= 45 => "D",
        >= 30 => "E",
        _ => "F"
    };

    public static string LabelForGrade(string grade) => grade switch
    {
        "A" => "Excellent",
        "B" => "Good",
        "C" => "Average",
        "D" => "Below Average",
        "E" => "Poor",
        _ => "Unacceptable"
    };

    /// <summary>Traffic-light colour for a grade (hex, with leading '#'). Green to dark red.</summary>
    public static string ColorForGrade(string grade) => grade switch
    {
        "A" => "#388E3C",
        "B" => "#7CB342",
        "C" => "#FBC02D",
        "D" => "#F57C00",
        "E" => "#E64A19",
        _ => "#C62828"
    };

    /// <summary>The A-F legend shown in the app and in the reports.</summary>
    public static readonly (string Grade, string Label, string Description)[] Legend =
    [
        ("A", "EXCELLENT", "Outstanding — exceeds expectations"),
        ("B", "GOOD", "Above average — meets most expectations"),
        ("C", "AVERAGE", "Satisfactory — meets basic expectations"),
        ("D", "BELOW AVERAGE", "Below expectations — needs improvement"),
        ("E", "POOR", "Far below expectations — significant improvement needed"),
        ("F", "UNACCEPTABLE", "Unacceptable — does not meet minimum requirements"),
    ];

    /// <summary>The worse (further down the alphabet) of two grades.</summary>
    public static string WorstGrade(string a, string b) =>
        string.CompareOrdinal(a, b) >= 0 ? a : b;

    /// <summary>Overall grade for a set of ratings: the weakest firewall sets the grade.</summary>
    public static FirewallRating? Worst(IEnumerable<FirewallRating> ratings) =>
        ratings.OrderByDescending(r => r.Grade, StringComparer.Ordinal).ThenBy(r => r.Score).FirstOrDefault();

    /// <summary>The policy that drives a firewall: its attached Firewall Policy or the synthetic classic-rules policy.</summary>
    public static FirewallPolicyInfo? PolicyFor(AzureFirewallInfo fw, IEnumerable<FirewallPolicyInfo> allPolicies) =>
        allPolicies.FirstOrDefault(p =>
            (fw.FirewallPolicyId is not null && p.Id.Equals(fw.FirewallPolicyId, StringComparison.OrdinalIgnoreCase)) ||
            (p.IsLegacyClassic && p.Id.Equals(fw.ClassicPolicyId, StringComparison.OrdinalIgnoreCase)));

    // ── The engine ───────────────────────────────────────────────────────────

    public static FirewallRating RateFirewall(AzureFirewallInfo fw, IReadOnlyList<FirewallPolicyInfo> allPolicies)
    {
        var policy = PolicyFor(fw, allPolicies);
        var policyLabel = policy is null ? "" : policy.IsLegacyClassic ? "the classic rules" : $"policy '{policy.Name}'";

        var rating = new FirewallRating
        {
            TargetKind = fw.Kind,
            TargetId = fw.Id,
            TargetName = fw.Name,
            SubscriptionId = fw.SubscriptionId
        };

        // Caps collected as (key, max grade, reason); improvements may lift one by key.
        var caps = new List<(string Key, string MaxGrade, string Reason)>();
        var improvements = new List<(FirewallImprovement Item, string? LiftsCapKey)>();

        void Improve(string action, int points, string? liftsCapKey = null)
        {
            if (points > 0)
                improvements.Add((new FirewallImprovement { Action = action, PointsGained = points }, liftsCapKey));
        }

        // ── 1. Policy & rule coverage (30) ───────────────────────────────────
        // A firewall is only as good as the rules that drive it: a Firewall Policy (or classic rules) must be
        // attached, and it must filter outbound traffic by FQDN (application rules) as well as by IP/port.
        var coverage = new FirewallRatingCategory { Name = CoverageCategory, Possible = CoveragePts };
        if (policy is null)
        {
            coverage.Details.Add(fw.FirewallPolicyId is not null
                ? "The attached Firewall Policy is outside the scanned scope, so its rules could not be assessed."
                : "No Firewall Policy or classic rules are attached — nothing defines what this firewall allows or denies.");
            if (fw.FirewallPolicyId is null)
            {
                caps.Add(("nopolicy", "F", $"No Firewall Policy or rules are attached to '{fw.Name}'."));
                Improve($"Attach a Firewall Policy with application and network rules to '{fw.Name}'.", CoveragePts, "nopolicy");
            }
            else
            {
                // Can't see the policy: give the benefit of the doubt on attachment only.
                coverage.Earned = 15;
            }
        }
        else
        {
            coverage.Earned = 15;
            coverage.Details.Add(policy.IsLegacyClassic
                ? "Classic (inline) rule collections drive this firewall."
                : $"Firewall Policy '{policy.Name}' ({policy.TierLabel}) is attached" +
                  (policy.BasePolicyId is null ? "." : " and inherits from a base policy."));

            if (!policy.RuleCollectionGroupsLoaded)
            {
                coverage.Earned = CoveragePts;
                coverage.Details.Add("Rule collection groups could not be read — rule coverage was not assessed.");
            }
            else
            {
                if (policy.ApplicationRuleCount > 0)
                {
                    coverage.Earned += 10;
                    coverage.Details.Add($"{policy.ApplicationRuleCount} application rule(s) filter outbound traffic by FQDN / URL.");
                }
                else
                {
                    coverage.Details.Add("No application rules — outbound web traffic is not filtered by FQDN.");
                    Improve($"Add application rules to {policyLabel} so outbound web traffic is allowed by FQDN rather than by IP address.", 10,
                        policy.RuleCount == 0 ? "norules" : null);
                }

                if (policy.NetworkRuleCount > 0)
                {
                    coverage.Earned += 5;
                    coverage.Details.Add($"{policy.NetworkRuleCount} network rule(s) and {policy.NatRuleCount} DNAT rule(s).");
                }
                else
                {
                    coverage.Details.Add("No network rules.");
                    Improve($"Add network rules to {policyLabel} for the non-HTTP(S) traffic the firewall must allow (DNS, NTP, SQL, …).", 5,
                        policy.RuleCount == 0 ? "norules" : null);
                }

                if (policy.RuleCount == 0)
                    caps.Add(("norules", "D", "The policy has no rules at all — nothing is deliberately allowed, so either no traffic flows through this firewall or it is not in the path."));
            }
        }
        rating.Categories.Add(coverage);

        // ── 2. Threat intelligence (20) ──────────────────────────────────────
        var ti = new FirewallRatingCategory { Name = ThreatIntelCategory, Possible = ThreatIntelPts };
        if (policy is null)
        {
            ti.Details.Add("No policy to assess.");
        }
        else if (policy.ThreatIntelDenies)
        {
            ti.Earned = ThreatIntelPts;
            ti.Details.Add("Threat intelligence denies traffic to and from known malicious IPs and domains.");
        }
        else if (policy.ThreatIntelOff)
        {
            ti.Details.Add("Threat intelligence is off — Microsoft's feed of known malicious IPs and domains is ignored.");
            caps.Add(("ti", "D", "Threat intelligence is off — traffic to known malicious IPs and domains is neither blocked nor logged."));
            Improve($"Enable threat intelligence in Deny mode on {policyLabel}.", ThreatIntelPts, "ti");
        }
        else
        {
            ti.Earned = 10;
            ti.Details.Add("Threat intelligence is in Alert mode — matches are logged but not blocked.");
            caps.Add(("ti", "C", "Threat intelligence only alerts — traffic to known malicious IPs and domains is logged, never blocked."));
            Improve($"Switch threat intelligence on {policyLabel} from Alert to Deny so known-malicious traffic is blocked, not just logged.", 10, "ti");
        }
        if (policy is { ThreatIntelAllowlistCount: > 0 })
            ti.Details.Add($"{policy.ThreatIntelAllowlistCount} allow-listed IP(s)/FQDN(s) bypass threat intelligence.");
        rating.Categories.Add(ti);

        // ── 3. IDPS & TLS inspection (20) ────────────────────────────────────
        var advanced = new FirewallRatingCategory { Name = AdvancedCategory, Possible = AdvancedPts };
        var premium = policy?.IsPremium ?? fw.IsPremium;
        if (policy is null)
        {
            advanced.Details.Add("No policy to assess.");
        }
        else if (policy.IsLegacyClassic)
        {
            advanced.Details.Add("Classic rules cannot use IDPS or TLS inspection — these require a Premium Firewall Policy.");
            caps.Add(("idps", "B", "No IDPS — classic rules cannot detect known malicious signatures in traffic."));
            Improve($"Migrate '{fw.Name}' to a Premium Firewall Policy and enable IDPS in Deny mode with TLS inspection.", AdvancedPts, "idps");
        }
        else if (!premium)
        {
            advanced.Details.Add($"{policy.TierLabel} tier — IDPS and TLS inspection are not available.");
            caps.Add(("idps", "B", $"No IDPS — the {policy.TierLabel} tier cannot detect known malicious signatures in traffic."));
            Improve($"Upgrade '{fw.Name}' and {policyLabel} to the Premium tier and enable IDPS in Deny mode with TLS inspection.", AdvancedPts, "idps");
        }
        else
        {
            advanced.Earned += 5;
            advanced.Details.Add("Premium tier.");

            if (policy.IdpsDenies)
            {
                advanced.Earned += 10;
                advanced.Details.Add("IDPS denies traffic matching known malicious signatures.");
            }
            else if (policy.IdpsAlerts)
            {
                advanced.Earned += 5;
                advanced.Details.Add("IDPS is in Alert mode — signature matches are logged but not blocked.");
                Improve($"Switch IDPS on {policyLabel} from Alert to Deny (after reviewing the alerted signatures for false positives).", 5);
            }
            else
            {
                advanced.Details.Add("IDPS is off.");
                caps.Add(("idps", "B", "IDPS is off — known malicious signatures in traffic are never detected."));
                Improve($"Enable IDPS in Deny mode on {policyLabel}.", 10, "idps");
            }
            if (policy.IdpsOn && policy.IdpsBypassCount + policy.IdpsSignatureOverrideCount > 0)
                advanced.Details.Add($"{policy.IdpsBypassCount} bypass rule(s), {policy.IdpsSignatureOverrideCount} signature override(s).");

            if (policy.TlsInspectionEnabled)
            {
                advanced.Earned += 5;
                advanced.Details.Add("TLS inspection is configured, so IDPS and URL filtering see inside HTTPS.");
            }
            else
            {
                advanced.Details.Add("TLS inspection is not configured — encrypted traffic is not inspected.");
                Improve($"Configure TLS inspection on {policyLabel} (intermediate CA in Key Vault) so IDPS and URL filtering can inspect HTTPS.", 5);
            }
        }
        rating.Categories.Add(advanced);

        // ── 4. Logging & monitoring (15) ─────────────────────────────────────
        var logging = new FirewallRatingCategory { Name = LoggingCategory, Possible = LoggingPts };
        switch (fw.FirewallLogsEnabled)
        {
            case true:
                logging.Earned += 10;
                logging.Details.Add(fw.StructuredLogs ? "Firewall diagnostic logging is enabled (structured logs)." : "Firewall diagnostic logging is enabled (legacy format).");
                break;
            case null:
                logging.Earned += 5;
                logging.Details.Add("Logging state could not be determined — half points awarded.");
                break;
            case false:
                logging.Details.Add("Firewall diagnostic logging is disabled.");
                caps.Add(("nologs", "B", "Firewall logging is disabled — no visibility of denied traffic, threats or rule hits."));
                Improve($"Enable firewall diagnostic logging (structured AZFW* categories) on '{fw.Name}'.", 10, "nologs");
                break;
        }
        if (fw.LogDestinations.Any(d => d.StartsWith("Log Analytics", StringComparison.OrdinalIgnoreCase)))
        {
            logging.Earned += 5;
            logging.Details.Add("Logs flow to a Log Analytics workspace.");
        }
        else
        {
            logging.Details.Add("Logs do not reach a Log Analytics workspace, so they cannot be analysed.");
            Improve("Send the firewall logs to a Log Analytics workspace so they can be queried and tuned.", 5);
        }
        rating.Categories.Add(logging);

        // ── 5. Rule hygiene (10) ─────────────────────────────────────────────
        var hygiene = new FirewallRatingCategory { Name = HygieneCategory, Possible = HygienePts };
        var permissive = policy?.PermissiveRuleCount ?? 0;
        var wildcard   = policy?.WildcardFqdnRuleCount ?? 0;
        var exposed    = policy?.ExposedManagementPortCount ?? 0;

        var deduction = Math.Min(6, (permissive + 1) / 2)
                      + Math.Min(2, (wildcard + 2) / 3)
                      + Math.Min(2, (exposed + 2) / 3);
        hygiene.Earned = Math.Max(0, HygienePts - deduction);
        hygiene.Details.Add(permissive + wildcard + exposed == 0
            ? "No overly permissive network rules, wildcard FQDN rules or management ports exposed by DNAT — clean rule base."
            : $"{permissive} network rule(s) allow any destination on any port, {wildcard} application rule(s) allow '*', {exposed} DNAT rule(s) expose RDP/SSH to any source.");
        if (deduction > 0)
            Improve("Tighten the rule base: replace any/any network rules with specific destinations and ports, scope wildcard FQDN rules, and restrict DNAT to management ports to known source IPs.",
                    HygienePts - hygiene.Earned);
        rating.Categories.Add(hygiene);

        // ── 6. Hardening extras (5) ──────────────────────────────────────────
        var extras = new FirewallRatingCategory { Name = ExtrasCategory, Possible = ExtrasPts };
        if (policy is not null)
        {
            if (policy.DnsProxyEnabled)
            {
                extras.Earned += 2;
                extras.Details.Add("DNS proxy is enabled.");
            }
            else
            {
                Improve($"Enable DNS proxy on {policyLabel} so FQDNs in network rules resolve consistently and DNS queries are logged.", 2);
            }
        }

        if (fw.Zones.Count >= 2)
        {
            extras.Earned += 1;
            extras.Details.Add($"Deployed across availability zones {string.Join(", ", fw.Zones)}.");
        }
        else
        {
            Improve($"Deploy '{fw.Name}' across availability zones for a 99.99% SLA.", 1);
        }

        if (policy is not null)
        {
            if (policy.WebCategoryOrUrlRuleCount > 0)
            {
                extras.Earned += 2;
                extras.Details.Add("Web categories / URL filtering in use.");
            }
            else if (policy.RuleCollectionGroupsLoaded)
            {
                Improve("Use web categories or URL filtering in application rules to control browsing destinations by category rather than only by FQDN.", 2);
            }
            else
            {
                extras.Earned += 2;
            }
        }
        if (policy is null) extras.Details.Add("No policy to assess.");
        rating.Categories.Add(extras);

        // ── Score, caps and grade ────────────────────────────────────────────
        rating.Score = rating.Categories.Sum(c => c.Earned);

        var scoreGrade = GradeForScore(rating.Score);
        var finalGrade = caps.Aggregate(scoreGrade, (g, cap) => WorstGrade(g, cap.MaxGrade));

        rating.Grade = finalGrade;
        rating.GradeLabel = LabelForGrade(finalGrade);
        rating.CapReason = finalGrade != scoreGrade
            ? caps.Where(c => c.MaxGrade == finalGrade).Select(c => c.Reason).FirstOrDefault()
            : null;

        // ── Resulting grade per improvement (score + points, minus any lifted cap) ──
        foreach (var (item, liftsCapKey) in improvements)
        {
            var newScore = Math.Min(100, rating.Score + item.PointsGained);
            var remainingCaps = caps.Where(c => c.Key != liftsCapKey);
            item.ResultingGrade = remainingCaps.Aggregate(GradeForScore(newScore), (g, cap) => WorstGrade(g, cap.MaxGrade));
        }
        rating.Improvements = improvements
            .Select(i => i.Item)
            .OrderByDescending(i => i.PointsGained)
            .ToList();

        return rating;
    }

    public static bool MatchesResource(string associationId, string resourceId) =>
        associationId.Equals(resourceId, StringComparison.OrdinalIgnoreCase) ||
        associationId.StartsWith(resourceId + "/", StringComparison.OrdinalIgnoreCase);
}
