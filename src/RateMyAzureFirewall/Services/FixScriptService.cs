using System.Text;
using RateMyAzureFirewall.Models;

namespace RateMyAzureFirewall.Services;

/// <summary>Generates PowerShell (Az.Network) remediation scripts for a rule activity, for either deployment model.</summary>
public static class FixScriptService
{
    public sealed record FixOption(string Key, string Label, bool Enabled);

    /// <summary>Explanation and default options for an activity's classification.</summary>
    public static (string Explanation, List<FixOption> Options) Describe(FirewallRuleActivity a, FirewallFlowKind flow)
    {
        var product = flow.Label();
        var isSignature = a.Source is "ThreatIntel" or "IDPS";

        if (a.Classification == "Possible false positive")
            return ($"Adds a narrowly scoped allow rule on {product} policy '{a.PolicyName}' for the destination(s) currently denied by '{a.RuleName}'. " +
                    "The rule names the exact destinations and ports and, optionally, only the source hosts seen in the logs, " +
                    "so the rest of the rule base stays as strict as it is today.",
                [
                    new("allowRule", "Add a scoped allow rule for the denied destination(s)", true),
                    new("scopeSource", "Restrict the rule to the sample source IPs", a.SampleIps.Count > 0),
                ]);

        if (a.Classification == "Likely real attack")
            return ($"Creates an explicit deny rule ahead of everything else for the traffic matched by '{a.RuleName}', and tightens the " +
                    (isSignature ? "threat-intelligence / IDPS mode so the next match is blocked rather than only logged." : "policy so the sources cannot reach other destinations either."),
                [
                    new("denyRule", "Deny the sample source IPs with a high-priority network rule", a.SampleIps.Count > 0),
                    new("threatIntelDeny", "Set threat intelligence to Deny mode (if Alert or Off)", true),
                    new("idpsDeny", "Set IDPS to Deny mode (Premium only)", a.Source == "IDPS"),
                ]);

        return ($"Switches threat intelligence (and IDPS on Premium) to Alert mode so you can observe the traffic pattern behind '{a.RuleName}' " +
                "without blocking, then decide whether to add an allow rule or keep the deny in place.",
            [
                new("alertMode", "Set threat intelligence / IDPS to Alert mode temporarily", true),
                new("allowRule", "Add a scoped allow rule for the destination(s)", false),
            ]);
    }

    public static string Generate(FirewallRuleActivity a, FirewallFlowKind flow, IEnumerable<FixOption> options)
    {
        var enabled = options.Where(o => o.Enabled).Select(o => o.Key).ToHashSet();
        var sb = new StringBuilder(Header(a, flow));
        var safe = SafeName(FirewallLogAnalysisService.ExtractRuleId(a.RuleName) is var id && id != a.RuleName ? id : ShortName(a.RuleName));

        if (enabled.Contains("allowRule"))
        {
            var scoped = enabled.Contains("scopeSource") && a.SampleIps.Count > 0;
            var sources = scoped ? $"@({string.Join(", ", a.SampleIps.Take(5).Select(ip => $"\"{ip}\""))})" : "@(\"<SOURCE-RANGE>\")  # <- e.g. \"10.0.0.0/8\"";
            var hosts = a.SampleTargets.Select(FirewallLogAnalysisService.HostOf).Where(h => h.Length > 0).Distinct().Take(5).ToList();
            var ports = a.SampleTargets.Select(FirewallLogAnalysisService.PortOf).Append(a.SamplePort).Where(p => p.Length > 0).Distinct().Take(5).ToList();
            if (hosts.Count == 0) hosts.Add("<DESTINATION>");
            if (ports.Count == 0) ports.Add("443");

            sb.AppendLine("# ─── Add a scoped allow rule in its own rule collection ───");
            sb.AppendLine($"$sourceAddresses = {sources}");
            if (a.Source == "Application" || hosts.All(h => h.Any(char.IsLetter)))
            {
                var protocols = string.Join(", ", ports.Select(p => p == "80" ? "\"Http:80\"" : $"\"Https:{p}\""));
                sb.AppendLine($"$targetFqdns = @({string.Join(", ", hosts.Select(h => $"\"{h}\""))})");
                sb.AppendLine($"$rule = New-AzFirewallPolicyApplicationRule -Name \"Allow_{safe}\" -SourceAddress $sourceAddresses -TargetFqdn $targetFqdns -Protocol {protocols}");
            }
            else
            {
                sb.AppendLine($"$destinations = @({string.Join(", ", hosts.Select(h => $"\"{h}\""))})");
                sb.AppendLine($"$ports = @({string.Join(", ", ports.Select(p => $"\"{p}\""))})");
                sb.AppendLine($"$rule = New-AzFirewallPolicyNetworkRule -Name \"Allow_{safe}\" -SourceAddress $sourceAddresses -DestinationAddress $destinations -DestinationPort $ports -Protocol TCP");
            }
            sb.AppendLine($"$collection = New-AzFirewallPolicyFilterRuleCollection -Name \"Allow_{safe}\" -Priority 1000 -Rule $rule -ActionType Allow");
            sb.AppendLine("$policy = Get-AzFirewallPolicy -Name $policyName -ResourceGroupName $resourceGroup");
            sb.AppendLine("$rcg = Get-AzFirewallPolicyRuleCollectionGroup -Name $ruleCollectionGroup -AzureFirewallPolicy $policy");
            sb.AppendLine("Set-AzFirewallPolicyRuleCollectionGroup -Name $ruleCollectionGroup -Priority $rcg.Properties.Priority -RuleCollection (@($rcg.Properties.RuleCollection) + $collection) -FirewallPolicyObject $policy");
            sb.AppendLine();
        }

        if (enabled.Contains("denyRule") && a.SampleIps.Count > 0)
        {
            sb.AppendLine("# ─── Deny the sample source IPs ahead of every allow rule ───");
            sb.AppendLine($"$denyIps = @({string.Join(", ", a.SampleIps.Take(5).Select(ip => $"\"{ip}\""))})");
            sb.AppendLine($"$denyRule = New-AzFirewallPolicyNetworkRule -Name \"Deny_{safe}\" -SourceAddress $denyIps -DestinationAddress \"*\" -DestinationPort \"*\" -Protocol Any");
            sb.AppendLine($"$denyCollection = New-AzFirewallPolicyFilterRuleCollection -Name \"Deny_{safe}\" -Priority 100 -Rule $denyRule -ActionType Deny");
            sb.AppendLine("$policy = Get-AzFirewallPolicy -Name $policyName -ResourceGroupName $resourceGroup");
            sb.AppendLine("$rcg = Get-AzFirewallPolicyRuleCollectionGroup -Name $ruleCollectionGroup -AzureFirewallPolicy $policy");
            sb.AppendLine("Set-AzFirewallPolicyRuleCollectionGroup -Name $ruleCollectionGroup -Priority $rcg.Properties.Priority -RuleCollection (@($rcg.Properties.RuleCollection) + $denyCollection) -FirewallPolicyObject $policy");
            sb.AppendLine();
        }

        if (enabled.Contains("threatIntelDeny"))
        {
            sb.AppendLine("# ─── Switch threat intelligence to Deny ───");
            sb.AppendLine("$policy = Get-AzFirewallPolicy -Name $policyName -ResourceGroupName $resourceGroup");
            sb.AppendLine("Set-AzFirewallPolicy -InputObject $policy -ThreatIntelMode Deny");
            sb.AppendLine();
        }

        if (enabled.Contains("idpsDeny"))
        {
            sb.AppendLine("# ─── Switch IDPS to Deny (Premium policies only) ───");
            sb.AppendLine("$policy = Get-AzFirewallPolicy -Name $policyName -ResourceGroupName $resourceGroup");
            sb.AppendLine("$idps = New-AzFirewallPolicyIntrusionDetection -Mode Deny");
            sb.AppendLine("Set-AzFirewallPolicy -InputObject $policy -IntrusionDetection $idps -SkuTier Premium");
            sb.AppendLine();
        }

        if (enabled.Contains("alertMode"))
        {
            sb.AppendLine("# ─── Switch threat intelligence (and IDPS on Premium) to Alert: observe without blocking ───");
            sb.AppendLine("$policy = Get-AzFirewallPolicy -Name $policyName -ResourceGroupName $resourceGroup");
            sb.AppendLine("Set-AzFirewallPolicy -InputObject $policy -ThreatIntelMode Alert");
            sb.AppendLine("if ($policy.Sku.Tier -eq 'Premium') {");
            sb.AppendLine("    $idps = New-AzFirewallPolicyIntrusionDetection -Mode Alert");
            sb.AppendLine("    Set-AzFirewallPolicy -InputObject $policy -IntrusionDetection $idps -SkuTier Premium");
            sb.AppendLine("}");
            sb.AppendLine();
        }

        if (enabled.Count == 0)
            sb.AppendLine("# No options selected — toggle the options above to generate a script.");

        sb.AppendLine("Write-Host \"Done — policy '$policyName' updated.\" -ForegroundColor Green");
        return sb.ToString();
    }

    private static string Header(FirewallRuleActivity a, FirewallFlowKind flow)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Azure Firewall fix script — generated by RateMyAzureFirewall");
        sb.AppendLine($"# Rule: {a.RuleName}");
        sb.AppendLine($"# Policy: {a.PolicyName}");
        sb.AppendLine($"# Classification: {a.Classification}");
        sb.AppendLine();
        sb.AppendLine("# ─── Prerequisites ───");
        sb.AppendLine("# Requires the Az.Network PowerShell module. Run Connect-AzAccount first.");
        sb.AppendLine("# Review every line before running: this script CHANGES the Firewall Policy.");
        if (flow == FirewallFlowKind.SecuredHub)
            sb.AppendLine("# Secured virtual hub firewalls are managed through Azure Firewall Manager; the policy cmdlets below apply unchanged.");
        sb.AppendLine("# Firewalls that still use classic rules have no policy: migrate them first (Firewall → Migrate to firewall policy).");
        sb.AppendLine();
        sb.AppendLine($"$policyName = \"{a.PolicyName}\"");
        sb.AppendLine("$resourceGroup = \"<YOUR-RESOURCE-GROUP>\"  # <- update this");
        sb.AppendLine("$ruleCollectionGroup = \"<RULE-COLLECTION-GROUP>\"  # <- e.g. DefaultApplicationRuleCollectionGroup");
        sb.AppendLine();
        return sb.ToString();
    }

    private static string ShortName(string ruleName)
    {
        var idx = ruleName.LastIndexOf('/');
        var s = idx >= 0 && idx < ruleName.Length - 1 ? ruleName[(idx + 1)..] : ruleName;
        return s.Length <= 24 ? s : s[..24];
    }

    private static string SafeName(string s) =>
        new string(s.Select(c => char.IsLetterOrDigit(c) ? c : '_').ToArray()).Trim('_') is { Length: > 0 } n ? n : "rule";
}
