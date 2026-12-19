using RateMyAzureFirewall.Models;

namespace RateMyAzureFirewall.Services;

/// <summary>Report-only findings for a scan result, each with concrete remediation guidance attached.</summary>
public static class FirewallFindingsBuilder
{
    public static readonly IReadOnlyDictionary<string, string> FixByCategory = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["No firewall policy"] = "Create a Firewall Policy (Firewall Manager → Azure Firewall Policies → Create) with application and network rule collections and associate it with the firewall (Firewall → Overview → Firewall policy), or migrate the classic rules with Firewall Manager's 'Migrate to firewall policy'.",
        ["Classic rules"] = "Migrate the classic (inline) rule collections to a Firewall Policy (Firewall → Overview → Migrate to firewall policy). Policies are managed centrally in Firewall Manager, support inheritance and are required for Premium features such as IDPS and TLS inspection.",
        ["No rules"] = "Add rule collection groups with network and application rules (Policy → Rule collections → Add). An empty policy denies every flow, so either nothing is routed through this firewall or it is not in the traffic path.",
        ["Threat intel off"] = "Set Threat intelligence to Alert and deny (Policy → Threat intelligence → Mode: Alert and deny) so traffic to and from Microsoft's feed of known malicious IPs and domains is blocked.",
        ["Threat intel alert-only"] = "After reviewing the AZFWThreatIntel log for false positives, switch Threat intelligence from 'Alert only' to 'Alert and deny' (Policy → Threat intelligence → Mode). Add trusted destinations that are flagged to the allow list rather than leaving the mode at Alert.",
        ["Threat intel allowlist"] = "Review the threat-intelligence allow list (Policy → Threat intelligence → Allow list) and remove entries that are no longer needed; each one bypasses the malicious-IP/domain feed.",
        ["IDPS disabled"] = "Enable IDPS (Policy → IDPS → Mode: Alert and deny). Start in Alert to review the signatures that fire, then move to Deny; use signature overrides or bypass rules for confirmed false positives instead of leaving IDPS off.",
        ["IDPS alert-only"] = "Review the AZFWIdpsSignature log for the signatures that fire, add overrides for confirmed false positives, then switch IDPS to 'Alert and deny' (Policy → IDPS → Mode).",
        ["No TLS inspection"] = "Configure TLS inspection (Policy → TLS inspection) with an intermediate CA certificate stored in Key Vault and a managed identity, then enable 'TLS inspection' on the application rules that carry HTTPS so IDPS and URL filtering can see the payload.",
        ["No Premium tier"] = "Plan an upgrade to the Premium SKU (Firewall → Overview → Upgrade, or redeploy): Premium adds IDPS, TLS inspection, URL filtering and web categories with full URL visibility.",
        ["Permissive network rules"] = "Replace network rules that allow any destination on any port with rules that name the destination IP ranges/IP Groups/FQDNs and the exact ports and protocols the workload needs (Policy → Rule collections → the rule collection → edit rule).",
        ["Wildcard application rules"] = "Replace application rules that allow target FQDN '*' with the specific FQDNs, FQDN tags or web categories the workload needs; a '*' rule allows every web destination and defeats FQDN filtering.",
        ["Exposed management ports"] = "Restrict DNAT rules that publish RDP (3389) or SSH (22) to the specific source IP ranges that need them, or remove them in favour of Azure Bastion / just-in-time VM access.",
        ["FQDN rules without DNS proxy"] = "Enable DNS proxy on the policy (Policy → DNS → DNS proxy: Enabled) and point the VNet DNS servers at the firewall's private IP. Network rules with FQDN destinations only work reliably when the firewall resolves the same names as the clients.",
        ["Firewall logging disabled"] = "Add a diagnostic setting on the firewall (Firewall → Diagnostic settings → Add) that sends the AZFW* log categories (network, application, NAT, threat intelligence, IDPS, DNS) to a Log Analytics workspace using the resource-specific destination table.",
        ["Legacy log format"] = "Edit the diagnostic setting to use the resource-specific destination table and the structured AZFW* categories (Firewall → Diagnostic settings → Destination table: Resource specific). Structured logs are cheaper to query and power the Policy Analytics and workbook experiences.",
        ["No availability zones"] = "Redeploy the firewall across at least two availability zones (zones cannot be changed in place) to move from the 99.95% to the 99.99% SLA.",
        ["Provisioning failed"] = "Check the firewall's activity log for the failed operation, fix the cause (often a subnet, public IP or policy conflict) and re-run the deployment so the running configuration matches the intended one.",
        ["Unassociated policy"] = "Associate this policy with a firewall (Firewall → Overview → Firewall policy) or make it a base policy for other policies, otherwise remove it — an unused policy provides no protection and costs money.",
    };

    public static string FixFor(string category) =>
        FixByCategory.TryGetValue(category, out var fix)
            ? fix
            : "Review this finding in the Azure Portal and adjust the firewall configuration accordingly.";

    public static List<FirewallFinding> Build(FirewallScanResult result)
    {
        var findings = new List<FirewallFinding>();

        void Add(string severity, string category, string message, string name, string id, string subId) =>
            findings.Add(new FirewallFinding
            {
                Severity = severity, Category = category, Message = message,
                ResourceName = name, ResourceId = id, SubscriptionId = subId, Fix = FixFor(category)
            });

        foreach (var policy in result.Policies)
        {
            var label = policy.IsLegacyClassic ? "Classic rules" : $"Firewall Policy '{policy.Name}'";
            var attached = policy.AssociationIds.Count > 0;

            if (policy.ThreatIntelOff)
                Add("High", "Threat intel off",
                    $"{label} has threat intelligence turned off — traffic to known malicious IPs and domains is neither blocked nor logged.",
                    policy.Name, policy.Id, policy.SubscriptionId);
            else if (!policy.ThreatIntelDenies)
                Add("Info", "Threat intel alert-only",
                    $"{label} runs threat intelligence in Alert mode — matches are logged but not blocked.",
                    policy.Name, policy.Id, policy.SubscriptionId);

            if (policy.ThreatIntelAllowlistCount > 0)
                Add("Info", "Threat intel allowlist",
                    $"{label} allow-lists {policy.ThreatIntelAllowlistCount} IP(s)/FQDN(s) that bypass threat intelligence.",
                    policy.Name, policy.Id, policy.SubscriptionId);

            if (policy.IsPremium && !policy.IsLegacyClassic)
            {
                if (!policy.IdpsOn)
                    Add("Medium", "IDPS disabled",
                        $"{label} is Premium but IDPS is off — known malicious signatures in traffic are never detected.",
                        policy.Name, policy.Id, policy.SubscriptionId);
                else if (policy.IdpsAlerts)
                    Add("Info", "IDPS alert-only",
                        $"{label} runs IDPS in Alert mode — signature matches are logged but not blocked.",
                        policy.Name, policy.Id, policy.SubscriptionId);

                // TLS inspection is not inherited, so a base policy's setting is irrelevant: only attached policies count.
                if (attached && !policy.TlsInspectionEnabled)
                    Add("Info", "No TLS inspection",
                        $"{label} is Premium but TLS inspection is not configured — encrypted traffic is not inspected.",
                        policy.Name, policy.Id, policy.SubscriptionId);
            }

            if (policy.RuleCollectionGroupsLoaded)
            {
                if (attached && policy.RuleCount == 0)
                    Add("Medium", "No rules",
                        $"{label} is attached to a firewall but contains no rules — every flow is denied.",
                        policy.Name, policy.Id, policy.SubscriptionId);

                if (policy.PermissiveRuleCount > 0)
                    Add("High", "Permissive network rules",
                        $"{label} has {policy.PermissiveRuleCount} network rule(s) that allow any destination on any port: {SampleRules(policy, r => r.IsPermissive)}.",
                        policy.Name, policy.Id, policy.SubscriptionId);

                if (policy.WildcardFqdnRuleCount > 0)
                    Add("Medium", "Wildcard application rules",
                        $"{label} has {policy.WildcardFqdnRuleCount} application rule(s) that allow target FQDN '*': {SampleRules(policy, r => r.IsWildcardFqdn)}.",
                        policy.Name, policy.Id, policy.SubscriptionId);

                if (policy.ExposedManagementPortCount > 0)
                    Add("High", "Exposed management ports",
                        $"{label} has {policy.ExposedManagementPortCount} DNAT rule(s) publishing RDP/SSH to any source: {SampleRules(policy, r => r.ExposesManagementPort)}.",
                        policy.Name, policy.Id, policy.SubscriptionId);

                // DNS settings are not inherited either: judge the attached policy's DNS proxy against its effective rules.
                if (attached && policy.FqdnNetworkRuleCount > 0 && !policy.DnsProxyEnabled)
                    Add("Medium", "FQDN rules without DNS proxy",
                        $"{label} has {policy.FqdnNetworkRuleCount} network rule(s) with FQDN destinations but DNS proxy is disabled — the firewall and the clients may resolve different IPs.",
                        policy.Name, policy.Id, policy.SubscriptionId);
            }

            if (!attached && policy.ChildPolicyIds.Count == 0 && !policy.IsLegacyClassic)
                Add("Info", "Unassociated policy",
                    $"{label} is not attached to any firewall and is not a base policy.",
                    policy.Name, policy.Id, policy.SubscriptionId);
        }

        foreach (var fw in result.Firewalls)
        {
            if (!string.IsNullOrEmpty(fw.ProvisioningState) && !fw.ProvisioningState.Equals("Succeeded", StringComparison.OrdinalIgnoreCase))
                Add("High", "Provisioning failed",
                    $"Azure Firewall '{fw.Name}' is in provisioning state {fw.ProvisioningState} — the running configuration may not match the intended one.",
                    fw.Name, fw.Id, fw.SubscriptionId);

            if (!fw.HasPolicy)
                Add("High", "No firewall policy",
                    $"Azure Firewall '{fw.Name}' has no Firewall Policy and no classic rules — nothing defines what it allows.",
                    fw.Name, fw.Id, fw.SubscriptionId);
            else if (fw.ClassicRulesPresent && fw.FirewallPolicyId is null)
                Add("Info", "Classic rules",
                    $"Azure Firewall '{fw.Name}' uses classic (inline) rule collections instead of a Firewall Policy.",
                    fw.Name, fw.Id, fw.SubscriptionId);

            if (!fw.IsPremium)
                Add("Info", "No Premium tier",
                    $"Azure Firewall '{fw.Name}' runs the {fw.TierLabel} tier — IDPS and TLS inspection are unavailable.",
                    fw.Name, fw.Id, fw.SubscriptionId);

            if (fw.FirewallLogsEnabled == false)
                Add("Medium", "Firewall logging disabled",
                    $"Azure Firewall '{fw.Name}' has no diagnostic setting sending its firewall logs anywhere.",
                    fw.Name, fw.Id, fw.SubscriptionId);
            else if (fw.FirewallLogsEnabled == true && !fw.StructuredLogs)
                Add("Info", "Legacy log format",
                    $"Azure Firewall '{fw.Name}' ships only the legacy AzureDiagnostics log categories — the structured AZFW* logs are not enabled.",
                    fw.Name, fw.Id, fw.SubscriptionId);

            if (fw.Zones.Count < 2)
                Add("Info", "No availability zones",
                    $"Azure Firewall '{fw.Name}' is not deployed across availability zones (99.95% instead of 99.99% SLA).",
                    fw.Name, fw.Id, fw.SubscriptionId);
        }

        return findings
            .OrderBy(f => SeverityOrder(f.Severity))
            .ThenBy(f => f.ResourceName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string SampleRules(FirewallPolicyInfo policy, Func<FirewallRuleInfo, bool> predicate)
    {
        var names = policy.EffectiveRuleCollectionGroups.SelectMany(g => g.Rules).Where(predicate)
            .Select(r => $"{r.Collection}/{r.Name}").ToList();
        var sample = string.Join(", ", names.Take(3));
        return names.Count > 3 ? $"{sample} (+{names.Count - 3} more)" : sample;
    }

    public static int SeverityOrder(string severity) => severity switch { "High" => 0, "Medium" => 1, _ => 2 };
}
