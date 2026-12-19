namespace RateMyAzureFirewall.Models;

/// <summary>A Log Analytics workspace the signed-in identity can see, from any subscription.</summary>
public sealed class LogWorkspaceInfo
{
    /// <summary>ARM resource ID (what diagnostic settings reference).</summary>
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ResourceGroup { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;

    /// <summary>Workspace GUID used by the Log Analytics query API.</summary>
    public string CustomerId { get; set; } = string.Empty;
}

/// <summary>Result of analysing the firewall logs for one Azure Firewall over a time window.</summary>
public sealed class FirewallLogAnalysis
{
    public FirewallFlowKind Flow { get; set; }
    public string TargetId { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;

    /// <summary>Workspace the query ran against; empty when the resource-centric (auto-detect) query was used.</summary>
    public string WorkspaceName { get; set; } = string.Empty;
    public List<string> PolicyNames { get; set; } = new();
    public string TimeRangeKey { get; set; } = string.Empty;
    public string TimeRangeLabel { get; set; } = string.Empty;

    public bool LogsQueryable { get; set; } = true;
    public string QueryError { get; set; } = string.Empty;

    public int TotalEvents { get; set; }
    public int DeniedCount { get; set; }
    public int AllowedCount { get; set; }
    public int AlertedCount { get; set; }
    public int TranslatedCount { get; set; }
    public int DistinctRules { get; set; }

    public List<FirewallRuleActivity> RuleActivities { get; set; } = new();
    public List<FirewallLogChange> Changes { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

/// <summary>Aggregated activity for one rule (or one threat-intel / IDPS signature) in the analysed window.</summary>
public sealed class FirewallRuleActivity
{
    /// <summary>"collection/rule", "(no rule matched)", "Threat intelligence: …" or "IDPS 2024897: …".</summary>
    public string RuleName { get; set; } = string.Empty;
    public string PolicyName { get; set; } = string.Empty;

    /// <summary>"Network", "Application", "NAT", "ThreatIntel" or "IDPS".</summary>
    public string Source { get; set; } = string.Empty;

    public int Count { get; set; }
    public int Denied { get; set; }
    public int Allowed { get; set; }
    public int Alerted { get; set; }
    public int Translated { get; set; }
    public int DistinctIps { get; set; }
    public int DistinctTargets { get; set; }

    public List<string> SampleIps { get; set; } = new();

    /// <summary>Destination "ip:port" or "fqdn:port" samples.</summary>
    public List<string> SampleTargets { get; set; } = new();
    public string SamplePort { get; set; } = string.Empty;
    public string SampleMessage { get; set; } = string.Empty;

    /// <summary>"Likely real attack", "Possible false positive" (legitimate traffic being denied) or "Needs review".</summary>
    public string Classification { get; set; } = "Needs review";
    public string Explanation { get; set; } = string.Empty;
    public List<string> Recommendations { get; set; } = new();
}

public sealed class FirewallLogChange
{
    /// <summary>"New", "Stopped", "Now denying", "Now allowing", "Increased" or "Decreased".</summary>
    public string ChangeType { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}
