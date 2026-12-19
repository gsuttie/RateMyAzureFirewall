namespace RateMyAzureFirewall.Models;

/// <summary>A-F security rating for one Azure Firewall's configuration (firewall + the policy that drives it).</summary>
public sealed class FirewallRating
{
    public FirewallFlowKind TargetKind { get; set; }
    public string TargetId { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;

    /// <summary>Total score out of 100 across all categories.</summary>
    public int Score { get; set; }

    /// <summary>"A" (best) to "F" (worst), after caps.</summary>
    public string Grade { get; set; } = "F";
    public string GradeLabel { get; set; } = string.Empty;

    /// <summary>Why the grade was capped below what the raw score would give; null when uncapped.</summary>
    public string? CapReason { get; set; }

    public List<FirewallRatingCategory> Categories { get; set; } = new();

    /// <summary>Actions that raise the score, largest gain first.</summary>
    public List<FirewallImprovement> Improvements { get; set; } = new();
}

public sealed class FirewallRatingCategory
{
    public string Name { get; set; } = string.Empty;
    public int Earned { get; set; }
    public int Possible { get; set; }
    public List<string> Details { get; set; } = new();
}

public sealed class FirewallImprovement
{
    public string Action { get; set; } = string.Empty;
    public int PointsGained { get; set; }

    /// <summary>Grade after applying just this improvement (including any cap it lifts).</summary>
    public string ResultingGrade { get; set; } = string.Empty;
}
