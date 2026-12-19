using RateMyAzureFirewall.Models;

namespace RateMyAzureFirewall.Services;

/// <summary>
/// Orchestrates one flow's steps against either Azure or the built-in demo estate, so the UI never
/// has to know which one it is talking to.
/// </summary>
public sealed class FirewallFlowService
{
    private readonly SessionState _state;
    private readonly FirewallDiscoveryService _discovery;
    private readonly FirewallLogAnalysisService _logs;

    public FirewallFlowService(SessionState state, FirewallDiscoveryService discovery, FirewallLogAnalysisService logs)
    {
        _state = state;
        _discovery = discovery;
        _logs = logs;
    }

    public SessionState State => _state;

    public IReadOnlyList<SubscriptionInfo> Subscriptions =>
        _state.DemoMode ? DemoDataService.Subscriptions() : _state.Subscriptions;

    public string TenantName(string tenantId) =>
        _state.DemoMode ? DemoDataService.Tenants()[DemoDataService.TenantId].BestName : _state.TenantName(tenantId);

    public string SubscriptionName(string subscriptionId) =>
        Subscriptions.FirstOrDefault(s => s.SubscriptionId.Equals(subscriptionId, StringComparison.OrdinalIgnoreCase))?.DisplayName ?? subscriptionId;

    public Task LoadSubscriptionsAsync(bool force = false, CancellationToken ct = default) =>
        _state.DemoMode ? Task.CompletedTask : _state.EnsureLoadedAsync(force, ct);

    public void EnterDemoMode()
    {
        _state.DemoMode = true;
        foreach (var flow in _state.Flows.Values)
        {
            flow.Scan = null;
            flow.LogAnalysis = null;
            flow.ScanError = null;
            flow.SelectedSubscriptionIds.Clear();
            flow.SelectedTenantId = DemoDataService.TenantId;
        }
    }

    public void ExitDemoMode()
    {
        _state.DemoMode = false;
        foreach (var flow in _state.Flows.Values)
        {
            flow.Scan = null;
            flow.LogAnalysis = null;
            flow.ScanError = null;
            flow.SelectedSubscriptionIds.Clear();
            flow.SelectedTenantId = null;
        }
    }

    public Task<Dictionary<string, FirewallSubscriptionSummary>> GetSummariesAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default) =>
        _state.DemoMode
            ? Task.FromResult(DemoDataService.Summaries())
            : _discovery.GetSummariesAsync(subscriptionIds, tenantId, ct);

    public async Task<FirewallScanResult> ScanAsync(FirewallFlowKind flow, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var fs = _state.For(flow);
        var ids = fs.SelectedSubscriptionIds.ToList();
        FirewallScanResult result;

        if (_state.DemoMode)
        {
            progress?.Report("Loading sample estate…");
            await Task.Delay(600, ct);
            result = DemoDataService.Scan(flow, ids);
        }
        else
        {
            // Selections normally live in one tenant, but group defensively.
            var groups = Subscriptions
                .Where(s => fs.SelectedSubscriptionIds.Contains(s.SubscriptionId))
                .GroupBy(s => s.TenantId, StringComparer.OrdinalIgnoreCase)
                .ToList();
            result = new FirewallScanResult { Flow = flow };
            foreach (var g in groups)
                result.Merge(await _discovery.ScanAsync(flow, g.Select(s => s.SubscriptionId).ToList(), g.Key, progress, ct));
            result.CompletedAt = DateTime.Now;
        }

        fs.Scan = result;
        fs.LogAnalysis = null;
        fs.ScanError = null;
        return result;
    }

    private List<LogWorkspaceInfo>? _workspaces;
    private string? _workspacesTenant;

    /// <summary>
    /// Every Log Analytics workspace the credential can see in the tenant, across all its subscriptions
    /// (not only the scanned ones), since firewall logs are often centralised elsewhere. Cached per session.
    /// </summary>
    public async Task<List<LogWorkspaceInfo>> GetWorkspacesAsync(string? tenantId, CancellationToken ct = default)
    {
        if (_workspaces is not null && string.Equals(_workspacesTenant, tenantId, StringComparison.OrdinalIgnoreCase))
            return _workspaces;

        List<LogWorkspaceInfo> workspaces;
        if (_state.DemoMode)
        {
            workspaces = DemoDataService.Workspaces();
        }
        else
        {
            var subIds = Subscriptions
                .Where(s => string.IsNullOrEmpty(tenantId) || s.TenantId.Equals(tenantId, StringComparison.OrdinalIgnoreCase))
                .Select(s => s.SubscriptionId)
                .ToList();
            workspaces = await _discovery.GetWorkspacesAsync(subIds, tenantId, ct);
        }
        _workspaces = workspaces;
        _workspacesTenant = tenantId;
        return workspaces;
    }

    public string? TenantOf(FirewallFlowKind flow, string targetId)
    {
        var fs = _state.For(flow);
        var subId = fs.Scan?.Firewalls.FirstOrDefault(f => f.Id.Equals(targetId, StringComparison.OrdinalIgnoreCase))?.SubscriptionId;
        return Subscriptions.FirstOrDefault(s => s.SubscriptionId.Equals(subId, StringComparison.OrdinalIgnoreCase))?.TenantId
               ?? fs.SelectedTenantId;
    }

    public async Task<FirewallLogAnalysis> AnalyzeLogsAsync(FirewallFlowKind flow, string targetId, string targetName,
        IReadOnlyCollection<FirewallPolicyInfo> policies, string timeRange, LogWorkspaceInfo? workspace = null, CancellationToken ct = default)
    {
        var fs = _state.For(flow);
        FirewallLogAnalysis analysis;
        if (_state.DemoMode)
        {
            await Task.Delay(700, ct);
            analysis = DemoDataService.LogAnalysis(flow, targetId, targetName, policies, timeRange);
            analysis.WorkspaceName = workspace?.Name ?? string.Empty;
        }
        else
        {
            analysis = await _logs.AnalyzeAsync(flow, targetId, targetName, policies, timeRange, TenantOf(flow, targetId), workspace, ct);
        }
        fs.LogAnalysis = analysis;
        return analysis;
    }

    /// <summary>Policies that drive a firewall, as the rating engine sees them: the attached policy (or classic rules) plus its base policy.</summary>
    public static List<FirewallPolicyInfo> LinkedPolicies(FirewallScanResult scan, string targetId)
    {
        var fw = scan.Firewalls.FirstOrDefault(f => f.Id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
        if (fw is null) return [];

        var linked = new List<FirewallPolicyInfo>();
        var policy = FirewallRatingService.PolicyFor(fw, scan.Policies);
        if (policy is null) return linked;
        linked.Add(policy);

        var baseId = policy.BasePolicyId;
        var guard = 0;
        while (baseId is not null && guard++ < 5)
        {
            var parent = scan.Policies.FirstOrDefault(p => p.Id.Equals(baseId, StringComparison.OrdinalIgnoreCase));
            if (parent is null || linked.Contains(parent)) break;
            linked.Add(parent);
            baseId = parent.BasePolicyId;
        }
        return linked;
    }

    public FirewallReportContext ReportContext(FirewallFlowKind flow)
    {
        var fs = _state.For(flow);
        var subs = Subscriptions.Where(s => fs.SelectedSubscriptionIds.Contains(s.SubscriptionId))
            .OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        var tenantId = subs.Select(s => s.TenantId).FirstOrDefault(t => !string.IsNullOrEmpty(t)) ?? fs.SelectedTenantId ?? "";
        var tenantName = string.IsNullOrEmpty(tenantId) ? "" : TenantName(tenantId);
        return new FirewallReportContext
        {
            Flow = flow,
            CustomerName = tenantName,
            TenantName = tenantName,
            ReportAuthor = Environment.UserName,
            ScanDate = fs.Scan?.CompletedAt ?? DateTime.Now,
            SubscriptionLines = subs.Select(s => $"{s.DisplayName} ({s.SubscriptionId})").ToList(),
            Scan = fs.Scan,
            LogAnalysis = fs.LogAnalysis
        };
    }
}
