using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using RateMyAzureFirewall.Models;
using RateMyAzureFirewall.Services;
using RateMyAzureFirewall.Services.Azure;
using Xunit;

namespace RateMyAzureFirewall.Tests;

/// <summary>Choosing and querying an explicit Log Analytics workspace when a firewall's logs are centralised elsewhere.</summary>
public class WorkspaceTests
{
    /// <summary>Records which Log Analytics endpoint was hit and returns no rows.</summary>
    private sealed class RecordingAzureApi : IAzureApi
    {
        public List<string> Calls { get; } = new();
        public List<JsonElement> WorkspaceRows { get; set; } = new();
        /// <summary>Rows returned for the unfiltered probe query (the one grouping by PolicyOut only).</summary>
        public List<Dictionary<string, JsonElement>> ProbeRows { get; set; } = new();

        private List<Dictionary<string, JsonElement>> RowsFor(string query) =>
            query.Contains("summarize Count=count() by PolicyOut") ? ProbeRows : new();

        public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
        {
            Calls.Add("graph:" + string.Join(",", subscriptionIds));
            return Task.FromResult(WorkspaceRows);
        }
        public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default) => Task.FromResult(new List<JsonElement>());
        public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsAsync(string resourceId, string query, string? tenantId, CancellationToken ct = default)
        {
            Calls.Add("resource:" + resourceId);
            return Task.FromResult(RowsFor(query));
        }
        public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsWorkspaceAsync(string workspaceCustomerId, string query, string? tenantId, CancellationToken ct = default)
        {
            Calls.Add("workspace:" + workspaceCustomerId + (query.Contains("_ResourceId") ? ":scoped" : ":unscoped"));
            return Task.FromResult(RowsFor(query));
        }
    }

    private const string FwId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/azfw";

    [Fact]
    public async Task ParseWorkspace_AndListAcrossSubscriptions()
    {
        var api = new RecordingAzureApi
        {
            WorkspaceRows =
            [
                JsonDocument.Parse("""{ "id": "/subscriptions/s2/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-security", "name": "law-security", "location": "westeurope", "resourceGroup": "rg", "subscriptionId": "s2", "customerId": "11111111-2222-3333-4444-555555555555" }""").RootElement.Clone(),
                JsonDocument.Parse("""{ "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-app", "name": "law-app", "subscriptionId": "s1", "customerId": "aaaa" }""").RootElement.Clone(),
            ]
        };
        var discovery = new FirewallDiscoveryService(api, NullLogger<FirewallDiscoveryService>.Instance);

        var workspaces = await discovery.GetWorkspacesAsync(["s1", "s2", "s3"], "t");

        Assert.Equal("graph:s1,s2,s3", api.Calls.Single());
        Assert.Equal(["law-app", "law-security"], workspaces.Select(w => w.Name).ToList());
        var security = workspaces.Single(w => w.Name == "law-security");
        Assert.Equal("s2", security.SubscriptionId);
        Assert.Equal("11111111-2222-3333-4444-555555555555", security.CustomerId);
    }

    [Fact]
    public async Task Analyze_WithWorkspace_QueriesThatWorkspaceScopedToTheFirewall()
    {
        var api = new RecordingAzureApi();
        var service = new FirewallLogAnalysisService(api, NullLogger<FirewallLogAnalysisService>.Instance);
        var workspace = new LogWorkspaceInfo { Id = "/w", Name = "law-security", CustomerId = "cid-123" };

        var analysis = await service.AnalyzeAsync(FirewallFlowKind.VirtualNetwork, FwId, "azfw", [new FirewallPolicyInfo { Name = "pol" }], "24h", "t", workspace);

        Assert.True(analysis.LogsQueryable);
        Assert.Equal("law-security", analysis.WorkspaceName);
        // Evidence + changes + the empty-result probe, all against the workspace and pinned to the firewall.
        Assert.Equal(3, api.Calls.Count);
        Assert.All(api.Calls, c => Assert.Equal("workspace:cid-123:scoped", c));
        Assert.Contains(analysis.Warnings, w => w.Contains("No firewall log rows exist") && w.Contains("law-security"));
    }

    [Fact]
    public async Task Analyze_EmptyResult_ReportsPolicyNamesActuallyInTheLogs()
    {
        var api = new RecordingAzureApi
        {
            ProbeRows =
            [
                new(StringComparer.OrdinalIgnoreCase) { ["PolicyOut"] = JsonSerializer.SerializeToElement("afwp-other"), ["Count"] = JsonSerializer.SerializeToElement(42) },
                new(StringComparer.OrdinalIgnoreCase) { ["PolicyOut"] = JsonSerializer.SerializeToElement(""), ["Count"] = JsonSerializer.SerializeToElement(3) },
            ]
        };
        var service = new FirewallLogAnalysisService(api, NullLogger<FirewallLogAnalysisService>.Instance);

        var analysis = await service.AnalyzeAsync(FirewallFlowKind.VirtualNetwork, FwId, "azfw", [new FirewallPolicyInfo { Name = "afwp-mine" }], "24h", "t");

        Assert.Equal(0, analysis.TotalEvents);
        var warning = Assert.Single(analysis.Warnings);
        Assert.Contains("45 firewall event(s)", warning);
        Assert.Contains("'afwp-other' (42)", warning);
        Assert.Contains("'(no policy name)' (3)", warning);
    }

    [Fact]
    public void Queries_FilterOnPolicyName_ButProbeDoesNot()
    {
        var (evidence, _) = FirewallLogAnalysisService.BuildQueries([new FirewallPolicyInfo { Name = "afwp-prod" }], "24h");
        Assert.Contains("PolicyOut in~ ('afwp-prod')", evidence);
        Assert.Contains("tostring(column_ifexists('Policy',''))", evidence);

        var probe = FirewallLogAnalysisService.BuildProbeQuery("24h", FwId);
        Assert.Contains($"_ResourceId =~ '{FwId}'", probe);
        Assert.DoesNotContain("PolicyOut in~", probe);
        Assert.EndsWith("summarize Count=count() by PolicyOut", probe);
    }

    [Fact]
    public async Task Analyze_WithoutWorkspace_UsesResourceCentricQuery()
    {
        var api = new RecordingAzureApi();
        var service = new FirewallLogAnalysisService(api, NullLogger<FirewallLogAnalysisService>.Instance);

        var analysis = await service.AnalyzeAsync(FirewallFlowKind.SecuredHub, "/fw", "fw", [], "1h", "t");

        Assert.Empty(analysis.WorkspaceName);
        Assert.All(api.Calls, c => Assert.Equal("resource:/fw", c));
    }

    [Fact]
    public async Task Analyze_WorkspaceWithoutCustomerId_ReportsAClearError()
    {
        var api = new RecordingAzureApi();
        var service = new FirewallLogAnalysisService(api, NullLogger<FirewallLogAnalysisService>.Instance);

        var analysis = await service.AnalyzeAsync(FirewallFlowKind.VirtualNetwork, "/fw", "fw", [], "1h", "t", new LogWorkspaceInfo { Name = "law-x" });

        Assert.False(analysis.LogsQueryable);
        Assert.Contains("law-x", analysis.QueryError);
        Assert.Empty(api.Calls);
    }

    [Fact]
    public async Task Analyze_UnsupportedTimeRange_Throws()
    {
        var service = new FirewallLogAnalysisService(new RecordingAzureApi(), NullLogger<FirewallLogAnalysisService>.Instance);
        await Assert.ThrowsAsync<ArgumentException>(() => service.AnalyzeAsync(FirewallFlowKind.VirtualNetwork, "/fw", "fw", [], "2y", "t"));
    }

    [Fact]
    public void DemoHubFirewall_LogsGoToAWorkspaceInAnotherSubscription()
    {
        var scan = DemoDataService.Scan(FirewallFlowKind.VirtualNetwork, [DemoDataService.SubProd, DemoDataService.SubShared]);
        var fw = scan.Firewalls.Single(f => f.Name == "azfw-contoso-hub");
        var workspace = DemoDataService.Workspaces().Single(w => w.Id == fw.LogWorkspaceIds.Single());

        Assert.Equal("law-contoso-security", workspace.Name);
        Assert.NotEqual(fw.SubscriptionId, workspace.SubscriptionId);
    }
}
