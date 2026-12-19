# RateMyAzureFirewall

Find every Azure Firewall in a tenant, grade each one **A to F**, and see exactly which change lifts the grade.

RateMyAzureFirewall is a read-only Blazor Server app with two separate flows, one per deployment model:

| Flow | What it rates |
|---|---|
| **VNet Firewalls** | Azure Firewalls deployed in a hub virtual network (`AZFW_VNet`). Rated on the Firewall Policy, or the classic inline rules, that drives them. |
| **Secured Hub Firewalls** | Azure Firewalls inside Virtual WAN secured hubs (`AZFW_Hub`), managed through Firewall Manager. Base-policy inheritance is resolved so the effective rules, threat intelligence and IDPS settings are what gets rated. |

Each flow is three steps: **Scope** (tenant and subscriptions) → **Grades** (A–F per firewall, findings with fixes, policy inventory, Word reports) → **Logs** (firewall log analysis with legitimate-traffic / real-attack assessment and fix scripts).

It is built the same way as [RateMyWAF](https://github.com/gsuttie/ratemywaf): same stack, same wizard, same look and the same 100-point scoring skeleton, applied to Azure Firewall.

## Scoring model

The scoring model is the model, applied unchanged to both deployment models: 100 points across six weighted categories, mapped to a letter, with hard caps.

| Category | Points | What earns it |
|---|---|---|
| Policy & rule coverage | 30 | A Firewall Policy (or classic rules) attached 15 · application (FQDN) rules 10 · network rules 5 |
| Threat intelligence | 20 | Deny 20 · Alert only 10 · Off 0 |
| IDPS & TLS inspection | 20 | Premium tier 5 · IDPS in Deny 10 (Alert 5) · TLS inspection configured 5 |
| Logging & monitoring | 15 | Firewall diagnostic logs enabled 10 · flowing to Log Analytics 5 |
| Rule hygiene | 10 | Deductions for network rules that allow any destination on any port, application rules that allow `*`, and DNAT rules publishing RDP/SSH to any source |
| Hardening extras | 5 | DNS proxy 2 · availability zones 1 · web categories / URL filtering 2 |

Grade bands: **A** ≥ 90 · **B** ≥ 75 · **C** ≥ 60 · **D** ≥ 45 · **E** ≥ 30 · **F** below.

Caps: no policy or rules → **F** · a policy with no rules → at most **D** · threat intelligence off → at most **D** · threat intelligence alert-only → at most **C** · no IDPS (Standard/Basic tier, classic rules or IDPS off) → at most **B** · firewall logging off → at most **B**.

Every improvement is listed with the points it gains and the grade it would produce, so the biggest win is always visible.

## Running it

Prerequisites: .NET 10 SDK, Azure CLI, and a signed-in account with Reader access to the subscriptions you want to scan.

```powershell
az login                       # optionally: az login --tenant <tenant-id>
cd src/RateMyAzureFirewall
dotnet run
```

Open <http://localhost:5220>. Pick a flow, choose the subscriptions (only those containing that deployment model are highlighted), scan, and read the grades.

No Azure access? Click **Try with sample data** on the home page. Both flows then run on a realistic built-in estate that covers every grade band, without calling Azure.

### Authentication

> [!WARNING]
> **RateMyAzureFirewall has no login of its own.** Every visitor to the site uses the same Azure credential the app was started with, and one shared token cache serves them all. Run it on your own workstation, or put it behind authentication you control (for example App Service Easy Auth or a reverse proxy). If you host it on App Service with a managed identity and no auth in front, **anyone who can reach the URL can read every subscription that identity has access to.**

The app uses `AzureCliCredential` by default. To run it somewhere without the Azure CLI (App Service, a container with a managed identity), set `Azure:Credential` to `Default` in `appsettings.json` or as the environment variable `Azure__Credential=Default` to use `DefaultAzureCredential`.

The credential needs **Reader** on the subscriptions and, for the Logs step, **Log Analytics Reader** on the workspace the firewall logs land in.

### What the scan reads

Everything is read-only, through Azure Resource Graph and ARM `GET` calls:

- Azure Firewalls: SKU and tier, attached Firewall Policy, availability zones, IP configurations, virtual hub, forced tunnelling, and the classic inline rule collections if any
- Firewall Policies: tier, threat intelligence mode and allow list, IDPS mode / bypass rules / signature overrides, TLS inspection, DNS proxy and custom DNS, SQL redirect, explicit proxy, base and child policies, attached firewalls
- Every rule collection group with its rule collections and rules (network, application, DNAT), flagged for overly permissive patterns
- Diagnostic settings (which firewall log categories are enabled, structured or legacy, and where they go)
- For the Logs step: a Log Analytics query over the structured `AZFW*` tables and the legacy `AzureDiagnostics` rows

### Where the logs are queried from

Firewalls often have several diagnostic settings (for example security logs to one workspace, everything else to another, sometimes in a different subscription). The Logs step therefore lists every Log Analytics workspace the credential can see across all subscriptions in the tenant and pre-selects the one the firewall's diagnostic settings send the logs to. The query then runs against that workspace, filtered to the firewall. "Auto-detect" falls back to the resource-centric query, which lets Azure locate the workspace.

RateMyAzureFirewall never modifies a resource. The fix scripts it generates are PowerShell you review and run yourself.

## Tests

```powershell
dotnet test
```

The suite covers the rating engine (the reference cases must keep producing identical scores), JSON parsing of every Azure shape, policy inheritance and classic-rule synthesis, findings, log classification, fix scripts, Word/HTML reports, the sample estate, and the Blazor components (bUnit).

## Project layout

```
src/RateMyAzureFirewall/
  Components/Pages       Home, VnetFirewallPage, HubFirewallPage
  Components/Shared      FirewallFlow (wizard), ScopeStep, GradesStep, LogsStep, modals, badges
  Services/
    FirewallRatingService     The A–F engine (shared by both deployment models)
    FirewallDiscoveryService  Resource Graph / ARM discovery, rule collection groups, inheritance, diagnostics
    FirewallFindingsBuilder   Findings with remediation guidance
    FirewallLogAnalysisService  KQL queries, classification, changes vs previous period
    FirewallReportService     Summary and detailed-findings reports (docx + HTML preview)
    FixScriptService          PowerShell remediation scripts
    DemoDataService           The sample estate
tests/RateMyAzureFirewall.Tests    xUnit + bUnit
```

### Browser walkthrough

`tests/e2e/walkthrough.mjs` drives the running app in headless Chromium through both flows on sample data (scan, grades, findings, policy detail, reports, log analysis, fix scripts, reload, dark theme, mobile) and fails on any browser error:

```powershell
dotnet run --project src/RateMyAzureFirewall        # in one terminal
cd tests/e2e; npm install; npx playwright install chromium; npm test
```

Set `PW_EXE` to a Chromium executable to use an existing browser instead of the one Playwright downloads.
