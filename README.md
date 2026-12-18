# NemesIIS Triage for Microsoft IIS

[IIS-Triage.ps1](./IIS-Triage.ps1) is a PowerShell script for Windows administrators investigating possible NemesIIS activity on an IIS server. It checks local request logs, recent web files, running processes, persistence indicators, and Windows events. It writes a summary and a searchable evidence file beside the script.

Use it to answer three questions: **What reached the server? What changed on the host? What evidence is missing?**

> [!IMPORTANT]
> A matching request is not proof that code ran. A report with no matches is not proof that the server is clean. This script does not test exploitability, verify patch status, or remove malware.

## Quick start

1. Review the script and place it in a restricted local directory outside all web roots, such as `C:\IR`. Keep reports out of public repositories and shared folders.
2. Open **64-bit Windows PowerShell as Administrator** on the server.
3. Run the script and open the report directory printed at completion.

```powershell
Set-Location C:\IR
.\IIS-Triage.ps1 -Days 30
```

The script queries the local system and writes reports. It does not install software, send reports anywhere, change IIS settings, restart services, or delete suspicious files. Live collection still creates process and audit activity.

> [!CAUTION]
> If you find an unauthorized web shell or other strong evidence of compromise, isolate the host from the network and preserve evidence. Do not browse to a suspect page to test it. Coordinate memory and disk collection before rebooting or cleaning up.

### Requirements

- Designed for Windows Server 2012 R2 or later with IIS and Windows PowerShell 4.0 or later. Compatibility does not imply that an OS is still supported.
- The IIS `WebAdministration` module enables automatic discovery of sites, pools, log paths, and web roots. If discovery fails, check the reported gaps and supply known paths explicitly.
- Sysmon and Defender event channels are optional. They can only provide history that was already recorded and retained.
- If script execution is blocked, check `Get-ExecutionPolicy -List` and follow your organization's signing policy. Do not weaken machine-wide policy to run a scan.

### Parameters

| Parameter | Default | Purpose |
| --- | --- | --- |
| `-Days` | `30` | Rolling lookback in days, from 1 to 365. |
| `-ExtraLogRoot` | None | Additional local directories to search recursively for text logs. |
| `-ExtraWebRoot` | None | Additional local web directories to inspect recursively. |
| `-MaxEvents` | `250000` | Maximum events per query, newest first. Accepts 1,000 to 5,000,000. |

For sites with custom log locations or multiple content directories:

```powershell
.\IIS-Triage.ps1 -Days 14 -ExtraLogRoot 'D:\IISLogs' -ExtraWebRoot 'D:\Sites','E:\Apps'
```

Use specific local folders, not drive roots, network shares, mapped drives, or links. Large log trees and event queries can increase disk activity and runtime.

## What it checks

| Evidence | Checks in v1.0 |
| --- | --- |
| IIS and HTTPERR logs | NemesIIS text, WinSxS references, and selected ASP.NET session-path and traversal patterns. The script decodes URL escapes up to twice before matching. |
| IIS configuration | Site IDs, physical paths, log directories, pool states, CLR versions, and automatic startup settings. |
| Web files | Creation time, last write time, size, and path for selected executable, script, page, and configuration extensions. |
| Live activity | IIS workers, their current child processes, and established TCP connections in both directions. |
| Persistence | Selected machine and current-user Run keys, scheduled task actions, service paths, and temporary-file indicators. |
| Windows events | Selected log clears, process creation, remote interactive logons, local group changes, account creation, service installs, task changes, Sysmon activity, and Defender detections. |

## Read the results

Each run creates a separate directory. Example:

```text
IIS-Report-20260115-143000-4120/
  Summary.txt
  LocalDetails.jsonl
```

Start with `Summary.txt`. Check for an incomplete run and review the coverage notes before interpreting the counts. Then use `LocalDetails.jsonl` to locate the original evidence. Each line is one JSON object with `Level`, `Rule`, `EventUTC`, and `Detail`. A blank timestamp means no event time was attached to that record.

| Label | What to do |
| --- | --- |
| `HIGH` | Investigate immediately. Verify the process, file, or event against the original source. |
| `GAP` | Identify what could not be checked. Missing history limits what you can conclude. |
| `REQUEST` | Review the original log file and line. Correlate the request with host activity before drawing conclusions. |
| `REVIEW` | Compare changes with approved deployments, maintenance, and administrator activity. |
| `INFO` | Use inventory and snapshot data to establish context. |

From inside the report directory, use Windows PowerShell to inspect priority findings:

```powershell
$records = Get-Content -LiteralPath .\LocalDetails.jsonl -Encoding UTF8 |
    ForEach-Object { $_ | ConvertFrom-Json }

$records |
    Where-Object { $_.Level -in 'HIGH','GAP','REQUEST' } |
    Format-List EventUTC, Level, Rule, Detail
```

### Verify that the affected site was covered

A server can have hundreds of readable logs and no usable records for the site under investigation. Compare the site's numeric ID with its usual per-site directory, `W3SVC<id>`.

```powershell
$records | Where-Object { $_.Rule -eq 'IIS site' } |
    ForEach-Object { $_.Detail } | Format-Table Id, Name, Logs -AutoSize

$records | Where-Object { $_.Rule -eq 'Text log read' } |
    ForEach-Object { $_.Detail } | Format-List Path, Lines, ModifiedUTC
```

Check the dates **inside** the original logs. A recent modification time does not establish incident coverage. HTTPERR is a server-wide error log, not a substitute for site access logs. If site records are missing, check historical logging settings, archived files, and reverse proxy or WAF logs.

## Known limitations

- **W3C parsing:** v1.0 splits raw rows on whitespace without checking that each row matches its `#Fields:` header. Extra spaces can shift the client IP, method, and status columns. If the fields do not align, treat them as unknown. Verify the original row before attributing a request or interpreting a response.
- **Time windows:** The script first selects `.log` files by last write time, then filters recognizable UTC timestamps. Older files with relevant records can be skipped. Compressed and binary logs are not decoded.
- **Repeat scans:** Compare source files, line numbers, and timestamps, not just totals. A rolling count can fall when records age out. Web files qualify by creation **or** last write time. Matching metadata does not establish identical contents.
- **Collection limits:** Details retain up to 500 examples per level and rule. Summary counts include all matches examined, subject to the event query limit. Reconcile counts before treating a detailed comparison as complete.
- **Visibility:** The script does not inspect web file contents, capture memory, or enumerate every persistence mechanism. On Server 2012 R2, Security event 4688 lacks the parent image. Historical parent checks depend on existing telemetry such as Sysmon.

## Keep evidence private

Both reports may contain sensitive operational information. Inspect and redact before sharing. Never attach raw logs or private reports to public GitHub issues. Use synthetic examples when reporting bugs.

Add these entries to the repository's `.gitignore` as a precaution:

```gitignore
IIS-Report-*/
LocalDetails.jsonl
Summary.txt
```

## References

- [Microsoft Security Response Center: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Datadog Security Labs: NemesIIS exploitation and detection](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/)
- [Microsoft: IIS site logging configuration](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/logfile/)
- [Microsoft: Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
