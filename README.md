# CVE-2026-142748 / NemesIIS: Pre-Auth RCE in IIS and classic ASP.NET

A logic-level code-injection flaw in classic ASP.NET on .NET Framework. A single unauthenticated HTTP request against a stock IIS server is enough to have attacker-supplied Visual Basic compiled and executed under the application pool identity. No custom application, no valid credentials and no non-default configuration are required.

Disclosed and patched on 2026-12-08, exploited in the wild within hours, added to CISA KEV on 2026-12-09. Use this only against systems you own or are explicitly authorized to test.

> This document is research and defensive context. It intentionally does **not** ship a working exploit payload or a runnable chain. Public PoCs already exist (see [PoC status](#poc-status)); the material here is scoped to understanding, detection and remediation.

## At a glance

| Field | Value |
|---|---|
| CVE | [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) |
| Alias | NemesIIS |
| Vendor title | .NET Framework Remote Code Execution Vulnerability |
| Class | CWE-94 — Improper Control of Generation of Code (code injection) |
| CVSS 3.1 | **9.8 Critical** |
| Vector | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C` |
| EPSS | 99.06% (NCSC advisory) |
| Component | classic ASP.NET (`System.Web`) on .NET Framework, hosted by IIS |
| Auth required | None |
| User interaction | None |
| Impact | Remote code execution as the application pool identity |
| In the wild | Yes — first telemetry 2026-12-09 08:51 UTC |
| CISA KEV | Added 2026-12-09; federal remediation due 2026-12-12 |
| Patched | 2026-12-08 (.NET Framework security update) |
| Discovered by | Adam Kues, Searchlight Cyber (with OpenAI Daybreak); reported 2026-12-02 |
| GHSA | [GHSA-w9qr-77fg-vpph](https://github.com/advisories/GHSA-w9qr-77fg-vpph) |

**Not affected:** ASP.NET Core, .NET Core, and .NET 5 and later. A host can still be exposed if the classic ASP.NET role/handlers are enabled for any site or handler on that machine.

## Stats

| Metric | Value |
|---|---|
| Report to patch | 6 days (2026-12-02 to 2026-12-08) |
| Patch to first observed exploitation | under 24 hours (2026-12-08 to 2026-12-09 08:51 UTC) |
| Requests needed | 1 (unauthenticated GET) |
| Sophos observed victims | 181 hosts across 149 organizations, 4 regions |
| Internet-exposed ASP.NET (Palo Alto Xpanse, 2026-12-02 to 08) | ~1.2M instances on ~869k IPs, ~1.1M on IIS |
| Cloud environments with internet-facing ASP.NET (Wiz) | ~40% |
| Public exploit repos reaching the vulnerable condition (PenTestIT) | 17 of 19 |
| Affected Windows lines | Server 2012 through Server 2025, Windows 10 and Windows 11 |

## Affected versions

Affected when IIS runs classic ASP.NET on a vulnerable .NET Framework build and the December 2026 .NET Framework update is absent. The KB/update is **not** the Windows cumulative update; it is the separate .NET Framework security update.

| Windows | .NET Framework | Update | Fixed build(s) |
|---|---|---|---|
| Server 2025 | 3.5, 4.8.1 | KB5137282 | 2.0.50727.9192 / 4.8.9366.0 |
| Server 2022 | 3.5, 4.8.1 | KB5137284 | 2.0.50727.9192 / 4.8.9366.0 |
| Server 2022 | 3.5, 4.8 | KB5137287 | 2.0.50727.9192 / 4.8.4813.0 |
| Server 2019 | 3.5, 4.8 | KB5137289 | 2.0.50727.9077 / 4.8.4813.0 |
| Server 2019 | 3.5, 4.7.2 | KB5137290 | 2.0.50727.9077 / 4.7.4152.0 |
| Server 2016 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016 | 3.5, 4.6.2–4.7.2 | KB5134786 | 2.0.50727.8990 / 4.7.4152.0 |
| Windows 11 26H2 | 3.5, 4.8.1 | KB5137299 | 2.0.50727.9192 / 4.8.10011.0 |
| Windows 11 26H1 | 4.8.1 | KB5137297 | 4.8.9366.0 |
| Windows 11 26H1 | 3.5 | KB5138063 | 2.0.50727.9192 |
| Windows 11 24H2 / 25H2 | 3.5, 4.8.1 | KB5137282 | 2.0.50727.9192 / 4.8.9366.0 |
| Windows 11 23H2 | 3.5, 4.8.1 | KB5137286 | 2.0.50727.9192 / 4.8.9366.0 |
| Windows 10 21H2 / 22H2 | 3.5, 4.8.1 | KB5137285 | 2.0.50727.9192 / 4.8.9366.0 |
| Windows 10 21H2 / 22H2 | 3.5, 4.8 | KB5137288 | 2.0.50727.9192 / 4.8.4813.0 |
| Windows 10 1809 | 3.5, 4.8 | KB5137289 | 2.0.50727.9077 / 4.8.4813.0 |
| Windows 10 1809 | 3.5, 4.7.2 | KB5137290 | 2.0.50727.9077 / 4.7.4152.0 |
| Windows 10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Windows 10 1607 | 3.5, 4.6.2–4.7.2 | KB5134786 | 2.0.50727.8990 / 4.7.4152.0 |

**Gap:** Searchlight lists Windows Server 2012 and 2012 R2 as affected, but no corresponding .NET Framework update was identified. Systems without a verified fix must be isolated or retired.

The build thresholds are servicing-build limits from the CNA record, not marketing versions. Confirm applicability with the [MSRC update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748).

## Root cause

NemesIIS is not memory corruption. It is five behaviours that line up on a default install:

1. **Legacy path handling.** Applications with no `targetFramework`, or one below 4.6.2, run with `Switch.System.IO.UseLegacyPathHandling`. That mode treats runs of three or more dots (`...`) as a parent-directory segment. The guard `IsSuspiciousPhysicalPath` only looks for `\..\`.
2. **Cookieless session rewrite.** `aspnet_filter.dll` removes `(S(...))` session tokens from the URL. A stale query index in `iisutil.dll` means that when a `..` segment sits immediately before `?`, part of the query string is folded into the path *after* HTTP.sys validated the original request.
3. **Length-based check bypass.** Above 259 characters the path check falls back to a long-path branch. It walks backward and stops at the first short prefix that passes, so the remaining segments are never inspected. `maxUrlLength` defaults to 260.
4. **A stock carrier page.** Windows ships `default.aspx` under the WinSxS `aspnet_webadmin_b03f5f7f11d50a3a` folder. It has no `Language` directive, so it compiles as VB.NET. No bespoke application is needed.
5. **Line-pragma injection.** `VBCodeGenerator.GenerateLinePragmaStart` writes the request-derived file name into the generated VB `#ExternalSource` pragma without escaping. Unicode homoglyph quotes (`U+201C`, `U+201D`, `U+FF02`) and the line separator `U+2028` break out of the pragma. A `Shared Sub New` executes before the later path exception is raised.

Execution runs as the application pool identity, not automatically SYSTEM. From there an attacker can read application data, configuration and credentials, reach internal services, or pivot.

### What the patch changes

- `FileUtil.IsSuspiciousPhysicalPathSuffix` now validates the remainder of the path after the first passing prefix: empty segments, double backslashes, control characters, trailing `U+0085`/`U+00A0`, segments ending in a dot or space, and 8.3 short names such as `PROGRA~1` are rejected with a 404 before compilation.
- `ErrorFormatter.MakeHttpLinePragma` now refuses paths containing bidi controls (`U+200E`, `U+200F`, `U+202A`–`U+202E`) and escapes `%`, `#` and `?`.
- New opt-out: `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck` (or appSetting `aspnet:UseLegacySuspiciousPhysicalPathCheck=true`) restores the old behaviour. Do not enable it on exposed hosts.
- The fix stops the chain at the path check. It does not escape the homoglyphs in `System.Web` because `VBCodeGenerator` lives in `System.dll`, so the compiler-side primitive is still worth tracking.

## Exploitation status

| Date (UTC) | Event |
|---|---|
| 2026-12-02 | Reported to Microsoft by Searchlight Cyber and OpenAI |
| 2026-12-08 | Patch released; CVE published; VulnCheck publishes root-cause analysis and PoC |
| 2026-12-09 ~08:51 | First in-the-wild command execution observed (Sophos) |
| 2026-12-09 | CISA adds to KEV; UK NCSC confirms exploitation; CERT-EU advisory 2026-024 |
| 2026-12-12 | Federal remediation deadline |

Initial activity was opportunistic reconnaissance. Attackers then moved to machine-key theft for persistence. Observed command execution used `w3wp.exe` spawning `cmd.exe`, often with `NEMESIIS` marker strings in the command line. HTTP status codes are unreliable indicators: successful attempts have returned `200`, `500` and even `404`.

## Detection

### Host indicators

- `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `csc.exe` or `vbc.exe`.
- New `App_Web_*.dll` compilation artefacts, especially shortly after requests to `default.aspx` under WinSxS.
- Requests whose path exceeds 259 characters, or contains Unicode punctuation/line separators, encoded traversal-like segments, or a `?` immediately after a `..` segment.
- IIS worker reading `web.config`, `machine.config`, or the `AutoGenKeys` registry key:
  `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys`.
- Web shells named `_vti_<6hex>.aspx` under `aspnet_client` or `App_Start` (survives IIS restarts).
- Unexpected outbound connections or new local accounts from the app pool identity.

### Log locations

| Source | Path |
|---|---|
| IIS W3C logs | `%SystemDrive%\inetpub\logs\LogFiles\W3SVC*` |
| HTTP.sys errors | `%SystemRoot%\System32\LogFiles\HTTPERR` |
| Windows events | System and Application logs, EDR process telemetry, crash dumps |

Preserve raw events with original timestamps before normalizing. Absence of these leads does not prove a host was not exploited.

### Safe verification (non-exploit)

Run on systems you operate, in an elevated PowerShell session:

```powershell
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[PSCustomObject]@{
    ProductName    = $os.ProductName
    Edition        = $os.EditionID
    DisplayVersion = $os.DisplayVersion
    Build          = "$($os.CurrentBuildNumber).$($os.UBR)"
}
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15

Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' `
    -ErrorAction SilentlyContinue | Select-Object Version, Release

Get-WindowsOptionalFeature -Online |
    Where-Object { $_.FeatureName -match 'IIS-ASPNET|IIS-NetFxExtensibility|NetFx3' } |
    Select-Object FeatureName, State
```

The framework `Release` value identifies a generation, not whether the December fix is present. Confirm the installed package through Windows Update history or your patch inventory.

Do not send crafted compilation requests or abnormal range requests to production systems to "verify" exposure.

For a consolidated read-only report, run the bundled auditor in an elevated session: `.\tools\Get-NemesIISExposure.ps1`. Add `-AsJson` for machine-readable output or `-OutputPath report.json` to save it. It performs no network requests and no exploit traffic.

## Remediation

1. Install the December 2026 **.NET Framework** security update for every affected branch and OS, then restart.
2. Update dependent products that use classic ASP.NET: Exchange Server, SharePoint Server, WSUS, RD Web Access, and third-party applications.
3. Apply a superseding Windows cumulative update where applicable.
4. Remove or disable classic ASP.NET role services and handler mappings where they are not required, then confirm the functionality is no longer reachable.
5. If patching is blocked: restrict ingress to trusted networks or approved clients, including direct origin access behind proxies/CDNs, and apply vendor WAF mitigations (Microsoft, Cloudflare, Akamai). These are temporary; WAF signatures may miss variants, and protocol downgrades do not remediate the injection.

### After a suspected compromise

Patching does not evict an existing foothold. The ASP.NET `machineKey` (`validationKey` / `decryptionKey`) is not rotated by the update, so a stolen key remains usable for forged ViewState and auth cookies after the fix.

- Isolate the host and preserve volatile and persistent evidence where feasible.
- Rebuild compromised systems from trusted media rather than cleaning in place.
- Rotate ASP.NET machine keys, database passwords, API keys, service credentials and other secrets reachable by the app pool identity.
- Revoke active tokens and sessions; coordinate key rollout across web farms and account for invalidated application state.
- Hunt downstream identity and service logs for misuse of previously exposed credentials.

## PoC status

Public exploit material exists and is the reason exploitation scaled within a day:

- **VulnCheck** published a root-cause analysis and basic PoC on 2026-12-08.
- **Searchlight Cyber** published the full technical writeup on 2026-12-09 (`slcyber.io/research/nemesiis-writeup`).
- Multiple GitHub repositories appeared within 24 hours; PenTestIT reports 17 of 19 public repos reach the vulnerable condition against the stock carrier page.
- Live attack traffic often sends **no** `User-Agent`, while four public tools share one, so detection rules copied from PoC headers miss real attacks.

This document deliberately stops at mechanism and detection. A turnkey chain is omitted because the vulnerability is under active mass exploitation. Reproduce only in an isolated lab you control, using the public writeups as the source.

## Files

| Path | Purpose |
|---|---|
| `README.md` | This write-up: stats, affected versions, root cause, detection, remediation |
| `tools/Get-NemesIISExposure.ps1` | Read-only on-host exposure audit: OS/.NET inventory, December 2026 update check, classic ASP.NET reachability, handler mappings, legacy path-check opt-out, carrier page. No exploit traffic. |

## References

- [Microsoft MSRC — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Searchlight Cyber — NemesIIS: The Path to RCE in Microsoft IIS](https://www.slcyber.io/research/nemesiis-writeup)
- [CIRCL TR-106 — NemesIIS and iis2bleed](https://www.circl.lu/pub/tr-106/)
- [CERT-EU Security Advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/)
- [NCSC Ireland advisory (CVE-2026-142748)](http://www.ncsc.gov.ie/pdfs/2612100340_CVE-2026-142748.pdf)
- [VulnCheck — NemesIIS: Early Technical Observations](https://vulncheck.com/blog/cve-2026-142748-nemesiis)
- [Unit 42 — NemesIIS actively exploited](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748)
- [Sophos — exploitation targets ASP.NET machine keys](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys)
- [Huntress — NemesIIS exploitation](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Rapid7 — CVE-2026-142748 analysis](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)
- [Bitdefender — technical advisory](https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748)
- [PenTestIT — root cause, patch diff and detections](https://pentestit.com/nemesiis-cve-2026-142748-root-cause-patch-diff-and-detections/)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Document revision

| Version | Date | Notes |
|---|---|---|
| 1.0 | 2026-12-11 | Initial write-up: CVE metadata, stats, affected KB table, root cause, detection, remediation, PoC status |

---

Derived from public advisories and research write-ups. Authorized testing only. No exploit payload is included.
