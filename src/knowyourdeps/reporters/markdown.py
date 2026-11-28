"""Markdown vulnerability audit report builder with unified per-package remediation."""

from __future__ import annotations

from knowyourdeps.models import (
    PackageScanResult,
    ReportMdInput,
    ReportOutput,
    ScanResult,
)
from knowyourdeps.reporters.common import (
    UnifiedRemediation,
    build_simulation_verdict_text,
    format_package_link,
    format_swap_cmd,
    format_vuln_reference_links,
    hyperlink_vuln_id,
    resolve_package_remediation,
    write_markdown_file,
)


def _render_alternatives_table(rem: UnifiedRemediation) -> list[str]:
    lines: list[str] = []
    if not rem.alternatives:
        return lines
    lines.append(f"#### Alternative Packages to `{rem.package}` (Verified Versions)\n")
    lines.append(
        "> If upgrading breaks your dependencies or introduces unwanted breaking changes, you can replace "
        f"`{rem.package}` with one of these verified alternatives:\n"
    )
    lines.append("| Package | Safe Version | CVEs | Weekly Downloads | License | Fits Current Project? | Swap Command |")
    lines.append("|---|---|---:|---:|---|---|---|")
    for alt in rem.alternatives:
        pkg_link = format_package_link(alt.name, alt.ecosystem)
        compat = "✅ Yes" if alt.compatible_with_project else f"⚠️ {alt.incompatibility_reason or 'Check constraints'}"
        cve_badge = "0 (Safe)" if alt.known_cves == 0 else f"{alt.known_cves}"
        swap_cmd = format_swap_cmd(rem.package, alt.name, alt.version, alt.ecosystem)
        dl = f"{alt.weekly_downloads:,}" if alt.weekly_downloads else "—"
        lines.append(
            f"| {pkg_link} | `{alt.version}` | {cve_badge} | {dl} | {alt.license or '—'} | {compat} | `{swap_cmd}` |"
        )
    lines.append("")
    return lines


def _render_unified_fix_section(pkg: PackageScanResult, rem: UnifiedRemediation) -> list[str]:
    """Render ONE clear remediation verdict per package instead of conflicting per-CVE install lines."""
    lines: list[str] = []
    lines.append("#### 🎯 Single Recommended Fix (Solves All CVEs Above Together)\n")

    if rem.kind == "unresolvable":
        lines.append(
            f"> **⚠️ Cannot auto-upgrade `{pkg.name}` safely:** {rem.reason}  \n"
            "> See replacement options below or coordinate upgrading the blocking parent package in `output/suggested-changes.md`.\n"
        )
        return lines

    if rem.target_version:
        verb = (
            f"eliminates all **{rem.cves_fixed_count}/{rem.cves_total}** active CVEs in one install"
            if rem.cves_total > 1
            else f"resolves all active CVEs on `{pkg.name}`"
        )
        lines.append(
            f"- **Update Target:** `{rem.current_version}` → **`{rem.target_version}`** ({verb})."
        )
        lines.append(f"- **Impact & Simulation Check:** {build_simulation_verdict_text(rem)}")
        if rem.breaking_changes:
            lines.append(
                "- **⚠️ Major Version Note:** This crosses a major version boundary. Test your app and check migration notes (see `output/suggested-changes.md`)."
            )
        lines.append("")
        lines.append("**Run this single command (do not install older intermediate patch versions):**")
        lines.append("```bash")
        lines.append(rem.upgrade_command)
        lines.append("```")
        lines.append(f"*If something breaks during testing, roll back with:* `{rem.rollback_command}`\n")
    else:
        lines.append(f"- **Status:** {rem.reason}\n")

    return lines


def generate_markdown_report(report_input: ReportMdInput) -> ReportOutput:
    """Generate a clear, hyperlinked Markdown vulnerability audit report with unified per-package fixes."""
    scan: ScanResult = report_input.scan_result
    project = report_input.project_name

    if scan.critical_count > 0:
        risk_level = "🔴 CRITICAL"
        risk_desc = f"{scan.critical_count} critical severity vulnerability requires immediate action."
    elif scan.high_count > 0:
        risk_level = "🟠 HIGH"
        risk_desc = f"{scan.high_count} high severity vulnerabilities detected. Patch promptly."
    elif scan.medium_count > 0:
        risk_level = "🟡 MEDIUM"
        risk_desc = f"{scan.medium_count} medium severity vulnerabilities detected. Review in your next sprint."
    elif scan.low_count > 0:
        risk_level = "🟢 LOW"
        risk_desc = f"{scan.low_count} low severity advisories noted."
    else:
        risk_level = "🟢 CLEAN"
        risk_desc = "No known CVE vulnerabilities detected across all audited dependencies."

    clean_count = len(scan.clean_packages)
    vuln_count = len(scan.vulnerable_packages)

    md: list[str] = []
    md.append(f"# 🔒 Dependency Vulnerability Audit Report — {project}\n")
    md.append(f"> **Audit Timestamp:** `{scan.scan_timestamp}`  ")
    md.append(f"> **Scanning Engines:** {', '.join(scan.sources_queried)}  ")
    md.append(f"> **Total Packages Inspected:** `{scan.total_packages_scanned}`  ")
    md.append("> **Developer Action Plan:** See `output/suggested-changes.md` for ordered steps, simulations, and rollback commands.\n")
    md.append("---\n")

    md.append("## 1. Executive Summary\n")
    md.append("| Metric | Count | Status |")
    md.append("|---|---:|---|")
    md.append(f"| **Total Packages Audited** | {scan.total_packages_scanned} | Direct + Transitive |")
    md.append(f"| **Clean Packages (0 CVEs)** | {clean_count} | 🟢 Compliant |")
    md.append(
        f"| **Vulnerable Packages** | {vuln_count} | {'🔴 Action Required' if vuln_count > 0 else '🟢 All Clear'} |"
    )
    md.append(f"| **Total Active Vulnerabilities** | {scan.total_vulnerabilities} | — |")
    md.append(f"| 🔴 **Critical Severity** | {scan.critical_count} | Fix immediately |")
    md.append(f"| 🟠 **High Severity** | {scan.high_count} | Fix promptly |")
    md.append(f"| 🟡 **Medium Severity** | {scan.medium_count} | Schedule upgrade |")
    md.append(f"| 🟢 **Low Severity** | {scan.low_count} | Informational |")
    md.append("")
    md.append(f"**Risk Assessment:** {risk_level} — {risk_desc}\n")
    md.append("---\n")

    vulnerable_results = [p for p in scan.packages if p.status == "vulnerable"]
    if vulnerable_results:
        md.append(f"## 2. 🚨 Vulnerable Packages & Unified Remediation ({len(vulnerable_results)})\n")
        for idx, pkg in enumerate(vulnerable_results, start=1):
            rem = resolve_package_remediation(
                pkg,
                upgrade_plan=report_input.upgrade_plan,
                simulations=report_input.simulations,
                alternatives=report_input.alternatives,
            )
            pkg_link = format_package_link(pkg.name, pkg.ecosystem)
            eco_label = "npm (Node.js)" if pkg.ecosystem == "npm" else "PyPI (Python)"

            md.append(f"### {idx}. {pkg_link} @ `{pkg.version}` ({eco_label})\n")
            md.append(f"- **Dependency Group:** `{pkg.group}`")
            md.append(f"- **Active Advisories:** `{len(pkg.vulnerabilities)}` CVE(s) affecting `{pkg.version}`")
            if rem.consumers_checked:
                md.append(f"- **Used By:** {', '.join(f'`{c}`' for c in rem.consumers_checked)}")
            md.append("")

            # Unified Fix Section (1 clear answer per package)
            md.extend(_render_unified_fix_section(pkg, rem))

            # Alternatives table if blocked or major breaking bump
            if report_input.include_alternatives and (rem.kind in ("unresolvable", "manual") or rem.breaking_changes):
                md.extend(_render_alternatives_table(rem))

            # Consolidated CVE Table (clickable links; NO conflicting per-CVE install lines)
            md.append(f"#### Advisories Affecting `{pkg.name}@{pkg.version}`\n")
            md.append("| Severity | Primary CVE / ID | CVSS | CWE | Summary | Earliest Patched (Ref) | Links |")
            md.append("|---|---|---:|---|---|---|---|")
            for adv in pkg.vulnerabilities:
                sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(adv.severity, "⚪")
                primary_id = adv.cve_id or adv.id
                primary_link = hyperlink_vuln_id(
                    primary_id,
                    cve_id=adv.cve_id,
                    ghsa_id=adv.ghsa_id,
                    nvd_url=adv.source_urls.nvd,
                    github_url=adv.source_urls.github,
                    osv_url=adv.source_urls.osv,
                )
                cvss_str = f"{adv.cvss_score}" if adv.cvss_score is not None else "—"
                cwe_str = f"`{adv.cwe}`" if adv.cwe else "—"
                summary_text = (adv.title or adv.summary or "Security advisory").replace("|", "\\|").replace("\n", " ").strip()
                if len(summary_text) > 110:
                    summary_text = summary_text[:107] + "..."
                patched_ref = f"`{adv.fixed_version}`" if adv.fixed_version else "Unpatched"
                refs = format_vuln_reference_links(adv)
                md.append(
                    f"| {sev_icon} **{adv.severity}** | {primary_link} | {cvss_str} | {cwe_str} | {summary_text} | {patched_ref} | {refs} |"
                )
            md.append("\n---\n")
    else:
        md.append("## 2. 🚨 Vulnerable Packages\n")
        md.append("🎉 **No vulnerable packages identified.** All audited dependencies are running clean versions.\n")
        md.append("---\n")

    # Clean Packages Section (omitted table by default per user preference)
    clean_results = [p for p in scan.packages if p.status == "safe"]
    md.append(f"## 3. ✅ Clean Packages ({len(clean_results)})\n")
    if not report_input.include_clean_packages:
        md.append(
            f"ℹ️ *{len(clean_results)} clean package(s) verified with 0 known CVEs "
            "(omitted from detailed Markdown listing by default — full line-by-line record is in `output/vulnerability-report.csv`).*\n"
        )
    elif clean_results:
        md.append("| # | Package | Version | Ecosystem | Group | Status |")
        md.append("|---:|---|---|---|---|---|")
        for i, cp in enumerate(clean_results, start=1):
            cp_link = format_package_link(cp.name, cp.ecosystem)
            md.append(
                f"| {i} | {cp_link} | `{cp.version}` | {cp.ecosystem.upper()} | `{cp.group}` | 🟢 Clean (0 CVEs) |"
            )
        md.append("")
    else:
        md.append("*No packages in the clean category.*\n")
    md.append("---\n")

    # Hyperlinked Vulnerability Identifier Index
    all_advisories: list[tuple[str, str, str, str, str, str]] = []
    for p in scan.packages:
        p_link = format_package_link(p.name, p.ecosystem)
        for v in p.vulnerabilities:
            adv_link = hyperlink_vuln_id(
                v.id,
                cve_id=v.cve_id,
                ghsa_id=v.ghsa_id,
                nvd_url=v.source_urls.nvd,
                github_url=v.source_urls.github,
                osv_url=v.source_urls.osv,
            )
            cve_link = (
                hyperlink_vuln_id(
                    v.cve_id,
                    cve_id=v.cve_id,
                    nvd_url=v.source_urls.nvd,
                )
                if v.cve_id
                else adv_link
            )
            all_advisories.append(
                (adv_link, cve_link, p_link, v.severity, v.fixed_version or "Unpatched", format_vuln_reference_links(v))
            )

    if all_advisories:
        md.append(f"## 4. 📋 Hyperlinked Vulnerability Identifier Index ({len(all_advisories)})\n")
        md.append("| Advisory ID | Primary CVE | Package | Severity | Individual Patch Ref | Verify |")
        md.append("|---|---|---|---|---|---|")
        for adv_link, cve_link, p_link, sev, fixed_ref, refs in all_advisories:
            md.append(f"| {adv_link} | {cve_link} | {p_link} | **{sev}** | `{fixed_ref}` | {refs} |")
        md.append("\n---\n")

    md.append("## 5. Methodology & Attribution\n")
    md.append("Audit generated via **KnowYourDeps Intelligence Engine** (supports npm and PyPI).")
    md.append("Cross-correlated across OSV.dev, Google deps.dev v3, NVD NIST 2.0, and GitHub Security Advisories.")
    md.append("Version matching evaluates bounded semver / PEP 440 events (`introduced`, `fixed`, `last_affected`).\n")

    content = "\n".join(md)
    file_path, bytes_written = write_markdown_file(content, report_input.output_path, "output/vulnerability-report.md")
    return ReportOutput(content=content, file_path=file_path, bytes_written=bytes_written)
