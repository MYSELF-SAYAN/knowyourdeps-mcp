"""Markdown vulnerability audit report builder with Mermaid visuals, origin grouping & unified fixes."""

from __future__ import annotations

from collections import defaultdict

from knowyourdeps.models import (
    GenerateVulnerabilityMermaidInput,
    PackageScanResult,
    ReportMdInput,
    ReportOutput,
    ScanResult,
    VulnerabilityRecord,
)
from knowyourdeps.origins import origin_key, origins_lookup
from knowyourdeps.reporters.common import (
    UnifiedRemediation,
    build_simulation_verdict_text,
    format_package_link,
    format_swap_cmd,
    format_vuln_reference_links,
    hyperlink_vuln_id,
    infer_origins_offline,
    normalize_mermaid_block,
    resolve_package_remediation,
    write_markdown_file,
)
from knowyourdeps.visualizer import generate_vulnerability_mermaid_sync

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def _render_alternatives_table(rem: UnifiedRemediation) -> list[str]:
    lines: list[str] = []
    if not rem.alternatives or not rem.is_direct:
        return lines
    lines.append(f"#### Replacement Alternatives to `{rem.package}` (Verified Versions)\n")
    lines.append(
        "> If a breaking major upgrade isn't feasible right now, you can swap "
        f"`{rem.package}` for one of these curated, verified replacements:\n"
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
    """Render ONE clear remediation decision per package without conflicting per-CVE install clutter."""
    lines: list[str] = []
    if not rem.is_direct:
        parents = ", ".join(f"`{p}`" for p in rem.parent_packages[:3]) or "an upstream parent package"
        chain = f"`{rem.dependency_chains[0]}`" if rem.dependency_chains else parents
        lines.append(f"- **Origin:** Transitive sub-dependency pulled by {chain}")
        if rem.kind == "simulated_upgrade" and rem.target_version:
            lines.append(
                f"- **How it gets fixed:** Automatically updates `{rem.current_version}` → **`{rem.target_version}`** "
                f"when upgrading {parents} (fixes **{rem.cves_fixed_count}/{rem.cves_total}** CVEs; no direct `npm uninstall` or separate install needed)."
            )
            lines.append(f"- **Impact Check:** {build_simulation_verdict_text(rem, short=True)}")
        elif rem.kind == "unresolvable":
            lines.append(
                f"- **Why it's pinned:** {rem.blocking_reason_summary or 'Constrained by parent package bounds.'}"
            )
            lines.append(
                "- **What to do:** Upgrade the parent package above, or copy the lockfile override / Python constraints snippet from `output/suggested-changes.md`."
            )
        else:
            lines.append(
                f"- **What to do:** Upgrade {parents} or pin `>={rem.target_version or 'latest'}` via overrides / constraints (see `output/suggested-changes.md`)."
            )
        lines.append("")
        return lines

    lines.append("#### 🎯 Single Recommended Fix (Solves All CVEs Above Together)\n")

    if rem.kind == "unresolvable":
        summary_msg = rem.blocking_reason_summary or rem.reason
        lines.append(
            f"> **⚠️ Cannot auto-upgrade `{pkg.name}` safely:** {summary_msg}  \n"
            "> Review the alternatives below or see `output/suggested-changes.md` for step-by-step guidance.\n"
        )
        return lines

    if rem.target_version:
        if rem.advisories_remaining:
            verb = (
                f"resolves **{rem.cves_fixed_count}/{rem.cves_total}** active CVEs "
                f"({len(rem.advisories_remaining)} advisory still requires a higher release or review)"
            )
        elif rem.cves_total > 1:
            verb = f"eliminates all **{rem.cves_fixed_count}/{rem.cves_total}** active CVEs in one install"
        else:
            verb = f"resolves all active CVEs on `{pkg.name}`"

        lines.append(f"- **Update Target:** `{rem.current_version}` → **`{rem.target_version}`** ({verb}).")
        lines.append(f"- **Impact & Simulation Check:** {build_simulation_verdict_text(rem)}")
        if rem.breaking_changes:
            lines.append(
                "- **⚠️ Major Version Note:** This crosses a major version boundary. Test your app and review migration notes in `output/suggested-changes.md`."
            )
        lines.append("")
        lines.append("**Run this single command (skip older intermediate patch versions):**")
        lines.append("```bash")
        lines.append(rem.upgrade_command)
        lines.append("```")
        lines.append(f"*Rollback if tests fail:* `{rem.rollback_command}`\n")
    else:
        lines.append(f"- **Status:** {rem.reason}\n")

    return lines


def _format_advisory_row(adv: VulnerabilityRecord) -> str:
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
    if len(summary_text) > 100:
        summary_text = summary_text[:97] + "..."
    patched_ref = f"`{adv.fixed_version}`" if adv.fixed_version else "Unpatched"
    refs = format_vuln_reference_links(adv)
    return f"| {sev_icon} **{adv.severity}** | {primary_link} | {cvss_str} | {cwe_str} | {summary_text} | {patched_ref} | {refs} |"


def _render_package_block(
    lines: list[str],
    *,
    label_prefix: str,
    pkg: PackageScanResult,
    rem: UnifiedRemediation,
    include_alternatives: bool,
) -> None:
    pkg_link = format_package_link(pkg.name, pkg.ecosystem)
    eco_label = "npm (Node.js)" if pkg.ecosystem == "npm" else "PyPI (Python)"
    lines.append(f"#### {label_prefix}{pkg_link} @ `{pkg.version}` ({eco_label})\n")
    dep_badge = (
        f"Transitive (via {', '.join(rem.parent_packages[:2])})"
        if not rem.is_direct and rem.parent_packages
        else ("Transitive dependency" if not rem.is_direct else f"Direct (`{pkg.group}`)")
    )
    lines.append(f"- **Role:** {dep_badge}")
    lines.append(f"- **Active Advisories:** `{len(pkg.vulnerabilities)}` CVE(s) affecting `{pkg.version}`")
    if rem.consumers_checked:
        lines.append(f"- **Checked Dependents:** {', '.join(f'`{c}`' for c in rem.consumers_checked[:4])}")
    lines.append("")

    lines.extend(_render_unified_fix_section(pkg, rem))

    if include_alternatives and rem.is_direct and (rem.kind in ("unresolvable", "manual") or rem.breaking_changes):
        lines.extend(_render_alternatives_table(rem))

    sorted_advs = sorted(
        pkg.vulnerabilities,
        key=lambda a: (-_SEV_RANK.get(a.severity, 0), -(a.cvss_score or 0.0), a.id),
    )
    lines.append(f"**Advisories Affecting `{pkg.name}@{pkg.version}`:**\n")
    head_advs = sorted_advs[:8]
    tail_advs = sorted_advs[8:]
    lines.append("| Severity | Primary CVE / ID | CVSS | CWE | Summary | Patched In | Links |")
    lines.append("|---|---|---:|---|---|---|---|")
    for adv in head_advs:
        lines.append(_format_advisory_row(adv))
    lines.append("")

    if tail_advs:
        lines.append("<details>")
        lines.append(f"<summary>Show {len(tail_advs)} additional advisory links on `{pkg.name}@{pkg.version}`</summary>\n")
        lines.append("| Severity | Primary CVE / ID | CVSS | CWE | Summary | Patched In | Links |")
        lines.append("|---|---|---:|---|---|---|---|")
        for adv in tail_advs:
            lines.append(_format_advisory_row(adv))
        lines.append("\n</details>\n")

    lines.append("---\n")


def generate_markdown_report(report_input: ReportMdInput) -> ReportOutput:
    """Generate a clear, visual, hyperlinked Markdown vulnerability audit report."""
    scan: ScanResult = report_input.scan_result
    project = report_input.project_name

    origins_res = infer_origins_offline(
        scan,
        lockfile_content=report_input.lockfile_content,
        manifest_content=report_input.manifest_content,
        dependency_origins=report_input.dependency_origins,
    )
    orig_map = origins_lookup(origins_res)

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
    md.append("> **Developer Action Plan:** See `output/suggested-changes.md` for ordered steps, Mermaid plan, overrides & rollback commands.\n")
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

    # Visual Supply-Chain Exposure Map (Mermaid flowchart)
    mermaid_block = normalize_mermaid_block(report_input.mermaid_diagram)
    if not mermaid_block and scan.packages:
        mermaid_block = generate_vulnerability_mermaid_sync(
            GenerateVulnerabilityMermaidInput(
                scan_result=scan,
                upgrade_plan=report_input.upgrade_plan,
                dependency_origins=origins_res,
            ),
            origins_res=origins_res,
        ).mermaid_block

    if mermaid_block:
        md.append("### Supply Chain Exposure Map\n")
        md.append(mermaid_block)
        md.append("")
    md.append("---\n")

    vulnerable_results = [p for p in scan.packages if p.status == "vulnerable"]
    if vulnerable_results:
        resolved_pairs: list[tuple[PackageScanResult, UnifiedRemediation]] = [
            (
                pkg,
                resolve_package_remediation(
                    pkg,
                    upgrade_plan=report_input.upgrade_plan,
                    simulations=report_input.simulations,
                    alternatives=report_input.alternatives,
                    origin=orig_map.get(origin_key(pkg.name, pkg.ecosystem)),
                ),
            )
            for pkg in vulnerable_results
        ]
        direct_pairs = [(p, r) for p, r in resolved_pairs if r.is_direct]
        transitive_pairs = [(p, r) for p, r in resolved_pairs if not r.is_direct]

        md.append(f"## 2. 🚨 Vulnerable Packages & Unified Remediation ({len(vulnerable_results)})\n")

        if direct_pairs:
            if transitive_pairs:
                md.append(f"### 2A. Direct Dependencies You Installed ({len(direct_pairs)})\n")
            for idx, (pkg, rem) in enumerate(direct_pairs, start=1):
                _render_package_block(
                    md,
                    label_prefix=f"{idx}. ",
                    pkg=pkg,
                    rem=rem,
                    include_alternatives=report_input.include_alternatives,
                )

        if transitive_pairs:
            md.append(f"### 2B. Transitive Sub-Dependencies Grouped by Parent ({len(transitive_pairs)})\n")
            md.append(
                "> These packages were installed automatically as dependencies of another library — "
                "fix them by upgrading the parent package or applying lockfile overrides / constraints (never `npm uninstall` them directly).\n"
            )
            grouped: dict[str, list[tuple[PackageScanResult, UnifiedRemediation]]] = defaultdict(list)
            for pkg, rem in transitive_pairs:
                parent_bucket = rem.parent_packages[0] if rem.parent_packages else "Shared / Nested Sub-Dependencies"
                grouped[parent_bucket].append((pkg, rem))

            t_idx = 0
            for parent_name, children in sorted(grouped.items()):
                md.append(f"#### Pulled by `{parent_name}` ({len(children)} vulnerable child package{'s' if len(children) != 1 else ''})\n")
                for pkg, rem in children:
                    t_idx += 1
                    _render_package_block(
                        md,
                        label_prefix=f"T{t_idx}. ",
                        pkg=pkg,
                        rem=rem,
                        include_alternatives=False,
                    )
    else:
        md.append("## 2. 🚨 Vulnerable Packages\n")
        md.append("🎉 **No vulnerable packages identified.** All audited dependencies are running clean versions.\n")
        md.append("---\n")

    # Clean Packages Section
    clean_results = [p for p in scan.packages if p.status == "safe"]
    md.append(f"## 3. ✅ Clean Packages ({len(clean_results)})\n")
    if not report_input.include_clean_packages:
        md.append(
            f"ℹ️ *{len(clean_results)} clean package(s) verified with 0 known CVEs "
            "(omitted from detailed Markdown listing by default — full line-by-line record is in `output/vulnerability-report.csv`).*\n"
        )
    elif clean_results:
        md.append("| # | Package | Version | Ecosystem | Role | Status |")
        md.append("|---:|---|---|---|---|---|")
        for i, cp in enumerate(clean_results, start=1):
            cp_link = format_package_link(cp.name, cp.ecosystem)
            origin = orig_map.get(origin_key(cp.name, cp.ecosystem))
            role = origin.dependency_group if origin is not None else cp.group
            md.append(
                f"| {i} | {cp_link} | `{cp.version}` | {cp.ecosystem.upper()} | `{role}` | 🟢 Clean (0 CVEs) |"
            )
        md.append("")
    else:
        md.append("*No packages in the clean category.*\n")
    md.append("---\n")

    # Hyperlinked Vulnerability Identifier Index (collapsible overflow when large)
    all_advisories: list[tuple[int, str, str, str, str, str, str]] = []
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
                (
                    _SEV_RANK.get(v.severity, 0),
                    adv_link,
                    cve_link,
                    p_link,
                    v.severity,
                    v.fixed_version or "Unpatched",
                    format_vuln_reference_links(v),
                )
            )
    all_advisories.sort(key=lambda row: (-row[0], row[3], row[1]))

    if all_advisories:
        md.append(f"## 4. 📋 Hyperlinked Vulnerability Identifier Index ({len(all_advisories)})\n")
        head_idx = all_advisories[:25]
        tail_idx = all_advisories[25:]
        md.append("| Advisory ID | Primary CVE | Package | Severity | Individual Patch Ref | Verify |")
        md.append("|---|---|---|---|---|---|")
        for _rank, adv_link, cve_link, p_link, sev, fixed_ref, refs in head_idx:
            md.append(f"| {adv_link} | {cve_link} | {p_link} | **{sev}** | `{fixed_ref}` | {refs} |")
        md.append("")
        if tail_idx:
            md.append("<details>")
            md.append(f"<summary>View all {len(tail_idx)} remaining vulnerability index rows</summary>\n")
            md.append("| Advisory ID | Primary CVE | Package | Severity | Individual Patch Ref | Verify |")
            md.append("|---|---|---|---|---|---|")
            for _rank, adv_link, cve_link, p_link, sev, fixed_ref, refs in tail_idx:
                md.append(f"| {adv_link} | {cve_link} | {p_link} | **{sev}** | `{fixed_ref}` | {refs} |")
            md.append("\n</details>\n")
        md.append("---\n")

    md.append("## 5. Methodology & Attribution\n")
    md.append("Audit generated via **KnowYourDeps Intelligence Engine** (supports npm and PyPI).")
    md.append("Cross-correlated across OSV.dev, Google deps.dev v3, NVD NIST 2.0, and GitHub Security Advisories.")
    md.append("Version matching evaluates bounded semver / PEP 440 events (`introduced`, `fixed`, `last_affected`).\n")

    content = "\n".join(md)
    file_path, bytes_written = write_markdown_file(content, report_input.output_path, "output/vulnerability-report.md")
    return ReportOutput(content=content, file_path=file_path, bytes_written=bytes_written)
