"""Markdown vulnerability audit report builder."""

from pathlib import Path

from knowyourdeps.models import ReportMdInput, ReportOutput, ScanResult


def generate_markdown_report(report_input: ReportMdInput) -> ReportOutput:
    """Generate a comprehensive, human-readable Markdown vulnerability audit report."""
    scan: ScanResult = report_input.scan_result
    project = report_input.project_name

    # Determine risk level
    if scan.critical_count > 0:
        risk_level = "🔴 CRITICAL"
        risk_desc = f"{scan.critical_count} critical severity vulnerability requires immediate action."
    elif scan.high_count > 0:
        risk_level = "🟠 HIGH"
        risk_desc = f"{scan.high_count} high severity vulnerabilities detected. Patch within 48 hours."
    elif scan.medium_count > 0:
        risk_level = "🟡 MEDIUM"
        risk_desc = f"{scan.medium_count} medium severity vulnerabilities detected. Review next release cycle."
    elif scan.low_count > 0:
        risk_level = "🟢 LOW"
        risk_desc = f"{scan.low_count} low severity advisories noted. Informational only."
    else:
        risk_level = "🟢 CLEAN"
        risk_desc = "No known CVE vulnerabilities detected across all audited dependencies."

    clean_count = len(scan.clean_packages)
    vuln_count = len(scan.vulnerable_packages)

    md: list[str] = []

    # Title & Header
    md.append(f"# 🔒 Dependency Vulnerability Audit Report — {project}\n")
    md.append(f"> **Audit Timestamp:** `{scan.scan_timestamp}`  ")
    md.append(f"> **Scanning Engines:** {', '.join(scan.sources_queried)}  ")
    md.append(f"> **Total Packages Inspected:** `{scan.total_packages_scanned}`\n")
    md.append("---\n")

    # Executive Summary Table
    md.append("## 1. Executive Summary\n")
    md.append("| Metric | Count | Status |")
    md.append("|---|---|---|")
    md.append(f"| **Total Packages Audited** | {scan.total_packages_scanned} | — |")
    md.append(f"| **Clean Packages (0 CVEs)** | {clean_count} | 🟢 Compliant |")
    md.append(
        f"| **Vulnerable Packages** | {vuln_count} | {'🔴 Action Required' if vuln_count > 0 else '🟢 All Clear'} |"
    )
    md.append(f"| **Total Active Vulnerabilities** | {scan.total_vulnerabilities} | — |")
    md.append(f"| 🔴 **Critical Severity** | {scan.critical_count} | Immediate mitigation needed |")
    md.append(f"| 🟠 **High Severity** | {scan.high_count} | Patch promptly |")
    md.append(f"| 🟡 **Medium Severity** | {scan.medium_count} | Review schedule |")
    md.append(f"| 🟢 **Low Severity** | {scan.low_count} | Informational |")
    md.append("")
    md.append(f"**Risk Assessment:** {risk_level}")
    md.append(f"{risk_desc}\n")
    md.append("---\n")

    # Vulnerable Packages Section
    vulnerable_results = [p for p in scan.packages if p.status == "vulnerable"]
    if vulnerable_results:
        md.append(f"## 2. 🚨 Vulnerable Packages ({len(vulnerable_results)})\n")
        for idx, pkg in enumerate(vulnerable_results, start=1):
            md.append(f"### {idx}. `{pkg.name}@{pkg.version}` ({pkg.ecosystem.upper()})\n")
            md.append(f"- **Dependency Group:** `{pkg.group}`")
            md.append(f"- **Vulnerabilities Count:** `{len(pkg.vulnerabilities)}` active issue(s)\n")

            for adv in pkg.vulnerabilities:
                sev_icon = {
                    "CRITICAL": "🔴",
                    "HIGH": "🟠",
                    "MEDIUM": "🟡",
                    "LOW": "🟢",
                }.get(adv.severity, "⚪")

                cve_display = adv.cve_id or adv.id
                cvss_str = f" (CVSS: {adv.cvss_score})" if adv.cvss_score else ""
                md.append(f"#### {sev_icon} {cve_display} — {adv.severity}{cvss_str}\n")
                md.append(f"**{adv.title}**\n")

                md.append("| Detail | Value |")
                md.append("|---|---|")
                md.append(f"| Primary ID | `{adv.id}` |")
                if adv.aliases:
                    md.append(f"| Aliases | {', '.join(f'`{a}`' for a in adv.aliases[:4])} |")
                md.append(f"| Severity | **{adv.severity}** |")
                if adv.cvss_score:
                    md.append(f"| CVSS Score | `{adv.cvss_score}` ({adv.cvss_vector or 'N/A'}) |")
                if adv.cwe:
                    md.append(f"| Weakness | `{adv.cwe}` |")
                md.append(f"| Affected Range | `{adv.affected_range}` |")
                md.append(f"| Installed Version | `{pkg.version}` ⚠️ AFFECTED |")
                md.append(f"| Patched In | `{adv.fixed_version or 'No patch published'}` |")
                if adv.published_at:
                    md.append(f"| Disclosure Date | {adv.published_at} |")
                md.append("")

                if adv.summary:
                    md.append(f"> **Overview:** {adv.summary.strip()}\n")

                # Remediation block
                if adv.fixed_version:
                    if pkg.ecosystem == "npm":
                        upgrade_cmd = f"npm install {pkg.name}@{adv.fixed_version}"
                    else:
                        upgrade_cmd = f"pip install --upgrade {pkg.name}>={adv.fixed_version}"
                else:
                    upgrade_cmd = (
                        f"npm update {pkg.name}" if pkg.ecosystem == "npm" else f"pip install --upgrade {pkg.name}"
                    )

                md.append("**Remediation:**")
                md.append("```bash")
                md.append(upgrade_cmd)
                md.append("```\n")

                # References
                refs: list[str] = []
                if adv.source_urls.nvd:
                    refs.append(f"[NVD Record]({adv.source_urls.nvd})")
                if adv.source_urls.github:
                    refs.append(f"[GitHub Advisory]({adv.source_urls.github})")
                if adv.source_urls.osv:
                    refs.append(f"[OSV Report]({adv.source_urls.osv})")

                if refs:
                    md.append(f"**References:** {' · '.join(refs)}\n")

            md.append("---\n")
    else:
        md.append("## 2. 🚨 Vulnerable Packages\n")
        md.append("🎉 **No vulnerable packages identified.** All audited dependencies are running clean versions.\n")
        md.append("---\n")

    # Clean Packages Section
    clean_results = [p for p in scan.packages if p.status == "safe"]
    md.append(f"## 3. ✅ Clean Packages ({len(clean_results)})\n")
    if not report_input.include_clean_packages:
        md.append(
            f"ℹ️ *{len(clean_results)} clean package(s) verified with 0 known CVEs (omitted from detailed listing per user preference).*  \n"
        )
    elif clean_results:
        md.append("| # | Package | Version | Ecosystem | Group | Status |")
        md.append("|---|---|---|---|---|---|")
        for i, cp in enumerate(clean_results, start=1):
            md.append(
                f"| {i} | `{cp.name}` | `{cp.version}` | {cp.ecosystem.upper()} | `{cp.group}` | 🟢 Clean (0 CVEs) |"
            )
        md.append("")
    else:
        md.append("*No packages in the clean category.*\n")
    md.append("---\n")

    # Complete CVE Index
    all_advisories: list[tuple[str, str, str, str, str]] = []
    for p in scan.packages:
        for v in p.vulnerabilities:
            cve_name = v.cve_id or v.id
            all_advisories.append((v.id, cve_name, p.name, v.severity, v.fixed_version or "Unpatched"))

    if all_advisories:
        md.append(f"## 4. 📋 Vulnerability Identifier Index ({len(all_advisories)})\n")
        md.append("| Advisory ID | Primary CVE | Package | Severity | Fixed Version |")
        md.append("|---|---|---|---|---|")
        for item in all_advisories:
            md.append(f"| `{item[0]}` | `{item[1]}` | `{item[2]}` | **{item[3]}** | `{item[4]}` |")
        md.append("\n---\n")

    # Methodology Footer
    md.append("## 5. Methodology & Attribution\n")
    md.append("Audit generated via **KnowYourDeps Intelligence Engine**.")
    md.append("Cross-correlated across OSV.dev, Google deps.dev v3, NVD NIST 2.0, and GitHub Security Advisories.")
    md.append("Version matching evaluates bounded semver events (`introduced`, `fixed`, and `last_affected`).\n")

    content = "\n".join(md)
    bytes_written: int | None = None

    # Default output path inside 'output' folder if not specified
    target_output = report_input.output_path or "output/vulnerability-report.md"
    out_p = Path(target_output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(content, encoding="utf-8")
    bytes_written = len(content.encode("utf-8"))

    return ReportOutput(
        content=content,
        file_path=str(out_p),
        bytes_written=bytes_written,
    )
