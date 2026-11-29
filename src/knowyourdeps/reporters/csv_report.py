"""CSV vulnerability audit report builder with Excel compatibility."""

import csv
import io
from pathlib import Path

from knowyourdeps.models import ReportCsvInput, ReportOutput, ScanResult
from knowyourdeps.origins import origin_key, origins_lookup
from knowyourdeps.reporters.common import resolve_package_remediation

CSV_HEADERS: list[str] = [
    "package_name",
    "version",
    "ecosystem",
    "dependency_group",
    "status",
    "vulnerability_id",
    "cve_id",
    "ghsa_id",
    "severity",
    "cvss_score",
    "cvss_vector",
    "cwe",
    "title",
    "affected_range",
    "installed_version_affected",
    "fixed_version",
    "published_date",
    "summary",
    "nvd_url",
    "github_url",
    "osv_url",
    "recommended_safe_version",
    "upgrade_safety_status",
]


def sanitize_text(text: str | None) -> str:
    """Clean text for CSV cell output, flattening newlines."""
    if not text:
        return ""
    return text.replace("\r\n", " | ").replace("\n", " | ").replace("\r", " ").strip()


def generate_csv_report(report_input: ReportCsvInput) -> ReportOutput:
    """Generate a detailed 23-column CSV report with UTF-8 BOM encoding for Microsoft Excel."""
    scan: ScanResult = report_input.scan_result
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    writer.writerow(CSV_HEADERS)

    orig_map = origins_lookup(report_input.dependency_origins)

    for pkg in scan.packages:
        origin = orig_map.get(origin_key(pkg.name, pkg.ecosystem))
        dep_group = origin.dependency_group if origin is not None else pkg.group

        if not pkg.vulnerabilities:
            if not report_input.include_clean_packages:
                continue
            writer.writerow(
                [
                    pkg.name,
                    pkg.version,
                    pkg.ecosystem,
                    dep_group,
                    "CLEAN",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "No known vulnerabilities affecting this release",
                    "",
                    "false",
                    "",
                    "",
                    "Audited against OSV.dev and Google deps.dev v3. Zero active advisories found.",
                    "",
                    "",
                    "",
                    pkg.version,
                    "CLEAN",
                ]
            )
        else:
            rem = resolve_package_remediation(pkg, upgrade_plan=report_input.upgrade_plan, origin=origin)
            rec_ver = rem.target_version or ("Blocked" if rem.kind == "unresolvable" else "")
            safety_status = {
                "simulated_upgrade": "BREAKING_MAJOR_CHECK" if rem.breaking_changes else "SAFE_SIMULATED_UPGRADE",
                "highest_patched": "HIGHEST_PATCHED_UNSIMULATED",
                "unresolvable": "BLOCKED_USE_ALTERNATIVE" if rem.is_direct else "BLOCKED_PINNED_TRANSITIVE",
                "manual": "NO_UPSTREAM_PATCH",
            }[rem.kind]

            for adv in pkg.vulnerabilities:
                writer.writerow(
                    [
                        pkg.name,
                        pkg.version,
                        pkg.ecosystem,
                        dep_group,
                        "VULNERABLE" if adv.affects_installed_version else "HISTORICAL",
                        adv.id,
                        adv.cve_id or "",
                        adv.ghsa_id or "",
                        adv.severity,
                        str(adv.cvss_score) if adv.cvss_score is not None else "",
                        adv.cvss_vector or "",
                        adv.cwe or "",
                        sanitize_text(adv.title),
                        adv.affected_range,
                        "true" if adv.affects_installed_version else "false",
                        adv.fixed_version or "Unpatched",
                        adv.published_at,
                        sanitize_text(adv.summary),
                        adv.source_urls.nvd or "",
                        adv.source_urls.github or "",
                        adv.source_urls.osv or "",
                        rec_ver,
                        safety_status,
                    ]
                )

    csv_text = output.getvalue()
    encoded_csv = "\ufeff" + csv_text

    target_output = report_input.output_path or "output/vulnerability-report.csv"
    out_p = Path(target_output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(encoded_csv, encoding="utf-8")
    bytes_written = len(encoded_csv.encode("utf-8"))

    return ReportOutput(
        content=encoded_csv,
        file_path=str(out_p),
        bytes_written=bytes_written,
    )
