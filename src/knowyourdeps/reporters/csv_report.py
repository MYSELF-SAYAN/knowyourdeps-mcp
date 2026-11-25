"""CSV vulnerability audit report builder with Excel compatibility."""

import csv
import io
from pathlib import Path

from knowyourdeps.models import ReportCsvInput, ReportOutput, ScanResult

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
]


def sanitize_text(text: str | None) -> str:
    """Clean text for CSV cell output, flattening newlines."""
    if not text:
        return ""
    return text.replace("\r\n", " | ").replace("\n", " | ").replace("\r", " ").strip()


def generate_csv_report(report_input: ReportCsvInput) -> ReportOutput:
    """Generate a 21-column CSV report with UTF-8 BOM encoding for Microsoft Excel."""
    scan: ScanResult = report_input.scan_result
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    # Write 21 column headers
    writer.writerow(CSV_HEADERS)

    for pkg in scan.packages:
        # If package is clean (0 CVEs), write 1 verification row with status=CLEAN (if requested)
        if not pkg.vulnerabilities:
            if not report_input.include_clean_packages:
                continue
            writer.writerow(
                [
                    pkg.name,
                    pkg.version,
                    pkg.ecosystem,
                    pkg.group,
                    "CLEAN",
                    "",  # vulnerability_id
                    "",  # cve_id
                    "",  # ghsa_id
                    "",  # severity
                    "",  # cvss_score
                    "",  # cvss_vector
                    "",  # cwe
                    "No known vulnerabilities affecting this release",  # title
                    "",  # affected_range
                    "false",  # installed_version_affected
                    "",  # fixed_version
                    "",  # published_date
                    "Audited against OSV.dev and Google deps.dev v3. Zero active advisories found.",  # summary
                    "",  # nvd_url
                    "",  # github_url
                    "",  # osv_url
                ]
            )
        else:
            # 1 distinct row per vulnerability
            for adv in pkg.vulnerabilities:
                writer.writerow(
                    [
                        pkg.name,
                        pkg.version,
                        pkg.ecosystem,
                        pkg.group,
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
                    ]
                )

    csv_text = output.getvalue()
    # Prepend UTF-8 BOM for Excel
    encoded_csv = "\ufeff" + csv_text
    bytes_written: int | None = None

    # Default output path inside 'output' folder if not specified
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
