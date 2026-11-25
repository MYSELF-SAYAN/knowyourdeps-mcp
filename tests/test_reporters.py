"""Unit tests for Markdown and CSV report generation."""

from knowyourdeps.models import (
    PackageScanResult,
    ReportCsvInput,
    ReportMdInput,
    ScanResult,
    SourceUrls,
    VulnerabilityRecord,
)
from knowyourdeps.reporters import generate_csv_report, generate_markdown_report


def create_sample_scan_result() -> ScanResult:
    return ScanResult(
        scan_timestamp="2026-11-23T20:00:00Z",
        total_packages_scanned=2,
        total_vulnerabilities=1,
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
        sources_queried=["OSV.dev v1", "Google deps.dev v3"],
        packages=[
            PackageScanResult(
                name="lodash",
                version="4.17.15",
                ecosystem="npm",
                group="dependencies",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(
                        id="GHSA-p6mc-m468-83gw",
                        aliases=["CVE-2020-8203"],
                        cve_id="CVE-2020-8203",
                        ghsa_id="GHSA-p6mc-m468-83gw",
                        severity="HIGH",
                        cvss_score=7.4,
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H",
                        cwe="CWE-1321",
                        title="Prototype Pollution in lodash",
                        summary="Prototype pollution vulnerability in lodash before 4.17.19.",
                        affected_range="< 4.17.19",
                        fixed_version="4.17.19",
                        published_at="2020-07-15",
                        affects_installed_version=True,
                        source_urls=SourceUrls(
                            osv="https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
                            nvd="https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
                        ),
                    )
                ],
            ),
            PackageScanResult(
                name="flask",
                version="3.0.0",
                ecosystem="pypi",
                group="dependencies",
                status="safe",
                vulnerabilities=[],
            ),
        ],
        clean_packages=["flask"],
        vulnerable_packages=["lodash"],
    )


def test_markdown_report_generation(tmp_path):
    scan = create_sample_scan_result()
    out_file = tmp_path / "test_report.md"
    rep = generate_markdown_report(
        ReportMdInput(scan_result=scan, output_path=str(out_file), project_name="MyTestProject")
    )

    assert out_file.exists()
    content = rep.content
    assert "# 🔒 Dependency Vulnerability Audit Report — MyTestProject" in content
    assert "Total Packages Audited" in content
    assert "lodash@4.17.15" in content
    assert "CVE-2020-8203" in content
    assert "Prototype Pollution in lodash" in content
    assert "npm install lodash@4.17.19" in content
    assert "flask" in content
    assert "Clean Packages (1)" in content


def test_csv_report_generation(tmp_path):
    scan = create_sample_scan_result()
    out_file = tmp_path / "test_report.csv"
    rep = generate_csv_report(ReportCsvInput(scan_result=scan, output_path=str(out_file)))

    assert out_file.exists()
    content = rep.content
    # Check UTF-8 BOM
    assert content.startswith("\ufeff")

    lines = content.strip().splitlines()
    assert len(lines) >= 3  # Header + 1 vulnerable row + 1 clean row
    header = lines[0].lstrip("\ufeff")
    assert "package_name" in header
    assert "cve_id" in header
    assert "severity" in header

    # Row 1: lodash vulnerability
    assert "lodash" in lines[1]
    assert "CVE-2020-8203" in lines[1]
    assert "HIGH" in lines[1]

    # Row 2: flask clean verification
    assert "flask" in lines[2]
    assert "CLEAN" in lines[2]


def test_reporters_exclude_clean_packages(tmp_path):
    scan = create_sample_scan_result()

    # Markdown without clean packages
    out_md = tmp_path / "test_report_cve_only.md"
    rep_md = generate_markdown_report(
        ReportMdInput(
            scan_result=scan,
            output_path=str(out_md),
            include_clean_packages=False,
        )
    )
    assert "lodash@4.17.15" in rep_md.content
    assert "omitted from detailed listing" in rep_md.content

    # CSV without clean packages
    out_csv = tmp_path / "test_report_cve_only.csv"
    rep_csv = generate_csv_report(
        ReportCsvInput(
            scan_result=scan,
            output_path=str(out_csv),
            include_clean_packages=False,
        )
    )
    lines = rep_csv.content.strip().splitlines()
    assert len(lines) == 2  # Header + 1 vulnerable row only (flask omitted)
    assert "lodash" in lines[1]
    assert "flask" not in rep_csv.content
