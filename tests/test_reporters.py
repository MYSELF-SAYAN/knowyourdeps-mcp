"""Unit tests for Markdown, Action Plan (`suggested-changes.md`), and CSV report generation."""

from knowyourdeps.models import (
    AlternativePackage,
    NewTransitiveDep,
    PackageScanResult,
    ReportCsvInput,
    ReportMdInput,
    ScanResult,
    SimulationResult,
    SourceUrls,
    SuggestedChangesMdInput,
    UnresolvablePackage,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.reporters import (
    generate_csv_report,
    generate_markdown_report,
    generate_suggested_changes_report,
)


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
        ReportMdInput(
            scan_result=scan,
            output_path=str(out_file),
            project_name="MyTestProject",
            include_clean_packages=True,
        )
    )

    assert out_file.exists()
    content = rep.content
    assert "# 🔒 Dependency Vulnerability Audit Report — MyTestProject" in content
    assert "Total Packages Audited" in content
    assert "[`lodash`](https://www.npmjs.com/package/lodash) @ `4.17.15`" in content
    assert "[`CVE-2020-8203`](https://nvd.nist.gov/vuln/detail/CVE-2020-8203)" in content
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
    assert content.startswith("\ufeff")

    lines = content.strip().splitlines()
    assert len(lines) >= 3
    header = lines[0].lstrip("\ufeff")
    assert "package_name" in header
    assert "cve_id" in header
    assert "severity" in header
    assert "recommended_safe_version" in header
    assert "upgrade_safety_status" in header

    assert "lodash" in lines[1]
    assert "CVE-2020-8203" in lines[1]
    assert "HIGH" in lines[1]
    assert "4.17.19" in lines[1]

    assert "flask" in lines[2]
    assert "CLEAN" in lines[2]


def test_reporters_exclude_clean_packages(tmp_path):
    scan = create_sample_scan_result()

    out_md = tmp_path / "test_report_cve_only.md"
    rep_md = generate_markdown_report(
        ReportMdInput(
            scan_result=scan,
            output_path=str(out_md),
        )
    )
    assert "`lodash`" in rep_md.content
    assert "omitted from detailed Markdown listing" in rep_md.content

    out_csv = tmp_path / "test_report_cve_only.csv"
    rep_csv = generate_csv_report(
        ReportCsvInput(
            scan_result=scan,
            output_path=str(out_csv),
            include_clean_packages=False,
        )
    )
    lines = rep_csv.content.strip().splitlines()
    assert len(lines) == 2
    assert "lodash" in lines[1]
    assert "flask" not in rep_csv.content


def test_unified_multi_cve_npm_and_pypi_reports_and_suggested_changes(tmp_path):
    """Multi-CVE npm + PyPI packages must yield ONE unified safe upgrade version, hyperlinked CVEs, and action plan."""
    axios_vulns = [
        VulnerabilityRecord(
            id=f"GHSA-axios-{i}",
            cve_id=f"CVE-2024-100{i}",
            ghsa_id=f"GHSA-axios-{i}",
            severity="HIGH",
            cvss_score=7.5,
            title=f"Axios advisory {i}",
            fixed_version=ver,
            affects_installed_version=True,
            source_urls=SourceUrls(
                osv=f"https://osv.dev/vulnerability/GHSA-axios-{i}",
                nvd=f"https://nvd.nist.gov/vuln/detail/CVE-2024-100{i}",
                github=f"https://github.com/advisories/GHSA-axios-{i}",
            ),
        )
        for i, ver in enumerate(["0.28.0", "1.6.4", "1.7.4", "1.8.2", "1.11.0", "1.12.0"], start=1)
    ]
    urllib3_vulns = [
        VulnerabilityRecord(
            id=f"GHSA-urllib3-{i}",
            cve_id=f"CVE-2023-4580{i}",
            severity="MEDIUM",
            title=f"urllib3 issue {i}",
            fixed_version=ver,
            affects_installed_version=True,
            source_urls=SourceUrls(
                osv=f"https://osv.dev/vulnerability/GHSA-urllib3-{i}",
                nvd=f"https://nvd.nist.gov/vuln/detail/CVE-2023-4580{i}",
            ),
        )
        for i, ver in enumerate(["1.26.5", "1.26.17", "1.26.19"], start=1)
    ]

    scan = ScanResult(
        scan_timestamp="2026-11-28T12:00:00Z",
        total_packages_scanned=4,
        total_vulnerabilities=9,
        critical_count=0,
        high_count=6,
        medium_count=3,
        low_count=0,
        sources_queried=["OSV.dev v1", "NVD NIST 2.0"],
        packages=[
            PackageScanResult(
                name="axios",
                version="1.6.0",
                ecosystem="npm",
                status="vulnerable",
                vulnerabilities=axios_vulns,
            ),
            PackageScanResult(
                name="urllib3",
                version="1.26.4",
                ecosystem="pypi",
                status="vulnerable",
                vulnerabilities=urllib3_vulns,
            ),
            PackageScanResult(
                name="requests",
                version="2.25.1",
                ecosystem="pypi",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(
                        id="GHSA-j8r2-6x86-q33q",
                        cve_id="CVE-2023-32681",
                        severity="MEDIUM",
                        title="Proxy-Authorization leak",
                        fixed_version="2.31.0",
                        affects_installed_version=True,
                    )
                ],
            ),
            PackageScanResult(
                name="zod",
                version="3.23.8",
                ecosystem="npm",
                status="safe",
                vulnerabilities=[],
            ),
        ],
        clean_packages=["zod"],
        vulnerable_packages=["axios", "urllib3", "requests"],
    )

    plan = UpgradePlan(
        strategy="conservative",
        total_steps=2,
        total_cves_fixed=9,
        risk_level="low",
        steps=[
            UpgradeStep(
                order=1,
                package="axios",
                ecosystem="npm",
                from_version="1.6.0",
                to_version="1.12.0",
                reason="Eliminates all 6 CVEs cleanly",
                upgrade_command="npm install axios@1.12.0",
                rollback_command="npm install axios@1.6.0",
                risk="low",
                cves_fixed=[v.cve_id or v.id for v in axios_vulns],
                consumers_checked=["project manifest (^1.6.0)"],
                simulation=SimulationResult(
                    package="axios",
                    from_version="1.6.0",
                    to_version="1.12.0",
                    is_safe=True,
                    new_transitive_deps=[NewTransitiveDep(name="follow-redirects", version="1.15.9", ecosystem="npm")],
                ),
            ),
            UpgradeStep(
                order=2,
                package="urllib3",
                ecosystem="pypi",
                from_version="1.26.4",
                to_version="1.26.19",
                reason="Eliminates all 3 PyPI CVEs without breaking requests",
                upgrade_command="pip install --upgrade urllib3==1.26.19",
                rollback_command="pip install --upgrade urllib3==1.26.4",
                risk="low",
                cves_fixed=[v.cve_id or v.id for v in urllib3_vulns],
                consumers_checked=["requests@2.25.1 (<1.27,>=1.21.1)"],
                simulation=SimulationResult(
                    package="urllib3",
                    from_version="1.26.4",
                    to_version="1.26.19",
                    is_safe=True,
                ),
            ),
        ],
        unresolvable=[
            UnresolvablePackage(
                package="requests",
                current_version="2.25.1",
                ecosystem="pypi",
                reason="legacy-sdk pins requests==2.25.1",
                suggestion="Consider migrating to 'httpx'.",
                alternatives=[
                    AlternativePackage(
                        name="httpx",
                        version="0.28.1",
                        ecosystem="pypi",
                        weekly_downloads=15000000,
                        license="BSD-3-Clause",
                        security_status="safe",
                        known_cves=0,
                        reason="Async + sync HTTP client",
                    )
                ],
            )
        ],
        combined_upgrade_command="npm install axios@1.12.0 && pip install --upgrade urllib3==1.26.19",
    )

    md_out = tmp_path / "vulnerability-report.md"
    md_rep = generate_markdown_report(
        ReportMdInput(
            scan_result=scan,
            upgrade_plan=plan,
            output_path=str(md_out),
            project_name="PolyglotApp",
        )
    )
    # 1 unified command per upgradable package, NEVER intermediate conflicting commands
    assert "npm install axios@1.12.0" in md_rep.content
    assert "npm install axios@1.6.4" not in md_rep.content
    assert "npm install axios@1.8.2" not in md_rep.content
    assert "pip install --upgrade urllib3==1.26.19" in md_rep.content
    assert "pip install --upgrade urllib3==1.26.5" not in md_rep.content
    # Hyperlinked CVEs & clean table omitted by default
    assert "[`CVE-2024-1001`](https://nvd.nist.gov/vuln/detail/CVE-2024-1001)" in md_rep.content
    assert "[`CVE-2023-32681`](https://nvd.nist.gov/vuln/detail/CVE-2023-32681)" in md_rep.content
    assert "omitted from detailed Markdown listing" in md_rep.content

    plan_out = tmp_path / "suggested-changes.md"
    plan_rep = generate_suggested_changes_report(
        SuggestedChangesMdInput(
            scan_result=scan,
            upgrade_plan=plan,
            output_path=str(plan_out),
            project_name="PolyglotApp",
            manifest_files=["package-lock.json", "requirements.txt"],
        )
    )
    assert plan_out.exists()
    assert "TL;DR" in plan_rep.content
    assert "npm install axios@1.12.0" in plan_rep.content
    assert "pip install --upgrade urllib3==1.26.19" in plan_rep.content
    assert "[`CVE-2024-1001`](https://nvd.nist.gov/vuln/detail/CVE-2024-1001)" in plan_rep.content
    assert "pip uninstall -y requests && pip install httpx==0.28.1" in plan_rep.content
    assert "Future Rollout" in plan_rep.content

    csv_out = tmp_path / "vulnerability-report.csv"
    csv_rep = generate_csv_report(
        ReportCsvInput(scan_result=scan, upgrade_plan=plan, output_path=str(csv_out))
    )
    assert "1.12.0" in csv_rep.content
    assert "1.26.19" in csv_rep.content
    assert "BLOCKED_USE_ALTERNATIVE" in csv_rep.content
    assert "zod" in csv_rep.content
