"""Quick end-to-end audit demonstration script."""

import asyncio
from pathlib import Path

from knowyourdeps.mcp_server import mcp


async def run_audit():
    manifest_path = Path(__file__).resolve().parent.parent / "client" / "package.json"
    print(f"--> Step 1: Parsing manifest at {manifest_path}...")

    # 1. Parse package.json
    parse_result = await mcp.call_tool(
        "parse_package_json_manifest",
        {"file_path": str(manifest_path), "include_dev": False},
    )
    data = parse_result.structured_content
    print(f"    Found {data['total_count']} production packages.")

    # 2. Convert to targets (for unpinned packages like ^16.4.6, strip the caret for lookup)
    targets = []
    for d in data["dependencies"]:
        clean_v = (d["pinned_version"] or d["constraint"]).lstrip("^~>=< ")
        targets.append(
            {
                "name": d["name"],
                "version": clean_v,
                "ecosystem": "npm",
                "group": d["group"],
            }
        )

    # 3. Scan vulnerabilities
    print("--> Step 2: Scanning across OSV, deps.dev, NVD, and GitHub...")
    scan_res = await mcp.call_tool("scan_vulnerabilities", {"packages": targets})
    scan_data = scan_res.structured_content

    clean_count = len(scan_data["clean_packages"])
    vuln_count = len(scan_data["vulnerable_packages"])
    print(f"    Scan complete! Clean: {clean_count}, Vulnerable: {vuln_count}")

    # 4. Generate Reports
    md_path = str(Path(__file__).resolve().parent.parent / "sample-vulnerability-report.md")
    csv_path = str(Path(__file__).resolve().parent.parent / "sample-vulnerability-report.csv")

    print("--> Step 3: Generating Markdown report...")
    await mcp.call_tool(
        "generate_vulnerability_report_md",
        {
            "scan_result": scan_data,
            "output_path": md_path,
            "project_name": "KnowYourDeps Next.js Client",
        },
    )

    print("--> Step 4: Generating CSV report with UTF-8 BOM...")
    await mcp.call_tool(
        "generate_vulnerability_report_csv",
        {
            "scan_result": scan_data,
            "output_path": csv_path,
        },
    )

    print(f"\n✅ Audit complete! Generated files:\n - {md_path}\n - {csv_path}")


if __name__ == "__main__":
    asyncio.run(run_audit())
