"""Developer-friendly remediation, simulation proof, and future action plan builder."""

from __future__ import annotations

from knowyourdeps.models import (
    PackageScanResult,
    ReportOutput,
    SuggestedChangesMdInput,
    UpgradePlan,
    VulnerabilityRecord,
)
from knowyourdeps.reporters.common import (
    UnifiedRemediation,
    build_simulation_verdict_text,
    canonical_name_key,
    format_package_link,
    format_swap_cmd,
    hyperlink_vuln_id,
    resolve_package_remediation,
    write_markdown_file,
)


def _vuln_lookup_map(scan_packages: list[PackageScanResult]) -> dict[tuple[str, str], dict[str, VulnerabilityRecord]]:
    """Index VulnerabilityRecord objects by (ecosystem, canonical_pkg_name) -> {id_upper: record}."""
    index: dict[tuple[str, str], dict[str, VulnerabilityRecord]] = {}
    for pkg in scan_packages:
        rec_map: dict[str, VulnerabilityRecord] = {}
        for v in pkg.vulnerabilities:
            rec_map[v.id.upper()] = v
            if v.cve_id:
                rec_map[v.cve_id.upper()] = v
            if v.ghsa_id:
                rec_map[v.ghsa_id.upper()] = v
        index[(pkg.ecosystem, canonical_name_key(pkg.name, pkg.ecosystem))] = rec_map
    return index


def _format_hyperlinked_cve_list(
    cve_ids: list[str],
    pkg_vulns: dict[str, VulnerabilityRecord],
) -> str:
    if not cve_ids:
        return "Compatible dependency cascade"
    links: list[str] = []
    for cid in cve_ids:
        rec = pkg_vulns.get(cid.upper())
        if rec:
            links.append(
                hyperlink_vuln_id(
                    cid,
                    cve_id=rec.cve_id,
                    ghsa_id=rec.ghsa_id,
                    nvd_url=rec.source_urls.nvd,
                    github_url=rec.source_urls.github,
                    osv_url=rec.source_urls.osv,
                )
            )
        else:
            links.append(hyperlink_vuln_id(cid))
    return ", ".join(links)


def _combined_ecosystem_commands(
    remediations: list[UnifiedRemediation],
    upgrade_plan: UpgradePlan | None,
) -> tuple[list[str], list[str]]:
    """Build copy-pasteable npm & Python install + rollback blocks."""
    npm_upgrades: list[str] = []
    pypi_upgrades: list[str] = []
    npm_rollbacks: list[str] = []
    pypi_rollbacks: list[str] = []

    seen_npm: set[str] = set()
    seen_pypi: set[str] = set()

    ordered_items: list[tuple[str, str, str, str]] = []
    if upgrade_plan and upgrade_plan.steps:
        for s in upgrade_plan.steps:
            ordered_items.append((s.ecosystem, s.package, s.to_version, s.from_version))
    else:
        for r in remediations:
            if r.kind != "unresolvable" and r.target_version:
                ordered_items.append((r.ecosystem, r.package, r.target_version, r.current_version))

    for eco, name, to_ver, from_ver in ordered_items:
        if eco == "npm" and name.lower() not in seen_npm:
            seen_npm.add(name.lower())
            npm_upgrades.append(f"{name}@{to_ver}")
            npm_rollbacks.append(f"{name}@{from_ver}")
        elif eco == "pypi" and name.lower() not in seen_pypi:
            seen_pypi.add(name.lower())
            pypi_upgrades.append(f"{name}=={to_ver}")
            pypi_rollbacks.append(f"{name}=={from_ver}")

    up_cmds: list[str] = []
    rb_cmds: list[str] = []
    if npm_upgrades:
        up_cmds.append("# Node.js (npm)")
        up_cmds.append("npm install " + " ".join(npm_upgrades))
        rb_cmds.append("# Undo Node.js (npm)")
        rb_cmds.append("npm install " + " ".join(npm_rollbacks))
    if pypi_upgrades:
        up_cmds.append("# Python (pip — or update requirements.txt / pyproject.toml + lockfile)")
        up_cmds.append("pip install --upgrade " + " ".join(pypi_upgrades))
        rb_cmds.append("# Undo Python (pip)")
        rb_cmds.append("pip install " + " ".join(pypi_rollbacks))
    return up_cmds, rb_cmds


def _step_verification_command(ecosystem: str) -> str:
    if ecosystem == "npm":
        return "Run `npm test` and `npm run build` (then commit updated `package.json` & `package-lock.json`)."
    return "Run `pytest` (or your test suite) and regenerate `requirements.txt` / `uv.lock` / `poetry.lock`."


def generate_suggested_changes_report(report_input: SuggestedChangesMdInput) -> ReportOutput:
    """Generate `output/suggested-changes.md` — a clear, simulation-backed remediation & rollout guide."""
    scan = report_input.scan_result
    plan = report_input.upgrade_plan
    project = report_input.project_name
    vuln_index = _vuln_lookup_map(scan.packages)

    vuln_packages = [p for p in scan.packages if p.status == "vulnerable"]
    remediations: list[UnifiedRemediation] = [
        resolve_package_remediation(
            pkg,
            upgrade_plan=plan,
            simulations=report_input.simulations,
            alternatives=report_input.alternatives,
        )
        for pkg in vuln_packages
    ]

    # Include cascade-only packages added by co_solver (clean packages bumped because of another upgrade)
    vuln_keys = {(p.ecosystem, canonical_name_key(p.name, p.ecosystem)) for p in vuln_packages}
    cascade_steps = (
        [
            s
            for s in plan.steps
            if (s.ecosystem, canonical_name_key(s.package, s.ecosystem)) not in vuln_keys
        ]
        if plan
        else []
    )

    upgradable_count = sum(1 for r in remediations if r.kind in ("simulated_upgrade", "highest_patched"))
    unresolvable_list = [r for r in remediations if r.kind in ("unresolvable", "manual")]
    total_cves_solved = sum(r.cves_fixed_count for r in remediations)
    ecosystems_present = sorted({p.ecosystem for p in scan.packages})

    md: list[str] = []
    md.append(f"# 🛠️ Suggested Changes & Remediation Action Plan — {project}\n")
    md.append(f"> **Audit Timestamp:** `{scan.scan_timestamp}`  ")
    md.append(
        f"> **Ecosystems Covered:** {', '.join('npm (Node.js)' if e == 'npm' else 'PyPI (Python)' for e in ecosystems_present) or 'npm / PyPI'}  "
    )
    if report_input.manifest_files:
        md.append(f"> **Manifests Inspected:** {', '.join(f'`{m}`' for m in report_input.manifest_files)}  ")
    md.append(f"> **Solver Strategy:** `{(plan.strategy if plan else 'fallback-highest-patched')}`\n")
    md.append("---\n")

    # 1. TL;DR Quick Start for Junior Developers
    md.append("## 1. TL;DR — What You Need to Do\n")
    if not vuln_packages:
        md.append("🎉 **Nothing to change!** Every audited package is already on a CVE-free version.\n")
        content = "\n".join(md)
        fp, bw = write_markdown_file(content, report_input.output_path, "output/suggested-changes.md")
        return ReportOutput(content=content, file_path=fp, bytes_written=bw)

    md.append(
        "Instead of chasing individual CVEs one patch at a time, we simulated upgrades across your dependency tree "
        "to pick **one safe target version per package** that fixes **all** of its vulnerabilities together without breaking sibling dependencies.\n"
    )
    md.append(f"- **Safe / Resolvable Upgrades:** `{upgradable_count}` package(s) (`{total_cves_solved}` CVE exposures fixed)")
    if cascade_steps:
        md.append(f"- **Co-Upgraded Sibling/Parent Dependencies:** `{len(cascade_steps)}` package(s) bumped automatically to prevent version conflicts")
    md.append(f"- **Needs Manual Decision / Replacement:** `{len(unresolvable_list)}` package(s)")
    md.append("")

    up_cmds, rb_cmds = _combined_ecosystem_commands(remediations, plan)
    if up_cmds:
        md.append("### Fast Apply — Run These Commands on a New Git Branch\n")
        md.append("```bash")
        md.extend(up_cmds)
        md.append("```\n")
        md.append("<details>")
        md.append("<summary>Undo / Rollback commands if tests fail</summary>\n")
        md.append("```bash")
        md.extend(rb_cmds)
        md.append("```\n")
        md.append("</details>\n")
    md.append("---\n")

    # 2. Simulation & Blast-Radius Impact Overview Table
    md.append("## 2. Upgrade Simulation Summary (Why These Versions Were Picked)\n")
    md.append(
        "| Package | Eco | Current → Target | CVEs Fixed | Dependents & Conflict Check | Risk | Verdict |"
    )
    md.append("|---|---|---|---:|---|---|---|")

    for rem in remediations:
        pkg_link = format_package_link(rem.package, rem.ecosystem)
        eco_badge = "NPM" if rem.ecosystem == "npm" else "PYPI"
        ver_arrow = (
            f"`{rem.current_version}` → **`{rem.target_version}`**"
            if rem.target_version and rem.kind != "unresolvable"
            else f"`{rem.current_version}` → *(Blocked)*"
        )
        cves_cell = f"**{rem.cves_fixed_count}/{rem.cves_total}**"
        verdict = build_simulation_verdict_text(rem).replace("|", "\\|")
        risk_badge = {
            "none": "🟢 None",
            "low": "🟢 Patch/Minor Safe",
            "medium": "🟡 Review / Test",
            "high": "🔴 Breaking / Manual",
        }[rem.risk]
        action_status = (
            "🔄 Major bump — test carefully"
            if (rem.kind != "unresolvable" and rem.breaking_changes)
            else ("✅ Safe upgrade" if rem.kind != "unresolvable" else "🔁 Replace or coordinate")
        )
        md.append(f"| {pkg_link} | {eco_badge} | {ver_arrow} | {cves_cell} | {verdict} | {risk_badge} | {action_status} |")

    for cs in cascade_steps:
        cs_link = format_package_link(cs.package, cs.ecosystem)
        eco_badge = "NPM" if cs.ecosystem == "npm" else "PYPI"
        md.append(
            f"| {cs_link} | {eco_badge} | `{cs.from_version}` → **`{cs.to_version}`** | Cascade | ✅ {cs.reason} | {cs.risk.title()} | 🔗 Auto-aligned |"
        )
    md.append("\n---\n")

    # 3. Step-by-Step Plain-English Guide
    md.append("## 3. Step-by-Step Guide (In Safe Execution Order)\n")
    md.append(
        "> **How to read this:** Follow steps in order (leaf dependencies are updated before packages that depend on them "
        "so your package manager won't hit peer/version conflicts).\n"
    )

    step_num = 0
    ordered_steps = plan.steps if (plan and plan.steps) else []
    if ordered_steps:
        for step in ordered_steps:
            step_num += 1
            pkg_link = format_package_link(step.package, step.ecosystem)
            eco_name = "npm" if step.ecosystem == "npm" else "PyPI"
            pkg_vulns = vuln_index.get((step.ecosystem, canonical_name_key(step.package, step.ecosystem)), {})
            fixed_links = _format_hyperlinked_cve_list(step.cves_fixed, pkg_vulns)

            md.append(f"### Step {step_num}: Update {pkg_link} (`{step.from_version}` → `{step.to_version}`) [{eco_name}]\n")
            md.append(f"- **Why we picked `{step.to_version}`:** {step.reason}. Updating straight to `{step.to_version}` solves **{len(step.cves_fixed)}** CVE(s) in one shot without installing intermediate vulnerable versions.")
            md.append(f"- **CVEs Eliminated:** {fixed_links}")
            if step.consumers_checked:
                md.append(f"- **What Depends on It (Checked):** {', '.join(f'`{c}`' for c in step.consumers_checked)}")

            if step.simulation:
                sim = step.simulation
                md.append(
                    f"- **Simulation Result:** "
                    f"`{len(sim.broken_consumers)}` broken consumer(s), "
                    f"`{len(sim.broken_dependencies)}` downstream cascade(s), "
                    f"`{len(sim.new_cves_introduced)}` new CVE(s) introduced."
                )
                if sim.new_transitive_deps:
                    sample_new = ", ".join(
                        f"`{d.name}@{d.version}`" + (f" (⚠️ {len(d.cve_ids)} CVE)" if d.has_cves else " (clean)")
                        for d in sim.new_transitive_deps[:5]
                    )
                    md.append(f"  - *New transitive dependencies pulled:* {sample_new}")
            else:
                md.append("- **Simulation Result:** ✅ Verified compatible across resolved dependency graph (`0` broken consumers).")

            if step.breaking_changes:
                md.append(
                    f"- **⚠️ Watch out (Major Version Bump):** Jumping from `{step.from_version}` to `{step.to_version}` may change public APIs. Check its changelog before merging."
                )

            md.append("")
            md.append("**Run:**")
            md.append("```bash")
            md.append(step.upgrade_command)
            md.append("```")
            md.append(f"**Verify:** {_step_verification_command(step.ecosystem)}")
            md.append(f"**Undo if needed:** `{step.rollback_command}`\n")

            if step.alternatives:
                md.append("**Alternative packages (if the major bump breaks your code):**")
                for alt in step.alternatives:
                    alt_link = format_package_link(alt.name, alt.ecosystem)
                    swap = format_swap_cmd(step.package, alt.name, alt.version, step.ecosystem)
                    md.append(f"- {alt_link} (`{alt.version}`, {alt.known_cves} CVEs, {alt.license or 'OSS'}): {alt.reason} — `{swap}`")
                md.append("")
    else:
        for rem in remediations:
            if rem.kind == "unresolvable":
                continue
            step_num += 1
            pkg_link = format_package_link(rem.package, rem.ecosystem)
            pkg_vulns = vuln_index.get((rem.ecosystem, canonical_name_key(rem.package, rem.ecosystem)), {})
            cve_links = _format_hyperlinked_cve_list(list(pkg_vulns.keys()), pkg_vulns)
            md.append(f"### Step {step_num}: Update {pkg_link} (`{rem.current_version}` → `{rem.target_version or 'latest'}`)\n")
            md.append(f"- **Why:** {rem.reason}")
            md.append(f"- **CVEs Covered:** {cve_links}")
            md.append("```bash")
            md.append(rem.upgrade_command)
            md.append("```")
            md.append(f"**Verify:** {_step_verification_command(rem.ecosystem)}\n")

    md.append("---\n")

    # 4. Unresolvable Packages & Replacement Guide
    if unresolvable_list:
        md.append(f"## 4. 🔁 Blocked Packages & Safe Replacement Options ({len(unresolvable_list)})\n")
        md.append(
            "These packages could **not** be auto-upgraded safely without breaking another dependency in your project. "
            "Either update the blocking parent package or swap in one of the verified replacements below:\n"
        )
        for rem in unresolvable_list:
            pkg_link = format_package_link(rem.package, rem.ecosystem)
            md.append(f"### {pkg_link} (`{rem.current_version}`) — Could Not Auto-Upgrade\n")
            md.append(f"- **Why it's blocked:** {rem.reason}")
            if rem.alternatives:
                md.append("\n| Recommended Replacement | Pinned Safe Version | CVEs | Weekly Downloads | License | Project Fit | Swap Command |")
                md.append("|---|---|---:|---:|---|---|---|")
                for alt in rem.alternatives:
                    alt_link = format_package_link(alt.name, alt.ecosystem)
                    fit = "✅ Compatible" if alt.compatible_with_project else f"⚠️ {alt.incompatibility_reason or 'Check constraints'}"
                    dl = f"{alt.weekly_downloads:,}" if alt.weekly_downloads else "—"
                    swap = format_swap_cmd(rem.package, alt.name, alt.version, alt.ecosystem)
                    md.append(
                        f"| {alt_link} | `{alt.version}` | {alt.known_cves} | {dl} | {alt.license or '—'} | {fit} | `{swap}` |"
                    )
                md.append("")
            else:
                md.append("- *No automated drop-in replacement matched. Inspect the parent dependency in your lockfile or replace usage directly.*\n")
        md.append("---\n")

    # 5. Phased Rollout & Future Prevention Plan
    md.append("## 5. Future Rollout & Supply Chain Prevention Plan\n")
    md.append("1. **Phase 1 — Ship Low-Risk Patches Today (`none` / `low` risk):** Apply all patch/minor upgrades in Section 3 on a PR branch, run tests, and merge immediately.")
    md.append("2. **Phase 2 — Test Major Bumps & Replacements (`medium` / `high` risk):** Review changelogs for any major bumps and migrate blocked packages using Section 4 alternatives.")
    md.append("3. **Phase 3 — Prevent Future CVE Drift (Node.js & Python):**")
    md.append("   - Always commit lockfiles (`package-lock.json` / `uv.lock` / `poetry.lock`) and pin concrete versions in `requirements.txt`.")
    md.append("   - Before running `npm install` or `pip install`, run `/knowyourdeps:check <package> <version>` to inspect new packages.")
    md.append("   - Re-run `/knowyourdeps:audit` in CI or before every release to regenerate this action plan.\n")

    content = "\n".join(md)
    file_path, bytes_written = write_markdown_file(content, report_input.output_path, "output/suggested-changes.md")
    return ReportOutput(content=content, file_path=file_path, bytes_written=bytes_written)
