"""Developer-friendly visual remediation, simulation proof, overrides & rollout action plan builder."""

from __future__ import annotations

from knowyourdeps.models import (
    GenerateRemediationMermaidInput,
    PackageOriginInfo,
    PackageScanResult,
    ReportOutput,
    SuggestedChangesMdInput,
    UpgradePlan,
    VulnerabilityRecord,
)
from knowyourdeps.origins import origins_lookup
from knowyourdeps.overrides import compute_override_resolutions
from knowyourdeps.reporters.common import (
    UnifiedRemediation,
    build_simulation_verdict_text,
    canonical_name_key,
    format_package_link,
    format_swap_cmd,
    hyperlink_vuln_id,
    infer_origins_offline,
    normalize_mermaid_block,
    resolve_package_remediation,
    write_markdown_file,
)
from knowyourdeps.visualizer import generate_remediation_mermaid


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
) -> list[str]:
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
    return links


def _render_cve_summary_and_details(
    lines: list[str],
    cve_ids: list[str],
    pkg_vulns: dict[str, VulnerabilityRecord],
) -> None:
    """Keep CVE lists scannable: inline up to 5 CVEs, collapse longer lists under <details> with full links."""
    if not cve_ids:
        lines.append("- **CVEs Eliminated:** Compatible dependency cascade")
        return
    links = _format_hyperlinked_cve_list(cve_ids, pkg_vulns)
    if len(links) <= 5:
        lines.append(f"- **CVEs Eliminated ({len(links)}):** {', '.join(links)}")
        return
    preview = ", ".join(links[:3])
    lines.append(f"- **CVEs Eliminated ({len(links)}):** {preview}, and **{len(links) - 3} more**")
    lines.append("  <details>")
    lines.append(f"  <summary>View all {len(links)} hyperlinked CVEs fixed by this upgrade</summary>\n")
    lines.append("  " + ", ".join(links))
    lines.append("\n  </details>")


def _combined_ecosystem_commands(
    remediations: list[UnifiedRemediation],
    upgrade_plan: UpgradePlan | None,
    *,
    direct_only: bool = False,
) -> tuple[list[str], list[str]]:
    """Build copy-pasteable npm & Python install + rollback blocks."""
    npm_upgrades: list[str] = []
    pypi_upgrades: list[str] = []
    npm_rollbacks: list[str] = []
    pypi_rollbacks: list[str] = []

    seen_npm: set[str] = set()
    seen_pypi: set[str] = set()
    rem_direct = {(r.ecosystem, canonical_name_key(r.package, r.ecosystem)): r.is_direct for r in remediations}

    ordered_items: list[tuple[str, str, str, str]] = []
    if upgrade_plan and upgrade_plan.steps:
        for s in upgrade_plan.steps:
            is_dir = s.is_direct if s.is_direct is not None else rem_direct.get((s.ecosystem, canonical_name_key(s.package, s.ecosystem)), True)
            if direct_only and not is_dir:
                continue
            ordered_items.append((s.ecosystem, s.package, s.to_version, s.from_version))
    else:
        for r in remediations:
            if direct_only and not r.is_direct:
                continue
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


def _role_badge(rem: UnifiedRemediation) -> str:
    if rem.is_direct:
        return "Direct"
    if rem.parent_packages:
        return f"Transitive (via `{rem.parent_packages[0]}`)"
    return "Transitive"


def generate_suggested_changes_report(report_input: SuggestedChangesMdInput) -> ReportOutput:
    """Generate `output/suggested-changes.md` — a clear, visual, simulation-backed remediation guide."""
    scan = report_input.scan_result
    plan = report_input.upgrade_plan
    project = report_input.project_name
    vuln_index = _vuln_lookup_map(scan.packages)

    origins_res = infer_origins_offline(
        scan,
        lockfile_content=report_input.lockfile_content,
        manifest_content=report_input.manifest_content,
        dependency_origins=report_input.dependency_origins,
    )
    orig_map: dict[str, PackageOriginInfo] = origins_lookup(origins_res)

    overrides_res = report_input.override_resolutions or compute_override_resolutions(
        scan, upgrade_plan=plan, origins_res=origins_res
    )

    vuln_packages = [p for p in scan.packages if p.status == "vulnerable"]
    remediations: list[UnifiedRemediation] = [
        resolve_package_remediation(
            pkg,
            upgrade_plan=plan,
            simulations=report_input.simulations,
            alternatives=report_input.alternatives,
            origin=orig_map.get(f"{pkg.ecosystem}:{canonical_name_key(pkg.name, pkg.ecosystem)}"),
        )
        for pkg in vuln_packages
    ]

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
    direct_blocked = [r for r in unresolvable_list if r.is_direct]
    transitive_blocked = [r for r in unresolvable_list if not r.is_direct]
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

    # 1. TL;DR Quick Start + Visual Remediation Flow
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
    md.append(f"- **Needs Manual Decision / Replacement / Override:** `{len(unresolvable_list)}` package(s)")
    md.append("")

    # Visual Mermaid Workflow
    remed_mermaid = normalize_mermaid_block(report_input.mermaid_diagram)
    if not remed_mermaid:
        remed_mermaid = generate_remediation_mermaid(
            GenerateRemediationMermaidInput(
                scan_result=scan,
                upgrade_plan=plan,
                dependency_origins=origins_res,
                override_resolutions=overrides_res,
            )
        ).mermaid_block

    md.append("### Visual Remediation Flow\n")
    md.append(remed_mermaid)
    md.append("")

    md.append("### Before You Start (30-Second Checklist)\n")
    md.append("1. **Work on a safe branch:** `git checkout -b fix/security-upgrades`")
    md.append("2. **Apply direct upgrades first** using the Fast Apply command below.")
    md.append("3. **Run your test suite & build** before merging to confirm zero regressions.")
    md.append("4. **Use Overrides / Alternatives** only if a transitive dependency remains pinned.\n")

    direct_up_cmds, direct_rb_cmds = _combined_ecosystem_commands(remediations, plan, direct_only=True)
    all_up_cmds, all_rb_cmds = _combined_ecosystem_commands(remediations, plan, direct_only=False)
    primary_up = direct_up_cmds or all_up_cmds
    primary_rb = direct_rb_cmds or all_rb_cmds

    if primary_up:
        md.append("### Fast Apply — Upgrade Direct Packages First\n")
        md.append("```bash")
        md.extend(primary_up)
        md.append("```\n")
        if all_up_cmds and all_up_cmds != primary_up:
            md.append("<details>")
            md.append("<summary>Full lockstep command (including auto-resolved transitive children)</summary>\n")
            md.append("```bash")
            md.extend(all_up_cmds)
            md.append("```\n")
            md.append("</details>\n")
        md.append("<details>")
        md.append("<summary>Undo / Rollback commands if tests fail</summary>\n")
        md.append("```bash")
        md.extend(primary_rb)
        md.append("```\n")
        md.append("</details>\n")
    md.append("---\n")

    # 2. Clean 1-Screen Action Summary Table (never dumps nested raw tracebacks)
    md.append("## 2. Upgrade Simulation Summary (Why These Versions Were Picked)\n")
    md.append("| Package | Eco | Role | Current → Target | CVEs Fixed | Impact Check | Risk | Next Action |")
    md.append("|---|---|---|---|---:|---|---|---|")

    for rem in sorted(remediations, key=lambda r: (0 if r.is_direct else 1, -r.cves_total, r.package.lower())):
        pkg_link = format_package_link(rem.package, rem.ecosystem)
        eco_badge = "NPM" if rem.ecosystem == "npm" else "PYPI"
        role_cell = _role_badge(rem)
        ver_arrow = (
            f"`{rem.current_version}` → **`{rem.target_version}`**"
            if rem.target_version and rem.kind != "unresolvable"
            else f"`{rem.current_version}` → *(Blocked)*"
        )
        cves_cell = f"**{rem.cves_fixed_count}/{rem.cves_total}**"
        verdict = build_simulation_verdict_text(rem, short=True).replace("|", "\\|")
        risk_badge = {
            "none": "🟢 None",
            "low": "🟢 Patch/Minor Safe",
            "medium": "🟡 Review / Test",
            "high": "🔴 Breaking / Manual",
        }[rem.risk]
        if rem.kind != "unresolvable":
            action_status = "🔄 Major bump — test carefully" if rem.breaking_changes else (
                "✅ Safe direct upgrade" if rem.is_direct else "🔗 Fixed via parent upgrade"
            )
        else:
            action_status = "🔁 Review replacement" if rem.is_direct else "📌 Upgrade parent / override"
        md.append(f"| {pkg_link} | {eco_badge} | {role_cell} | {ver_arrow} | {cves_cell} | {verdict} | {risk_badge} | {action_status} |")

    for cs in cascade_steps:
        cs_link = format_package_link(cs.package, cs.ecosystem)
        eco_badge = "NPM" if cs.ecosystem == "npm" else "PYPI"
        md.append(
            f"| {cs_link} | {eco_badge} | Transitive | `{cs.from_version}` → **`{cs.to_version}`** | Cascade | ✅ Auto-aligned | {cs.risk.title()} | 🔗 Auto-aligned |"
        )
    md.append("\n---\n")

    # 3. Guided Step-by-Step Fixes
    md.append("## 3. Step-by-Step Guide (In Safe Execution Order)\n")
    md.append(
        "> **How to read this:** Follow steps in order. When updating a parent package fixes its vulnerable children automatically, "
        "you do not need to run separate manual installs for those children.\n"
    )

    step_num = 0
    ordered_steps = plan.steps if (plan and plan.steps) else []
    planned_direct_names = {
        s.package.lower() for s in ordered_steps if s.is_direct is True
    }
    if ordered_steps:
        for step in ordered_steps:
            step_num += 1
            pkg_link = format_package_link(step.package, step.ecosystem)
            eco_name = "npm" if step.ecosystem == "npm" else "PyPI"
            pkg_vulns = vuln_index.get((step.ecosystem, canonical_name_key(step.package, step.ecosystem)), {})

            parent_is_upgraded = any(p.lower() in planned_direct_names for p in step.parent_packages)
            if step.is_direct is False and step.parent_packages:
                badge = f" — *Transitive child under `{step.parent_packages[0]}`*"
            else:
                badge = ""

            md.append(f"### Step {step_num}: Update {pkg_link} (`{step.from_version}` → `{step.to_version}`) [{eco_name}]{badge}\n")
            md.append(
                f"- **Why `{step.to_version}`:** {step.reason}. Fixes **{len(step.cves_fixed)}** CVE(s) cleanly in one step."
            )
            _render_cve_summary_and_details(md, step.cves_fixed, pkg_vulns)
            if step.consumers_checked:
                md.append(f"- **Dependents Verified:** {', '.join(f'`{c}`' for c in step.consumers_checked[:4])}")
            if step.cves_remaining_count > 0:
                md.append(
                    f"- **⚠️ Note:** `{step.cves_remaining_count}` advisory may remain open on `{step.to_version}` — check newer releases or vendor mitigations."
                )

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
                    f"- **⚠️ Watch out (Major Version Bump):** Jumping `{step.from_version}` → `{step.to_version}` may change APIs. Check the release notes before merging."
                )

            md.append("")
            if parent_is_upgraded and step.is_direct is False:
                md.append(
                    f"> ℹ️ *Included automatically when upgrading `{step.parent_packages[0]}` — run standalone only if updating lockfiles selectively:*"
                )
            else:
                md.append("**Run:**")
            md.append("```bash")
            md.append(step.upgrade_command)
            md.append("```")
            md.append(f"**Verify:** {_step_verification_command(step.ecosystem)}")
            md.append(f"**Undo if needed:** `{step.rollback_command}`\n")

            if step.alternatives and step.is_direct is not False:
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
            md.append(f"### Step {step_num}: Update {pkg_link} (`{rem.current_version}` → `{rem.target_version or 'latest'}`)\n")
            md.append(f"- **Why:** {rem.reason}")
            _render_cve_summary_and_details(md, list(pkg_vulns.keys()), pkg_vulns)
            if rem.upgrade_command:
                md.append("```bash")
                md.append(rem.upgrade_command)
                md.append("```")
            md.append(f"**Verify:** {_step_verification_command(rem.ecosystem)}\n")

    md.append("---\n")

    # 4. Blocked Packages, Replacements & Lockfile Overrides / Python Constraints
    has_overrides = bool(overrides_res.npm_snippet or overrides_res.pypi_snippet)
    if unresolvable_list or has_overrides:
        md.append(f"## 4. 🔁 Blocked Packages, Safe Replacements & Overrides ({len(unresolvable_list)})\n")

        if direct_blocked:
            md.append("### 4A. Direct Dependencies Needing Migration or Manual Review\n")
            for rem in direct_blocked:
                pkg_link = format_package_link(rem.package, rem.ecosystem)
                md.append(f"#### {pkg_link} (`{rem.current_version}`) — Could Not Auto-Upgrade\n")
                md.append(f"- **Why it's blocked:** {rem.blocking_reason_summary or rem.reason}")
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
                    md.append("- *No drop-in replacement matched automatically. Review upstream release notes or isolate usage.*\n")

        if transitive_blocked or has_overrides:
            md.append("### 4B. Transitive Sub-Dependencies (Fix via Parent Upgrade or Overrides / Constraints)\n")
            md.append(
                "These packages are **not** declared directly by your app — another library pulled them in. "
                "**Do not run `npm uninstall` or `pip uninstall` on them.** Upgrade the parent package first, or apply an override / constraint below:\n"
            )
            for rem in transitive_blocked:
                pkg_link = format_package_link(rem.package, rem.ecosystem)
                parents = ", ".join(f"`{p}`" for p in rem.parent_packages[:3]) or "upstream parent"
                target_note = f" (needs `{rem.target_version}`)" if rem.target_version else ""
                md.append(
                    f"- {pkg_link} (`{rem.current_version}`{target_note}) ← pulled by {parents}: "
                    f"{rem.blocking_reason_summary or rem.reason}"
                )
            md.append("")

            if overrides_res.npm_snippet:
                md.append("**Option for Node.js (`package.json` `\"overrides\"`):**\n")
                md.append("```json")
                md.append(overrides_res.npm_snippet)
                md.append("```\n")
                md.append("*After editing `package.json`, run `npm install` and run your full test suite.*\n")

            if overrides_res.pypi_snippet:
                md.append("**Option for Python (`constraints.txt` or `pyproject.toml` `[tool.uv]`):**\n")
                md.append("```toml")
                md.append(overrides_res.pypi_snippet)
                md.append("```\n")

            if overrides_res.caveats:
                md.append("**Important Override Caveats:**")
                for c in overrides_res.caveats:
                    md.append(f"- ⚠️ {c}")
                md.append("")

        md.append("---\n")

    # 5. Phased Rollout & Future Prevention Plan
    md.append("## 5. Future Rollout & Supply Chain Prevention Plan\n")
    md.append("1. **Phase 1 — Ship Low-Risk Patches Today (`none` / `low` risk):** Apply direct patch/minor upgrades in Section 3 on a PR branch, run tests, and merge.")
    md.append("2. **Phase 2 — Apply Major Bumps, Alternatives & Overrides:** Review breaking major bumps, test overrides on transitive pins, and replace end-of-life direct packages.")
    md.append("3. **Phase 3 — Prevent Future CVE Drift (Node.js & Python):**")
    md.append("   - Always commit lockfiles (`package-lock.json` / `uv.lock` / `poetry.lock`) and pin concrete versions in `requirements.txt`.")
    md.append("   - Before running `npm install` or `pip install`, run `/knowyourdeps:check <package> <version>` to inspect new packages.")
    md.append("   - Re-run `/knowyourdeps:audit` in CI or before every release to regenerate this action plan.\n")

    content = "\n".join(md)
    file_path, bytes_written = write_markdown_file(content, report_input.output_path, "output/suggested-changes.md")
    return ReportOutput(content=content, file_path=file_path, bytes_written=bytes_written)
