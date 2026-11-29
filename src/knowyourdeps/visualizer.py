"""Valid, sanitized Mermaid flowchart generators for supply-chain risk & remediation workflows (npm & PyPI)."""

import itertools
import re

from knowyourdeps.models import (
    DependencyOriginsInput,
    GenerateRemediationMermaidInput,
    GenerateVulnerabilityMermaidInput,
    MermaidDiagramOutput,
    PackageScanResult,
    SeverityLevel,
)
from knowyourdeps.origins import analyze_dependency_origins, origin_key, origins_lookup

_SEV_RANK: dict[SeverityLevel, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


def sanitize_mermaid_id(raw: str) -> str:
    """Produce a safe Mermaid identifier containing only ASCII letters, digits, and underscores."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip())
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"n_{cleaned}"
    return cleaned[:48]


def sanitize_mermaid_label(raw: str) -> str:
    """Escape characters that can break Mermaid quoted node labels (no HTML tags, no raw quotes)."""
    no_html = re.sub(r"<[^>]+>", " ", raw)
    # Replace double quotes, brackets, braces that confuse older Mermaid parsers
    escaped = no_html.replace('"', "'").replace("[", "(").replace("]", ")").replace("{", "(").replace("}", ")")
    return re.sub(r"\s+", " ", escaped).strip()


def _worst_severity(pkg: PackageScanResult) -> SeverityLevel:
    active = [v for v in pkg.vulnerabilities if v.affects_installed_version] or pkg.vulnerabilities
    if not active:
        return "UNKNOWN"
    return max((v.severity for v in active), key=lambda s: _SEV_RANK.get(s, 0))


def _active_cve_count(pkg: PackageScanResult) -> int:
    active = [v for v in pkg.vulnerabilities if v.affects_installed_version]
    return len(active) if active else len(pkg.vulnerabilities)


def _node_style_class(pkg: PackageScanResult) -> str:
    if pkg.status != "vulnerable":
        return "cleanPkg"
    sev = _worst_severity(pkg)
    if sev == "CRITICAL":
        return "vulnCrit"
    if sev == "HIGH":
        return "vulnHigh"
    return "vulnMed"


def generate_vulnerability_mermaid_sync(
    input_data: GenerateVulnerabilityMermaidInput,
    origins_res=None,
) -> MermaidDiagramOutput:
    """Build a GitHub/VS Code-compatible `flowchart LR` showing direct vs transitive CVE exposure."""
    orig_map = origins_lookup(origins_res)
    scan_map = {origin_key(p.name, p.ecosystem): p for p in input_data.scan_result.packages}
    step_targets: dict[str, str] = {}
    if input_data.upgrade_plan:
        for s in input_data.upgrade_plan.steps:
            step_targets[origin_key(s.package, s.ecosystem)] = s.to_version

    direct_pkgs: list[PackageScanResult] = []
    transitive_pkgs: list[PackageScanResult] = []

    for pkg in input_data.scan_result.packages:
        orig = orig_map.get(origin_key(pkg.name, pkg.ecosystem))
        is_direct = (
            orig.is_direct
            if orig is not None
            else (bool(pkg.is_direct) if pkg.is_direct is not None else True)
        )
        if is_direct:
            if pkg.status == "vulnerable" or input_data.include_clean_direct:
                direct_pkgs.append(pkg)
        elif pkg.status == "vulnerable":
            transitive_pkgs.append(pkg)

    # Prioritize vulnerable / high-severity items if capping at max_nodes
    direct_pkgs.sort(
        key=lambda p: (
            0 if p.status == "vulnerable" else 1,
            -_SEV_RANK.get(_worst_severity(p), 0),
            -_active_cve_count(p),
            p.name.lower(),
        )
    )
    transitive_pkgs.sort(
        key=lambda p: (
            -_SEV_RANK.get(_worst_severity(p), 0),
            -_active_cve_count(p),
            p.name.lower(),
        )
    )

    budget = max(4, input_data.max_nodes - 1)  # Reserve 1 slot for root node
    kept_direct: list[PackageScanResult] = []
    kept_transitive: list[PackageScanResult] = []
    truncated = 0

    # Keep all vulnerable direct packages first, then vulnerable transitive children, then clean direct
    vuln_direct = [p for p in direct_pkgs if p.status == "vulnerable"]
    clean_direct = [p for p in direct_pkgs if p.status != "vulnerable"]

    for p in vuln_direct:
        if len(kept_direct) + len(kept_transitive) < budget:
            kept_direct.append(p)
        else:
            truncated += 1

    for p in transitive_pkgs:
        if len(kept_direct) + len(kept_transitive) < budget:
            kept_transitive.append(p)
        else:
            truncated += 1

    for p in clean_direct:
        if len(kept_direct) + len(kept_transitive) < budget:
            kept_direct.append(p)
        else:
            truncated += 1

    lines: list[str] = [f"flowchart {input_data.direction}"]
    lines.append('  app_root(["Your Project"]):::rootApp')

    node_ids: dict[str, str] = {}

    def _pkg_node_id(eco_key: str) -> str:
        if eco_key not in node_ids:
            node_ids[eco_key] = sanitize_mermaid_id(f"pkg_{eco_key}")
        return node_ids[eco_key]

    def _format_pkg_label(pkg: PackageScanResult) -> str:
        count = _active_cve_count(pkg)
        sev = _worst_severity(pkg)
        target_v = step_targets.get(origin_key(pkg.name, pkg.ecosystem))
        if pkg.status == "vulnerable":
            fix_hint = f" -> {target_v}" if target_v else ""
            raw = f"{pkg.name}@{pkg.version} ({sev}, {count} CVE{'s' if count != 1 else ''}{fix_hint})"
        else:
            raw = f"{pkg.name}@{pkg.version} (Clean)"
        return sanitize_mermaid_label(raw)

    rendered_keys: set[str] = set()
    edges_added: set[tuple[str, str]] = set()

    def _emit_edge(src: str, dst: str) -> None:
        if (src, dst) not in edges_added:
            edges_added.add((src, dst))
            lines.append(f"  {src} --> {dst}")

    for pkg in kept_direct:
        ekey = origin_key(pkg.name, pkg.ecosystem)
        nid = _pkg_node_id(ekey)
        style_cls = _node_style_class(pkg)
        lines.append(f'  {nid}["{_format_pkg_label(pkg)}"]:::{style_cls}')
        _emit_edge("app_root", nid)
        rendered_keys.add(ekey)

    for pkg in kept_transitive:
        ekey = origin_key(pkg.name, pkg.ecosystem)
        nid = _pkg_node_id(ekey)
        style_cls = _node_style_class(pkg)
        lines.append(f'  {nid}["{_format_pkg_label(pkg)}"]:::{style_cls}')
        rendered_keys.add(ekey)

        orig = orig_map.get(ekey)
        parents = (orig.direct_parents if orig and orig.direct_parents else pkg.parent_packages)
        attached = False
        for parent_name in parents[:2]:
            p_ekey = origin_key(parent_name, pkg.ecosystem)
            if p_ekey in rendered_keys:
                _emit_edge(_pkg_node_id(p_ekey), nid)
                attached = True
            elif p_ekey in scan_map:
                # Emit missing direct parent stub cleanly
                p_pkg = scan_map[p_ekey]
                pnid = _pkg_node_id(p_ekey)
                lines.append(f'  {pnid}["{_format_pkg_label(p_pkg)}"]:::{_node_style_class(p_pkg)}')
                rendered_keys.add(p_ekey)
                _emit_edge("app_root", pnid)
                _emit_edge(pnid, nid)
                attached = True
        if not attached:
            _emit_edge("app_root", nid)

    if truncated > 0:
        trunc_label = sanitize_mermaid_label(f"+{truncated} more packages (see CSV)")
        lines.append(f'  more_pkgs["{trunc_label}"]:::cleanPkg')
        lines.append("  app_root -.-> more_pkgs")

    lines.extend(
        [
            "  classDef rootApp fill:#1e293b,stroke:#475569,color:#f8fafc",
            "  classDef vulnCrit fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d",
            "  classDef vulnHigh fill:#ffedd5,stroke:#c2410c,color:#7c2d12",
            "  classDef vulnMed fill:#fef9c3,stroke:#a16207,color:#713f12",
            "  classDef cleanPkg fill:#dcfce7,stroke:#15803d,color:#14532d",
        ]
    )

    raw_mermaid = "\n".join(lines)
    return MermaidDiagramOutput(
        diagram_type="vulnerability_tree",
        raw_mermaid=raw_mermaid,
        mermaid_block=f"```mermaid\n{raw_mermaid}\n```",
        nodes_rendered=len(rendered_keys) + 1 + (1 if truncated > 0 else 0),
        truncated_count=truncated,
        steps_count=0,
    )


async def generate_vulnerability_mermaid(
    input_data: GenerateVulnerabilityMermaidInput,
) -> MermaidDiagramOutput:
    """Async MCP entrypoint for generating a dependency supply-chain Mermaid flowchart."""
    origins_res = input_data.dependency_origins
    if origins_res is None and (input_data.lockfile_content is not None or input_data.manifest_content is not None):
        origins_res = await analyze_dependency_origins(
            DependencyOriginsInput(
                scan_result=input_data.scan_result,
                lockfile_content=input_data.lockfile_content,
                manifest_content=input_data.manifest_content,
                vulnerable_only=False,
            ),
            client=None,
        )
    return generate_vulnerability_mermaid_sync(input_data, origins_res=origins_res)


def generate_remediation_mermaid(input_data: GenerateRemediationMermaidInput) -> MermaidDiagramOutput:
    """Build a crisp junior-dev `flowchart TD` showing prioritized safe upgrade, parent, override & verify steps."""
    plan = input_data.upgrade_plan
    orig_map = origins_lookup(input_data.dependency_origins)
    vuln_total = len(input_data.scan_result.vulnerable_packages)
    cve_total = input_data.scan_result.total_vulnerabilities

    lines: list[str] = [f"flowchart {input_data.direction}"]
    start_label = sanitize_mermaid_label(f"Current Project: {vuln_total} Vulnerable Packages ({cve_total} Advisories)")
    lines.append(f'  start(["{start_label}"]):::startState')

    if vuln_total == 0:
        lines.append('  clean(["No Action Needed: 0 Open Vulnerabilities"]):::doneState')
        lines.append("  start --> clean")
        raw = "\n".join(lines)
        return MermaidDiagramOutput(
            diagram_type="remediation_flow",
            raw_mermaid=raw,
            mermaid_block=f"```mermaid\n{raw}\n```",
            nodes_rendered=2,
            steps_count=0,
        )

    direct_safe: list[str] = []
    direct_breaking: list[str] = []
    healed_transitive: list[str] = []
    parent_healers: set[str] = set()
    manual_direct: list[str] = []
    override_pkgs: list[str] = []

    if plan:
        for step in plan.steps:
            orig = orig_map.get(origin_key(step.package, step.ecosystem))
            is_dir = step.is_direct if step.is_direct is not None else (orig.is_direct if orig else True)
            if is_dir:
                if step.breaking_changes:
                    direct_breaking.append(f"{step.package} -> {step.to_version}")
                else:
                    direct_safe.append(f"{step.package} -> {step.to_version}")
            else:
                healed_transitive.append(step.package)
                for p in (step.parent_packages or (orig.direct_parents if orig else [])):
                    parent_healers.add(p)

        for unres in plan.unresolvable:
            orig = orig_map.get(origin_key(unres.package, unres.ecosystem))
            is_dir = unres.is_direct if unres.is_direct is not None else (orig.is_direct if orig else True)
            if is_dir:
                manual_direct.append(unres.package)
            else:
                override_pkgs.append(unres.package)
    else:
        for pkg in input_data.scan_result.packages:
            if pkg.status != "vulnerable":
                continue
            orig = orig_map.get(origin_key(pkg.name, pkg.ecosystem))
            is_dir = orig.is_direct if orig else (bool(pkg.is_direct) if pkg.is_direct is not None else True)
            if is_dir:
                direct_safe.append(pkg.name)
            else:
                override_pkgs.append(pkg.name)

    if input_data.override_resolutions and input_data.override_resolutions.items:
        override_pkgs = sorted({*override_pkgs, *(it.package for it in input_data.override_resolutions.items)})

    chain_nodes: list[str] = ["start"]
    step_num = 1

    if direct_safe:
        sample = ", ".join(direct_safe[:3])
        extra = f" (+{len(direct_safe) - 3} more)" if len(direct_safe) > 3 else ""
        lbl = sanitize_mermaid_label(f"Step {step_num}: Safe Non-Breaking Upgrades ({sample}{extra})")
        nid = f"step_{step_num}_safe"
        lines.append(f'  {nid}["{lbl}"]:::safeStep')
        chain_nodes.append(nid)
        step_num += 1

    if healed_transitive:
        parent_lbl = ", ".join(sorted(parent_healers)[:3]) or "parent packages"
        lbl = sanitize_mermaid_label(
            f"Step {step_num}: Heal Sub-Trees via {parent_lbl} (fixes {len(healed_transitive)} child pkgs)"
        )
        nid = f"step_{step_num}_tree"
        lines.append(f'  {nid}["{lbl}"]:::safeStep')
        chain_nodes.append(nid)
        step_num += 1

    if override_pkgs:
        sample = ", ".join(override_pkgs[:3])
        extra = f" (+{len(override_pkgs) - 3} more)" if len(override_pkgs) > 3 else ""
        lbl = sanitize_mermaid_label(f"Step {step_num}: Apply Overrides or Constraints ({sample}{extra})")
        nid = f"step_{step_num}_override"
        lines.append(f'  {nid}["{lbl}"]:::warnStep')
        chain_nodes.append(nid)
        step_num += 1

    if direct_breaking or manual_direct:
        combined_review = direct_breaking + manual_direct
        sample = ", ".join(combined_review[:3])
        extra = f" (+{len(combined_review) - 3} more)" if len(combined_review) > 3 else ""
        lbl = sanitize_mermaid_label(f"Step {step_num}: Review Major Bumps or Alternatives ({sample}{extra})")
        nid = f"step_{step_num}_major"
        lines.append(f'  {nid}["{lbl}"]:::reviewStep')
        chain_nodes.append(nid)
        step_num += 1

    lines.append('  verify["Run Project Test Suite & Smoke Tests"]:::verifyStep')
    lines.append('  reaudit(["Re-Run Vulnerability Audit -> 0 Critical/High CVEs"]):::doneState')
    chain_nodes.extend(["verify", "reaudit"])

    for a, b in itertools.pairwise(chain_nodes):
        lines.append(f"  {a} --> {b}")

    lines.extend(
        [
            "  classDef startState fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d",
            "  classDef safeStep fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a",
            "  classDef warnStep fill:#ffedd5,stroke:#c2410c,color:#7c2d12",
            "  classDef reviewStep fill:#fef9c3,stroke:#a16207,color:#713f12",
            "  classDef verifyStep fill:#f3e8ff,stroke:#7e22ce,color:#581c87",
            "  classDef doneState fill:#dcfce7,stroke:#15803d,color:#14532d",
        ]
    )

    raw_mermaid = "\n".join(lines)
    return MermaidDiagramOutput(
        diagram_type="remediation_flow",
        raw_mermaid=raw_mermaid,
        mermaid_block=f"```mermaid\n{raw_mermaid}\n```",
        nodes_rendered=len(chain_nodes),
        steps_count=step_num - 1,
    )


def generate_install_preview_mermaid(
    target_pkg: str,
    resolved_version: str,
    ecosystem: str,
    nodes: list,
    edge_pairs: list[tuple[str, str]],
    *,
    max_nodes: int = 30,
) -> MermaidDiagramOutput:
    """Render a sanitized `flowchart LR` showing the multi-hop install tree, placements, conflicts, and CVEs."""
    lines: list[str] = ["flowchart LR"]
    lines.append('  app_root(["Your Project"]):::rootApp')

    style_map = {
        "target": "targetPkg",
        "reused_existing": "reusedPkg",
        "upgraded_existing": "warnPkg",
        "nested_duplicate": "warnPkg",
        "peer_conflict": "conflictPkg",
        "resolution_conflict": "conflictPkg",
    }

    sorted_nodes = sorted(
        nodes,
        key=lambda n: (
            n.depth,
            0 if n.conflicts_with else (1 if n.cve_count > 0 else 2),
            n.name.lower(),
        ),
    )

    kept = sorted_nodes[: max(2, max_nodes - 1)]
    truncated = max(0, len(sorted_nodes) - len(kept))
    kept_keys = {(n.ecosystem, n.name.lower()) for n in kept}

    node_id_map: dict[tuple[str, str], str] = {}
    for n in kept:
        k = (n.ecosystem, n.name.lower())
        nid = sanitize_mermaid_id(f"prev_{n.ecosystem}_{n.name}")
        node_id_map[k] = nid
        ver_lbl = n.resolved_version or n.constraint
        tags: list[str] = []
        if n.placement == "reused_existing":
            tags.append("reused")
        elif n.placement == "upgraded_existing":
            tags.append("upgraded")
        elif n.placement == "nested_duplicate":
            tags.append("nested copy")
        elif n.placement in ("peer_conflict", "resolution_conflict"):
            tags.append("CONFLICT")
        elif n.placement == "peer_auto_install":
            tags.append("peer")
        if n.cve_count > 0:
            tags.append(f"{n.cve_count} CVE{'s' if n.cve_count != 1 else ''}")

        suffix = f" [{', '.join(tags)}]" if tags else ""
        lbl = sanitize_mermaid_label(f"{n.name}@{ver_lbl}{suffix}")
        if n.conflicts_with:
            cls = "conflictPkg"
        elif n.cve_count > 0:
            cls = "cvePkg"
        else:
            cls = style_map.get(n.placement, "newPkg")
        lines.append(f'  {nid}["{lbl}"]:::{cls}')

    root_k = (ecosystem, target_pkg.lower())
    if root_k in node_id_map:
        lines.append(f"  app_root --> {node_id_map[root_k]}")

    emitted_edges: set[tuple[str, str]] = set()
    for src_name, dst_name in edge_pairs:
        sk = (ecosystem, src_name.lower())
        dk = (ecosystem, dst_name.lower())
        if sk in kept_keys and dk in kept_keys:
            pair = (node_id_map[sk], node_id_map[dk])
            if pair not in emitted_edges and pair[0] != pair[1]:
                emitted_edges.add(pair)
                lines.append(f"  {pair[0]} --> {pair[1]}")

    if truncated > 0:
        trunc_lbl = sanitize_mermaid_label(f"+{truncated} deeper dependencies omitted")
        lines.append(f'  prev_more["{trunc_lbl}"]:::newPkg')
        if root_k in node_id_map:
            lines.append(f"  {node_id_map[root_k]} -.-> prev_more")

    lines.extend(
        [
            "  classDef rootApp fill:#1e293b,stroke:#475569,color:#f8fafc",
            "  classDef targetPkg fill:#2563eb,stroke:#1d4ed8,color:#ffffff",
            "  classDef newPkg fill:#dcfce7,stroke:#15803d,color:#14532d",
            "  classDef reusedPkg fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e",
            "  classDef warnPkg fill:#ffedd5,stroke:#c2410c,color:#7c2d12",
            "  classDef cvePkg fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d",
            "  classDef conflictPkg fill:#fecaca,stroke:#991b1b,color:#450a0a",
        ]
    )

    raw_mermaid = "\n".join(lines)
    return MermaidDiagramOutput(
        diagram_type="install_preview",
        raw_mermaid=raw_mermaid,
        mermaid_block=f"```mermaid\n{raw_mermaid}\n```",
        nodes_rendered=len(kept) + 1 + (1 if truncated > 0 else 0),
        truncated_count=truncated,
    )
