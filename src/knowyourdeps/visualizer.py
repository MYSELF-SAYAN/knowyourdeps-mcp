"""Valid, sanitized Mermaid flowchart generators for supply-chain risk & remediation workflows (npm & PyPI)."""

import base64
import itertools
import json
import re
import zlib
from collections import deque
from pathlib import Path

import httpx

from knowyourdeps.graph import DepNode, build_dependency_graph, canonical_pkg_key
from knowyourdeps.models import (
    DependencyOriginsInput,
    FullDependencyMermaidInput,
    GenerateRemediationMermaidInput,
    GenerateVulnerabilityMermaidInput,
    MermaidDiagramOutput,
    PackageScanResult,
    PackageTarget,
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


def _sanitize_edge_label(raw: str) -> str:
    """Make an edge constraint label safe inside Mermaid `-->|"..."|` delimiters."""
    no_html = re.sub(r"<[^>]+>", " ", raw)
    # Replace pipe '|' (which splits edge delimiters in older Mermaid) and quotes/brackets
    cleaned = (
        no_html.replace('"', "'")
        .replace("||", " or ")
        .replace("|", " or ")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
    )
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    return (collapsed[:29] + "...") if len(collapsed) > 32 else collapsed


def build_mermaid_live_url(raw_mermaid: str, *, theme: str = "base") -> str:
    """Encode a Mermaid diagram into a 1-click `https://mermaid.live/edit#pako:...` URL."""
    payload = json.dumps(
        {
            "code": raw_mermaid,
            "mermaid": json.dumps({"theme": theme}, separators=(",", ":")),
            "autoSync": True,
            "updateDiagram": True,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    compressed = zlib.compress(payload, level=9)
    encoded = base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")
    return f"https://mermaid.live/edit#pako:{encoded}"


async def generate_full_dependency_mermaid(
    input_data: FullDependencyMermaidInput,
    client: httpx.AsyncClient | None = None,
) -> MermaidDiagramOutput:
    """Render a complete, visually styled Mermaid dependency graph including all transitive dependencies.

    Works directly from lockfiles, manifests, or single packages (without requiring a ScanResult) and
    optionally overlays CVE severity colors when `scan_result` is provided.
    """
    pkg_targets = list(input_data.packages or [])
    cve_overlay: dict[tuple[str, str], tuple[int, SeverityLevel]] = {}
    if input_data.scan_result:
        for sp in input_data.scan_result.packages:
            if not any(
                p.ecosystem == sp.ecosystem and canonical_pkg_key(p.name, p.ecosystem) == canonical_pkg_key(sp.name, sp.ecosystem)
                for p in pkg_targets
            ):
                pkg_targets.append(
                    PackageTarget(name=sp.name, version=sp.version, ecosystem=sp.ecosystem, group=sp.group)
                )
            active_cnt = _active_cve_count(sp)
            if sp.status == "vulnerable" and active_cnt > 0:
                cve_overlay[(sp.ecosystem, canonical_pkg_key(sp.name, sp.ecosystem))] = (
                    active_cnt,
                    _worst_severity(sp),
                )

    has_inputs = bool(pkg_targets or input_data.lockfile_content is not None or input_data.manifest_content is not None)
    graph = await build_dependency_graph(
        packages=pkg_targets or None,
        lockfile_content=input_data.lockfile_content,
        manifest_content=input_data.manifest_content,
        client=client if has_inputs else None,
        populate_from_registry=bool(client is not None and has_inputs),
        recursive=True,
        max_depth=input_data.max_depth,
    )

    # Identify starting direct nodes (depth = 1)
    direct_entries: list[tuple[str, str, str]] = []  # (node_key, dep_type, constraint)
    if graph.root_edges:
        for edge in graph.root_edges:
            if not input_data.include_dev and "dev" in (edge.dep_type or "").lower():
                continue
            dk = canonical_pkg_key(edge.dependency, edge.ecosystem)
            if dk in graph.nodes:
                direct_entries.append((dk, edge.dep_type, edge.constraint))
    else:
        for dk in sorted(graph.direct_keys()):
            n = graph.nodes.get(dk)
            if not n:
                continue
            if not input_data.include_dev and "dev" in (n.group or "").lower():
                continue
            direct_entries.append((dk, n.group, "*"))

    # Deduplicate direct_entries keeping first seen
    seen_direct: set[str] = set()
    clean_direct_entries: list[tuple[str, str, str]] = []
    for dk, dt, dc in direct_entries:
        if dk not in seen_direct:
            seen_direct.add(dk)
            clean_direct_entries.append((dk, dt, dc))

    # BFS over the graph up to max_depth and max_nodes
    budget = max(2, input_data.max_nodes - 1)
    kept_nodes: dict[str, DepNode] = {}
    node_depth: dict[str, int] = {}
    node_is_dev: dict[str, bool] = {}
    root_links: list[tuple[str, str]] = []  # (dst_key, constraint)
    pkg_links: list[tuple[str, str, str, bool]] = []  # (src_key, dst_key, constraint, is_cycle)
    in_degree: dict[str, int] = {}
    truncated = 0
    max_depth_rendered = 0

    queue: deque[tuple[str, int]] = deque()
    for dk, dt, dc in clean_direct_entries:
        if len(kept_nodes) >= budget:
            truncated += 1
            continue
        node = graph.nodes[dk]
        kept_nodes[dk] = node
        node_depth[dk] = 1
        node_is_dev[dk] = "dev" in (dt or "").lower() or "dev" in (node.group or "").lower()
        root_links.append((dk, dc))
        max_depth_rendered = max(max_depth_rendered, 1)
        queue.append((dk, 1))

    visited_edges: set[tuple[str, str]] = set()
    while queue:
        src_key, depth = queue.popleft()
        if depth >= input_data.max_depth:
            continue
        src_node = graph.nodes.get(src_key)
        if not src_node:
            continue

        for edge in src_node.edges_out:
            if not input_data.include_dev and "dev" in (edge.dep_type or "").lower():
                continue
            dst_key = canonical_pkg_key(edge.dependency, edge.ecosystem)
            dst_node = graph.nodes.get(dst_key)
            if not dst_node:
                continue
            if not input_data.include_dev and "dev" in (dst_node.group or "").lower():
                continue

            if dst_key not in kept_nodes:
                if len(kept_nodes) >= budget:
                    truncated += 1
                    continue
                kept_nodes[dst_key] = dst_node
                node_depth[dst_key] = depth + 1
                node_is_dev[dst_key] = "dev" in (dst_node.group or "").lower()
                max_depth_rendered = max(max_depth_rendered, depth + 1)
                queue.append((dst_key, depth + 1))

            if (src_key, dst_key) not in visited_edges:
                visited_edges.add((src_key, dst_key))
                is_cycle = node_depth.get(dst_key, depth + 1) <= depth and dst_key != src_key
                pkg_links.append((src_key, dst_key, edge.constraint, is_cycle))
                in_degree[dst_key] = in_degree.get(dst_key, 0) + 1

    # Also include private nested npm copies if within node budget
    nested_nodes: list[tuple[str, str, str, str, str]] = []  # (parent_key, nested_id, child_name, ver, spec)
    seen_nested: set[tuple[str, str, str]] = set()
    for p_name, c_name, c_ver, c_spec in graph.nested_copies:
        p_key = canonical_pkg_key(p_name, "npm")
        if p_key not in kept_nodes or (p_name, c_name, c_ver) in seen_nested:
            continue
        if len(kept_nodes) + len(nested_nodes) >= budget:
            truncated += 1
            continue
        seen_nested.add((p_name, c_name, c_ver))
        nested_id = sanitize_mermaid_id(f"nest_npm_{p_name}_{c_name}_{c_ver}")
        nested_nodes.append((p_key, nested_id, c_name, c_ver, c_spec))

    # Build Mermaid output with universal %%{init}%% theme & curved basis edges
    init_header = (
        f"%%{{init: {{'theme': '{input_data.theme}', "
        f"'flowchart': {{'curve': 'basis', 'nodeSpacing': 28, 'rankSpacing': 55}}}}}}%%"
    )
    lines: list[str] = [init_header, f"flowchart {input_data.direction}"]

    proj_lbl = sanitize_mermaid_label(input_data.project_name or "Your Project")
    lines.append(f'  app_root(["{proj_lbl}"]):::rootNode')

    node_id_map: dict[str, str] = {}
    used_node_ids: set[str] = {"app_root", "more_deps"}
    for idx, (dk, node) in enumerate(kept_nodes.items()):
        candidate_id = sanitize_mermaid_id(f"pkg_{node.ecosystem}_{node.name}")
        if candidate_id in used_node_ids:
            candidate_id = f"{candidate_id[:43]}_{idx}"
        used_node_ids.add(candidate_id)
        node_id_map[dk] = candidate_id

    def _render_node_decl(dk: str, indent: str = "  ") -> str:
        node = kept_nodes[dk]
        nid = node_id_map[dk]
        depth_val = node_depth.get(dk, 2)
        deg = in_degree.get(dk, 0)
        ver_str = f"@{node.installed_version}" if node.installed_version else ""
        cve_info = cve_overlay.get((node.ecosystem, dk))

        tags: list[str] = []
        if depth_val == 1:
            tags.append("dev" if node_is_dev.get(dk) else "direct")
        elif deg >= 2:
            tags.append(f"shared x{deg}")
        if cve_info:
            cnt, sev = cve_info
            tags.append(f"{cnt} {sev}")

        suffix = f" [{', '.join(tags)}]" if tags else ""
        lbl = sanitize_mermaid_label(f"{node.name}{ver_str}{suffix}")

        if cve_info:
            sev = cve_info[1]
            cls = "vulnCrit" if sev == "CRITICAL" else ("vulnHigh" if sev == "HIGH" else "vulnMed")
        elif depth_val == 1:
            cls = "devNode" if node_is_dev.get(dk) else "directNode"
        elif deg >= 2:
            cls = "hubNode"
        else:
            cls = "transNode"

        # Distinct shapes: hexagon for shared hubs, rounded parens for packages
        if deg >= 2 and depth_val > 1:
            return f'{indent}{nid}{{{{"{lbl}"}}}}:::{cls}'
        return f'{indent}{nid}("{lbl}"):::{cls}'

    if input_data.group_by == "ecosystem":
        npm_keys = [dk for dk, n in kept_nodes.items() if n.ecosystem == "npm"]
        pypi_keys = [dk for dk, n in kept_nodes.items() if n.ecosystem == "pypi"]
        if npm_keys:
            lines.append('  subgraph sg_npm["Node.js (npm)"]')
            for dk in npm_keys:
                lines.append(_render_node_decl(dk, "    "))
            for _pk, nid, cname, cver, _cs in nested_nodes:
                nlbl = sanitize_mermaid_label(f"{cname}@{cver} [nested]")
                lines.append(f'    {nid}("{nlbl}"):::nestedNode')
            lines.append("  end")
        if pypi_keys:
            lines.append('  subgraph sg_pypi["Python (PyPI)"]')
            for dk in pypi_keys:
                lines.append(_render_node_decl(dk, "    "))
            lines.append("  end")
    elif input_data.group_by == "layer":
        dir_keys = [dk for dk in kept_nodes if node_depth.get(dk, 2) == 1]
        tr_keys = [dk for dk in kept_nodes if node_depth.get(dk, 2) > 1]
        if dir_keys:
            lines.append('  subgraph sg_direct["Direct Dependencies"]')
            for dk in dir_keys:
                lines.append(_render_node_decl(dk, "    "))
            lines.append("  end")
        if tr_keys or nested_nodes:
            lines.append('  subgraph sg_transitive["Transitive Dependencies"]')
            for dk in tr_keys:
                lines.append(_render_node_decl(dk, "    "))
            for _pk, nid, cname, cver, _cs in nested_nodes:
                nlbl = sanitize_mermaid_label(f"{cname}@{cver} [nested]")
                lines.append(f'    {nid}("{nlbl}"):::nestedNode')
            lines.append("  end")
    else:
        for dk in kept_nodes:
            lines.append(_render_node_decl(dk, "  "))
        for _pk, nid, cname, cver, _cs in nested_nodes:
            nlbl = sanitize_mermaid_label(f"{cname}@{cver} [nested]")
            lines.append(f'  {nid}("{nlbl}"):::nestedNode')

    edges_rendered = 0
    for dk, spec in root_links:
        if dk not in node_id_map:
            continue
        if input_data.show_edge_constraints and spec and spec != "*":
            elbl = _sanitize_edge_label(spec)
            lines.append(f'  app_root -->|"{elbl}"| {node_id_map[dk]}')
        else:
            lines.append(f"  app_root --> {node_id_map[dk]}")
        edges_rendered += 1

    for src_k, dst_k, spec, is_cycle in pkg_links:
        if src_k not in node_id_map or dst_k not in node_id_map:
            continue
        if is_cycle:
            lines.append(f'  {node_id_map[src_k]} -.->|"cycle"| {node_id_map[dst_k]}')
        elif input_data.show_edge_constraints and spec and spec != "*":
            elbl = _sanitize_edge_label(spec)
            lines.append(f'  {node_id_map[src_k]} -->|"{elbl}"| {node_id_map[dst_k]}')
        else:
            lines.append(f"  {node_id_map[src_k]} --> {node_id_map[dst_k]}")
        edges_rendered += 1

    for p_key, nid, _cname, cver, _cs in nested_nodes:
        nlbl = _sanitize_edge_label(f"nested {cver}")
        lines.append(f'  {node_id_map[p_key]} -.->|"{nlbl}"| {nid}')
        edges_rendered += 1

    if truncated > 0:
        trunc_lbl = sanitize_mermaid_label(f"+{truncated} more transitive dependencies omitted")
        lines.append(f'  more_deps["{trunc_lbl}"]:::transNode')
        lines.append("  app_root -.-> more_deps")

    lines.extend(
        [
            "  classDef rootNode fill:#0f172a,stroke:#334155,color:#f8fafc",
            "  classDef directNode fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a",
            "  classDef devNode fill:#e2e8f0,stroke:#475569,color:#334155",
            "  classDef transNode fill:#f8fafc,stroke:#64748b,color:#1e293b",
            "  classDef hubNode fill:#ede9fe,stroke:#6d28d9,color:#4c1d95",
            "  classDef nestedNode fill:#ffedd5,stroke:#c2410c,color:#7c2d12",
            "  classDef vulnCrit fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d",
            "  classDef vulnHigh fill:#ffedd5,stroke:#ea580c,color:#7c2d12",
            "  classDef vulnMed fill:#fef9c3,stroke:#a16207,color:#713f12",
        ]
    )

    raw_mermaid = "\n".join(lines)
    mermaid_block = f"```mermaid\n{raw_mermaid}\n```"
    live_url = build_mermaid_live_url(raw_mermaid, theme=input_data.theme)
    direct_cnt = sum(1 for d in node_depth.values() if d == 1)
    trans_cnt = sum(1 for d in node_depth.values() if d > 1) + len(nested_nodes)
    total_nodes = 1 + len(kept_nodes) + len(nested_nodes) + (1 if truncated > 0 else 0)

    written_path: str | None = None
    if input_data.output_path:
        out_p = Path(input_data.output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        if out_p.suffix.lower() == ".md":
            content = (
                f"# {input_data.project_name} Dependency Graph\n\n"
                f"{mermaid_block}\n\n"
                f"[Open in Mermaid Live]({live_url})\n"
            )
        else:
            content = raw_mermaid + "\n"
        out_p.write_text(content, encoding="utf-8")
        written_path = str(out_p)

    return MermaidDiagramOutput(
        diagram_type="full_dependency_graph",
        raw_mermaid=raw_mermaid,
        mermaid_block=mermaid_block,
        nodes_rendered=total_nodes,
        truncated_count=truncated,
        edges_rendered=edges_rendered,
        max_depth_rendered=max_depth_rendered,
        mermaid_live_url=live_url,
        direct_nodes_count=direct_cnt,
        transitive_nodes_count=trans_cnt,
        file_path=written_path,
    )
