"""Security knowledge graph: persistent edges, exposure paths and blast radius."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import Asset, Control, Finding, GraphEdge, RemediationProposal, Tenant, utcnow


def _add(edges: list[GraphEdge], tenant_id: int, source: tuple[str, str, str], target: tuple[str, str, str], relation: str, origin: str = "observed", source_name: str = "RAT Flea CoadBeat correlation engine", confidence: float = 1.0) -> None:
    if source[0] == target[0] and source[1] == target[1]:
        return
    edges.append(
        GraphEdge(
            tenant_id=tenant_id,
            source_key=source[0],
            source_type=source[1],
            source_label=source[2],
            target_key=target[0],
            target_type=target[1],
            target_label=target[2],
            relation=relation,
            origin=origin,
            source=source_name,
            confidence=round(confidence, 2),
            created_at=utcnow(),
        )
    )


def sync_graph(db: Session, tenant_id: int) -> int:
    """Rebuild stored edges from current tenant records. Every edge carries provenance."""
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        return 0
    db.execute(delete(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == tenant_id).order_by(Asset.id)).all())
    asset_by_name = {a.name: a for a in assets}
    findings = list(db.scalars(select(Finding).where(Finding.tenant_id == tenant_id).order_by(Finding.id)).all())
    controls = list(db.scalars(select(Control).where(Control.tenant_id == tenant_id)).all())
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tenant_id)).all())
    edges: list[GraphEdge] = []
    org = (f"org:{tenant.id}", "organization", tenant.name)

    for asset in assets:
        node = (f"asset:{asset.id}", "asset", asset.name)
        _add(edges, tenant_id, org, node, "owns", source_name="Asset inventory", confidence=asset.confidence)
        meta = asset.metadata_json or {}
        if asset.internet_exposed:
            _add(edges, tenant_id, (f"internet:{tenant.id}", "internet", "Internet"), node, "exposes", source_name="Exposure observation", confidence=0.9)
        if asset.data_classification:
            data_label = str(meta.get("data_name") or f"{asset.data_classification.title()} data for {asset.business_process or asset.name}")
            data_node = (f"data:{asset.id}:{asset.data_classification.lower()}", "data", data_label)
            _add(edges, tenant_id, node, data_node, "stores", source_name="Data classification record", confidence=0.9)
        for scope in asset.regulatory_scope or []:
            _add(edges, tenant_id, node, (f"compliance:{scope}", "compliance_requirement", scope), "subject_to", origin="derived", source_name="Regulatory scope mapping", confidence=0.85)
        for target_name in meta.get("routes_to", []) or []:
            target = asset_by_name.get(target_name)
            if target:
                _add(edges, tenant_id, node, (f"asset:{target.id}", "asset", target.name), "network_path", source_name="Network route observation", confidence=0.9)
        for target_name in meta.get("can_access", []) or []:
            target = asset_by_name.get(target_name)
            if target:
                _add(edges, tenant_id, node, (f"asset:{target.id}", "asset", target.name), "can_access", source_name="IAM and permission observation", confidence=0.9)

    for finding in findings:
        if finding.status in {"resolved", "false_positive"}:
            continue
        asset = next((a for a in assets if a.id == finding.asset_id), None)
        if asset is None:
            continue
        f_node = (f"finding:{finding.id}", "finding", f"{finding.code} · {finding.title}")
        _add(edges, tenant_id, (f"asset:{asset.id}", "asset", asset.name), f_node, "has_finding", source_name=f"Finding source: {finding.source}", confidence=finding.risk_confidence / 100 if finding.risk_confidence is not None else 0.7)
        vuln_label = finding.cve or finding.cwe or finding.title
        _add(edges, tenant_id, f_node, (f"vulnerability:{vuln_label}", "vulnerability", vuln_label), "is_instance_of", origin="derived", source_name="CVE/CWE correlation", confidence=0.95 if finding.cve else 0.7)
        for prop in proposals:
            if prop.finding_id == finding.id and prop.status not in {"rejected", "recommendation_only"}:
                _add(edges, tenant_id, f_node, (f"remediation:{prop.id}", "remediation", prop.title), "mitigated_by", origin="derived", source_name="Remediation proposal", confidence=0.8)

    for control in controls:
        if control.asset_id is None:
            continue
        asset = next((a for a in assets if a.id == control.asset_id), None)
        if asset:
            _add(edges, tenant_id, (f"control:{control.id}", "control", control.name), (f"asset:{asset.id}", "asset", asset.name), "protects", source_name=f"Control source: {control.source}", confidence=control.effectiveness / 100)

    db.add_all(edges)
    db.flush()
    return len(edges)


def get_graph(db: Session, tenant_id: int) -> dict[str, Any]:
    edges = list(db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id).order_by(GraphEdge.id)).all())
    if not edges:
        sync_graph(db, tenant_id)
        edges = list(db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id).order_by(GraphEdge.id)).all())
    findings = {f"finding:{f.id}": f for f in db.scalars(select(Finding).where(Finding.tenant_id == tenant_id)).all()}
    assets = {f"asset:{a.id}": a for a in db.scalars(select(Asset).where(Asset.tenant_id == tenant_id)).all()}
    nodes: dict[str, dict[str, Any]] = {}
    for edge in edges:
        for key, ntype, label in ((edge.source_key, edge.source_type, edge.source_label), (edge.target_key, edge.target_type, edge.target_label)):
            if key not in nodes:
                node: dict[str, Any] = {"id": key, "type": ntype, "label": label}
                if key in findings:
                    f = findings[key]
                    node.update({"risk_score": f.risk_score, "risk_category": f.risk_category, "status": f.status, "finding_id": f.id, "severity": f.original_severity})
                elif key in assets:
                    a = assets[key]
                    node.update({"asset_id": a.id, "criticality": a.criticality, "internet_exposed": a.internet_exposed, "cloud": a.cloud_provider})
                nodes[key] = node
    edge_list = [
        {
            "id": e.id,
            "source": e.source_key,
            "target": e.target_key,
            "relation": e.relation,
            "origin": e.origin,
            "source_system": e.source,
            "confidence": e.confidence,
            "observed_at": e.created_at.isoformat(),
        }
        for e in edges
    ]
    type_counts: dict[str, int] = defaultdict(int)
    for node in nodes.values():
        type_counts[node["type"]] += 1
    return {"nodes": list(nodes.values()), "edges": edge_list, "summary": {"nodes": len(nodes), "edges": len(edge_list), "types": dict(type_counts)}}


def _edge_maps(edges: list[GraphEdge]):
    by_source: dict[str, list[GraphEdge]] = defaultdict(list)
    node_index: dict[str, tuple[str, str]] = {}
    for edge in edges:
        by_source[edge.source_key].append(edge)
        node_index[edge.source_key] = (edge.source_type, edge.source_label)
        node_index[edge.target_key] = (edge.target_type, edge.target_label)
    return by_source, node_index


def attack_paths(db: Session, tenant_id: int) -> list[dict[str, Any]]:
    edges = list(db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id).order_by(GraphEdge.id)).all())
    if not edges:
        sync_graph(db, tenant_id)
        edges = list(db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id).order_by(GraphEdge.id)).all())
    by_source, node_index = _edge_maps(edges)
    assets = {f"asset:{a.id}": a for a in db.scalars(select(Asset).where(Asset.tenant_id == tenant_id)).all()}
    findings = {f"finding:{f.id}": f for f in db.scalars(select(Finding).where(Finding.tenant_id == tenant_id)).all()}
    proposals = list(db.scalars(select(RemediationProposal).where(RemediationProposal.tenant_id == tenant_id)).all())
    paths: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    def step(key: str, relation: str | None = None, confidence: float | None = None) -> dict[str, Any]:
        ntype, label = node_index.get(key, ("unknown", key))
        item: dict[str, Any] = {"key": key, "type": ntype, "label": label}
        if relation:
            item["relation"] = relation
        if confidence is not None:
            item["confidence"] = confidence
        return item

    def trace(start_key: str, start_steps: list[dict[str, Any]], entry_label: str) -> None:
        queue: deque[tuple[str, list[dict[str, Any]], int]] = deque([(start_key, start_steps, 0)])
        visited = {start_key}
        while queue:
            key, steps, depth = queue.popleft()
            for edge in by_source.get(key, []):
                if edge.relation == "has_finding" and edge.target_key in findings:
                    finding = findings[edge.target_key]
                    if finding.status in {"resolved", "false_positive"} or finding.risk_score is None or finding.risk_score < 55:
                        continue
                    signature = (finding.id, steps[0]["key"])
                    if signature in seen:
                        continue
                    seen.add(signature)
                    chain = steps + [step(edge.target_key, "has_finding", edge.confidence)]
                    # Add the data node(s) reachable from the finding's asset.
                    data_steps = [step(e.target_key, e.relation, e.confidence) for e in by_source.get(edge.source_key, []) if e.target_type == "data"]
                    chain.extend(data_steps)
                    path_assets = [assets[s["key"]] for s in chain if s["key"] in assets]
                    data_classes = sorted({a.data_classification for a in path_assets if a.data_classification})
                    matching = [p for p in proposals if p.finding_id == finding.id and p.status not in {"rejected"}]
                    paths.append(
                        {
                            "id": f"path-{finding.id}-{len(paths) + 1}",
                            "title": f"{entry_label} → {finding.title}",
                            "finding_id": finding.id,
                            "finding_code": finding.code,
                            "asset_id": finding.asset_id,
                            "risk_score": finding.risk_score,
                            "risk_category": finding.risk_category,
                            "origin": steps[0]["type"],
                            "steps": chain,
                            "hop_count": max(0, len([s for s in chain if s["type"] == "asset"]) - 1),
                            "blast_radius": {
                                "assets": len({a.id for a in path_assets}),
                                "data_classes": data_classes,
                                "business_processes": sorted({a.business_process for a in path_assets if a.business_process}),
                            },
                            "business_impact": f"An attacker on this path could reach {assets[f'asset:{finding.asset_id}'].name} ({assets[f'asset:{finding.asset_id}'].business_process or 'business process not mapped'}).",
                            "remediation_proposal_id": matching[-1].id if matching else None,
                            "remediation_status": matching[-1].status if matching else "not_proposed",
                        }
                    )
                elif edge.relation == "network_path" and depth < 3 and edge.target_key not in visited:
                    visited.add(edge.target_key)
                    queue.append((edge.target_key, steps + [step(edge.source_key), step(edge.target_key, "network_path", edge.confidence)], depth + 1))

    for edge in edges:
        if edge.relation == "exposes":
            trace(edge.target_key, [step(edge.source_key), step(edge.target_key, "exposes", edge.confidence)], "Internet")
    for edge in edges:
        if edge.relation == "can_access" and node_index.get(edge.source_key, ("", ""))[0] == "asset":
            source_asset = assets.get(edge.source_key)
            if source_asset and source_asset.asset_type == "identity":
                trace(edge.target_key, [step(edge.source_key), step(edge.target_key, "can_access", edge.confidence)], f"Identity {edge.source_label}")
    paths.sort(key=lambda p: (-(p["risk_score"] or 0), p["id"]))
    return paths
