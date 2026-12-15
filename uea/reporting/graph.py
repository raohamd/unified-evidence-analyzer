"""Relationship graph: which accounts and indicators connect the evidence items.

Three columns, read left to right:

    user accounts  ->  evidence items (devices)  ->  indicators (IOCs)

A line means "this account / indicator appears in events on this device". Thicker lines
mean more events. Indicators shown are those seen on two or more devices first, then the
most frequent ones. Output is plain SVG, used by the HTML report and the GUI's Graph tab.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from html import escape

from uea.core.artifact import Artifact
from uea.reporting.intel import IOC, correlate, extract_iocs

KIND_COLORS = {"user": "#2f5d3a", "exhibit": "#0f2a44", "ioc": "#6b2f8f", "linked": "#9b1c1c"}


@dataclass
class Node:
    key: str
    label: str
    kind: str          # "user", "exhibit" or "ioc"
    detail: str = ""
    linked: bool = False


@dataclass
class Edge:
    a: str
    b: str
    weight: int


@dataclass
class Graph:
    users: list[Node]
    exhibits: list[Node]
    iocs: list[Node]
    edges: list[Edge]

    @property
    def empty(self) -> bool:
        return not self.exhibits

    def rows(self) -> list[tuple[str, str, int]]:
        """(from label, to label, events) for a plain table (PDF/Word)."""
        names = {n.key: n.label for n in self.users + self.exhibits + self.iocs}
        return [(names[e.a], names[e.b], e.weight) for e in self.edges]


def build_graph(artifacts: list[Artifact], evidence: list[dict] | None = None,
                iocs: list[IOC] | None = None, max_users: int = 10,
                max_iocs: int = 14) -> Graph:
    iocs = extract_iocs(artifacts) if iocs is None else iocs
    by_id = {a.artifact_id: a for a in artifacts}
    ev_info = {e["evidence_id"]: e for e in evidence or []}

    ev_counts = Counter(a.evidence_id for a in artifacts)
    exhibits = []
    for ev, n in sorted(ev_counts.items()):
        info = ev_info.get(ev, {})
        path = str(info.get("path") or "")
        name = path.replace("\\", "/").rsplit("/", 1)[-1] if path else ""
        detail = f"{info.get('kind') or ''} {name}".strip() or f"{n} events"
        exhibits.append(Node(f"ev:{ev}", ev, "exhibit", detail))

    user_edges = Counter((a.user, a.evidence_id) for a in artifacts if a.user)
    user_totals = Counter(a.user for a in artifacts if a.user)
    users = [Node(f"user:{u}", u, "user", f"{n} events")
             for u, n in user_totals.most_common(max_users)]
    keep_users = {n.label for n in users}

    linked = {(i.kind, i.value) for i in correlate(artifacts, iocs)}
    candidates = [i for i in iocs if i.kind != "account"]
    candidates.sort(key=lambda i: ((i.kind, i.value) not in linked, -len(i.evidence_ids),
                                   -i.count))
    chosen = candidates[:max_iocs]
    ioc_nodes = [Node(f"ioc:{i.kind}:{i.value}", i.display, "ioc", i.label,
                      (i.kind, i.value) in linked) for i in chosen]

    edges = [Edge(f"user:{u}", f"ev:{ev}", n) for (u, ev), n in sorted(user_edges.items())
             if u in keep_users]
    for i, node in zip(chosen, ioc_nodes, strict=True):
        per_ev = Counter(by_id[x].evidence_id for x in i.artifact_ids if x in by_id)
        edges += [Edge(f"ev:{ev}", node.key, n) for ev, n in sorted(per_ev.items())]
    return Graph(users, exhibits, ioc_nodes, edges)


def graph_svg(g: Graph, width: int = 1000) -> str:
    """Draw the graph as an SVG string (empty string if there is nothing to draw)."""
    if g.empty:
        return ""
    row_h, top, node_h = 40, 46, 26
    col_w = 230
    xs = {"user": 20, "exhibit": (width - col_w) // 2, "ioc": width - col_w - 20}
    columns = {"user": g.users, "exhibit": g.exhibits, "ioc": g.iocs}
    tallest = max(len(c) for c in columns.values())
    height = top + tallest * row_h + 20
    pos: dict[str, tuple[float, float]] = {}
    for kind, nodes in columns.items():
        offset = top + (tallest - len(nodes)) * row_h / 2
        for i, n in enumerate(nodes):
            pos[n.key] = (xs[kind], offset + i * row_h)

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
           f'width="{width}" height="{height}" role="img" aria-label="Relationship graph" '
           f'font-family="Segoe UI, Arial, sans-serif" font-size="12">',
           # exact sizes: Qt's SVG renderer ignores "100%" here
           f'<rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff"/>']
    for kind, title in (("user", "User accounts"), ("exhibit", "Evidence items"),
                        ("ioc", "Indicators")):
        out.append(f'<text x="{xs[kind] + col_w / 2}" y="22" text-anchor="middle" '
                   f'font-weight="bold" fill="#33404d">{title}</text>')
    for e in g.edges:
        if e.a not in pos or e.b not in pos:
            continue
        x1, y1 = pos[e.a][0] + col_w, pos[e.a][1] + node_h / 2
        x2, y2 = pos[e.b][0], pos[e.b][1] + node_h / 2
        mid = (x1 + x2) / 2
        w = 1 + math.log2(e.weight)
        out.append(f'<path d="M{x1:.0f},{y1:.0f} C{mid:.0f},{y1:.0f} {mid:.0f},{y2:.0f} '
                   f'{x2:.0f},{y2:.0f}" fill="none" stroke="#8a96a3" stroke-opacity="0.7" '
                   f'stroke-width="{w:.1f}"><title>{e.weight} event(s)</title></path>')
    for nodes in columns.values():
        for n in nodes:
            x, y = pos[n.key]
            color = KIND_COLORS["linked"] if n.linked else KIND_COLORS[n.kind]
            label = n.label if len(n.label) <= 30 else n.label[:29] + "…"
            tip = f"{n.label} ({n.detail})" + (" – seen on 2+ devices" if n.linked else "")
            out.append(f'<g><title>{escape(tip)}</title>'
                       f'<rect x="{x}" y="{y:.0f}" width="{col_w}" height="{node_h}" rx="6" '
                       f'fill="{color}"/>'
                       f'<text x="{x + 10}" y="{y + 17:.0f}" fill="#ffffff">{escape(label)}'
                       f'</text></g>')
    out.append("</svg>")
    return "".join(out)
