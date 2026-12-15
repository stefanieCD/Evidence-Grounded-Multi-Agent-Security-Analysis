"""Knowledge graph projected from sealed records.

Nodes and edges cite evidence already stored on the analysis or run. An edge
records a relation written in that material. It is not an intrusion, a same-asset
claim, or a new detection. Nothing here accepts model prose as a node.
"""
import hashlib
import ipaddress

MAX_NODES, MAX_EDGES, MAX_CITES = 800, 1500, 24
NOTE = "节点和边都从已经封存的记录投影。边表示材料里写下的关系，不是攻击结论。相同 IP 不是同一台电脑。模型文字不能往图里加节点。"


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


class _Graph:
    def __init__(self):
        self.nodes, self.edges = {}, {}
        self.omitted_nodes = self.omitted_edges = 0

    def node(self, kind, key, label, evidence_id=None, line=None):
        ident = kind + "-" + _digest(kind + "|" + key)
        if ident not in self.nodes:
            if len(self.nodes) >= MAX_NODES:
                self.omitted_nodes += 1
                return None
            self.nodes[ident] = {"id": ident, "kind": kind, "key": key, "label": label,
                                 "evidence_ids": [], "line_ids": []}
        item = self.nodes[ident]
        if evidence_id and evidence_id not in item["evidence_ids"] and len(item["evidence_ids"]) < MAX_CITES:
            item["evidence_ids"].append(evidence_id)
        if isinstance(line, int) and line not in item["line_ids"] and len(item["line_ids"]) < MAX_CITES:
            item["line_ids"].append(line)
        return ident

    def edge(self, kind, source, target, evidence_id=None, line=None):
        if not source or not target or source not in self.nodes or target not in self.nodes:
            return None
        ident = "R-" + _digest(kind + "|" + source + "|" + target)
        if ident not in self.edges:
            if len(self.edges) >= MAX_EDGES:
                self.omitted_edges += 1
                return None
            self.edges[ident] = {"id": ident, "kind": kind, "source": source, "target": target,
                                 "assessment": "recorded", "evidence_ids": [], "line_ids": []}
        item = self.edges[ident]
        if evidence_id and evidence_id not in item["evidence_ids"] and len(item["evidence_ids"]) < MAX_CITES:
            item["evidence_ids"].append(evidence_id)
        if isinstance(line, int) and line not in item["line_ids"] and len(item["line_ids"]) < MAX_CITES:
            item["line_ids"].append(line)
        return ident

    def export(self):
        nodes = sorted(self.nodes.values(), key=lambda item: item["id"])
        edges = sorted(self.edges.values(), key=lambda item: item["id"])
        return {"schema": "agentguard.knowledge_graph.v1", "assessment": "recorded",
                "note": NOTE, "counts": {"nodes": len(nodes), "edges": len(edges),
                                         "omitted_nodes": self.omitted_nodes, "omitted_edges": self.omitted_edges},
                "nodes": nodes, "edges": edges}


def _auth_record(graph, host, user, address, result, evidence_id, line=None):
    ip = _ip(address)
    if not host or not user or not ip or result not in ("success", "failure"):
        return
    host_id = graph.node("host", host.casefold(), host, evidence_id, line)
    account = graph.node("account", host.casefold() + "|" + user, user + "@" + host, evidence_id, line)
    ip_id = graph.node("ip", ip, ip, evidence_id, line)
    graph.edge("account_on_host", account, host_id, evidence_id, line)
    graph.edge("success_from" if result == "success" else "failure_from", account, ip_id, evidence_id, line)


def _config(graph, content, evidence_id):
    if not isinstance(content, dict):
        return
    fact = graph.node("config", evidence_id, "SSH 配置", evidence_id)
    for key, label in (("password_auth", "password_auth"), ("permit_root_login", "permit_root_login")):
        if key in content:
            value = graph.node("config_value", key + "=" + str(bool(content[key])).lower(),
                               label + "=" + str(bool(content[key])).lower(), evidence_id)
            graph.edge("config_states", fact, value, evidence_id)
    bind = content.get("admin_bind")
    if isinstance(bind, str) and bind.strip():
        ip = _ip(bind)
        target = graph.node("listen_address", ip or bind.strip()[:80], ip or bind.strip()[:80], evidence_id)
        graph.edge("config_binds", fact, target, evidence_id)


def _from_records(graph, records):
    for record in records:
        if not isinstance(record, dict):
            continue
        fields = record.get("fields") if isinstance(record.get("fields"), dict) else {}
        evidence_id, line = record.get("id"), record.get("line")
        if record.get("kind") == "auth":
            _auth_record(graph, record.get("host"), fields.get("user"), fields.get("ip"),
                         fields.get("result"), evidence_id, line)


def _from_entities(graph, entities):
    if not isinstance(entities, dict):
        return
    known = {}
    for process in entities.get("processes") or []:
        if not isinstance(process, dict) or not process.get("id"):
            continue
        label = process.get("image") or process.get("process_guid") or "进程"
        node = graph.node("process", process["id"], str(label)[:120])
        known[process["id"]] = node
        for evidence_id, line in zip(process.get("evidence_ids") or [], process.get("line_ids") or []):
            graph.node("process", process["id"], str(label)[:120], evidence_id, line)
    for edge in entities.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        source = known.get(edge.get("source"))
        kind = edge.get("kind")
        evidence = (edge.get("evidence_ids") or [None])[0]
        line = (edge.get("line_ids") or [None])[0]
        target = known.get(edge.get("target"))
        if kind == "network_connection" and isinstance(edge.get("target"), str) and ":" in edge["target"]:
            ip = _ip(edge["target"].rsplit(":", 1)[0])
            target = graph.node("ip", ip, ip, evidence, line) if ip else None
        elif kind in ("file_event", "dns_query") and isinstance(edge.get("target"), str) and edge["target"].strip():
            target = graph.node(kind, edge["target"][:180], edge["target"][:80], evidence, line)
        if source and target and kind in ("parent_process", "process_access", "network_connection", "file_event", "dns_query"):
            graph.edge(kind, source, target, evidence, line)


def _from_evidence(graph, evidence):
    for item in evidence:
        if not isinstance(item, dict):
            continue
        content = item.get("content") if isinstance(item.get("content"), dict) else {}
        if item.get("kind") == "auth":
            _auth_record(graph, content.get("host") or "本次材料", content.get("user"),
                         content.get("ip"), content.get("result"), item.get("id"))
        elif item.get("kind") == "config":
            _config(graph, content, item.get("id"))


def build_graph(document):
    """Project a sealed analysis or run. Unknown shapes yield an empty graph."""
    graph = _Graph()
    if isinstance(document, dict):
        records = document.get("records")
        if isinstance(records, list):
            _from_records(graph, records)
        _from_entities(graph, document.get("entities"))
        evidence = document.get("evidence")
        if isinstance(evidence, list):
            _from_evidence(graph, evidence)
    return graph.export()
