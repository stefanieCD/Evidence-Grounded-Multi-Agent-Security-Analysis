import unittest

from agentguard.batch import AnalysisRunner
from agentguard.knowledge_graph import build_graph


LINE = "2026-10-21T09:00:00+08:00 host sshd[12]: Failed password for alice from 192.0.2.1 port 2222 ssh2"


class KnowledgeGraphTests(unittest.TestCase):
    def test_auth_line_projects_host_account_and_ip(self):
        result = AnalysisRunner("test-graph", {"text": LINE}).execute()
        graph = build_graph(result)
        kinds = {node["kind"] for node in graph["nodes"]}
        self.assertEqual(kinds, {"host", "account", "ip"})
        edge = next(item for item in graph["edges"] if item["kind"] == "failure_from")
        self.assertEqual(edge["assessment"], "recorded")
        self.assertEqual(edge["evidence_ids"], ["L000001"])
        self.assertNotIn("malicious", graph["note"])

    def test_same_ip_is_one_node(self):
        second = "2026-10-21T09:01:00+08:00 host sshd[12]: Accepted password for alice from 192.0.2.1 port 2222 ssh2"
        result = AnalysisRunner("test-graph", {"text": LINE + "\n" + second}).execute()
        graph = build_graph(result)
        ips = [node for node in graph["nodes"] if node["kind"] == "ip"]
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0]["evidence_ids"], ["L000001", "L000002"])

    def test_config_bind_is_a_stated_address(self):
        graph = build_graph({"evidence": [{"id": "E001", "kind": "config", "source": "config",
                                            "content": {"password_auth": True, "admin_bind": "0.0.0.0"}}]})
        kinds = {edge["kind"] for edge in graph["edges"]}
        self.assertIn("config_binds", kinds)
        self.assertIn("config_states", kinds)
        self.assertTrue(all(edge["assessment"] == "recorded" for edge in graph["edges"]))

    def test_empty_document_is_an_empty_graph(self):
        graph = build_graph({})
        self.assertEqual(graph["counts"], {"nodes": 0, "edges": 0, "omitted_nodes": 0, "omitted_edges": 0})
