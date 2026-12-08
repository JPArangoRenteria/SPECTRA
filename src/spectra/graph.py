import networkx as nx


def build_graph(report: dict) -> dict:
    graph = nx.Graph()
    target = report["target"]
    graph.add_node(target, kind="target")
    for finding in report["findings"]:
        category = finding["category"]
        source = finding["source"]
        value = finding["value"]
        if category in ("A", "AAAA", "CNAME"):
            for item in value if isinstance(value, list) else [value]:
                graph.add_node(str(item), kind="network")
                graph.add_edge(target, str(item), source=source, relation=category)
        elif category == "subdomains":
            for name in value:
                graph.add_node(name, kind="subdomain")
                graph.add_edge(target, name, source=source, relation="certificate")
        elif category == "repositories":
            for repo in value:
                name = repo.get("full_name")
                if name:
                    graph.add_node(name, kind="repository")
                    graph.add_edge(target, name, source=source, relation="mention")
    return {"nodes": [{"id": n, "kind": graph.nodes[n].get("kind", "unknown")} for n in graph.nodes],
            "links": [{"source": u, "target": v, **graph.edges[u, v]} for u, v in graph.edges]}
