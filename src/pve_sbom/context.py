"""Shared state for one `pve-sbom run` invocation."""
from dataclasses import dataclass, field
from typing import Callable

from pve_sbom.opensearch import Store
from pve_sbom.ssh import SSH, Node
from pve_sbom.timeutil import now_iso

NodeSource = Callable[["Context"], list[Node]]


@dataclass
class Context:
    cfg: dict
    store: Store
    ssh: SSH
    started: str = field(default_factory=now_iso)
    # Extra node sources beyond config.yml, added by extensions.
    node_sources: list[NodeSource] = field(default_factory=list)
    _nodes: list[Node] | None = None

    def nodes(self) -> list[Node]:
        """Resolved once per run and shared by every collector."""
        if self._nodes is None:
            from pve_sbom.nodes import resolve_nodes
            self._nodes = resolve_nodes(self)
        return self._nodes
