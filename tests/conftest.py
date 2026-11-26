import json
import pathlib

import pytest

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


@pytest.fixture
def fixture_text():
    return lambda name: (FIXTURES / name).read_text()


@pytest.fixture
def osv_record():
    return lambda vid: json.loads((FIXTURES / f"osv_{vid}.json").read_text())


class FakeStore:
    """In-memory stand-in for opensearch.Store: records writes and deletes."""

    def __init__(self, data: dict | None = None):
        self.data = data or {}
        self.upserts: dict[str, list] = {}
        self.deletes: list[tuple[str, dict]] = []
        self.status: dict[str, dict] = {}

    def bulk_upsert(self, index, docs, keep_first_seen=False):
        docs = list(docs)
        self.upserts.setdefault(index, []).extend(docs)
        return len(docs), 0

    def delete_by_query(self, index, query):
        self.deletes.append((index, query))
        return 0

    def search_all(self, index, query, page_size=1000):
        yield from self.data.get(index, [])

    def report_status(self, collector, ok, records=0, error=None):
        self.status[collector] = {"ok": ok, "records": records, "error": error}


class FakeSSH:
    """Answers ssh commands from a {(host, command-prefix): output | Exception} table."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.calls: list[tuple[str, str]] = []
        self.closed = False

    def close(self):
        self.closed = True

    def run(self, node, command, timeout=None):
        self.calls.append((node.host, command))
        for (host, prefix), out in self.responses.items():
            if host == node.host and command.startswith(prefix):
                if isinstance(out, Exception):
                    raise out
                return out
        from pve_sbom.scanners.ssh.transport import SSHError
        raise SSHError(f"{node.host}: no fake response for {command[:60]!r}")
