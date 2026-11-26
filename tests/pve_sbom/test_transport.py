"""SSH transport: connection reuse, and telling a lost connection apart from a failed command."""
import subprocess

import pytest

from pve_sbom.scanners.ssh import transport
from pve_sbom.scanners.ssh.nodes import Node
from pve_sbom.scanners.ssh.transport import SSH, SSHError, is_transport_failure

NODE = Node(host="192.0.2.10", name="pve1")


@pytest.mark.parametrize("code,stderr,expected", [
    (255, "Connection timed out during banner exchange\nConnection to UNKNOWN port 65535 timed out", True),
    (255, "kex_exchange_identification: read: Connection reset by peer", True),
    (255, "ssh: connect to host 192.0.2.10 port 22: No route to host", True),
    (255, "QEMU guest agent is not running", False),   # qm guest exec's own exit 255
    (1, "Connection timed out", False),                 # remote command, not ssh
])
def test_transport_failure_detection(code, stderr, expected):
    assert is_transport_failure(code, stderr) is expected


class FakeSubprocess:
    """Records ssh invocations; answers commands from a list of (returncode, stdout, stderr)."""

    def __init__(self, answers, master_rc=0):
        self.answers = list(answers)
        self.master_rc = master_rc
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if "-O" in argv:                       # ssh -O exit
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "ControlMaster=yes" in argv:        # opening the master
            return subprocess.CompletedProcess(argv, self.master_rc, None, None)
        rc, out, err = self.answers.pop(0)
        return subprocess.CompletedProcess(argv, rc, out, err)

    def commands(self):
        return [a for a in self.calls if "ControlMaster=no" in a and "-W" not in " ".join(a[-1:])]


@pytest.fixture
def fake(monkeypatch):
    def install(answers, master_rc=0):
        f = FakeSubprocess(answers, master_rc)
        monkeypatch.setattr(transport.subprocess, "run", f)
        monkeypatch.setattr(transport.time, "sleep", lambda s: None)
        return f
    return install


def test_one_master_per_node_reused_then_closed(fake):
    f = fake([(0, "a", ""), (0, "b", "")])
    ssh = SSH(key="/k")
    assert ssh.run(NODE, "qm list") == "a" and ssh.run(NODE, "pct list") == "b"
    masters = [a for a in f.calls if "ControlMaster=yes" in a]
    assert len(masters) == 1 and "-f" in masters[0] and "-N" in masters[0]
    path = next(a.split("=", 1)[1] for a in masters[0] if a.startswith("ControlPath="))
    assert all(f"ControlPath={path}" in a for a in f.commands())
    ssh.close()
    assert any("-O" in a and "exit" in a for a in f.calls)


def test_lost_connection_is_retried_once_then_reported_as_transport(fake):
    lost = (255, "", "Connection timed out during banner exchange")
    f = fake([lost, (0, "ok", "")])
    assert SSH().run(NODE, "pveversion") == "ok"          # retried on a fresh master
    assert sum("ControlMaster=yes" in a for a in f.calls) == 2

    fake([lost, lost])
    with pytest.raises(SSHError) as err:
        SSH().run(NODE, "pveversion")
    assert err.value.transport is True


def test_failed_command_is_not_retried(fake):
    f = fake([(255, "", "QEMU guest agent is not running")])
    with pytest.raises(SSHError) as err:
        SSH().run(NODE, "qm guest exec 102 -- true")
    assert err.value.transport is False and len(f.commands()) == 1


def test_commands_connect_directly_when_master_cannot_start(fake):
    f = fake([(0, "ok", ""), (0, "ok2", "")], master_rc=255)
    ssh = SSH()
    assert ssh.run(NODE, "true") == "ok" and ssh.run(NODE, "true") == "ok2"
    assert sum("ControlMaster=yes" in a for a in f.calls) == 1     # not retried for every command
    assert not any(a.startswith("ControlPath=") for c in f.calls if "ControlMaster=yes" not in c for a in c)
    ssh.close()


def test_no_multiplexing_when_disabled(fake):
    f = fake([(0, "ok", "")])
    SSH(multiplex=False).run(NODE, "true")
    assert not any("ControlMaster=yes" in a for a in f.calls)
