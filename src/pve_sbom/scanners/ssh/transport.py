"""Runs commands on Proxmox nodes through the system `ssh` binary (no paramiko dependency).

Environment:
    PVE_SBOM_SSH_USER                 default root (qm/pct need root on the node)
    PVE_SBOM_SSH_KEY                  private key; unset = ssh's own defaults / ssh-agent
    PVE_SBOM_SSH_STRICT_HOST_KEYS     StrictHostKeyChecking value, default accept-new
    PVE_SBOM_SSH_CONNECT_TIMEOUT      seconds, default 10
    PVE_SBOM_SSH_COMMAND_TIMEOUT      seconds, default 120

One connection per node. The first command to a node opens a master connection (OpenSSH
ControlMaster) and every later command to that node runs over it, so a node with 40 guests costs
one SSH handshake instead of ~80. Without this, a scan of a real 7-node cluster made ~140
handshakes, many of them through the seed node, and one node's sshd started timing out during
the banner exchange. Call close() when done; the masters stay up until then.

Failures are split in two. A command that ran and failed (exit status, its own error text) is a
CommandError for that command only. A lost connection (ssh's own exit 255 with an ssh error
message) is a transport failure: it is retried once, then reported with transport=True so the
whole node counts as failed instead of one guest silently getting an error.
"""
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
import time

from pve_sbom.scanners.collect import CommandError
from pve_sbom.scanners.ssh.nodes import Node

# ssh's own messages when the connection itself fails (exit status 255). Remote commands can
# exit 255 too (`qm guest exec` does when the guest agent is down), so the status alone says nothing.
_TRANSPORT_MARKERS = (
    "connection timed out", "connection refused", "connection reset", "connection closed by",
    "kex_exchange_identification", "banner exchange", "no route to host", "network is unreachable",
    "could not resolve hostname", "host key verification failed", "permission denied (",
    "broken pipe", "operation timed out", "proxycommand", "mux_client", "control socket",
    "ssh_exchange_identification", "port 22:",
)


def is_transport_failure(returncode: int, stderr: str) -> bool:
    if returncode != 255:
        return False
    text = stderr.lower()
    return any(m in text for m in _TRANSPORT_MARKERS)


class SSHError(CommandError):
    pass


class SSH:
    def __init__(self, user: str = "root", key: str | None = None, strict_host_keys: str = "accept-new",
                 connect_timeout: int = 10, command_timeout: int = 120, multiplex: bool = True):
        self.user = user
        self.key = key
        self.strict_host_keys = strict_host_keys
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self.multiplex = multiplex
        self._dir: str | None = None
        self._masters: dict[str, str | None] = {}  # node address -> control socket (None: couldn't start)
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "SSH":
        env = os.environ.get
        key = env("PVE_SBOM_SSH_KEY")
        return cls(
            user=env("PVE_SBOM_SSH_USER", "root"),
            key=os.path.expanduser(key) if key else None,
            strict_host_keys=env("PVE_SBOM_SSH_STRICT_HOST_KEYS", "accept-new"),
            connect_timeout=int(env("PVE_SBOM_SSH_CONNECT_TIMEOUT", "10")),
            command_timeout=int(env("PVE_SBOM_SSH_COMMAND_TIMEOUT", "120")),
        )

    def _options(self) -> list[str]:
        opts = ["-o", "BatchMode=yes",
                "-o", f"ConnectTimeout={self.connect_timeout}",
                "-o", f"StrictHostKeyChecking={self.strict_host_keys}",
                "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]
        if self.key:
            opts += ["-i", self.key, "-o", "IdentitiesOnly=yes"]
        return opts

    def _connection(self, node: Node) -> list[str]:
        """Options to reach `node` (jump host, if any). The jump's ProxyCommand never multiplexes."""
        args = self._options()
        if node.jump:
            # ProxyCommand rather than -J: -J starts a second ssh that would not get our -i key.
            proxy = ["ssh", *self._options(), "-o", "ControlMaster=no", "-o", "ControlPath=none",
                     "-W", "%h:%p", f"{self.user}@{node.jump}"]
            args += ["-o", "ProxyCommand=" + " ".join(shlex.quote(a) for a in proxy)]
        return args

    def argv(self, node: Node, command: str, control_path: str | None = None) -> list[str]:
        args = ["ssh", *self._connection(node)]
        if control_path:
            args += ["-o", "ControlMaster=no", "-o", f"ControlPath={control_path}"]
        return [*args, f"{self.user}@{node.host}", command]

    def _master(self, node: Node) -> str | None:
        """Control socket for `node`, opening the master connection on first use. None when
        multiplexing is off or the master could not be started (commands then connect directly)."""
        if not self.multiplex:
            return None
        with self._lock:
            if node.host in self._masters:
                return self._masters[node.host]
            if self._dir is None:
                # short path: unix socket paths are limited to ~100 bytes
                self._dir = tempfile.mkdtemp(prefix="pvesbom-", dir="/tmp" if os.path.isdir("/tmp") else None)
            path = os.path.join(self._dir, f"m{len(self._masters)}")
            # stderr to a file, not a pipe: the backgrounded master keeps it open
            with tempfile.TemporaryFile() as err:
                try:
                    r = subprocess.run(["ssh", *self._connection(node), "-o", "ControlMaster=yes",
                                        "-o", f"ControlPath={path}", "-o", "ControlPersist=yes", "-f", "-N",
                                        f"{self.user}@{node.host}"],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
                                       timeout=self.connect_timeout * 3 + 10)
                except subprocess.TimeoutExpired:
                    r = None
            if r is None or r.returncode != 0:
                path = None   # remembered: don't try again for every command on this node
            self._masters[node.host] = path
            return path

    def run(self, node: Node, command: str, timeout: int | None = None) -> str:
        """Runs `command` (a remote shell string), returns stdout. Raises SSHError on a non-zero
        exit, a timeout, or a lost connection (transport=True, after one retry)."""
        timeout = timeout or self.command_timeout
        summary = command.strip().splitlines()[0][:60] if command.strip() else command
        for attempt in (1, 2):
            try:
                result = subprocess.run(self.argv(node, command, self._master(node)),
                                        capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired as e:
                raise SSHError(f"{node.label}: {summary!r} timed out after {timeout}s") from e
            if result.returncode == 0:
                return result.stdout
            if is_transport_failure(result.returncode, result.stderr):
                if attempt == 1:
                    self._drop_master(node)
                    time.sleep(2)
                    continue
                raise SSHError(f"{node.label}: connection failed: {result.stderr.strip()[:300]}", transport=True)
            raise SSHError(f"{node.label}: {summary!r} exited {result.returncode}: {result.stderr.strip()[:300]}")
        raise AssertionError("unreachable")

    def _drop_master(self, node: Node) -> None:
        with self._lock:
            path = self._masters.pop(node.host, None)
        if path:
            self._exit_master(node.host, path)

    def _exit_master(self, host: str, path: str) -> None:
        subprocess.run(["ssh", "-o", f"ControlPath={path}", "-O", "exit", f"{self.user}@{host}"],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=15)

    def close(self) -> None:
        """Closes every master connection opened by this instance."""
        with self._lock:
            masters, self._masters = dict(self._masters), {}
            directory, self._dir = self._dir, None
        for host, path in masters.items():
            if path is None:
                continue
            try:
                self._exit_master(host, path)
            except (OSError, subprocess.SubprocessError):
                pass
        if directory:
            shutil.rmtree(directory, ignore_errors=True)
