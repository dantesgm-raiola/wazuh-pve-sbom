"""Runs commands on Proxmox nodes through the system `ssh` binary (no paramiko dependency).

Environment:
    PVE_SBOM_SSH_USER                 default root (qm/pct need root on the node)
    PVE_SBOM_SSH_KEY                  private key; unset = ssh's own defaults / ssh-agent
    PVE_SBOM_SSH_STRICT_HOST_KEYS     StrictHostKeyChecking value, default accept-new
    PVE_SBOM_SSH_CONNECT_TIMEOUT      seconds, default 10
    PVE_SBOM_SSH_COMMAND_TIMEOUT      seconds, default 120
"""
import os
import shlex
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class Node:
    """A Proxmox VE node to scan."""
    host: str                  # address ssh connects to
    name: str | None = None    # Proxmox node name, when known
    cluster: str | None = None
    jump: str | None = None    # reach `host` through this node (ProxyCommand), for cluster-network IPs

    @property
    def label(self) -> str:
        return self.name or self.host


class SSHError(RuntimeError):
    pass


class SSH:
    def __init__(self, user: str = "root", key: str | None = None, strict_host_keys: str = "accept-new",
                 connect_timeout: int = 10, command_timeout: int = 120):
        self.user = user
        self.key = key
        self.strict_host_keys = strict_host_keys
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout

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
                "-o", f"StrictHostKeyChecking={self.strict_host_keys}"]
        if self.key:
            opts += ["-i", self.key, "-o", "IdentitiesOnly=yes"]
        return opts

    def argv(self, node: Node, command: str) -> list[str]:
        args = ["ssh", *self._options()]
        if node.jump:
            # ProxyCommand rather than -J: -J starts a second ssh that would not get our -i key.
            proxy = ["ssh", *self._options(), "-W", "%h:%p", f"{self.user}@{node.jump}"]
            args += ["-o", "ProxyCommand=" + " ".join(shlex.quote(a) for a in proxy)]
        return [*args, f"{self.user}@{node.host}", command]

    def run(self, node: Node, command: str, timeout: int | None = None) -> str:
        """Runs `command` (a remote shell string), returns stdout. Raises SSHError on a non-zero
        exit or timeout."""
        timeout = timeout or self.command_timeout
        try:
            result = subprocess.run(self.argv(node, command), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise SSHError(f"{node.label}: ssh timed out after {timeout}s") from e
        if result.returncode != 0:
            summary = command.strip().splitlines()[0][:60] if command.strip() else command
            raise SSHError(f"{node.label}: {summary!r} exited {result.returncode}: {result.stderr.strip()[:300]}")
        return result.stdout
