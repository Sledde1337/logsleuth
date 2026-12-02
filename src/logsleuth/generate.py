import random
from datetime import datetime
from pathlib import Path


def generate_logs(seed: int, out_dir: Path) -> None:
    """Write auth.log and access.log to out_dir; the same seed gives the same files."""
    raise NotImplementedError


def make_rng(seed: int) -> random.Random:
    """Return an independent random generator initialised with seed."""
    return random.Random(seed)  # noqa: S311  (fake test data, not secrets)


def format_auth_failure(
    when: datetime, host: str, pid: int, user: str, ip: str, port: int
) -> str:
    """Return one sshd 'Failed password' line in rsyslog ISO 8601 format."""
    stamp = when.isoformat(timespec="microseconds")
    return (
        f"{stamp} {host} sshd[{pid}]: "
        f"Failed password for {user} from {ip} port {port} ssh2"
    )
