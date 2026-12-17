import random
from datetime import UTC, datetime, timedelta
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


def format_access_line(
    when: datetime,
    ip: str,
    method: str,
    path: str,
    status: int,
    size: int,
    user_agent: str,
) -> str:
    """Return one nginx 'combined' format access log line."""
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S %z")
    return (
        f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" '
        f'{status} {size} "-" "{user_agent}"'
    )


def brute_force_lines(rng: random.Random) -> list[str]:
    """Return the 60 failed-login lines of the SSH brute-force attack."""
    start = datetime(2026, 11, 8, 2, 10, 0, tzinfo=UTC)
    return [
        format_auth_failure(
            start + timedelta(seconds=i * 5, microseconds=rng.randrange(1_000_000)),
            "web-1",
            rng.randrange(1000, 30000),
            "root",
            "203.0.113.50",
            rng.randrange(1024, 65536),
        )
        for i in range(60)
    ]


SPRAY_USERS = (
    "admin",
    "test",
    "guest",
    "ubuntu",
    "oracle",
    "postgres",
    "git",
    "ftp",
    "user",
    "deploy",
    "jenkins",
    "backup",
    "mysql",
    "www",
    "support",
    "pi",
    "ec2-user",
    "demo",
    "dev",
    "operator",
)


SCAN_PATHS = (
    "/admin",
    "/.env",
    "/wp-login.php",
    "/phpmyadmin",
    "/.git/config",
    "/backup.zip",
    "/config.php",
    "/server-status",
    "/xmlrpc.php",
    "/login",
    "/administrator",
    "/wp-admin",
    "/.aws/credentials",
    "/db.sql",
    "/test.php",
    "/shell.php",
    "/console",
    "/api/v1/users",
    "/old",
    "/setup.php",
)


def spraying_lines(rng: random.Random) -> list[str]:
    """Return the 40 failed-login lines of the password-spraying attack."""
    start = datetime(2026, 11, 8, 3, 0, 0, tzinfo=UTC)
    return [
        format_auth_failure(
            start + timedelta(seconds=n * 40, microseconds=rng.randrange(1_000_000)),
            "web-1",
            rng.randrange(1000, 30000),
            user,
            "198.51.100.23",
            rng.randrange(1024, 65536),
        )
        for n, user in enumerate(u for u in SPRAY_USERS for _ in range(2))
    ]


def scanning_lines(rng: random.Random) -> list[str]:
    """Return the 80 not-found requests of the web-scanning attack."""
    start = datetime(2026, 11, 8, 4, 0, 0, tzinfo=UTC)
    return [
        format_access_line(
            start + timedelta(seconds=i * 3, microseconds=rng.randrange(1_000_000)),
            "192.0.2.77",
            "GET",
            SCAN_PATHS[i % len(SCAN_PATHS)],
            404,
            rng.randrange(150, 200),
            "Mozilla/5.0 (compatible; scanner)",
        )
        for i in range(80)
    ]


def odd_agent_lines(rng: random.Random) -> list[str]:
    """Return the 15 requests made with the sqlmap user agent."""
    start = datetime(2026, 11, 8, 5, 0, 0, tzinfo=UTC)
    return [
        format_access_line(
            start + timedelta(seconds=i * 40, microseconds=rng.randrange(1_000_000)),
            "198.51.100.99",
            "GET",
            "/index.html",
            200,
            rng.randrange(500, 2000),
            "sqlmap/1.7",
        )
        for i in range(15)
    ]
