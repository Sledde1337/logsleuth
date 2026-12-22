import random
from datetime import UTC, datetime, timedelta
from pathlib import Path


def generate_logs(seed: int, out_dir: Path) -> None:
    """Write auth.log and access.log to out_dir; the same seed gives the same files."""
    rng = make_rng(seed)
    auth = sorted(brute_force_lines(rng) + spraying_lines(rng) + normal_auth_lines(rng))
    access = sorted(
        scanning_lines(rng) + odd_agent_lines(rng) + normal_access_lines(rng),
        key=_access_time,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "auth.log").write_text("\n".join(auth) + "\n", encoding="utf-8")
    (out_dir / "access.log").write_text("\n".join(access) + "\n", encoding="utf-8")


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


NORMAL_USERS = ("alice", "bob", "carol", "dave", "erin")
NORMAL_IPS = (
    "192.0.2.10",
    "192.0.2.11",
    "192.0.2.12",
    "203.0.113.10",
    "203.0.113.11",
    "203.0.113.12",
)
NORMAL_PATHS = ("/", "/index.html", "/about", "/products", "/contact", "/style.css")
BROWSER_AGENTS = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Safari/605.1.15",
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


def format_auth_success(
    when: datetime, host: str, pid: int, user: str, ip: str, port: int
) -> str:
    """Return one sshd 'Accepted password' line in rsyslog ISO 8601 format."""
    stamp = when.isoformat(timespec="microseconds")
    return (
        f"{stamp} {host} sshd[{pid}]: "
        f"Accepted password for {user} from {ip} port {port} ssh2"
    )


def normal_auth_lines(rng: random.Random) -> list[str]:
    """Return 100 successful logins spread over 2026-11-08 (UTC)."""
    start = datetime(2026, 11, 8, 0, 0, 0, tzinfo=UTC)
    return [
        format_auth_success(
            start + timedelta(seconds=rng.randrange(86_400)),
            "web-1",
            rng.randrange(1000, 30000),
            rng.choice(NORMAL_USERS),
            rng.choice(NORMAL_IPS),
            rng.randrange(1024, 65536),
        )
        for _ in range(100)
    ]


def normal_access_lines(rng: random.Random) -> list[str]:
    """Return 500 ordinary browser requests spread over 2026-11-08 (UTC)."""
    start = datetime(2026, 11, 8, 0, 0, 0, tzinfo=UTC)
    return [
        format_access_line(
            start + timedelta(seconds=rng.randrange(86_400)),
            rng.choice(NORMAL_IPS),
            "GET",
            rng.choice(NORMAL_PATHS),
            200,
            rng.randrange(500, 5000),
            rng.choice(BROWSER_AGENTS),
        )
        for _ in range(500)
    ]


def _access_time(line: str) -> datetime:
    """Return the timestamp of an nginx combined-format line."""
    stamp = line.split("[", 1)[1].split("]", 1)[0]
    return datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
