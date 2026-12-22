from datetime import UTC, datetime
from pathlib import Path

from logsleuth.generate import (
    brute_force_lines,
    format_access_line,
    format_auth_failure,
    generate_logs,
    make_rng,
    normal_access_lines,
    normal_auth_lines,
    odd_agent_lines,
    scanning_lines,
    spraying_lines,
)


def test_same_seed_gives_same_numbers() -> None:
    first = make_rng(42)
    second = make_rng(42)
    assert [first.random() for _ in range(5)] == [second.random() for _ in range(5)]


def test_different_seeds_give_different_numbers() -> None:
    first = make_rng(1)
    second = make_rng(2)
    assert [first.random() for _ in range(5)] != [second.random() for _ in range(5)]


def test_format_auth_failure_matches_design_example() -> None:
    when = datetime(2026, 11, 8, 3, 14, 7, 512340, tzinfo=UTC)
    line = format_auth_failure(when, "web-1", 21873, "root", "203.0.113.50", 51822)
    assert line == (
        "2026-11-08T03:14:07.512340+00:00 web-1 sshd[21873]: "
        "Failed password for root from 203.0.113.50 port 51822 ssh2"
    )


def test_format_access_line_matches_design_example() -> None:
    when = datetime(2026, 11, 8, 3, 14, 7, tzinfo=UTC)
    ua = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    )
    line = format_access_line(when, "192.0.2.10", "GET", "/index.html", 200, 1024, ua)
    assert line == (
        '192.0.2.10 - - [08/Nov/2026:03:14:07 +0000] "GET /index.html HTTP/1.1" '
        '200 1024 "-" "' + ua + '"'
    )


def test_brute_force_lines_match_design() -> None:
    lines = brute_force_lines(make_rng(42))
    assert len(lines) == 60
    assert all("Failed password for root from 203.0.113.50" in line for line in lines)
    assert lines == brute_force_lines(make_rng(42))


def test_spraying_lines_match_design() -> None:
    lines = spraying_lines(make_rng(42))
    assert len(lines) == 40
    assert all("from 198.51.100.23 " in line for line in lines)
    assert (
        len({line.split("Failed password for ")[1].split()[0] for line in lines}) == 20
    )
    assert lines == spraying_lines(make_rng(42))


def test_scanning_lines_match_design() -> None:
    lines = scanning_lines(make_rng(42))
    assert len(lines) == 80
    assert all(line.startswith("192.0.2.77 ") for line in lines)
    assert all('" 404 ' in line for line in lines)
    assert lines == scanning_lines(make_rng(42))


def test_odd_agent_lines_match_design() -> None:
    lines = odd_agent_lines(make_rng(42))
    assert len(lines) == 15
    assert all(line.endswith('"sqlmap/1.7"') for line in lines)
    assert lines == odd_agent_lines(make_rng(42))


def test_normal_auth_lines_are_successful_logins() -> None:
    lines = normal_auth_lines(make_rng(42))
    assert len(lines) == 100
    assert all("Accepted password for " in line for line in lines)
    assert all("203.0.113.50" not in line for line in lines)
    assert lines == normal_auth_lines(make_rng(42))


def test_normal_access_lines_have_no_attack_traffic() -> None:
    lines = normal_access_lines(make_rng(42))
    assert len(lines) == 500
    assert all('" 200 ' in line for line in lines)
    assert not any("sqlmap" in line for line in lines)
    assert lines == normal_access_lines(make_rng(42))


def test_generate_logs_writes_both_files(tmp_path: Path) -> None:
    out = tmp_path / "out"
    generate_logs(42, out)
    auth = (out / "auth.log").read_text(encoding="utf-8").splitlines()
    access = (out / "access.log").read_text(encoding="utf-8").splitlines()
    assert len(auth) == 200
    assert len(access) == 595
    assert auth == sorted(auth)


def test_generate_logs_is_reproducible(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    generate_logs(7, first)
    generate_logs(7, second)
    for name in ("auth.log", "access.log"):
        assert (first / name).read_bytes() == (second / name).read_bytes()
