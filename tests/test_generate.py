from datetime import UTC, datetime

from logsleuth.generate import format_auth_failure, make_rng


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
