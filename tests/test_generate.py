from logsleuth.generate import make_rng


def test_same_seed_gives_same_numbers() -> None:
    first = make_rng(42)
    second = make_rng(42)
    assert [first.random() for _ in range(5)] == [second.random() for _ in range(5)]


def test_different_seeds_give_different_numbers() -> None:
    first = make_rng(1)
    second = make_rng(2)
    assert [first.random() for _ in range(5)] != [second.random() for _ in range(5)]
