"""Temporary test confirming CI turns red on a failing assertion."""


def test_deliberate_ci_failure() -> None:
    """Fail intentionally to prove PR CI catches regressions."""
    expected = 1
    actual = 2
    assert expected == actual
