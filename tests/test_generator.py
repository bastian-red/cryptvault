"""Generator tests: length, class guarantees, ambiguity, entropy math."""

import math

import pytest

from generator import Policy, entropy_bits, generate, strength_label
from generator.generator import AMBIGUOUS, GeneratorError


def test_length_respected():
    for n in (4, 8, 20, 64):
        assert len(generate(Policy(length=n))) == n


def test_length_one_single_class():
    assert (
        len(
            generate(
                Policy(
                    length=1,
                    use_upper=False,
                    use_digits=False,
                    use_symbols=False,
                    require_each_class=False,
                )
            )
        )
        == 1
    )


def test_all_classes_present_when_required():
    # Run several times: each must contain lower, upper, digit, symbol.
    for _ in range(50):
        pw = generate(Policy(length=8, require_each_class=True))
        assert any(c.islower() for c in pw)
        assert any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert any(not c.isalnum() for c in pw)


def test_avoid_ambiguous_excludes_them():
    for _ in range(50):
        pw = generate(Policy(length=40, avoid_ambiguous=True))
        assert not (set(pw) & AMBIGUOUS)


def test_single_class_only():
    pw = generate(
        Policy(
            length=30,
            use_upper=False,
            use_digits=False,
            use_symbols=False,
            require_each_class=False,
        )
    )
    assert all(c.islower() for c in pw)


def test_no_class_raises():
    with pytest.raises(GeneratorError):
        generate(Policy(use_lower=False, use_upper=False, use_digits=False, use_symbols=False))


def test_too_short_for_all_classes_raises():
    with pytest.raises(GeneratorError):
        generate(Policy(length=3, require_each_class=True))


def test_entropy_matches_uniform_formula_without_guarantees():
    p = Policy(length=10, use_symbols=False, require_each_class=False)
    pool = 26 + 26 + 10
    assert entropy_bits(p) == pytest.approx(10 * math.log2(pool))


def test_entropy_is_positive_and_labeled():
    bits = entropy_bits(Policy(length=20))
    assert bits > 100
    assert strength_label(bits) == "very strong"
    assert strength_label(30) == "weak"


def test_generated_passwords_are_distinct():
    pws = {generate(Policy(length=24)) for _ in range(200)}
    assert len(pws) == 200
