from pyhunter.entropy import shannon_entropy


def test_real_word_has_low_entropy():
    assert shannon_entropy("aaaaaaaa") < 1.0


def test_random_string_has_high_entropy():
    assert shannon_entropy("k3p9zqw1mdxa") > 3.0


def test_empty_string_is_zero():
    assert shannon_entropy("") == 0.0
