"""Fake secrets for tests.

They are BUILT AT RUNTIME on purpose: a real-looking token written literally in
the repo would trip GitHub push protection and other secret scanners
(including our own). Never paste a literal token into this repo.
"""

import random
import string

ALNUM = string.ascii_letters + string.digits
UPPER_NUM = string.ascii_uppercase + string.digits


def _rand(n: int, alphabet: str = ALNUM, seed: int = 0) -> str:
    rng = random.Random(seed * 7919 + n)
    return "".join(rng.choice(alphabet) for _ in range(n))


def anthropic() -> str:
    return "sk-" + "ant-api03-" + _rand(93, ALNUM + "-_", 1)


def openai() -> str:
    return "sk-" + "proj-" + _rand(48, ALNUM + "-_", 2)


def github() -> str:
    return "gh" + "p_" + _rand(36, ALNUM, 3)


def aws() -> str:
    return "AK" + "IA" + _rand(16, UPPER_NUM, 4)


def google() -> str:
    return "AI" + "za" + _rand(35, ALNUM + "-_", 5)


def stripe() -> str:
    return "sk" + "_live_" + _rand(24, ALNUM, 6)


def telegram() -> str:
    return "71" + _rand(8, string.digits, 7) + ":AA" + _rand(33, ALNUM + "-_", 8)


def generic(n: int = 24) -> str:
    return "q7" + _rand(n - 2, ALNUM, 9)


def password() -> str:
    return "Pq9" + _rand(11, ALNUM, 10)
