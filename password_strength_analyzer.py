#!/usr/bin/env python3
"""Password Strength Analyzer

A command-line tool that scores a password's strength using length,
character variety, and common-pattern checks, and estimates how long
it would take to crack under a fast offline attack.

Usage:
    python password_strength_analyzer.py
"""

import getpass
import math
import re
import sys

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "111111",
    "1234567", "sunshine", "qwerty", "iloveyou", "princess", "admin",
    "welcome", "666666", "abc123", "football", "123123", "monkey",
    "letmein", "login", "starwars", "dragon", "passw0rd", "master",
    "hello", "freedom", "whatever", "qazwsx", "trustno1", "superman",
    "batman", "shadow", "michael", "jennifer", "jordan", "hunter",
    "buster", "soccer", "harley", "ranger", "tigger", "charlie",
    "robert", "thomas", "hockey", "george", "andrew", "daniel",
    "computer", "michelle", "jessica", "pepper", "ginger", "nicole",
    "cookie",
}

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

LEVELS = [
    (20, "Very weak"),
    (40, "Weak"),
    (60, "Fair"),
    (80, "Strong"),
    (101, "Very strong"),
]

# ANSI color codes, used only when stdout is an interactive terminal
USE_COLOR = sys.stdout.isatty()
RESET = "\033[0m"
DIM = "\033[2m"
COLOR_BY_LEVEL = {
    "Very weak": "\033[31m",    # red
    "Weak": "\033[31m",
    "Fair": "\033[33m",         # yellow
    "Strong": "\033[32m",       # green
    "Very strong": "\033[36m",  # cyan
}


def colorize(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if USE_COLOR else text


def has_sequence(lower: str) -> bool:
    """Check for 4+ character runs of a keyboard row, alphabet, or digits."""
    for seq in SEQUENCES:
        for i in range(len(seq) - 3):
            chunk = seq[i:i + 4]
            if chunk in lower or chunk[::-1] in lower:
                return True
    return False


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [(60, "second"), (60, "minute"), (24, "hour"),
             (30, "day"), (12, "month"), (100, "year")]
    value = seconds
    label = "second"
    for size, name in units:
        if value < size:
            label = name
            break
        value /= size
        label = name
    if label == "year" and value >= 100:
        return "centuries"
    value = max(1, round(value))
    return f"{value} {label}{'' if value == 1 else 's'}"


def analyze_password(password: str) -> dict:
    lower = password.lower()
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32

    entropy = len(password) * math.log2(pool) if pool else 0.0

    penalty = 0
    is_common = lower in COMMON_PASSWORDS
    if is_common:
        penalty += 35
    repeated = bool(re.search(r"(.)\1{2,}", password))
    if repeated:
        penalty += 12
    sequential = has_sequence(lower)
    if sequential:
        penalty += 15

    pattern_ok = not (is_common or repeated or sequential)
    adjusted = max(0.0, entropy - penalty)
    score = min(100, round((adjusted / 75) * 100))
    guesses = (2 ** adjusted) / 2
    seconds = guesses / 1e10  # assume 10 billion guesses/sec, offline attack

    level = next(label for limit, label in LEVELS if score < limit)

    return {
        "score": score,
        "level": level,
        "seconds": seconds,
        "checks": {
            "12+ characters": len(password) >= 12,
            "Upper and lowercase letters": has_lower and has_upper,
            "At least one number": has_digit,
            "At least one symbol": has_symbol,
            "No common words or patterns": pattern_ok,
        },
    }


def render_bar(score: int, level: str, width: int = 30) -> str:
    filled = round((score / 100) * width)
    bar = "█" * filled + "░" * (width - filled)
    return colorize(bar, COLOR_BY_LEVEL.get(level, ""))


def print_report(password: str) -> None:
    result = analyze_password(password)
    level = result["level"]
    color = COLOR_BY_LEVEL.get(level, "")

    print()
    print(f"  {render_bar(result['score'], level)}  "
          f"{colorize(level, color)} ({result['score']}/100)")
    print(f"  {colorize('crack time: ' + format_duration(result['seconds']), DIM)}")
    print()
    for label, met in result["checks"].items():
        mark = colorize("✓", COLOR_BY_LEVEL["Strong"]) if met else colorize("✗", DIM)
        print(f"  {mark} {label}")
    print()


def main() -> None:
    print("Password Strength Analyzer")
    print(colorize("Typed input is hidden. Press Enter on a blank line to quit.", DIM))

    while True:
        try:
            password = getpass.getpass("\nEnter a password: ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not password:
            break
        print_report(password)


if __name__ == "__main__":
    main()
