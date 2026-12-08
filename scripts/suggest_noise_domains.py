#!/usr/bin/env python3
import argparse
import json
import sqlite3
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "dns_logs.db"
NOISE_PATTERNS_PATH = BASE_DIR / "data" / "noise_patterns.json"

NOISE_KEYWORDS = [
    "cdn",
    "static",
    "assets",
    "analytics",
    "metrics",
    "telemetry",
    "ads",
    "adservice",
    "adservices",
    "doubleclick",
    "scorecard",
    "optimizely",
    "tracking",
    "tracker",
    "beacon",
    "logs",
    "sync",
    "fonts",
    "gstatic",
    "ytimg",
    "permutive",
    "chartbeat",
    "privacy",
    "pixel",
]

MEANINGFUL_DOMAINS = [
    "google.com",
    "youtube.com",
    "bbc.com",
    "bbc.co.uk",
    "wikipedia.org",
    "reddit.com",
    "facebook.com",
    "instagram.com",
    "tiktok.com",
    "discord.com",
    "github.com",
]


def load_noise_patterns():
    if not NOISE_PATTERNS_PATH.exists():
        return []

    try:
        with NOISE_PATTERNS_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, list):
            return [str(x).lower().strip() for x in data if str(x).strip()]
    except Exception:
        pass

    return []

def save_noise_patterns(patterns):
    unique_patterns = sorted(set(patterns))

    with NOISE_PATTERNS_PATH.open("w", encoding="utf-8") as f:
        json.dump(unique_patterns, f, indent=2)
        f.write("\n")


def is_already_noise(domain, noise_patterns):
    """Same rule as the dashboard: the pattern itself or any of its subdomains."""
    domain = domain.lower()
    return any(domain == p or domain.endswith("." + p) for p in noise_patterns)


def is_meaningful_domain(domain):
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in MEANINGFUL_DOMAINS)


def looks_like_noise(domain):
    domain = domain.lower()
    return any(keyword in domain for keyword in NOISE_KEYWORDS)


def suggest_noise_domains(limit=40, min_hits=3):
    noise_patterns = load_noise_patterns()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    rows = conn.execute(
        """
        SELECT domain, action
        FROM dns_events
        WHERE domain IS NOT NULL
          AND domain != ''
        ORDER BY id DESC
        LIMIT 5000
        """
    ).fetchall()

    conn.close()

    counts = Counter()

    for row in rows:
        domain = str(row["domain"]).lower().strip().rstrip(".")
        action = str(row["action"]).lower().strip()

        if not domain:
            continue

        if action not in {"allowed", "blocked"}:
            continue

        if is_already_noise(domain, noise_patterns):
            continue

        if is_meaningful_domain(domain):
            continue

        if looks_like_noise(domain):
            counts[domain] += 1

    candidates = [
        (domain, hits)
        for domain, hits in counts.most_common()
        if hits >= min_hits
    ]

    return candidates[:limit]


def main():
    parser = argparse.ArgumentParser(
        description="Suggest likely dashboard noise domains from SafeConnect-Pi DNS logs."
    )
    parser.add_argument(
        "--add",
        action="store_true",
        help="Interactively add selected suggestions to noise_patterns.json"
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=40,
        help="Maximum number of suggestions to show"
    )
    parser.add_argument(
        "--min-hits",
        type=int,
        default=3,
        help="Minimum number of hits required before suggesting a domain"
    )

    args = parser.parse_args()

    candidates = suggest_noise_domains(limit=args.limit, min_hits=args.min_hits)

    if not candidates:
        print("No new noise candidates found.")
        return

    print("\nSuggested noise candidates:\n")

    for index, (domain, hits) in enumerate(candidates, start=1):
        print(f"{index:>2}. {domain:<60} {hits} hits")

    if not args.add:
        print("\nReview these manually before adding them to noise_patterns.json.")
        print("Run with --add to interactively add selected domains.")
        return

    noise_patterns = load_noise_patterns()
    added = []

    print("\nInteractive add mode")
    print("Press y to add, anything else to skip.\n")

    for domain, hits in candidates:
        choice = input(f"Add {domain} ({hits} hits)? [y/N]: ").strip().lower()

        if choice == "y":
            noise_patterns.append(domain)
            added.append(domain)

    if added:
        save_noise_patterns(noise_patterns)
        print("\nAdded noise patterns:")
        for domain in added:
            print(f"- {domain}")
        print(f"\nSaved to {NOISE_PATTERNS_PATH}")
    else:
        print("\nNo changes made.")


if __name__ == "__main__":
    main()