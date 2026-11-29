"""Summarize benchmark trials as mean and sample standard deviation per case and variant.

    python3 validator/tee/summarize.py results/*.jsonl > SUMMARY.md
    python3 validator/tee/summarize.py --json results/*.jsonl > summary.json

Each input line is one measured trial written by benchmark.py. The standard
deviation is the sample standard deviation (n - 1). A metric that is null in
every trial of a variant, because that step did not run, is left out.
"""

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from protocol import cases

SUITE = cases()[0]

SECONDS, MILLIS, MIB, COUNT, BYTES = 1e9, 1e6, 2 ** 20, 1, 1
# (label, field or derived name, divisor, unit, decimals)
METRICS = [
    ("Validation latency, total", "validation_ns", SECONDS, "s", 2),
    ("Checkpoint check", "checkpoint_ns", SECONDS, "s", 2),
    ("Compile (forge build)", "compile_ns", SECONDS, "s", 2),
    ("Fork and execute (forge test)", "test_ns", SECONDS, "s", 2),
    ("RPC health check", "health_ns", SECONDS, "s", 2),
    ("Anvil fork start-up", "fork_spawn_ns", SECONDS, "s", 2),
    ("Pre-state balances", "pre_state_ns", SECONDS, "s", 2),
    ("Replay transaction", "execute_ns", SECONDS, "s", 2),
    ("Post-state balances", "post_state_ns", SECONDS, "s", 3),
    ("State forking latency (RPC wait)", "fork_wait_ns", SECONDS, "s", 2),
    ("Upstream RPC requests", "rpc_requests", COUNT, "", 1),
    ("Peak RSS, largest validation process", "peak_child_rss_bytes", MIB, "MiB", 1),
    ("Peak RSS, forge build", "compile_peak_rss_bytes", MIB, "MiB", 1),
    ("Peak RSS, forge test", "test_peak_rss_bytes", MIB, "MiB", 1),
    ("Peak RSS, Anvil", "anvil_peak_rss_bytes", MIB, "MiB", 1),
    ("Peak RSS, guest workload process", "workload_peak_rss_bytes", MIB, "MiB", 1),
    ("Attestation generation (GetQuote)", "quote_generation_ns", MILLIS, "ms", 0),
    ("Attestation verification, total", "quote_verification_ns", MILLIS, "ms", 0),
    ("  collateral fetch (PCCS)", "collateral_ns", MILLIS, "ms", 0),
    ("  remaining checks incl. DCAP", "verify_without_collateral_ns", MILLIS, "ms", 1),
    ("Quote size", "quote_bytes", BYTES, "B", 0),
    ("Event log size", "event_log_bytes", BYTES, "B", 0),
    ("Evidence bundle size", "bundle_bytes", BYTES, "B", 0),
    ("End-to-end response at client", "response_ns", SECONDS, "s", 2),
]


def value(row, field):
    if field == "verify_without_collateral_ns":
        if row.get("quote_verification_ns") is None or row.get("collateral_ns") is None:
            return None
        return row["quote_verification_ns"] - row["collateral_ns"]
    return row.get(field)


def describe(values):
    mean = statistics.fmean(values)
    std = statistics.stdev(values) if len(values) > 1 else 0.0
    return {"n": len(values), "mean": mean, "std": std, "min": min(values), "max": max(values),
            "median": statistics.median(values)}


def order(key):
    """Sort by the case and variant order of cases.json, then by name."""
    case, variant = key
    names = list(SUITE["cases"])
    variants = list(SUITE["cases"].get(case, {}).get("variants", ()))
    return (names.index(case) if case in names else len(names), case,
            variants.index(variant) if variant in variants else len(variants), variant)


def summarize(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row["case"], row["variant"])].append(row)
    summary = {}
    for (case, variant), trials in sorted(groups.items(), key=lambda item: order(item[0])):
        entry = {
            "trials": len(trials),
            "expect": trials[0]["expect"],
            "verdicts": dict(sorted(_count(t["verdict"] for t in trials).items())),
            "correct": sum(1 for t in trials if t["correct"]),
            "verification": sorted({t["verification"] for t in trials}),
            "metrics": {},
        }
        for _, field, divisor, _, _ in METRICS:
            values = [value(t, field) for t in trials]
            present = [v / divisor for v in values if v is not None]
            if present:
                entry["metrics"][field] = describe(present)
        summary.setdefault(case, {})[variant] = entry
    return summary


def _count(items):
    counts = defaultdict(int)
    for item in items:
        counts[item] += 1
    return counts


def markdown(summary):
    lines = []
    for case, variants in summary.items():
        names = list(variants)
        lines += [f"### {case}", "",
                  "| Metric | " + " | ".join(names) + " |",
                  "|---|" + "---|" * len(names)]
        lines.append("| Trials | " + " | ".join(str(variants[v]["trials"]) for v in names) + " |")
        lines.append("| Verdicts (expected) | " + " | ".join(
            ", ".join(f"{k} ×{n}" for k, n in variants[v]["verdicts"].items())
            + f" ({variants[v]['expect']})" for v in names) + " |")
        for label, field, _, unit, decimals in METRICS:
            cells = []
            for v in names:
                stats = variants[v]["metrics"].get(field)
                if stats is None:
                    cells.append("–")
                else:
                    cells.append(f"{stats['mean']:.{decimals}f} ± {stats['std']:.{decimals}f}"
                                 + (f" {unit}" if unit else ""))
            if any(cell != "–" for cell in cells):
                lines.append(f"| {label} | " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("trials", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    rows = [json.loads(line) for path in args.trials for line in path.read_text().splitlines()
            if line.strip()]
    summary = summarize(rows)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(markdown(summary))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"summary failed: {error}")
