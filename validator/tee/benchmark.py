"""Request and verify fresh evidence and emit one JSON line per measured trial."""

import argparse
import secrets
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from protocol import (BUNDLE_LIMIT, canonical, case_variant, cases, experiment, parse_json,
                      require_recipient)
from verify import load_policy, verify_bundle

METRICS = ("validation_ns", "peak_child_rss_bytes", "cgroup_start_bytes",
           "cgroup_lifetime_peak_bytes", "quote_generation_ns")
# Case metrics differ by mode (Forge or transaction replay), and are null when a
# step did not run: the report did not compile or was rejected early, the case
# does not fork, or cgroup v2 counters are unavailable.
CASE_METRICS = set(METRICS) | {
    "checkpoint_ns", "prepare_ns", "compile_ns", "compile_peak_rss_bytes", "test_ns",
    "test_peak_rss_bytes", "fork_wait_ns", "rpc_requests", "rpc_response_bytes", "rpc_retries",
    "workload_peak_rss_bytes", "parse_ns", "health_ns", "fork_spawn_ns", "pre_state_ns",
    "execute_ns", "post_state_ns", "anvil_peak_rss_bytes"}
REQUIRED = ("validation_ns", "peak_child_rss_bytes", "quote_generation_ns")


def request_bundle(endpoint, nonce, case=None, variant=None, token=None):
    body = {"nonce": nonce} if case is None else {"nonce": nonce, "case": case, "variant": variant}
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(endpoint.rstrip("/") + "/validate", canonical(body), headers)
    with urlopen(request, timeout=900) as response:
        data = response.read(BUNDLE_LIMIT + 1)
    if len(data) > BUNDLE_LIMIT:
        raise ValueError("evidence bundle too large")
    return parse_json(data)


def read_metrics(bundle, case=None):
    metrics = bundle["metrics"]
    if case is None:
        valid = set(metrics) == set(METRICS)
    else:
        valid = set(REQUIRED) <= set(metrics) <= CASE_METRICS
    if not valid:
        raise ValueError("unexpected guest metric fields")
    for name, value in metrics.items():
        if value is None and name not in REQUIRED:
            continue
        if type(value) is not int or value < 0:
            raise ValueError(f"invalid metric value for {name}")
    return metrics


def main():
    defaults = experiment()[0]["benchmark"]
    parser = argparse.ArgumentParser()
    parser.add_argument("endpoint")
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--mode", choices=("tdx", "mock"), default="tdx")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--collateral", type=Path)
    parser.add_argument("--warmups", type=int, default=defaults["warmups"])
    parser.add_argument("--runs", type=int, default=defaults["runs"])
    parser.add_argument("--bundle-dir", type=Path)
    parser.add_argument("--case", help="a built-in case from cases.json; omit for the fixture")
    parser.add_argument("--variant", action="append",
                        help="a variant of --case (repeatable); default: all variants")
    parser.add_argument("--token-file", type=Path,
                        help="file holding the bearer token the TDX server requires")
    parser.add_argument("--retries", type=int, default=0,
                        help="per variant, how many HTTP 503 refusals to log to stderr and "
                             "retry with a fresh nonce before giving up")
    parser.add_argument("--inspect", action="store_true",
                        help="TDX only: verify DCAP and the binding and report the measurements "
                             "instead of checking --policy")
    args = parser.parse_args()
    if args.runs <= 0 or args.warmups < 0:
        parser.error("runs must be positive and warmups non-negative")
    if args.mode == "tdx" and args.policy is None and not args.inspect:
        parser.error("--policy (or --inspect) is required in TDX mode")
    if args.mode == "mock" and (args.policy or args.collateral or args.inspect):
        parser.error("TDX policy, collateral and inspection apply only to TDX mode")
    if args.inspect and args.policy:
        parser.error("--inspect replaces --policy")
    if args.variant and args.case is None:
        parser.error("--variant requires --case")
    require_recipient(args.recipient)
    policy = load_policy(args.policy) if args.policy else None
    token = args.token_file.read_text().strip() if args.token_file else None
    variants = [None]
    if args.case is not None:
        suite = cases()[0]
        variants = args.variant or list(suite["cases"].get(args.case, {}).get("variants", ()))
        for variant in variants:
            case_variant(suite, args.case, variant)
    if args.bundle_dir:
        args.bundle_dir.mkdir(parents=True, exist_ok=True)

    for variant in variants:
        expect = (None if variant is None else
                  cases()[0]["cases"][args.case]["variants"][variant]["expect"])
        index, refusals = -args.warmups, 0
        while index < args.runs:
            nonce = secrets.token_hex(32)
            started = time.perf_counter_ns()
            try:
                bundle = request_bundle(args.endpoint, nonce, args.case, variant, token)
            except HTTPError as error:
                # The guest answers 503 when it cannot produce a verdict, for example
                # after an upstream RPC failure. Record the refusal, then retry.
                if error.code != 503 or refusals >= args.retries:
                    raise
                refusals += 1
                print(canonical({"refused": True, "case": args.case, "variant": variant,
                                 "trial": index + 1, "status": error.code,
                                 "body": error.read(512).decode("utf-8", "replace"),
                                 "elapsed_ns": time.perf_counter_ns() - started,
                                 "unix_time": int(time.time())}).decode(),
                      file=sys.stderr, flush=True)
                continue
            response_ns = time.perf_counter_ns() - started
            verified = verify_bundle(bundle, nonce, args.recipient, args.mode, policy,
                                     args.collateral, args.case, variant, args.inspect)
            metrics = read_metrics(bundle, args.case)
            index += 1
            if index <= 0:
                continue
            if args.bundle_dir:
                with (args.bundle_dir / f"{nonce}.json").open("xb") as stream:
                    stream.write(canonical(bundle) + b"\n")
            row = {"trial": index, "nonce": nonce, "mode": args.mode,
                   "response_ns": response_ns,
                   "experiment_sha256": bundle["manifest"]["experiment_sha256"],
                   **metrics, **verified}
            if variant is not None:
                row.update(case=args.case, variant=variant, expect=expect,
                           correct=verified["verdict"] == expect)
            print(canonical(row).decode(), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, ImportError) as error:
        sys.exit(f"benchmark failed: {error}")
