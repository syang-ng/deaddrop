"""Verify an evidence bundle on the relying party's machine."""

import argparse
import asyncio
import hashlib
import hmac
import struct
import sys
import time
from pathlib import Path

from protocol import (BUNDLE_LIMIT, canonical, case_manifest, cases, experiment, manifest,
                      parse_json, report_data, require_hex, require_recipient, unpack_ciphertext)

PCCS = "https://pccs.phala.network"
MEASUREMENTS = ("mr_td", "rt_mr0", "rt_mr1", "rt_mr2", "rt_mr3")
BOOT_MEASUREMENTS = MEASUREMENTS[:4]
BUNDLE_KEYS = {"manifest", "ciphertext_b64", "quote_hex", "event_log", "metrics"}
DSTACK_EVENT_TYPE = 0x08000001


def load_policy(path):
    """MRTD and RTMR0-2, plus either an exact RTMR3 or the approved app compose hash.

    With compose_hash, RTMR3 is replayed from the event log, so the policy
    survives a recreated CVM, whose instance ID changes RTMR3.
    """
    policy = parse_json(path.read_bytes())
    if (not isinstance(policy, dict)
            or set(policy) not in (set(MEASUREMENTS), {*BOOT_MEASUREMENTS, "compose_hash"})):
        raise ValueError("policy must contain MRTD, RTMR0 to RTMR2, and RTMR3 or compose_hash")
    for name in BOOT_MEASUREMENTS:
        require_hex(policy[name], 48, name)
    if "compose_hash" in policy:
        require_hex(policy["compose_hash"], 32, "compose_hash")
    else:
        require_hex(policy["rt_mr3"], 48, "rt_mr3")
    return policy


def replay_rtmr3(event_log):
    """Recompute RTMR3 from dstack's event log and return it with the named events."""
    if not isinstance(event_log, str):
        raise ValueError("RTMR3 replay requires the dstack event log")
    events = parse_json(event_log)
    if not isinstance(events, list):
        raise ValueError("invalid event log")
    rtmr, named = bytes(48), []
    for event in events:
        if not isinstance(event, dict) or event.get("imr") != 3:
            continue
        digest = require_hex(event.get("digest"), 48, "event digest")
        if event.get("event_type") == DSTACK_EVENT_TYPE:
            name, payload = event.get("event"), event.get("event_payload")
            if not isinstance(name, str) or not isinstance(payload, str):
                raise ValueError("invalid dstack event")
            payload = bytes.fromhex(payload)
            recomputed = hashlib.sha384(struct.pack("<I", DSTACK_EVENT_TYPE) + b":"
                                        + name.encode() + b":" + payload).digest()
            if not hmac.compare_digest(recomputed, digest):
                raise ValueError(f"event digest mismatch: {name}")
            named.append((name, payload))
        rtmr = hashlib.sha384(rtmr + digest).digest()
    return rtmr, named


def check_compose(report, event_log, compose_hash):
    rtmr3, named = replay_rtmr3(event_log)
    if not hmac.compare_digest(rtmr3, report.rt_mr3):
        raise ValueError("event log does not replay to the quoted RTMR3")
    hashes = [payload for name, payload in named if name == "compose-hash"]
    if len(hashes) != 1:
        raise ValueError("event log must contain exactly one compose-hash event")
    if not hmac.compare_digest(hashes[0].hex(), compose_hash):
        raise ValueError("unexpected app compose hash")


def measurements(quote, event_log):
    """Report the quote's measurements and replayed events without a policy."""
    import dcap_qvl

    report = dcap_qvl.parse_quote(quote).report
    result = {name: getattr(report, name).hex() for name in MEASUREMENTS}
    result["td_attributes"] = report.td_attributes.hex()
    if event_log is not None:
        rtmr3, named = replay_rtmr3(event_log)
        result["rt_mr3_replays"] = hmac.compare_digest(rtmr3, report.rt_mr3)
        result["rtmr3_events"] = {name: payload.hex() for name, payload in named}
    return result


def verify_tdx(quote, expected_data, policy, collateral_path, event_log=None, inspect=False):
    import dcap_qvl

    if policy is None and not inspect:
        raise ValueError("TDX verification requires a trusted measurement policy")
    started = time.perf_counter_ns()
    parsed = dcap_qvl.parse_quote(quote)
    if not parsed.is_tdx():
        raise ValueError("expected an Intel TDX quote")
    if collateral_path is None:
        async def fetch():
            return await asyncio.wait_for(dcap_qvl.get_collateral(PCCS, quote), timeout=30)
        collateral = asyncio.run(fetch())
    else:
        collateral = dcap_qvl.QuoteCollateralV3.from_json(collateral_path.read_text())
    collateral_ns = time.perf_counter_ns() - started

    result = dcap_qvl.verify(quote, collateral, int(time.time()))
    if result.status != "UpToDate":
        raise ValueError(f"DCAP TCB status is {result.status}")

    report = parsed.report
    if int.from_bytes(report.td_attributes, "little") & 1:
        raise ValueError("debug-enabled TDX quotes are rejected")
    if not hmac.compare_digest(report.report_data, expected_data):
        raise ValueError("signed REPORTDATA does not bind this result")
    if inspect:
        return collateral_ns, measurements(quote, event_log)
    for name in BOOT_MEASUREMENTS:
        if not hmac.compare_digest(getattr(report, name).hex(), policy[name]):
            raise ValueError(f"unexpected guest measurement: {name}")
    if "compose_hash" in policy:
        check_compose(report, event_log, policy["compose_hash"])
    elif not hmac.compare_digest(report.rt_mr3.hex(), policy["rt_mr3"]):
        raise ValueError("unexpected guest measurement: rt_mr3")
    return collateral_ns, None


def expected_manifest(statement, nonce, recipient, mode, case, variant, ciphertext):
    """Rebuild the manifest from the verifier's own inputs plus the received verdict."""
    if case is None:
        if statement.get("verdict") not in ("pass", "fail") or "case" in statement:
            raise ValueError("invalid verdict")
        config, config_hash = experiment()
        return manifest(mode, nonce, recipient, config, config_hash, statement["verdict"],
                        ciphertext)
    if statement.get("verdict") not in ("accept", "reject"):
        raise ValueError("invalid verdict")
    suite, suite_hash = cases()
    return case_manifest(mode, nonce, recipient, suite, suite_hash, case, variant,
                         statement["verdict"], ciphertext)


def verify_bundle(bundle, nonce, recipient, mode, policy=None, collateral=None, case=None,
                  variant=None, inspect=False):
    """Check one bundle. inspect=True verifies DCAP and the binding but reports the
    measurements instead of comparing them with a policy (to bootstrap a policy)."""
    started = time.perf_counter_ns()
    require_hex(nonce, 32, "expected nonce")
    require_recipient(recipient)
    if not isinstance(bundle, dict) or set(bundle) != BUNDLE_KEYS:
        raise ValueError("invalid evidence bundle")
    statement = bundle["manifest"]
    if not isinstance(statement, dict) or statement.get("mode") != mode:
        raise ValueError(f"expected {mode} evidence")
    ciphertext = unpack_ciphertext(bundle["ciphertext_b64"])
    expected = expected_manifest(statement, nonce, recipient, mode, case, variant, ciphertext)
    if canonical(statement) != canonical(expected):
        raise ValueError("binding inputs differ from the independently expected values")
    encoded = bundle["quote_hex"]
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 128 * 1024 or len(encoded) % 2:
        raise ValueError("invalid quote length")
    quote = require_hex(encoded, len(encoded) // 2, "quote")
    data = report_data(statement)
    collateral_ns = observed = None
    if mode == "tdx":
        collateral_ns, observed = verify_tdx(quote, data, policy, collateral, bundle["event_log"],
                                             inspect)
    elif mode == "mock":
        from mock_quote import mock_quote
        if not hmac.compare_digest(quote, mock_quote(data)):
            raise ValueError("local mock binding mismatch")
    else:
        raise ValueError("unknown verification mode")

    result = {
        "verification": ("unsigned_mock_checked" if mode == "mock" else
                         "dcap_verified_measurements_unchecked" if inspect else
                         "hardware_verified"),
        "verdict": statement["verdict"],
        "quote_bytes": len(quote),
        "event_log_bytes": len(bundle["event_log"] or ""),
        "bundle_bytes": len(canonical(bundle)),
        "quote_verification_ns": time.perf_counter_ns() - started,
        "collateral_ns": collateral_ns,
    }
    if observed is not None:
        result["measurements"] = observed
    return result


def load_bundle(path):
    with path.open("rb") as stream:
        data = stream.read(BUNDLE_LIMIT + 1)
    if len(data) > BUNDLE_LIMIT:
        raise ValueError("evidence bundle too large")
    return parse_json(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--mode", choices=("tdx", "mock"), default="tdx")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--collateral", type=Path)
    parser.add_argument("--case")
    parser.add_argument("--variant")
    parser.add_argument("--inspect", action="store_true",
                        help="verify DCAP and the binding, and print the measurements "
                             "instead of checking a policy")
    parser.add_argument("--ciphertext-out", type=Path)
    args = parser.parse_args()
    if (args.case is None) != (args.variant is None):
        parser.error("--case and --variant go together")
    if args.mode == "tdx" and args.policy is None and not args.inspect:
        parser.error("--policy (or --inspect) is required in TDX mode")
    if args.mode == "mock" and (args.policy or args.collateral or args.inspect):
        parser.error("TDX policy, collateral and inspection apply only to TDX mode")
    if args.inspect and args.policy:
        parser.error("--inspect replaces --policy")
    policy = load_policy(args.policy) if args.policy else None
    bundle = load_bundle(args.bundle)
    result = verify_bundle(bundle, args.nonce, args.recipient, args.mode, policy, args.collateral,
                           args.case, args.variant, args.inspect)
    if args.ciphertext_out:
        with args.ciphertext_out.open("xb") as stream:
            stream.write(unpack_ciphertext(bundle["ciphertext_b64"]))
    print(canonical(result).decode())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, ImportError) as error:
        sys.exit(f"verification failed: {error}")
