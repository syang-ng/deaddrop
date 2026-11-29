"""Issue one evidence bundle for each completed validation run."""

import argparse
import hmac
import http.client
import os
import signal
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from protocol import (BUNDLE_LIMIT, ROOT, canonical, case_manifest, case_variant, cases,
                      experiment, manifest, pack_ciphertext, parse_json, report_data, require_hex,
                      require_recipient)

DSTACK_SOCKET = "/var/run/dstack.sock"
REQUEST_LIMIT = 512


class DstackConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(DSTACK_SOCKET)


def tdx_quote(data):
    conn = DstackConnection("localhost", timeout=10)
    try:
        conn.request("POST", "/GetQuote", canonical({"report_data": data.hex()}),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        body = response.read(BUNDLE_LIMIT + 1)
        if response.status != 200 or len(body) > BUNDLE_LIMIT:
            raise ValueError(f"dstack returned an invalid response (HTTP {response.status})")
    finally:
        conn.close()

    result = parse_json(body)
    encoded = result["quote"]
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 128 * 1024 or len(encoded) % 2:
        raise ValueError("invalid dstack quote length")
    quote = require_hex(encoded, len(encoded) // 2, "quote")
    if quote[:2] not in (b"\x04\x00", b"\x05\x00") or quote[4:8] != b"\x81\x00\x00\x00":
        raise ValueError("dstack did not return an Intel TDX quote")
    # This is a transport check. The external verifier checks the signed report data.
    if result.get("report_data", data.hex()) != data.hex():
        raise ValueError("dstack report data echo differs from the request")
    event_log = result.get("event_log")
    if event_log is not None and not isinstance(event_log, str):
        raise ValueError("dstack returned an invalid event log")
    return quote, event_log


def cgroup_memory(field):
    try:
        return int((Path("/sys/fs/cgroup") / field).read_text())
    except (OSError, ValueError):
        return None


def run_workload(args=("workload.py",), timeout=45):
    with subprocess.Popen([sys.executable, str(ROOT / args[0]), *args[1:]],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise
    if process.returncode:
        raise ValueError(stderr.decode("utf-8", errors="replace").strip())
    return parse_json(stdout)


def encrypt(recipient, plaintext):
    return subprocess.run(["age", "--encrypt", "--recipient", recipient], input=plaintext,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=5, check=True).stdout


def attest(mode, statement):
    data = report_data(statement)
    started = time.perf_counter_ns()
    if mode == "tdx":
        quote, event_log = tdx_quote(data)
    elif mode == "mock":
        from mock_quote import mock_quote
        quote, event_log = mock_quote(data), None
    else:
        raise ValueError("unknown attestation mode")
    return quote, event_log, time.perf_counter_ns() - started


def validation_bundle(nonce, recipient, mode):
    require_hex(nonce, 32, "nonce")
    require_recipient(recipient)
    config, config_hash = experiment()
    memory_at_start = cgroup_memory("memory.current")
    started = time.perf_counter_ns()
    outcome = run_workload()
    validation_ns = time.perf_counter_ns() - started
    memory_high_water = cgroup_memory("memory.peak")
    verdict = "pass" if outcome["forge_result"]["status"] == "Success" else "fail"
    statement = manifest(mode, nonce, recipient, config, config_hash, verdict, b"")
    del statement["ciphertext_sha256"]
    ciphertext = encrypt(recipient, canonical({"validation": statement, "observations": outcome}))
    statement = manifest(mode, nonce, recipient, config, config_hash, verdict, ciphertext)
    quote, event_log, quote_generation_ns = attest(mode, statement)
    return {
        "manifest": statement,
        "ciphertext_b64": pack_ciphertext(ciphertext),
        "quote_hex": quote.hex(),
        "event_log": event_log,
        "metrics": {
            "validation_ns": validation_ns,
            "peak_child_rss_bytes": outcome["peak_child_rss_bytes"],
            "cgroup_start_bytes": memory_at_start,
            "cgroup_lifetime_peak_bytes": memory_high_water,
            "quote_generation_ns": quote_generation_ns,
        },
    }


def case_bundle(nonce, recipient, mode, case, variant):
    require_hex(nonce, 32, "nonce")
    require_recipient(recipient)
    suite, suite_hash = cases()
    case_variant(suite, case, variant)
    memory_at_start = cgroup_memory("memory.current")
    started = time.perf_counter_ns()
    outcome = run_workload(("case_workload.py", case, variant), timeout=900)
    validation_ns = time.perf_counter_ns() - started
    memory_high_water = cgroup_memory("memory.peak")
    verdict = outcome["verdict"]
    if verdict not in ("accept", "reject"):
        raise ValueError("invalid case verdict")
    statement = case_manifest(mode, nonce, recipient, suite, suite_hash, case, variant, verdict, b"")
    del statement["ciphertext_sha256"]
    ciphertext = encrypt(recipient, canonical({"validation": statement,
                                               "transcript": outcome["transcript"]}))
    statement = case_manifest(mode, nonce, recipient, suite, suite_hash, case, variant, verdict,
                              ciphertext)
    quote, event_log, quote_generation_ns = attest(mode, statement)
    return {
        "manifest": statement,
        "ciphertext_b64": pack_ciphertext(ciphertext),
        "quote_hex": quote.hex(),
        "event_log": event_log,
        "metrics": {
            **outcome["metrics"],
            "validation_ns": validation_ns,
            "cgroup_start_bytes": memory_at_start,
            "cgroup_lifetime_peak_bytes": memory_high_water,
            "quote_generation_ns": quote_generation_ns,
        },
    }


class RequestHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def reply(self, status, payload):
        body = canonical(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/validate":
            self.reply(404, {"error": "unknown endpoint"})
            return
        token = self.server.token
        if token is not None:
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
                self.reply(401, {"error": "unauthorized"})
                return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if (len(lengths) != 1 or len(lengths[0]) > 3 or not lengths[0].isascii()
                    or not lengths[0].isdecimal() or not 1 <= int(lengths[0]) <= REQUEST_LIMIT
                    or self.headers.get("Transfer-Encoding")):
                raise ValueError("invalid request length")
            payload = parse_json(self.rfile.read(int(lengths[0])))
            if not isinstance(payload, dict) or set(payload) not in ({"nonce"},
                                                                     {"nonce", "case", "variant"}):
                raise ValueError("expected a nonce, and optionally a case and variant")
            require_hex(payload["nonce"], 32, "nonce")
            if "case" in payload:
                case_variant(cases()[0], payload["case"], payload["variant"])
        except (OSError, ValueError):
            self.reply(400, {"error": "invalid validation request"})
            return

        try:
            if "case" in payload:
                result = case_bundle(payload["nonce"], self.server.recipient, self.server.mode,
                                     payload["case"], payload["variant"])
            else:
                result = validation_bundle(payload["nonce"], self.server.recipient,
                                           self.server.mode)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
            self.log_error("validation failed: %s", error)
            self.reply(503, {"error": "validation unavailable"})
            return
        self.reply(200, result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("serve", "run"))
    parser.add_argument("--mode", required=True, choices=("mock", "tdx"))
    parser.add_argument("--recipient", default=os.getenv("DEADDROP_RECIPIENT"))
    parser.add_argument("--nonce")
    parser.add_argument("--case")
    parser.add_argument("--variant")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    recipient = require_recipient(args.recipient)
    if args.mode == "mock":
        # The mock module is shipped exclusively in the local image.
        import mock_quote  # noqa: F401
    if (args.case is None) != (args.variant is None):
        parser.error("--case and --variant go together")
    if args.action == "run":
        if args.case is not None:
            bundle = case_bundle(args.nonce, recipient, args.mode, args.case, args.variant)
        else:
            bundle = validation_bundle(args.nonce, recipient, args.mode)
        print(canonical(bundle).decode())
    else:
        if args.nonce is not None or args.case is not None:
            parser.error("--nonce, --case and --variant apply only to run")
        # Phala exposes the service on a public gateway URL, so the TDX server
        # requires a bearer token supplied as an encrypted environment variable.
        token = os.getenv("DEADDROP_ACCESS_TOKEN", "").strip() or None
        if token is not None and (len(token) < 32 or not token.isascii() or not token.isalnum()):
            parser.error("DEADDROP_ACCESS_TOKEN must be at least 32 ASCII letters or digits")
        if args.mode == "tdx" and token is None:
            parser.error("the TDX server requires DEADDROP_ACCESS_TOKEN")
        with HTTPServer((args.host, args.port), RequestHandler) as server:
            server.recipient = recipient
            server.mode = args.mode
            server.token = token
            server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        sys.exit(f"validation error: {error}")
