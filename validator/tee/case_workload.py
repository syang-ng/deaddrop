"""Validate one built-in (condition, report) pair against forked Ethereum state.

Forge cases are described below. Transaction-replay cases (mode "tx") are
described in run_tx.

This follows deadbug/submitter/src/run_test.sh. The receiver's condition goes to
test/inv/ and the submitter's report to test/bug_report.sol. TARGET, block_num
and MAINNET_RPC_URL are exported for the condition's setUp, and the verdict
rule is the same: a test with status "Failure" means the condition is violated
and the report is accepted. A report that does not compile is rejected.

Differences from run_test.sh, none of which changes the verdict rule:
  * The pinned forge-std and solc are built into the image instead of running
    `forge init`, which clones forge-std from the network.
  * Compilation is timed separately from `forge test`.
  * Forge reaches the archive node through a loopback proxy that times every
    upstream request, so Forge never sees the upstream URL. The fork is cold:
    each run has a fresh HOME and storage caching is disabled.
  * An upstream transport or HTTP failure, an unexpected checkpoint, or Forge
    output that is not JSON fails the run instead of producing a verdict.

The upstream URL is read from DEADDROP_RPC_URL and never written to output.
"""

import base64
import http.client
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from protocol import ROOT, canonical, case_variant, cases, parse_json, sha256

FORGE_STD = Path(os.getenv("DEADDROP_FORGE_STD", "/opt/forge-std"))
SOLC = os.getenv("DEADDROP_SOLC", "/usr/local/bin/solc")
FORGE = os.getenv("DEADDROP_FORGE", "forge")
ANVIL = os.getenv("DEADDROP_ANVIL", "anvil")
RPC_BODY_LIMIT = 64 * 1024 * 1024


class UpstreamProxy:
    """Loopback JSON-RPC proxy that records each upstream request interval."""

    def __init__(self, url):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("the upstream RPC URL must be http or https")
        self.https = parts.scheme == "https"
        self.host = parts.hostname
        self.port = parts.port or (443 if self.https else 80)
        self.path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self.headers = {"Content-Type": "application/json"}
        if parts.username is not None:
            user = urllib.parse.unquote(parts.username)
            password = urllib.parse.unquote(parts.password or "")
            token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
            self.headers["Authorization"] = f"Basic {token}"
        self.records = []
        self.lock = threading.Lock()
        self.local = threading.local()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def connection(self):
        conn = getattr(self.local, "conn", None)
        if conn is None:
            cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
            conn = cls(self.host, self.port, timeout=120)
            self.local.conn = conn
        return conn

    def forward(self, body):
        """Send one request upstream, retrying once on a dropped keep-alive connection."""
        for attempt in (0, 1):
            conn = self.connection()
            try:
                conn.request("POST", self.path, body=body, headers=self.headers)
                response = conn.getresponse()
                return response.status, response.read(RPC_BODY_LIMIT), attempt
            except (http.client.HTTPException, OSError):
                conn.close()
                self.local.conn = None
                if attempt:
                    raise

    def handler(self):
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                started = time.monotonic_ns()
                record = {"req_bytes": len(body)}
                try:
                    status, data, retries = proxy.forward(body)
                    record.update(status=status, retries=retries)
                except (http.client.HTTPException, OSError) as error:
                    status, data = 502, b'{"error":"upstream unavailable"}'
                    record.update(status=status, error=type(error).__name__)
                record.update(t0=started, t1=time.monotonic_ns(), resp_bytes=len(data))
                with proxy.lock:
                    proxy.records.append(record)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler

    def call(self, method, *params):
        request = urllib.request.Request(
            self.url, canonical({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
            {"Content-Type": "application/json"})
        with OPENER.open(request, timeout=60) as response:
            body = json.loads(response.read(RPC_BODY_LIMIT))
        if body.get("id") != 1 or body.get("error") or "result" not in body:
            raise ValueError(f"upstream RPC call failed: {method}")
        return body["result"]

    def window(self, start, end):
        with self.lock:
            return [r for r in self.records if r["t1"] > start and r["t0"] < end]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def union_ns(records, start, end):
    """Wall time during which at least one upstream request was in flight."""
    total, covered = 0, start
    for a, b in sorted((max(r["t0"], start), min(r["t1"], end)) for r in records):
        if b > covered:
            total += b - max(a, covered)
            covered = b
    return total


def run_tool(cmd, env, timeout):
    """Run one tool to completion and return its exit code, output, wall time and peak RSS."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        started = time.monotonic_ns()
        process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   env=env, start_new_session=True)

        def kill():
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        timer = threading.Timer(timeout, kill)
        timer.start()
        try:
            _, status, usage = os.wait4(process.pid, 0)
        finally:
            timer.cancel()
        process.returncode = os.waitstatus_to_exitcode(status)
        finished = time.monotonic_ns()
        out.seek(0)
        err.seek(0)
        return {"rc": process.returncode, "t0": started, "t1": finished,
                "stdout": out.read(16 * 1024 * 1024).decode("utf-8", "replace"),
                "stderr": err.read(1024 * 1024).decode("utf-8", "replace"),
                "peak_rss_bytes": usage.ru_maxrss * 1024}


def check_checkpoint(proxy, expected):
    chain_id = int(proxy.call("eth_chainId"), 16)
    block = proxy.call("eth_getBlockByNumber", hex(expected["block_number"]), False)
    if block is None:
        raise ValueError("the upstream RPC does not serve the pinned block")
    observed = {"chain_id": chain_id, "block_number": int(block["number"], 16),
                "block_hash": block["hash"], "state_root": block["stateRoot"]}
    if observed != expected:
        raise ValueError("the upstream RPC returned a different checkpoint")


def test_results(stdout, scrub):
    suites = parse_json(stdout)
    tests = []
    for suite_name, suite in suites.items():
        for name, result in (suite.get("test_results") or {}).items():
            reason = result.get("reason")
            tests.append({
                "suite": suite_name,
                "test": name,
                "status": result.get("status"),
                "reason": scrub(reason)[:500] if reason else None,
                "logs": [scrub(line)[:300] for line in (result.get("decoded_logs") or [])][:50],
            })
    return tests


class RpcError(Exception):
    """A JSON-RPC error returned by the local Anvil node."""


def json_rpc(url, method, *params):
    request = urllib.request.Request(
        url, canonical({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        {"Content-Type": "application/json"})
    with OPENER.open(request, timeout=120) as response:
        body = json.loads(response.read(RPC_BODY_LIMIT))
    if body.get("error"):
        raise RpcError(f"{method}: {str(body['error'])[:300]}")
    if body.get("id") != 1 or "result" not in body:
        raise ValueError(f"invalid JSON-RPC response to {method}")
    return body["result"]


class Anvil:
    """A forked Anvil node whose peak RSS is collected with wait4 when it stops."""

    def __init__(self, fork_url, block, env, timeout=300):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.started = time.monotonic_ns()
        self.process = subprocess.Popen(
            [ANVIL, "--host", "127.0.0.1", "--port", str(port), "--fork-url", fork_url,
             "--fork-block-number", str(block), "--no-storage-caching"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
            start_new_session=True)
        self.ready_at = None
        self.ready = threading.Event()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        # ethers' Anvil::spawn, as used by tx_validation.rs, waits for this line.
        if not self.ready.wait(timeout) or self.ready_at is None:
            self.stop()
            raise ValueError("Anvil did not start the fork")

    def read(self):
        for line in self.process.stdout:
            if self.ready_at is None and b"Listening on" in line:
                self.ready_at = time.monotonic_ns()
                self.ready.set()
        self.ready.set()

    def stop(self):
        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 10
        while True:
            pid, status, usage = os.wait4(self.process.pid, os.WNOHANG)
            if pid:
                break
            if time.monotonic() > deadline:
                os.killpg(self.process.pid, signal.SIGKILL)
                _, status, usage = os.wait4(self.process.pid, 0)
                break
            time.sleep(0.01)
        self.process.returncode = os.waitstatus_to_exitcode(status)
        self.reader.join(timeout=2)
        return usage.ru_maxrss * 1024


def parse_transaction(report):
    """Parse the report as main.rs does, returning None when it is malformed."""
    try:
        fields = parse_json(report)
        data = fields["data"]
        payload = data[2:] if data.startswith("0x") else data
        bytes.fromhex(payload)
        for key in ("from", "to"):
            address = fields[key]
            if not (address.startswith("0x") and len(address) == 42):
                raise ValueError("invalid address")
            int(address, 16)
        block_time = fields.get("block_time")
        return {
            "from": fields["from"],
            "to": fields["to"],
            "value": int(fields.get("value", "0")),
            "data": "0x" + payload,
            "gas_limit": int(fields.get("gas_limit", 1_000_000)),
            "gas_price": int(fields.get("gas_price", 1_000_000_000)),
            "block_number": int(fields["block_number"]),
            "block_time": None if block_time is None else int(block_time),
        }
    except (KeyError, ValueError, TypeError, AttributeError):
        return None


def token_balances(url, holders, tokens, errors):
    """Sum balanceOf over the holders; a failed call counts as zero, as in main.rs."""
    sums = {}
    for name, token in tokens.items():
        total = 0
        for holder in holders:
            call = {"to": token, "data": "0x70a08231" + holder[2:].lower().rjust(64, "0")}
            try:
                total += int(json_rpc(url, "eth_call", call, "latest"), 16)
            except (RpcError, ValueError, TypeError):
                errors.append(name)
        sums[name] = total
    return sums


def run_tx(case, variant, entry, report, condition, proxy, chain, metrics, scrub):
    """Replay the report's transaction on an Anvil fork and check the asset-security
    invariant, following deadbug/submitter/src/tx_validation.rs and main.rs.

    As in main.rs, the monitored set is [tx.to] and the tokens come from the
    condition. A malformed report, a block after the upstream head, an Anvil RPC
    error and a reverted transaction all mean no submission, so the report is
    rejected. Upstream failures are caught by the proxy and produce no verdict.
    """
    condition = parse_json(condition)
    if condition.get("invariant") != "asset_security":
        raise ValueError("unsupported transaction-replay condition")
    tokens = condition["tokens"]
    metrics.update({key: None for key in (
        "parse_ns", "health_ns", "fork_spawn_ns", "pre_state_ns", "execute_ns", "post_state_ns",
        "fork_wait_ns", "rpc_requests", "rpc_response_bytes", "anvil_peak_rss_bytes")})
    transcript = {"case": case, "variant": variant}

    started = time.monotonic_ns()
    tx = parse_transaction(report)
    metrics["parse_ns"] = time.monotonic_ns() - started
    if tx is None:
        transcript["rejected"] = "malformed_report"
        return "reject", transcript
    transcript["transaction"] = {k: tx[k] for k in ("from", "to", "block_number")}

    # check_rpc_health in tx_validation.rs.
    started = time.monotonic_ns()
    proxy.call("net_version")
    head = int(proxy.call("eth_blockNumber"), 16)
    metrics["health_ns"] = time.monotonic_ns() - started
    if tx["block_number"] > head:
        # Anvil cannot fork from a block that does not exist yet, so main.rs never submits.
        transcript["rejected"] = "future_block"
        return "reject", transcript
    if tx["block_number"] != chain["block_number"]:
        raise ValueError("the report's block is not the case's pinned checkpoint")

    with tempfile.TemporaryDirectory(prefix="deaddrop-tx-") as home:
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home,
               "LANG": "C.UTF-8", "NO_COLOR": "1"}
        anvil = Anvil(proxy.url, tx["block_number"], env)
        fork_started = anvil.started
        metrics["fork_spawn_ns"] = anvil.ready_at - anvil.started
        try:
            holders, errors = [tx["to"]], []
            started = time.monotonic_ns()
            before = token_balances(anvil.url, holders, tokens, errors)
            metrics["pre_state_ns"] = time.monotonic_ns() - started

            started = time.monotonic_ns()
            try:
                json_rpc(anvil.url, "anvil_impersonateAccount", tx["from"])
                balance = int(json_rpc(anvil.url, "eth_getBalance", tx["from"], "latest"), 16)
                json_rpc(anvil.url, "anvil_setBalance", tx["from"],
                         hex(balance + int(condition["fund_wei"])))
                if tx["block_time"] is not None:
                    json_rpc(anvil.url, "evm_setNextBlockTimestamp", tx["block_time"])
                gas_price = max(tx["gas_price"], int(json_rpc(anvil.url, "eth_gasPrice"), 16))
                tx_hash = json_rpc(anvil.url, "eth_sendTransaction", {
                    "from": tx["from"], "to": tx["to"], "value": hex(tx["value"]),
                    "data": tx["data"], "gas": hex(tx["gas_limit"]), "gasPrice": hex(gas_price)})
                receipt, deadline = None, time.monotonic() + 120
                while receipt is None:
                    receipt = json_rpc(anvil.url, "eth_getTransactionReceipt", tx_hash)
                    if receipt is None:
                        if time.monotonic() > deadline:
                            raise ValueError("no receipt for the replayed transaction")
                        time.sleep(0.01)
            except RpcError as error:
                metrics["execute_ns"] = time.monotonic_ns() - started
                transcript["rejected"] = "send_failed"
                transcript["rpc_error"] = scrub(str(error))
                return "reject", transcript
            metrics["execute_ns"] = time.monotonic_ns() - started
            transcript["gas_used"] = int(receipt.get("gasUsed", "0x0"), 16)
            if int(receipt.get("status", "0x0"), 16) != 1:
                transcript["rejected"] = "tx_reverted"
                return "reject", transcript

            started = time.monotonic_ns()
            after = token_balances(anvil.url, holders, tokens, errors)
            metrics["post_state_ns"] = time.monotonic_ns() - started
        finally:
            fork_ended = time.monotonic_ns()
            metrics["anvil_peak_rss_bytes"] = anvil.stop()
            during = proxy.window(fork_started, fork_ended)
            metrics["fork_wait_ns"] = union_ns(during, fork_started, fork_ended)
            metrics["rpc_requests"] = len(during)
            metrics["rpc_response_bytes"] = sum(r["resp_bytes"] for r in during)

    transcript["balance_call_errors"] = errors
    transcript["balances"] = {name: [str(before[name]), str(after[name])] for name in tokens}
    decreased = [name for name in tokens if before[name] > after[name]]
    transcript["decreased"] = decreased
    return ("accept" if decreased else "reject"), transcript


def run_forge(case, variant, entry, report, case_dir, project_template, proxy, chain,
              metrics, scrub):
    """Run the condition and report with Forge and apply run_test.sh's verdict rule."""
    with tempfile.TemporaryDirectory(prefix="deaddrop-case-") as directory:
        started = time.monotonic_ns()
        project = Path(directory) / "project"
        home = Path(directory) / "home"
        (project / "test" / "inv").mkdir(parents=True)
        (project / "lib").mkdir()
        home.mkdir()
        (project / "foundry.toml").write_bytes(project_template.read_bytes())
        (project / "lib" / "forge-std").symlink_to(FORGE_STD)
        (project / "test" / "bug_report.sol").write_bytes((case_dir / report).read_bytes())
        (project / "test" / "inv" / entry["condition"]).write_bytes(
            (case_dir / entry["condition"]).read_bytes())
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "NO_COLOR": "1",
            "FOUNDRY_SOLC": SOLC,
            "FOUNDRY_OFFLINE": "true",
            "FOUNDRY_DISABLE_NIGHTLY_WARNING": "1",
            "TARGET": entry["target"],
        }
        fork = []
        if proxy is not None:
            env["MAINNET_RPC_URL"] = proxy.url
            env["block_num"] = str(chain["block_number"])
            fork = ["--fork-url", proxy.url, "--fork-block-number", str(chain["block_number"])]
        if "RAYON_NUM_THREADS" in os.environ:
            env["RAYON_NUM_THREADS"] = os.environ["RAYON_NUM_THREADS"]
        metrics["prepare_ns"] = time.monotonic_ns() - started

        build = run_tool([FORGE, "build", "--root", str(project)], env, timeout=300)
        metrics["compile_ns"] = build["t1"] - build["t0"]
        metrics["compile_peak_rss_bytes"] = build["peak_rss_bytes"]
        transcript = {"case": case, "variant": variant, "forge_build_rc": build["rc"]}
        if build["rc"] != 0:
            output = scrub(build["stdout"] + build["stderr"])
            # Only solc diagnostics on the report reject it. Anything else is a
            # toolchain failure and must not become a verdict.
            if "Compiler run failed" not in output:
                raise ValueError("forge build failed without compiler diagnostics")
            transcript["compile_error"] = output[-4000:]
            verdict = "reject"
        else:
            test = run_tool([FORGE, "test", "--root", str(project),
                             "--match-path", "test/inv/*", *fork,
                             "--no-storage-caching", "--json"], env, timeout=600)
            metrics["test_ns"] = test["t1"] - test["t0"]
            metrics["test_peak_rss_bytes"] = test["peak_rss_bytes"]
            if proxy is not None:
                in_test = proxy.window(test["t0"], test["t1"])
                metrics["fork_wait_ns"] = union_ns(in_test, test["t0"], test["t1"])
                metrics["rpc_requests"] = len(in_test)
                metrics["rpc_response_bytes"] = sum(r["resp_bytes"] for r in in_test)
            transcript["forge_test_rc"] = test["rc"]
            try:
                tests = test_results(test["stdout"], scrub)
            except ValueError:
                raise ValueError("forge test output is not JSON") from None
            if not tests:
                raise ValueError("forge ran no tests")
            transcript["tests"] = tests
            verdict = "accept" if any(t["status"] == "Failure" for t in tests) else "reject"
    metrics.setdefault("test_ns", None)
    metrics.setdefault("test_peak_rss_bytes", None)
    metrics.setdefault("fork_wait_ns", None)
    metrics.setdefault("rpc_requests", None)
    metrics.setdefault("rpc_response_bytes", None)
    return verdict, transcript


def run(case, variant):
    """Validate one variant. A case whose blockchain is null runs in Forge's
    local EVM without a fork, so it needs no RPC and reports no fork metrics."""
    upstream = os.environ.get("DEADDROP_RPC_URL", "").strip()

    def scrub(text):
        return (text or "").replace(upstream, "<RPC_URL>") if upstream else (text or "")

    if not Path(SOLC).is_file() or not (FORGE_STD / "src" / "Test.sol").is_file():
        raise ValueError("the pinned solc or forge-std is missing")
    suite, _ = cases()
    entry, report = case_variant(suite, case, variant)
    case_dir = ROOT / "cases" / case
    project_template = ROOT / "case_project" / "foundry.toml"
    if sha256(project_template.read_bytes()) != suite["project_sha256"]["foundry.toml"]:
        raise ValueError("project digest mismatch")
    for name in (entry["condition"], report):
        if sha256((case_dir / name).read_bytes()) != entry["files_sha256"][name]:
            raise ValueError(f"case digest mismatch: {name}")
    chain = entry["blockchain"]
    if chain is not None and not upstream:
        raise ValueError("DEADDROP_RPC_URL is not configured")

    mode = entry.get("mode", "forge")
    if mode not in ("forge", "tx"):
        raise ValueError("unknown case mode")
    if mode == "tx" and chain is None:
        raise ValueError("transaction replay needs a pinned checkpoint")
    metrics = {"checkpoint_ns": None}
    proxy = UpstreamProxy(upstream) if chain is not None else None
    try:
        if proxy is not None:
            started = time.monotonic_ns()
            check_checkpoint(proxy, chain)
            metrics["checkpoint_ns"] = time.monotonic_ns() - started
        if mode == "tx":
            verdict, transcript = run_tx(case, variant, entry, (case_dir / report).read_bytes(),
                                         (case_dir / entry["condition"]).read_bytes(), proxy,
                                         chain, metrics, scrub)
        else:
            verdict, transcript = run_forge(case, variant, entry, report, case_dir,
                                            project_template, proxy, chain, metrics, scrub)
    finally:
        if proxy is not None:
            proxy.close()

    records = proxy.records if proxy is not None else []
    failures = [r for r in records if r["status"] != 200 or "error" in r]
    if failures:
        raise ValueError(f"{len(failures)} upstream RPC requests failed")
    metrics["rpc_retries"] = sum(r.get("retries", 0) for r in records) if proxy else None
    # Linux reports KiB. This is the largest single waited child, not a concurrent sum.
    metrics["peak_child_rss_bytes"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
    metrics["workload_peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    return {"verdict": verdict, "transcript": transcript, "metrics": metrics}


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("usage: case_workload.py CASE VARIANT")
        print(json.dumps(run(sys.argv[1], sys.argv[2]), allow_nan=False))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"case error: {error}")
