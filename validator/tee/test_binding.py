"""Regression tests for the evidence boundary with no native dependencies."""

import copy
import hashlib
import json
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from mock_quote import mock_quote
from protocol import (ROOT, case_manifest, cases, experiment, manifest, pack_ciphertext,
                      report_data, sha256)
from verify import DSTACK_EVENT_TYPE, check_compose, replay_rtmr3, verify_bundle


class EvidenceBindingTest(unittest.TestCase):
    nonce = "21" * 32
    recipient = "age1" + "q" * 58
    ciphertext = b"age-encryption.org/v1\nsynthetic test ciphertext"

    def bundle(self, mode="mock"):
        config, config_hash = experiment()
        statement = manifest(mode, self.nonce, self.recipient, config, config_hash,
                             "pass", self.ciphertext)
        return {"manifest": statement, "ciphertext_b64": pack_ciphertext(self.ciphertext),
                "quote_hex": mock_quote(report_data(statement)).hex(), "event_log": None,
                "metrics": {}}

    def test_checks_mock_in_explicit_mock_mode(self):
        result = verify_bundle(self.bundle(), self.nonce, self.recipient, "mock")
        self.assertEqual(result["verification"], "unsigned_mock_checked")

    def test_default_hardware_path_cannot_accept_mock_evidence(self):
        with self.assertRaisesRegex(ValueError, "expected tdx evidence"):
            verify_bundle(self.bundle(), self.nonce, self.recipient, "tdx")

    @patch("verify.verify_tdx", side_effect=ValueError("DCAP rejected mock bytes"))
    def test_relabelled_mock_evidence_requires_dcap(self, verify_tdx):
        bundle = self.bundle(mode="tdx")
        with self.assertRaisesRegex(ValueError, "DCAP rejected"):
            verify_bundle(bundle, self.nonce, self.recipient, "tdx")
        verify_tdx.assert_called_once()

    def test_nonce_and_recipient_are_checked_against_caller_inputs(self):
        for nonce, recipient in (("23" * 32, self.recipient), (self.nonce, "age1" + "p" * 58)):
            with self.subTest(nonce=nonce, recipient=recipient):
                with self.assertRaisesRegex(ValueError, "binding inputs"):
                    verify_bundle(self.bundle(), nonce, recipient, "mock")

    def test_ciphertext_verdict_and_state_substitution_are_rejected(self):
        original = self.bundle()
        tampered = copy.deepcopy(original)
        tampered["ciphertext_b64"] = pack_ciphertext(self.ciphertext + b" altered")
        tampered_verdict = copy.deepcopy(original)
        tampered_verdict["manifest"]["verdict"] = "fail"
        tampered_state = copy.deepcopy(original)
        tampered_state["manifest"]["blockchain"]["block_number"] = 2
        for sample in (tampered, tampered_verdict, tampered_state):
            with self.assertRaises(ValueError):
                verify_bundle(sample, self.nonce, self.recipient, "mock")


class CaseBindingTest(unittest.TestCase):
    nonce = EvidenceBindingTest.nonce
    recipient = EvidenceBindingTest.recipient
    ciphertext = EvidenceBindingTest.ciphertext

    def case_bundle(self, variant="exploit", verdict="accept"):
        suite, suite_hash = cases()
        statement = case_manifest("mock", self.nonce, self.recipient, suite, suite_hash,
                                  "paper_koth", variant, verdict, self.ciphertext)
        return {"manifest": statement, "ciphertext_b64": pack_ciphertext(self.ciphertext),
                "quote_hex": mock_quote(report_data(statement)).hex(), "event_log": None,
                "metrics": {}}
    def test_case_bundle_checks_case_and_variant(self):
        bundle = self.case_bundle()
        result = verify_bundle(bundle, self.nonce, self.recipient, "mock",
                               case="paper_koth", variant="exploit")
        self.assertEqual(result["verdict"], "accept")
        with self.assertRaisesRegex(ValueError, "binding inputs"):
            verify_bundle(bundle, self.nonce, self.recipient, "mock",
                          case="paper_koth", variant="benign")
        with self.assertRaises(ValueError):
            verify_bundle(bundle, self.nonce, self.recipient, "mock")

    def test_case_verdict_substitution_is_rejected(self):
        bundle = self.case_bundle()
        bundle["manifest"]["verdict"] = "reject"
        with self.assertRaises(ValueError):
            verify_bundle(bundle, self.nonce, self.recipient, "mock",
                          case="paper_koth", variant="exploit")

    def test_pinned_case_digests_match_the_files(self):
        suite, _ = cases()
        self.assertEqual(sha256((ROOT / "case_project" / "foundry.toml").read_bytes()),
                         suite["project_sha256"]["foundry.toml"])
        for name, entry in suite["cases"].items():
            for file, digest in entry["files_sha256"].items():
                with self.subTest(case=name, file=file):
                    self.assertEqual(sha256((ROOT / "cases" / name / file).read_bytes()), digest)
            reports = {v["report"] for v in entry["variants"].values()}
            self.assertEqual(reports | {entry["condition"]}, set(entry["files_sha256"]))


def dstack_event(name, payload):
    digest = hashlib.sha384(struct.pack("<I", DSTACK_EVENT_TYPE) + b":" + name.encode() + b":"
                            + payload).digest()
    return {"imr": 3, "event_type": DSTACK_EVENT_TYPE, "digest": digest.hex(),
            "event": name, "event_payload": payload.hex()}


class EventLogTest(unittest.TestCase):
    compose = bytes(range(32))

    def log(self, *events):
        boot = {"imr": 0, "event_type": 1, "digest": "00" * 48, "event": "", "event_payload": ""}
        return json.dumps([boot, *events])

    def rtmr3(self, log):
        rtmr = bytes(48)
        for event in json.loads(log):
            if event["imr"] == 3:
                rtmr = hashlib.sha384(rtmr + bytes.fromhex(event["digest"])).digest()
        return rtmr

    def test_replay_accepts_the_approved_compose_hash(self):
        log = self.log(dstack_event("app-id", b"\x01" * 20),
                       dstack_event("compose-hash", self.compose))
        report = SimpleNamespace(rt_mr3=self.rtmr3(log))
        check_compose(report, log, self.compose.hex())
        with self.assertRaisesRegex(ValueError, "compose hash"):
            check_compose(report, log, "ff" * 32)

    def test_replay_rejects_edited_payloads_and_duplicates(self):
        event = dstack_event("compose-hash", self.compose)
        edited = dict(event, event_payload="ff" * 32)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            replay_rtmr3(self.log(edited))
        log = self.log(event, dstack_event("compose-hash", b"\xff" * 32))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            check_compose(SimpleNamespace(rt_mr3=self.rtmr3(log)), log, self.compose.hex())
        log = self.log(event)
        with self.assertRaisesRegex(ValueError, "replay"):
            check_compose(SimpleNamespace(rt_mr3=bytes(48)), log, self.compose.hex())


if __name__ == "__main__":
    unittest.main()
