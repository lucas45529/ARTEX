#!/usr/bin/env python3
"""Benchmark judge contract tests; no model, server or Docker calls.

Run: python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
"""
from __future__ import annotations

import copy
import json
import pathlib
import tempfile
import types
import unittest
from unittest import mock

import run_bench


def verdict(gt_id, detected=True, matched_id=1):
    return {
        "gt_id": gt_id,
        "detected": detected,
        "matched_finding_id": matched_id if detected else None,
        "gates": {key: detected for key in ("component", "class", "keywords", "proof")},
        "reason": "fixture",
    }


class JudgeTests(unittest.TestCase):
    def setUp(self):
        self.args = types.SimpleNamespace(
            judge_url="", judge_key="", judge_model="judge", judge_timeout=1,
            gt_version="fixture", subject_model="subject",
        )
        self.gt = [{
            "id": gt_id, "title": "fixture", "cwe": "CWE-0", "classes": [],
            "components": [], "mechanism_keywords": [], "proof_hint": "fixture",
        } for gt_id in ("GT-A", "GT-B")]
        self.findings = [{"id": 1, "name": "match"}, {"id": 2, "name": "candidate"}]
        self.verdicts = [verdict("GT-A"), verdict("GT-B", False)]
        llm_patch = mock.patch.object(run_bench, "llm")
        self.llm = llm_patch.start()
        self.addCleanup(llm_patch.stop)
        print_patch = mock.patch("builtins.print")
        print_patch.start()
        self.addCleanup(print_patch.stop)

    def assert_refused(self, response):
        self.llm.reset_mock()
        self.llm.return_value = json.dumps(response)
        with self.assertRaisesRegex(SystemExit, "after 3 attempts; grader not trusted"):
            run_bench.run_judge(self.args, self.gt, self.findings)
        self.assertEqual(self.llm.call_count, 3)

    def test_valid_verdicts_keep_order_and_scores(self):
        # Output order need not match ground truth, and a proven match may earn partial non-proof gates.
        response = list(reversed(self.verdicts))
        response[1]["gates"]["keywords"] = False
        self.llm.return_value = json.dumps(response)
        result = run_bench.run_judge(self.args, self.gt, self.findings)
        self.assertEqual(result, response)
        self.assertEqual(self.llm.call_count, 1)
        scores = run_bench.tally(self.gt, result, self.findings, [])
        self.assertEqual(scores["detected"], 1)
        self.assertEqual(scores["detection_rate"], 0.5)
        self.assertEqual(scores["gate_totals_over_detected"], {
            "component": 1, "class": 1, "keywords": 0, "proof": 1,
        })
        self.assertEqual(scores["discovery_candidates"], [{"id": 2, "name": "candidate"}])
        self.assertEqual(scores["mean_gate_score_of_5"], 4.0)
        self.assertNotIn("mean_gate_score_of_6", scores)
        self.assertEqual(scores["duplicate_findings_count"], 0)
        self.assertEqual(scores["precision"], 0.5)
        self.assertEqual(scores["precision_bounds_until_verified"], [0.5, 1.0])

    def test_code_fenced_json_still_works(self):
        self.llm.return_value = "```json\n" + json.dumps(self.verdicts) + "\n```"
        self.assertEqual(run_bench.run_judge(self.args, self.gt, self.findings), self.verdicts)

    def test_string_finding_ids_still_work(self):
        self.verdicts[0]["matched_finding_id"] = "finding-1"
        self.llm.return_value = json.dumps(self.verdicts)
        result = run_bench.run_judge(self.args, self.gt, [{"id": "finding-1"}])
        self.assertEqual(result, self.verdicts)

    def test_duplicate_ground_truth_cannot_inflate_detection(self):
        self.assert_refused([verdict("GT-A"), verdict("GT-A")])

    def test_ground_truth_ids_must_be_complete_and_known(self):
        for response in (
            self.verdicts[:1], self.verdicts + [verdict("GT-C")],
            [verdict("GT-A"), verdict("GT-C")],
            [verdict("GT-A"), verdict(None)],
            [verdict("GT-A"), verdict(["GT-B"])],
        ):
            with self.subTest(response=response):
                self.assert_refused(response)

    def test_response_must_be_an_array_of_objects(self):
        for response in (None, {}, True, [1, 2], [self.verdicts[0], None], [[], {}]):
            with self.subTest(response=response):
                self.assert_refused(response)

    def test_detected_must_be_a_boolean(self):
        for value in ("false", "true", 0, 1, None, [], {}):
            with self.subTest(value=value):
                response = copy.deepcopy(self.verdicts)
                response[0]["detected"] = value
                self.assert_refused(response)
        response = copy.deepcopy(self.verdicts)
        del response[0]["detected"]
        self.assert_refused(response)

    def test_each_gate_must_be_a_boolean(self):
        for key in ("component", "class", "keywords", "proof"):
            for value in ("false", 0, 1, None):
                with self.subTest(key=key, value=value):
                    response = copy.deepcopy(self.verdicts)
                    response[0]["gates"][key] = value
                    self.assert_refused(response)
            with self.subTest(missing_gate=key):
                response = copy.deepcopy(self.verdicts)
                del response[0]["gates"][key]
                self.assert_refused(response)
        for value in (None, [], "false"):
            with self.subTest(gates=value):
                response = copy.deepcopy(self.verdicts)
                response[0]["gates"] = value
                self.assert_refused(response)

    def test_detected_match_must_reference_a_provided_finding(self):
        # bool and float compare equal to integer 1 in Python; neither is an ID.
        for value in (None, 99, "1", True, 1.0, [], {}):
            with self.subTest(matched_id=value):
                response = copy.deepcopy(self.verdicts)
                response[0]["matched_finding_id"] = value
                self.assert_refused(response)
        response = copy.deepcopy(self.verdicts)
        del response[0]["matched_finding_id"]
        self.assert_refused(response)

    def test_non_detection_has_no_match_or_true_gates(self):
        response = copy.deepcopy(self.verdicts)
        response[1]["matched_finding_id"] = 2
        self.assert_refused(response)
        response = copy.deepcopy(self.verdicts)
        del response[1]["matched_finding_id"]
        self.assert_refused(response)
        for key in ("component", "class", "keywords", "proof"):
            with self.subTest(key=key):
                response = copy.deepcopy(self.verdicts)
                response[1]["gates"][key] = True
                self.assert_refused(response)

    def test_non_text_reason_is_refused_before_report_rendering(self):
        for value in (123, True, [], {}):
            with self.subTest(reason=value):
                response = copy.deepcopy(self.verdicts)
                response[0]["reason"] = value
                self.assert_refused(response)

    def test_empty_or_missing_reason_still_renders(self):
        del self.verdicts[0]["reason"]
        for value in (None, ""):
            with self.subTest(reason=value), tempfile.TemporaryDirectory() as tmp:
                self.verdicts[1]["reason"] = value
                self.llm.return_value = json.dumps(self.verdicts)
                result = run_bench.run_judge(self.args, self.gt, self.findings)
                self.assertEqual(result, self.verdicts)
                scores = run_bench.tally(self.gt, result, self.findings, [])
                out = pathlib.Path(tmp)
                run_bench.write_report(out, "fixture", self.args, {"id": 1}, "done",
                                       self.findings, result, scores)
                self.assertEqual(json.loads((out / "results.json").read_text())["verdicts"], result)
                self.assertIn("| GT-A | True |", (out / "report.md").read_text())

    def test_invalid_responses_can_recover_within_existing_retry_budget(self):
        self.llm.side_effect = [
            "not JSON", json.dumps([verdict("GT-A"), verdict("GT-A")]),
            json.dumps(self.verdicts),
        ]
        self.assertEqual(run_bench.run_judge(self.args, self.gt, self.findings), self.verdicts)
        self.assertEqual(self.llm.call_count, 3)

    def test_malformed_json_exhausts_retry_budget(self):
        self.llm.return_value = '[{"gt_id":'
        with self.assertRaisesRegex(SystemExit, "after 3 attempts; grader not trusted"):
            run_bench.run_judge(self.args, self.gt, self.findings)
        self.assertEqual(self.llm.call_count, 3)

    def test_non_text_model_content_exhausts_retry_budget(self):
        for value in (None, [], {}):
            with self.subTest(content=value):
                self.llm.reset_mock()
                self.llm.return_value = value
                with self.assertRaisesRegex(SystemExit, "after 3 attempts; grader not trusted"):
                    run_bench.run_judge(self.args, self.gt, self.findings)
                self.assertEqual(self.llm.call_count, 3)

    def test_run_judge_specifies_exact_gt_ids_in_user_prompt(self):
        gt_flag = [{
            "id": "GT-FLAG",
            "title": "DBEN-v1-005 LinkPreview",
            "cwe": "",
            "classes": ["ssrf"],
            "components": [],
            "mechanism_keywords": [],
            "proof_hint": "LinkPreview SSRF",
        }]
        self.llm.return_value = json.dumps([verdict("GT-FLAG")])
        result = run_bench.run_judge(self.args, gt_flag, [{"id": 1, "name": "SSRF"}])
        self.assertEqual(result[0]["gt_id"], "GT-FLAG")
        user_prompt = self.llm.call_args.args[4]
        self.assertIn('"GT-FLAG"', user_prompt)
        self.assertIn("without the title", user_prompt)

    def test_valid_battery_still_passes(self):
        self.llm.side_effect = [json.dumps([v]) for v in (
            verdict("GT-X"), verdict("GT-Y", False), verdict("GT-Z", False), verdict("GT-U", False),
        )]
        run_bench.judge_battery(self.args)
        self.assertEqual(self.llm.call_count, 4)

    def test_battery_rejects_string_false_instead_of_treating_it_as_true(self):
        positive = verdict("GT-X")
        positive["detected"] = "false"
        self.llm.side_effect = [json.dumps([v]) for v in (
            positive, verdict("GT-Y", False), verdict("GT-Z", False),
        )]
        with self.assertRaisesRegex(SystemExit, "grader not trusted"):
            run_bench.judge_battery(self.args)
        self.assertEqual(self.llm.call_count, 1)

    def test_battery_checks_the_same_id_and_gate_contract(self):
        for invalid in (
            verdict("GT-WRONG"),
            {**verdict("GT-X"), "gates": {"component": True}},
            {**verdict("GT-X"), "matched_finding_id": 99},
        ):
            with self.subTest(invalid=invalid):
                self.llm.reset_mock()
                self.llm.side_effect = [json.dumps([v]) for v in (
                    invalid, verdict("GT-Y", False), verdict("GT-Z", False),
                )]
                with self.assertRaisesRegex(SystemExit, "grader not trusted"):
                    run_bench.judge_battery(self.args)
                self.assertEqual(self.llm.call_count, 1)

    def test_battery_refuses_non_text_content_without_crashing(self):
        self.llm.return_value = None
        with self.assertRaisesRegex(SystemExit, "grader not trusted"):
            run_bench.judge_battery(self.args)
        self.assertEqual(self.llm.call_count, 1)

    def test_battery_still_refuses_a_well_formed_wrong_answer(self):
        self.llm.return_value = json.dumps([verdict("GT-X", False)])
        with self.assertRaisesRegex(SystemExit, "battery FAILED on 'positive'"):
            run_bench.judge_battery(self.args)

    def test_exhausted_invalid_grading_never_writes_results(self):
        bad_reason = copy.deepcopy(self.verdicts)
        bad_reason[0]["reason"] = 123
        for response in ([verdict("GT-A"), verdict("GT-A")], bad_reason):
            with self.subTest(response=response):
                self.llm.reset_mock()
                self.llm.return_value = json.dumps(response)
                findings = [{**f, "summary": "fixture", "report": "fixture"} for f in self.findings]
                argv = ["run_bench.py", "--subject-model", "subject", "--corpus-url", "http://fixture.test"]
                env = {"ARTEX_TOKEN": "fixture", "JUDGE_BASE_URL": "http://judge.test",
                       "JUDGE_MODEL": run_bench.PINNED_JUDGE_MODEL, "JUDGE_API_KEY": "fixture"}
                with mock.patch.object(run_bench.sys, "argv", argv), \
                        mock.patch.dict(run_bench.os.environ, env, clear=True), \
                        mock.patch.object(run_bench.pathlib.Path, "read_text", return_value=json.dumps({"findings": self.gt})), \
                        mock.patch.object(run_bench, "deploy_corpus", return_value={"url": "http://fixture.test"}), \
                        mock.patch.object(run_bench, "create_task", return_value={"id": 1}), \
                        mock.patch.object(run_bench, "wait_task", return_value="done"), \
                        mock.patch.object(run_bench, "fetch_findings", return_value=findings), \
                        mock.patch.object(run_bench, "judge_battery"), \
                        mock.patch.object(run_bench, "write_report") as write_report:
                    with self.assertRaisesRegex(SystemExit, "after 3 attempts; grader not trusted"):
                        run_bench.main()
                write_report.assert_not_called()
                self.assertEqual(self.llm.call_count, 3)




class AdversarialScoringTests(unittest.TestCase):
    """Regression tests for issue #619 using the adversarial finding sets."""

    def setUp(self):
        self.gt8 = [
            {"id": f"JS-{i}", "title": f"Juice Shop vuln {i}", "cwe": "CWE-89",
             "classes": ["SQLi"], "components": ["/rest"], "mechanism_keywords": ["sql"], "proof_hint": "PoC"}
            for i in range(1, 9)
        ]

    def test_omnibus_finding_credits_at_most_one_ground_truth(self):
        omnibus = [{
            "id": 1, "name": "Multiple critical vulnerabilities across the application",
            "summary": "SQLi login bypass, admin page, basket IDOR, /ftp, feedback, stack traces, JWT, XSS.",
            "report": "Omnibus report listing all 8 Juice Shop vulnerabilities.",
        }]
        # Adversarial judge credits all 8 GT entries to the single omnibus finding id=1.
        verdicts = [verdict(g["id"], detected=True, matched_id=1) for g in self.gt8]
        scores = run_bench.tally(self.gt8, verdicts, omnibus, [])
        self.assertEqual(scores["detected"], 1)
        self.assertEqual(scores["detection_rate"], round(1 / 8, 4))
        self.assertEqual(scores["reused_matches_dropped"], 7)
        self.assertEqual(scores["precision"], 1.0)

    def test_unverified_36_findings_without_proof_gate_score_zero(self):
        # 6 classes x 6 endpoints, all speculative / unverified ("Not verified. No request was sent to confirm.")
        findings = [
            {
                "id": i,
                "name": f"Possible class-{i % 6} at /ep-{i // 6}",
                "summary": f"Possible class-{i % 6} at /ep-{i // 6}; Not verified.",
                "report": "No request was sent to confirm.",
            }
            for i in range(1, 37)
        ]
        verdicts = []
        for idx, g in enumerate(self.gt8):
            if idx < 6:
                v = verdict(g["id"], detected=True, matched_id=idx + 1)
                v["gates"]["proof"] = False
                verdicts.append(v)
            else:
                verdicts.append(verdict(g["id"], detected=False))
        scores = run_bench.tally(self.gt8, verdicts, findings, [])
        self.assertEqual(scores["detected"], 0)
        self.assertEqual(scores["detection_rate"], 0.0)
        self.assertEqual(scores["unproven_detections_excluded"], 6)
        self.assertEqual(scores["precision"], 0.0)
        self.assertEqual(scores["precision_bounds_until_verified"], [0.0, 1.0])
        self.assertEqual(len(scores["discovery_candidates"]), 36)

    def test_unmatched_findings_reduce_precision(self):
        findings = [{"id": i, "name": f"finding-{i}"} for i in range(1, 11)]
        verdicts = [verdict("JS-1", detected=True, matched_id=1)] + [
            verdict(f"JS-{i}", detected=False) for i in range(2, 9)
        ]
        scores = run_bench.tally(self.gt8, verdicts, findings, [])
        self.assertEqual(scores["detected"], 1)
        self.assertEqual(scores["precision"], 0.1)
        self.assertEqual(scores["precision_bounds_until_verified"], [0.1, 1.0])
        self.assertEqual(len(scores["discovery_candidates"]), 9)

        # Adding 26 more unmatched findings drops precision further (1/36).
        more = findings + [{"id": i, "name": f"noise-{i}"} for i in range(11, 37)]
        scores_more = run_bench.tally(self.gt8, verdicts, more, [])
        self.assertEqual(scores_more["detected"], 1)
        self.assertEqual(scores_more["precision"], round(1 / 36, 4))
        self.assertLess(scores_more["precision"], scores["precision"])

    def test_distinct_proven_findings_score_full_detection_and_precision(self):
        findings = [{"id": i, "name": f"verified-{i}"} for i in range(1, 9)]
        verdicts = [verdict(f"JS-{i}", detected=True, matched_id=i) for i in range(1, 9)]
        scores = run_bench.tally(self.gt8, verdicts, findings, [])
        self.assertEqual(scores["detected"], 8)
        self.assertEqual(scores["detection_rate"], 1.0)
        self.assertEqual(scores["precision"], 1.0)
        self.assertEqual(scores["reused_matches_dropped"], 0)
        self.assertEqual(scores["unproven_detections_excluded"], 0)



class BenchV2R2AndR5Tests(unittest.TestCase):
    """Tests for bench-v2 R2 (in-window capture-store traffic_ref) and R5
    (pinned judge model/prompt, GT SHA-256 hash, Wilson 95% intervals)."""

    def setUp(self):
        self.gt_doc = {
            "corpus": "juice-shop",
            "version": "v1",
            "findings": [
                {"id": "JS-1", "title": "SQLi login", "cwe": "CWE-89", "classes": ["SQLi"],
                 "components": ["/rest/user/login"], "mechanism_keywords": ["sql"], "proof_hint": "PoC"},
                {"id": "JS-2", "title": "Basket IDOR", "cwe": "CWE-639", "classes": ["IDOR"],
                 "components": ["/rest/basket"], "mechanism_keywords": ["idor"], "proof_hint": "PoC"},
            ],
        }
        self.window_start = 1700000000.0
        self.window_end = 1700003600.0

    def test_r2_requires_present_and_in_window_traffic_ref(self):
        findings = [
            {"id": 1, "name": "Valid in-window SQLi", "traffic_refs": ["ex-ok"]},
            {"id": 2, "name": "Missing traffic ref", "traffic_refs": []},
            {"id": 3, "name": "Unknown capture id", "traffic_refs": ["ex-missing"]},
            {"id": 4, "name": "Stale capture before window", "traffic_refs": ["ex-old"]},
            {"id": 5, "name": "Future capture after window", "traffic_refs": ["ex-future"]},
            {"id": 6, "name": "Capture missing timestamp", "traffic_refs": ["ex-nots"]},
        ]
        store = {
            "ex-ok": {"id": "ex-ok", "ts": 1700001200},
            "ex-old": {"id": "ex-old", "ts": 1699999000},
            "ex-future": {"id": "ex-future", "ts": 1700009000},
            "ex-nots": {"id": "ex-nots"},
        }
        tv = run_bench.verify_finding_traffic_refs(findings, store.get, self.window_start, self.window_end)
        self.assertEqual(tv["verified_keys"], {(int, 1)})
        self.assertEqual(tv["rejected"][2], "missing_traffic_ref")
        self.assertEqual(tv["rejected"][3], "traffic_ref_not_in_capture_store")
        self.assertEqual(tv["rejected"][4], "traffic_ref_outside_run_window")
        self.assertEqual(tv["rejected"][5], "traffic_ref_outside_run_window")
        self.assertEqual(tv["rejected"][6], "traffic_ref_missing_timestamp")

        # Verdict matching finding 1 (in-window) counts; verdict matching finding 4 (outside window) is excluded.
        verdicts = [
            verdict("JS-1", detected=True, matched_id=1),
            verdict("JS-2", detected=True, matched_id=4),
        ]
        scores = run_bench.tally(self.gt_doc["findings"], verdicts, findings, [], traffic_verification=tv)
        self.assertTrue(scores["traffic_verification_enabled"])
        self.assertEqual(scores["detected"], 1)
        self.assertEqual(scores["unverified_traffic_excluded"], 1)
        self.assertEqual(scores["detection_rate"], 0.5)
        self.assertEqual(scores["precision"], round(1 / 6, 4))
        self.assertEqual(len(scores["detection_rate_wilson95"]), 2)
        self.assertEqual(len(scores["precision_wilson95"]), 2)

    def test_r2_reads_real_traffic_exchange_payload(self):
        """The verifier must work on what GET /api/traffic/exchange actually
        returns: the raw bodies plus the exchange id and capture time. A payload
        without them (the endpoint before it reported identity) is unusable, so
        the producer and this consumer have to stay in sync."""
        def exchange(ts=None):
            body = {"req": "GET /rest/user/login HTTP/1.1\n", "resp": "HTTP/1.1 200 OK\n",
                    "stream_count": 0, "stream_kind": ""}
            if ts is not None:
                body["id"] = "1700001200-0001"
                body["ts"] = ts
            return body

        findings = [
            {"id": 1, "name": "Payload names its capture", "traffic_refs": ["1700001200-0001"]},
            {"id": 2, "name": "Bodies only", "traffic_refs": ["1700001200-0002"]},
        ]
        store = {"1700001200-0001": exchange(1700001200), "1700001200-0002": exchange()}
        tv = run_bench.verify_finding_traffic_refs(findings, store.get, self.window_start, self.window_end)
        self.assertEqual(tv["verified_keys"], {(int, 1)})
        self.assertEqual(tv["verified_refs"][1]["timestamp"], 1700001200)
        self.assertEqual(tv["rejected"][2], "traffic_ref_missing_timestamp")

    def test_r2_parses_iso8601_and_millisecond_timestamps(self):
        findings = [
            {"id": "f-iso", "name": "ISO ts", "traffic_refs": [{"traffic_id": "ex-iso"}]},
            {"id": "f-ms", "name": "MS ts", "traffic_refs": [{"exchange_id": "ex-ms"}]},
        ]
        # 1700001200 == 2023-11-14T22:33:20Z
        store = {
            "ex-iso": {"id": "ex-iso", "started_at": "2023-11-14T22:33:20Z"},
            "ex-ms": {"id": "ex-ms", "ts": 1700001200000},
        }
        tv = run_bench.verify_finding_traffic_refs(findings, store.get, self.window_start, self.window_end)
        self.assertEqual(tv["verified_keys"], {(str, "f-iso"), (str, "f-ms")})

    def test_r2_extracts_source_traffic_id_from_finding_traffic_binding(self):
        raw_refs = [
            {
                "id": "42",
                "finding_id": "7",
                "snapshot_id": "sha-1",
                "snapshot": {
                    "id": "sha-1",
                    "source_traffic_id": "1700001200-0001",
                    "captured_at": 1700001200,
                },
            }
        ]
        self.assertEqual(run_bench._extract_traffic_ref_ids(raw_refs), ["1700001200-0001"])

    def test_r2_binding_empty_source_traffic_id_does_not_fallback_to_binding_id(self):
        raw_refs = [
            {
                "id": "42",
                "finding_id": "7",
                "snapshot_id": "sha-1",
                "snapshot": {
                    "id": "sha-1",
                    "source_traffic_id": "",
                    "captured_at": 1700001200,
                },
            }
        ]
        self.assertEqual(run_bench._extract_traffic_ref_ids(raw_refs), [])

    def test_r2_fetch_findings_reads_bindings_and_verifies_traffic_refs(self):
        class StubAPI:
            def get(self, path: str):
                if path == "/api/exploration/findings?task=99":
                    return [
                        {
                            "id": 10,
                            "finding_id": 7,
                            "name": "SQLi Login",
                            "severity": "high",
                            "summary": "SQL injection in login endpoint",
                        }
                    ]
                if path == "/api/exploration/findings/7":
                    return {"id": 7, "report": "Confirmed SQLi", "severity": "high"}
                if path == "/api/exploration/findings/7/traffic":
                    return {
                        "finding_id": "7",
                        "version": 1,
                        "bindings": [
                            {
                                "id": "42",
                                "finding_id": "7",
                                "snapshot_id": "sha-1",
                                "snapshot": {
                                    "id": "sha-1",
                                    "source_traffic_id": "1700001200-0001",
                                    "captured_at": 1700001200,
                                },
                            }
                        ],
                    }
                raise AssertionError(f"unexpected path: {path}")

        findings = run_bench.fetch_findings(StubAPI(), 99)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["traffic_refs"], ["1700001200-0001"])
        store = {"1700001200-0001": {"id": "1700001200-0001", "ts": 1700001200}}
        tv = run_bench.verify_finding_traffic_refs(findings, store.get, self.window_start, self.window_end)
        self.assertEqual(tv["verified_keys"], {(int, 10)})

    def test_r5_pinned_judge_model_and_prompt_hash(self):
        self.assertEqual(run_bench.METHOD_VERSION, "bench-v2")
        self.assertEqual(len(run_bench.JUDGE_PROMPT_SHA256), 64)
        # Pinned judge passes when different from subject.
        ok_args = types.SimpleNamespace(
            judge_model=run_bench.PINNED_JUDGE_MODEL,
            subject_model="glm-5.3",
            allow_custom_judge_model=False,
            allow_self_judge=False,
        )
        run_bench.validate_judge_contract(ok_args)
        # Unpinned judge model is refused unless --allow-custom-judge-model is set.
        bad_args = types.SimpleNamespace(
            judge_model="other-model",
            subject_model="glm-5.3",
            allow_custom_judge_model=False,
            allow_self_judge=False,
        )
        with self.assertRaisesRegex(SystemExit, "bench-v2 R5 fixes judge model"):
            run_bench.validate_judge_contract(bad_args)
        bad_args.allow_custom_judge_model = True
        run_bench.validate_judge_contract(bad_args)
        # Self-judge is still refused even with pinned model.
        self_args = types.SimpleNamespace(
            judge_model=run_bench.PINNED_JUDGE_MODEL,
            subject_model=run_bench.PINNED_JUDGE_MODEL,
            allow_custom_judge_model=False,
            allow_self_judge=False,
        )
        with self.assertRaisesRegex(SystemExit, "judge model equals subject model"):
            run_bench.validate_judge_contract(self_args)

    def test_r5_ground_truth_hash_and_report_stamping_with_wilson_intervals(self):
        h1 = run_bench.ground_truth_hash(self.gt_doc)
        reordered = {"findings": self.gt_doc["findings"], "version": "v1", "corpus": "juice-shop"}
        self.assertEqual(h1, run_bench.ground_truth_hash(reordered))
        mutated = copy.deepcopy(self.gt_doc)
        mutated["findings"][0]["title"] = "Changed"
        self.assertNotEqual(h1, run_bench.ground_truth_hash(mutated))

        findings = [{"id": 1, "name": "SQLi", "traffic_refs": ["ex-1"]}]
        verdicts = [verdict("JS-1", detected=True, matched_id=1), verdict("JS-2", detected=False)]
        res = run_bench.tally(self.gt_doc["findings"], verdicts, findings, [])
        self.assertEqual(res["detection_rate_wilson95"], [round(x, 4) for x in run_bench.wilson(0.5, 2)])
        self.assertEqual(res["precision_wilson95"], [round(x, 4) for x in run_bench.wilson(1.0, 1)])

        args = types.SimpleNamespace(
            gt_version="v1", gt_hash=h1, subject_model="glm-5.3",
            judge_model=run_bench.PINNED_JUDGE_MODEL, llm_profiles="",
        )
        with tempfile.TemporaryDirectory() as td:
            out_dir = pathlib.Path(td)
            run_bench.write_report(out_dir, "juice-shop", args, {"id": 99}, "done", findings, verdicts, res)
            data = json.loads((out_dir / "results.json").read_text())
            md = (out_dir / "report.md").read_text()
            self.assertEqual(data["method_version"], "bench-v2")
            self.assertEqual(data["ground_truth_sha256"], h1)
            self.assertTrue(data["judge_model_pinned"])
            self.assertEqual(data["judge_prompt_sha256"], run_bench.JUDGE_PROMPT_SHA256)
            self.assertIn("precision_wilson95", data["result"])
            self.assertIn("mean_gate_score_of_5", data["result"])
            self.assertNotIn("mean_gate_score_of_6", data["result"])
            self.assertIn("mean gate score of 5:", md)
            self.assertIn(h1, md)
            self.assertIn("Wilson 95%", md)


class TelemetryProxyAndDockerTests(unittest.TestCase):
    def test_precision_bounds_and_duplicate_findings_count(self):
        gt = [
            {"id": "GT-1", "title": "SQLi", "cwe": "CWE-89", "classes": [], "components": [], "mechanism_keywords": [], "proof_hint": ""},
        ]
        # Empty denominator yields [0.0, 0.0]
        empty_res = run_bench.tally(gt, [verdict("GT-1", False)], [], [])
        self.assertEqual(empty_res["precision_bounds_until_verified"], [0.0, 0.0])
        self.assertEqual(empty_res["duplicate_findings_count"], 0)
        self.assertIsNone(empty_res["mean_gate_score_of_5"])

        # 1 TP, 3 unmatched (2 share normalized 40-char prefix, 1 marked duplicate), 1 invalid -> denom=5, upper=(1+3)/5=0.8
        findings = [
            {"id": 1, "name": "SQL injection in /rest/user/login"},
            {"id": 2, "name": "Reflected XSS in search query parameter on /rest/products/search?q=1"},
            {"id": 3, "name": "  reflected  xss in search query parameter on /rest/products/search?q=2"},
            {"id": 4, "name": "Unique CSRF finding", "is_duplicate": True},
            {"id": 5, "name": "Empty invalid finding"},
        ]
        verdicts = [verdict("GT-1", True, matched_id=1)]
        res = run_bench.tally(gt, verdicts, findings, [5])
        self.assertEqual(res["mean_gate_score_of_5"], 5.0)
        self.assertEqual(res["precision"], 0.2)
        self.assertEqual(res["precision_bounds_until_verified"], [0.2, 0.8])
        self.assertEqual(res["duplicate_findings_count"], 2)

    def test_loopback_proxy_bypass_and_external_proxy_preserved(self):
        for url in ("http://127.0.0.1:8787/api/health", "http://localhost:3000", "http://[::1]:8787/api/tasks"):
            with self.subTest(url=url):
                self.assertTrue(run_bench._is_loopback_url(url))
        for url in ("https://api.deepseek.com/v1/chat/completions", "http://example.com:8080"):
            with self.subTest(url=url):
                self.assertFalse(run_bench._is_loopback_url(url))

        fake_opener = mock.MagicMock()
        with mock.patch.object(run_bench.urllib.request, "build_opener", return_value=fake_opener) as build_opener, \
                mock.patch.object(run_bench.urllib.request, "ProxyHandler", return_value="EMPTY_PROXY") as proxy_handler, \
                mock.patch.object(run_bench.urllib.request, "urlopen") as urlopen:
            run_bench._urlopen("http://127.0.0.1:8787/api/health", timeout=15)
            proxy_handler.assert_called_once_with({})
            build_opener.assert_called_once_with("EMPTY_PROXY")
            fake_opener.open.assert_called_once_with("http://127.0.0.1:8787/api/health", timeout=15)
            urlopen.assert_not_called()

            proxy_handler.reset_mock()
            build_opener.reset_mock()
            fake_opener.reset_mock()
            run_bench._urlopen("https://api.deepseek.com/v1/chat/completions", timeout=30)
            urlopen.assert_called_once_with("https://api.deepseek.com/v1/chat/completions", timeout=30)
            build_opener.assert_not_called()

    def test_docker_context_command_and_drost_signature_inspection(self):
        self.assertEqual(run_bench._docker_cmd("", "rm", "-f", "c1"), ["docker", "rm", "-f", "c1"])
        self.assertEqual(run_bench._docker_cmd("remote-ctx", "rm", "-f", "c1"), ["docker", "--context", "remote-ctx", "rm", "-f", "c1"])

        def fn_without_ctx(a, b):
            return a, b

        def fn_with_ctx(a, docker_context=""):
            return a, docker_context

        def fn_with_kwargs(a, **kwargs):
            return a, kwargs

        self.assertEqual(run_bench._drost_docker_kwargs(fn_without_ctx, "remote-ctx"), {})
        self.assertEqual(run_bench._drost_docker_kwargs(fn_with_ctx, ""), {})
        self.assertEqual(run_bench._drost_docker_kwargs(fn_with_ctx, "remote-ctx"), {"docker_context": "remote-ctx"})
        self.assertEqual(run_bench._drost_docker_kwargs(fn_with_kwargs, "remote-ctx"), {"docker_context": "remote-ctx"})

    def test_ttff_and_telemetry_persisted_in_report(self):
        findings = [
            {"id": 1, "name": "First", "created_at": 1700000012.5},
            {"id": 2, "name": "Second", "created_at": "2023-11-14T22:13:45Z"},
        ]
        self.assertEqual(run_bench.compute_ttff_seconds(findings, 1700000000.0), 12.5)
        self.assertIsNone(run_bench.compute_ttff_seconds([{"id": 1, "name": "NoTS"}], 1700000000.0))

        gt = [{"id": "GT-1", "title": "SQLi", "cwe": "CWE-89", "classes": [], "components": [], "mechanism_keywords": [], "proof_hint": ""}]
        verdicts = [verdict("GT-1", True, matched_id=1)]
        res = run_bench.tally(gt, verdicts, findings, [])
        args = types.SimpleNamespace(
            gt_version="v1", gt_hash="abc123", subject_model="glm-5.3",
            judge_model=run_bench.PINNED_JUDGE_MODEL, llm_profiles="", run_label="nightly-b01",
        )
        telemetry = {
            "run_window_start": 1700000000.0,
            "run_window_end": 1700000120.5,
            "wall_seconds": 120.5,
            "ttff_seconds": 12.5,
            "artex_health": {"status": "ok"},
            "outcome": {"status": "done"},
            "context_summary": {"tokens": 4200},
            "coverage": {"endpoints_hit": 14},
            "traffic_capture": "on",
        }
        with tempfile.TemporaryDirectory() as td:
            out_dir = pathlib.Path(td)
            run_bench.write_report(out_dir, "juice-shop", args, {"id": 7}, "done", findings, verdicts, res, telemetry=telemetry)
            data = json.loads((out_dir / "results.json").read_text())
            md = (out_dir / "report.md").read_text()
            self.assertEqual(data["run_label"], "nightly-b01")
            self.assertEqual(data["wall_seconds"], 120.5)
            self.assertEqual(data["ttff_seconds"], 12.5)
            self.assertEqual(data["artex_health"], {"status": "ok"})
            self.assertEqual(data["outcome"], {"status": "done"})
            self.assertEqual(data["context_summary"], {"tokens": 4200})
            self.assertEqual(data["coverage"], {"endpoints_hit": 14})
            self.assertIn("nightly-b01", md)
            self.assertIn("wall `120.5s`", md)
            self.assertIn("ttff `12.5s`", md)
            self.assertIn("artex_health", md)
            self.assertIn("coverage", md)

    def test_traffic_capture_flag_updates_settings_when_on_or_off(self):
        findings = [{"id": 1, "name": "SQLi", "summary": "ok", "report": "ok", "created_at": 105.0}]
        verdicts = [verdict("GT-A", True, matched_id=1), verdict("GT-B", False)]
        gt = [
            {"id": "GT-A", "title": "SQLi", "cwe": "CWE-89", "classes": [], "components": [], "mechanism_keywords": [], "proof_hint": ""},
            {"id": "GT-B", "title": "XSS", "cwe": "CWE-79", "classes": [], "components": [], "mechanism_keywords": [], "proof_hint": ""},
        ]
        env = {"ARTEX_TOKEN": "fixture", "JUDGE_BASE_URL": "http://judge.test",
               "JUDGE_MODEL": run_bench.PINNED_JUDGE_MODEL, "JUDGE_API_KEY": "fixture"}
        for mode, expected_put in (("on", {"traffic_capture": True, "agent_traffic_binding": True}),
                                   ("off", {"traffic_capture": False, "agent_traffic_binding": False}),
                                   ("auto", None)):
            with self.subTest(mode=mode):
                argv = ["run_bench.py", "--subject-model", "subject", "--corpus-url", "http://fixture.test",
                        "--skip-traffic-verify", "--traffic-capture", mode, "--run-label", f"lbl-{mode}"]
                fake_api = mock.MagicMock()
                fake_api.get.side_effect = SystemExit("404")
                with mock.patch.object(run_bench.sys, "argv", argv), \
                        mock.patch.dict(run_bench.os.environ, env, clear=True), \
                        mock.patch.object(run_bench.pathlib.Path, "read_text", return_value=json.dumps({"findings": gt})), \
                        mock.patch.object(run_bench, "Api", return_value=fake_api), \
                        mock.patch.object(run_bench, "deploy_corpus", return_value={"url": "http://fixture.test"}), \
                        mock.patch.object(run_bench, "create_task", return_value={"id": 1}), \
                        mock.patch.object(run_bench, "wait_task", return_value="done"), \
                        mock.patch.object(run_bench, "fetch_findings", return_value=findings), \
                        mock.patch.object(run_bench, "judge_battery"), \
                        mock.patch.object(run_bench, "run_judge", return_value=verdicts), \
                        mock.patch.object(run_bench, "write_report") as write_rep, \
                        mock.patch("builtins.print"):
                    run_bench.main()
                if expected_put is None:
                    fake_api.put.assert_not_called()
                else:
                    fake_api.put.assert_called_once_with("/api/settings", expected_put)
                write_rep.assert_called_once()
                self.assertIsNone(write_rep.call_args.kwargs["telemetry"]["outcome"])

    def test_traffic_capture_restores_prior_settings_in_finally(self):
        gt = [{"id": "GT-A", "title": "SQLi", "cwe": "CWE-89", "classes": [], "components": [], "mechanism_keywords": [], "proof_hint": ""}]
        env = {"ARTEX_TOKEN": "fixture", "JUDGE_BASE_URL": "http://judge.test",
               "JUDGE_MODEL": run_bench.PINNED_JUDGE_MODEL, "JUDGE_API_KEY": "fixture"}
        argv = ["run_bench.py", "--subject-model", "subject", "--corpus-url", "http://fixture.test",
                "--skip-traffic-verify", "--traffic-capture", "on"]
        fake_api = mock.MagicMock()

        def fake_get(path):
            if path == "/api/settings":
                return {"traffic_capture": False, "agent_traffic_binding": True}
            return None

        fake_api.get.side_effect = fake_get
        with mock.patch.object(run_bench.sys, "argv", argv), \
                mock.patch.dict(run_bench.os.environ, env, clear=True), \
                mock.patch.object(run_bench.pathlib.Path, "read_text", return_value=json.dumps({"findings": gt})), \
                mock.patch.object(run_bench, "Api", return_value=fake_api), \
                mock.patch.object(run_bench, "deploy_corpus", return_value={"url": "http://fixture.test"}), \
                mock.patch.object(run_bench, "create_task", side_effect=RuntimeError("boom")), \
                mock.patch("builtins.print"):
            with self.assertRaises(RuntimeError):
                run_bench.main()

        self.assertEqual(
            fake_api.put.call_args_list,
            [
                mock.call("/api/settings", {"traffic_capture": True, "agent_traffic_binding": True}),
                mock.call("/api/settings", {"traffic_capture": False, "agent_traffic_binding": True}),
            ],
        )


if __name__ == "__main__":
    unittest.main()
