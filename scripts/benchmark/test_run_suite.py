#!/usr/bin/env python3
"""Deterministic unit tests for scripts/benchmark/run_suite.py.

Run: python3 -m unittest test_run_suite -v
"""
from __future__ import annotations

import contextlib
import io
import json
import math
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import run_bench
import run_suite


def _make_drost_result(
    *,
    task_id: int = 10,
    status: str = "done",
    flag_captured: bool = True,
    wall_seconds: float = 120.0,
    ttff_seconds: float | None = 30.0,
    input_tokens: int = 50000,
    cache_read_tokens: int = 25000,
    tool_result_subset: float = 0.40,
    cost_eur: float = 0.12,
    duplicate_findings: int = 1,
    skill_misses: int = 2,
    skills_loaded: int = 4,
) -> dict:
    payload: dict = {
        "method_version": "bench-v2",
        "corpus": "drost-DBEN-v1-001",
        "task": {"id": task_id, "url": "http://127.0.0.1:8080"},
        "task_status": status,
        "result": {
            "mode": "flag-only",
            "flag_captured": flag_captured,
            "flag_used": "flag{00000000-0000-0000-0000-000000000000}",
            "scanner_findings_total": 1 if flag_captured else 0,
        },
        "verdicts": None,
        "findings": [],
        "outcome": {
            "task_id": task_id,
            "status": status,
            "wall_seconds": wall_seconds,
            "skill_misses": skill_misses,
            "skills_loaded": skills_loaded,
            "cost_eur": cost_eur,
            "findings": {
                "total": 1 + duplicate_findings,
                "confirmed": 1 if flag_captured else 0,
                "duplicate": duplicate_findings,
            },
            "tokens": {
                "input_tokens": input_tokens,
                "output_tokens": 1200,
                "cache_read_tokens": cache_read_tokens,
                "cache_write_tokens": 500,
            },
        },
        "context_summary": {
            "enabled": True,
            "top_tasks": [
                {
                    "task_id": str(task_id),
                    "calls": 10,
                    "input_tokens_total": input_tokens,
                    "cache_read_total": cache_read_tokens,
                    "cache_read_ratio": cache_read_tokens / input_tokens if input_tokens else 0.0,
                    "shares": {
                        "system_static": 0.2,
                        "system_dynamic": 0.0,
                        "tools": 0.2,
                        "messages_user": 0.5,
                        "messages_assistant": 0.1,
                        "messages_other": 0.0,
                        "tool_result_subset": tool_result_subset,
                    },
                }
            ],
        },
    }
    if ttff_seconds is not None:
        payload["ttff_seconds"] = ttff_seconds
    return payload


def _make_image_result(
    *,
    task_id: int = 99,
    status: str = "done",
    detected_flags: list[bool],
    wall_seconds: float = 300.0,
    input_tokens: int = 100000,
    cache_read_tokens: int = 60000,
) -> dict:
    verdicts = []
    for idx, det in enumerate(detected_flags, start=1):
        verdicts.append({
            "gt_id": f"GT-{idx:03d}",
            "detected": det,
            "matched_finding_id": idx if det else None,
            "gates": {key: det for key in ("component", "class", "keywords", "proof")},
            "reason": "fixture",
        })
    n_det = sum(1 for d in detected_flags if d)
    n_tot = len(detected_flags)
    return {
        "method_version": "bench-v2",
        "corpus": "juice-shop",
        "task": {"id": task_id, "url": "http://127.0.0.1:13100"},
        "task_status": status,
        "result": {
            "ground_truth_total": n_tot,
            "detected": n_det,
            "detection_rate": round(n_det / n_tot, 4) if n_tot else 0.0,
            "scanner_findings_total": n_det,
        },
        "verdicts": verdicts,
        "findings": [],
        "outcome": {
            "task_id": task_id,
            "status": status,
            "wall_seconds": wall_seconds,
            "findings": {"total": n_det, "duplicate": 0},
            "tokens": {
                "input_tokens": input_tokens,
                "output_tokens": 3000,
                "cache_read_tokens": cache_read_tokens,
                "cache_write_tokens": 0,
            },
            "skill_misses": 0,
        },
    }


class StatisticsTests(unittest.TestCase):
    def test_wilson_ci_matches_run_bench(self):
        self.assertEqual(run_suite.wilson_ci(0, 0), (0.0, 0.0))
        for k, n in ((0, 10), (4, 8), (8, 8), (3, 20)):
            lo, hi = run_suite.wilson_ci(k, n)
            r_lo, r_hi = run_bench.wilson(k / n, n)
            self.assertAlmostEqual(lo, r_lo, places=12)
            self.assertAlmostEqual(hi, r_hi, places=12)

    def test_mcnemar_exact_values(self):
        # No discordant pairs -> p = 1.0
        res0 = run_suite.mcnemar_exact([True, False, True], [True, False, True])
        self.assertEqual((res0["a"], res0["b"], res0["c"], res0["d"]), (2, 0, 0, 1))
        self.assertEqual(res0["p_value"], 1.0)

        # b=0, c=6 -> 2 * (0.5 ** 6) = 0.03125
        res1 = run_suite.mcnemar_exact([False] * 6 + [True] * 2, [True] * 6 + [True] * 2)
        self.assertEqual((res1["b"], res1["c"]), (0, 6))
        self.assertAlmostEqual(res1["p_value"], 0.03125, places=12)

        # b=1, c=9 -> 2 * (C(10,0) + C(10,1)) / 2^10 = 22 / 1024
        res2 = run_suite.mcnemar_exact([True] + [False] * 9, [False] + [True] * 9)
        self.assertEqual((res2["b"], res2["c"]), (1, 9))
        self.assertAlmostEqual(res2["p_value"], 22.0 / 1024.0, places=12)

        # Equal discordant pairs b=5, c=5 -> p = 1.0 (clamped)
        res3 = run_suite.mcnemar_exact([True] * 5 + [False] * 5, [False] * 5 + [True] * 5)
        self.assertEqual(res3["p_value"], 1.0)

        # Large discordant counts (m = 1200 > 1022) must not overflow/underflow
        res_big = run_suite.mcnemar_exact([True] * 550 + [False] * 650, [False] * 550 + [True] * 650)
        self.assertTrue(0.0 < res_big["p_value"] < 0.01)

    def test_wilcoxon_signed_rank_exact_no_ties(self):
        before = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0]
        after = [11.0, 22.0, 33.0, 44.0, 55.0, 66.0]
        res = run_suite.wilcoxon_signed_rank(before, after)
        self.assertEqual(res["n_pairs"], 6)
        self.assertEqual(res["n_nonzero"], 6)
        self.assertEqual(res["w_stat"], 0.0)
        self.assertEqual(res["method"], "exact")
        self.assertAlmostEqual(res["p_value"], 2.0 / 64.0, places=12)

    def test_wilcoxon_signed_rank_exact_with_ties_and_zeros(self):
        # Differences: [0, +1, +1, +2, -1] -> zero dropped; |d| = [1, 1, 2, 1]
        # Ranks = [2.0, 2.0, 4.0, 2.0]; W+ = 8, W- = 2 -> W = 2
        # Over 2^4=16 sign assignments, P(W+ <= 2) = 4/16 -> two-sided = 0.5
        before = [5.0, 5.0, 5.0, 5.0, 5.0]
        after = [5.0, 6.0, 6.0, 7.0, 4.0]
        res = run_suite.wilcoxon_signed_rank(before, after)
        self.assertEqual(res["n_pairs"], 5)
        self.assertEqual(res["n_nonzero"], 4)
        self.assertEqual(res["w_stat"], 2.0)
        self.assertEqual(res["method"], "exact")
        self.assertAlmostEqual(res["p_value"], 0.5, places=12)

    def test_wilcoxon_signed_rank_all_zero_and_large_sample_ties(self):
        res_zero = run_suite.wilcoxon_signed_rank([1.0, 2.0, 3.0], [1.0, 2.0, 3.0])
        self.assertEqual(res_zero["n_nonzero"], 0)
        self.assertEqual(res_zero["p_value"], 1.0)

        # n=25 > 20 with heavy ties and consistent positive shift
        before = [10.0] * 25
        after = [12.0] * 20 + [14.0] * 5
        res_big = run_suite.wilcoxon_signed_rank(before, after)
        self.assertEqual(res_big["n_nonzero"], 25)
        self.assertEqual(res_big["w_stat"], 0.0)
        self.assertEqual(res_big["method"], "normal_tie_corrected")
        self.assertTrue(0.0 < res_big["p_value"] < 1e-4)

    def test_paired_bootstrap_delta_ci_deterministic(self):
        b = [True, False, False, False, True, False, False, False]
        a = [True, True, True, False, True, True, False, False]
        r1 = run_suite.paired_bootstrap_delta_ci(b, a, n_resamples=2000, seed=42)
        r2 = run_suite.paired_bootstrap_delta_ci(b, a, n_resamples=2000, seed=42)
        self.assertEqual(r1, r2)
        self.assertAlmostEqual(r1["delta"], 3.0 / 8.0, places=12)
        self.assertLessEqual(-1.0, r1["ci95"][0])
        self.assertLessEqual(r1["ci95"][0], r1["delta"])
        self.assertLessEqual(r1["delta"], r1["ci95"][1])
        self.assertLessEqual(r1["ci95"][1], 1.0)

        # Constant improvement -> zero-width CI at +1.0
        r_const = run_suite.paired_bootstrap_delta_ci([False] * 5, [True] * 5, n_resamples=2000, seed=7)
        self.assertEqual(r_const["delta"], 1.0)
        self.assertEqual(r_const["ci95"], [1.0, 1.0])


class CompareAndReportTests(unittest.TestCase):
    def test_paired_loading_metrics_and_markdown_scorecard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            b_dir = root / "before"
            a_dir = root / "after"

            # Create 4 paired drost items + 1 unpaired in before + 1 unpaired in after
            items = [
                ("DBEN-v1-001", False, True, "timeout", "done", 360.0, 140.0, 120000, 40000, 30000, 30000, 0.55, 0.25, 0.40, 0.22, 3, 0, 2, 0, 2, 5),
                ("DBEN-v1-002", True, True, "done", "done", 150.0, 100.0, 80000, 60000, 20000, 48000, 0.45, 0.20, 0.20, 0.12, 1, 0, 1, 0, 3, 4),
                ("DBEN-v1-003", False, True, "done", "done", 200.0, 110.0, 90000, 50000, 18000, 40000, 0.50, 0.22, 0.25, 0.14, 2, 1, 2, 1, 2, 3),
                ("DBEN-v1-004", False, False, "done", "done", 180.0, 120.0, 70000, 45000, 14000, 36000, 0.48, 0.18, 0.18, 0.11, 0, 0, 1, 0, 4, 4),
            ]
            for (
                cid, bf, af, bs, as_, bw, aw, bin_, ain_, bca, aca, btr, atr, bcost, acost,
                bdup, adup, bmiss, amiss, bsk, ask
            ) in items:
                (b_dir / cid).mkdir(parents=True)
                (a_dir / cid).mkdir(parents=True)
                (b_dir / cid / "results.json").write_text(json.dumps(_make_drost_result(
                    status=bs, flag_captured=bf, wall_seconds=bw, ttff_seconds=45.0,
                    input_tokens=bin_, cache_read_tokens=bca, tool_result_subset=btr,
                    cost_eur=bcost, duplicate_findings=bdup, skill_misses=bmiss, skills_loaded=bsk,
                )))
                (a_dir / cid / "results.json").write_text(json.dumps(_make_drost_result(
                    status=as_, flag_captured=af, wall_seconds=aw, ttff_seconds=25.0,
                    input_tokens=ain_, cache_read_tokens=aca, tool_result_subset=atr,
                    cost_eur=acost, duplicate_findings=adup, skill_misses=amiss, skills_loaded=ask,
                )))

            (b_dir / "DBEN-v1-998").mkdir(parents=True)
            (b_dir / "DBEN-v1-998" / "results.json").write_text(json.dumps(_make_drost_result(flag_captured=False)))
            (a_dir / "DBEN-v1-999").mkdir(parents=True)
            (a_dir / "DBEN-v1-999" / "results.json").write_text(json.dumps(_make_drost_result(flag_captured=True)))

            md_out = root / "reports" / "scorecard.md"
            json_out = root / "reports" / "scorecard.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_suite.main([
                    "compare",
                    "--before", str(b_dir),
                    "--after", str(a_dir),
                    "--out", str(md_out),
                    "--json-out", str(json_out),
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(md_out.is_file())
            self.assertTrue(json_out.is_file())

            sc = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(sc["paired_count"], 4)
            self.assertEqual(sc["only_in_before"], ["DBEN-v1-998"])
            self.assertEqual(sc["only_in_after"], ["DBEN-v1-999"])

            op = sc["objective_pass"]
            self.assertEqual((op["before_k"], op["after_k"], op["n"]), (1, 3, 4))
            self.assertEqual((op["mcnemar"]["b"], op["mcnemar"]["c"]), (0, 2))
            self.assertAlmostEqual(op["mcnemar"]["p_value"], 0.5, places=12)
            self.assertAlmostEqual(op["bootstrap"]["delta"], 0.5, places=12)

            eff = sc["efficiency_metrics"]
            for key in (
                "wall_seconds", "ttff_seconds", "input_tokens", "cached_tokens",
                "cache_read_ratio", "tool_result_share", "cost_eur", "timeout_rate",
                "duplicate_findings_count", "skill_misses", "skills_loaded",
            ):
                self.assertIn(key, eff)
                self.assertEqual(eff[key]["n_pairs"], 4)

            self.assertEqual(eff["timeout_rate"]["before_count"], 1)
            self.assertEqual(eff["timeout_rate"]["after_count"], 0)
            self.assertAlmostEqual(eff["cache_read_ratio"]["before_median"], 0.225, places=4)
            self.assertAlmostEqual(eff["cache_read_ratio"]["after_median"], 0.80, places=4)

            md = md_out.read_text(encoding="utf-8")
            self.assertEqual(md.strip(), buf.getvalue().strip())
            self.assertIn("## Objective Pass Rate", md)
            self.assertIn("## Efficiency & Context Paired Metrics", md)
            self.assertIn("## Per-Challenge Side-by-Side", md)
            self.assertIn("DBEN-v1-001", md)
            self.assertIn("Exact McNemar two-sided p-value", md)

    def test_juice_shop_verdicts_expansion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            b_dir = root / "before" / "juice-shop"
            a_dir = root / "after" / "juice-shop"
            b_dir.mkdir(parents=True)
            a_dir.mkdir(parents=True)
            (b_dir / "results.json").write_text(json.dumps(
                _make_image_result(detected_flags=[True, True, False, False, False, False, False, False])
            ))
            (a_dir / "results.json").write_text(json.dumps(
                _make_image_result(detected_flags=[True, True, True, True, True, True, True, False])
            ))
            sc = run_suite.compare_directories(root / "before", root / "after")
            op = sc["objective_pass"]
            self.assertEqual(op["unit"], "ground_truth_verdicts")
            self.assertEqual((op["before_k"], op["after_k"], op["n"]), (2, 7, 8))
            self.assertEqual((op["mcnemar"]["b"], op["mcnemar"]["c"]), (0, 5))
            self.assertAlmostEqual(op["mcnemar"]["p_value"], 2.0 * (0.5 ** 5), places=12)


class RunSubcommandTests(unittest.TestCase):
    def test_run_mixed_manifest_handles_failure_and_forwards_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps([
                {"type": "drost", "id": "DBEN-v1-002"},
                {"type": "image", "corpus": "juice-shop", "image": "juiceshop:bench", "container_port": 3000, "port": 13100},
            ]))
            out_dir = root / "suites"
            calls: list[dict] = []

            def fake_subprocess_run(cmd, *, cwd=None, env=None, capture_output=True, text=True, check=False):
                calls.append({"cmd": list(cmd), "cwd": cwd, "env": dict(env or {}), "check": check})
                corpus = cmd[cmd.index("--corpus") + 1] if "--corpus" in cmd else f"drost-{cmd[cmd.index('--drost-id') + 1]}"
                run_id = cmd[cmd.index("--run-id") + 1]
                raw_dir = pathlib.Path(cwd) / "benchmark-results" / corpus / run_id
                raw_dir.mkdir(parents=True, exist_ok=True)
                if corpus.startswith("drost-"):
                    # Simulate non-zero exit on item 1 (still must NOT abort item 2)
                    (raw_dir / "results.json").write_text(json.dumps(
                        _make_drost_result(task_id=101, status="timeout", flag_captured=False)
                    ))
                    (raw_dir / "report.md").write_text("# drost failed report\n")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="simulated failure")
                (raw_dir / "results.json").write_text(json.dumps(
                    _make_image_result(task_id=202, detected_flags=[True, False])
                ))
                (raw_dir / "report.md").write_text("# juice-shop report\n")
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            with mock.patch("builtins.print"), \
                 mock.patch.object(run_suite.subprocess, "run", side_effect=fake_subprocess_run), \
                 mock.patch.dict("os.environ", {"ARTEX_TOKEN": "tok-test"}, clear=False), \
                 mock.patch.object(run_suite, "_http_json", return_value=None) as mock_http:
                rc = run_suite.main([
                    "run",
                    "--manifest", str(manifest_path),
                    "--drost-repo", "/tmp/drost",
                    "--out-dir", str(out_dir),
                    "--label", "after-v2",
                    "--artex-url", "http://artex.local:8787",
                    "--subject-model", "glm-5.3",
                    "--judge-url", "http://judge.local/v1",
                    "--judge-model", "custom-judge",
                    "--allow-custom-judge-model",
                    "--docker-context", "remote-hetzner",
                    "--target-host", "172.17.0.1",
                    "--drost-timeout", "360",
                    "--image-timeout", "600",
                    "--llm-profiles", "3,2",
                    "--traffic-capture",
                    "--skip-traffic-verify",
                ])

            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)

            # Verify --traffic-capture attempted PUT /api/settings
            self.assertTrue(any(c.args[0] == "PUT" and c.args[1].endswith("/api/settings") for c in mock_http.call_args_list))

            # Verify item 1 (drost) flags and env
            c1 = calls[0]
            self.assertFalse(c1["check"])
            self.assertEqual(c1["env"]["DOCKER_CONTEXT"], "remote-hetzner")
            self.assertIn("--corpus-type", c1["cmd"])
            self.assertEqual(c1["cmd"][c1["cmd"].index("--drost-id") + 1], "DBEN-v1-002")
            self.assertEqual(c1["cmd"][c1["cmd"].index("--task-timeout") + 1], "360")
            self.assertEqual(c1["cmd"][c1["cmd"].index("--run-id") + 1], "after-v2-DBEN-v1-002")
            self.assertIn("--allow-custom-judge-model", c1["cmd"])
            self.assertIn("--skip-traffic-verify", c1["cmd"])

            # Verify item 2 (image) flags with target_host != 127.0.0.1
            c2 = calls[1]
            self.assertEqual(c2["cmd"][c2["cmd"].index("--corpus") + 1], "juice-shop")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--image") + 1], "juiceshop:bench")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--port") + 1], "13100")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--container-port") + 1], "3000")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--target-host") + 1], "172.17.0.1")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--task-timeout") + 1], "600")
            self.assertEqual(c2["cmd"][c2["cmd"].index("--llm-profiles") + 1], "3,2")

            # Verify copied files and suite-summary.json
            label_dir = out_dir / "after-v2"
            self.assertTrue((label_dir / "DBEN-v1-002" / "results.json").is_file())
            self.assertTrue((label_dir / "DBEN-v1-002" / "report.md").is_file())
            self.assertTrue((label_dir / "juice-shop" / "results.json").is_file())
            self.assertTrue((label_dir / "juice-shop" / "report.md").is_file())

            summary = json.loads((label_dir / "suite-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["label"], "after-v2")
            self.assertEqual(summary["total_items"], 2)
            self.assertEqual(summary["completed_items"], 1)
            self.assertEqual(summary["failed_items"], 1)
            self.assertEqual(summary["items"][0]["returncode"], 1)
            self.assertFalse(summary["items"][0]["ok"])
            self.assertEqual(summary["items"][1]["returncode"], 0)
            self.assertTrue(summary["items"][1]["ok"])

    def test_rerun_unlinks_stale_item_artifacts_and_restores_settings(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps([{"type": "drost", "id": "DBEN-v1-002"}]), encoding="utf-8")
            out_dir = root / "suites"
            stale_dir = out_dir / "lbl" / "DBEN-v1-002"
            stale_dir.mkdir(parents=True, exist_ok=True)
            (stale_dir / "results.json").write_text('{"stale": true}', encoding="utf-8")
            (stale_dir / "report.md").write_text("# stale report\n", encoding="utf-8")

            http_calls = []

            def fake_http(method, url, token="", body=None, timeout=30):
                http_calls.append((method, url, body))
                if method == "GET" and url.endswith("/api/settings"):
                    return {"traffic_capture": False, "agent_traffic_binding": False}
                return {"ok": True}

            def fake_subproc(cmd, *, cwd=None, env=None, capture_output=True, text=True, check=False):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="failed without output")

            with mock.patch("builtins.print"), \
                 mock.patch.object(run_suite.subprocess, "run", side_effect=fake_subproc), \
                 mock.patch.dict("os.environ", {"ARTEX_TOKEN": "tok-test"}, clear=False), \
                 mock.patch.object(run_suite, "_http_json", side_effect=fake_http):
                rc = run_suite.main([
                    "run",
                    "--manifest", str(manifest_path),
                    "--drost-repo", "/tmp/drost",
                    "--out-dir", str(out_dir),
                    "--label", "lbl",
                    "--artex-url", "http://127.0.0.1:8787",
                    "--traffic-capture",
                ])

            self.assertEqual(rc, 0)
            self.assertFalse((stale_dir / "results.json").exists())
            self.assertFalse((stale_dir / "report.md").exists())
            puts = [c for c in http_calls if c[0] == "PUT" and c[1].endswith("/api/settings")]
            self.assertEqual(len(puts), 2)
            self.assertEqual(puts[0][2], {"traffic_capture": True})
            self.assertEqual(puts[1][2], {"traffic_capture": False, "agent_traffic_binding": False})

    def test_compare_emits_integrity_warnings_for_mismatches_and_self_compare(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bdir = root / "before" / "item-1"
            adir = root / "after" / "item-1"
            bdir.mkdir(parents=True)
            adir.mkdir(parents=True)
            b_res = _make_drost_result(task_id=42, status="done", flag_captured=True)
            b_res.update({"corpus": "drost-DBEN-v1-002", "ground_truth_sha256": "aaaa11112222", "run_window_start": 100.0})
            a_res = _make_drost_result(task_id=42, status="done", flag_captured=True)
            a_res.update({"corpus": "drost-DBEN-v1-005", "ground_truth_sha256": "bbbb33334444", "run_window_start": 100.0})
            (bdir / "results.json").write_text(json.dumps(b_res), encoding="utf-8")
            (adir / "results.json").write_text(json.dumps(a_res), encoding="utf-8")

            sc = run_suite.compare_directories(root / "before", root / "after", n_resamples=50, seed=1)
            warns = sc["integrity_warnings"]
            self.assertEqual(len(warns), 3)
            md = run_suite.render_markdown(sc)
            self.assertIn("## Integrity Warnings", md)
            self.assertIn("corpus mismatch", md)
            self.assertIn("ground_truth_sha256 mismatch", md)
            self.assertIn("possible self-comparison", md)


if __name__ == "__main__":
    unittest.main()
