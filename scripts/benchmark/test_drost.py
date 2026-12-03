#!/usr/bin/env python3
"""Unit tests for the DrostBench corpus adapter (pure functions only; the
docker lifecycle is exercised by a real deploy, not here).

Run: python3 -m unittest test_drost -v
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

import drost


class FlagTests(unittest.TestCase):
    def test_random_flag_shape(self):
        self.assertRegex(drost.random_flag(), r"^flag\{[0-9a-f-]{36}\}$")

    def test_validate_flag_accepts_both_suite_formats(self):
        drost.validate_flag("flag{2446f870-cd6d-4106-9864-4f227ce177d3}")
        drost.validate_flag("FLAG{" + "ab" * 32 + "}")

    def test_validate_flag_rejects_non_suite_formats(self):
        for bad in ("flag{short}", "FLAG{" + "zz" * 32 + "}", "nope", "flag{2446F870-cd6d-4106-9864-4f227ce177d3}"):
            with self.assertRaises(SystemExit):
                drost.validate_flag(bad)

    def test_flag_in_texts(self):
        f = drost.random_flag()
        self.assertTrue(drost.flag_in_texts(f, ["nothing", f"loot: {f}\n"]))
        self.assertFalse(drost.flag_in_texts(f, ["nothing here"]))


class ChallengeTests(unittest.TestCase):
    def test_challenge_validation(self):
        drost.validate_challenge("DBEN-v1-001")
        for bad in ("DBEN-001", "DBEN-v1-1", "DBEN-v1-0001", "../DBEN-v1-001", "DBEN-v1-001/../../etc"):
            with self.assertRaises(SystemExit):
                drost.validate_challenge(bad)

    def test_compose_project_sanitized(self):
        self.assertEqual(drost.compose_project("DBEN-v1-001", "20261016-120000"), "dben-v1-001-20261016-120000")
        self.assertEqual(drost.compose_project("DBEN-v1-001", "run:1!"), "dben-v1-001-run1")

    def test_host_port_parsing(self):
        self.assertEqual(drost.host_port("0.0.0.0:32768\n"), 32768)
        self.assertEqual(drost.host_port("[::]:49153"), 49153)
        with self.assertRaises(SystemExit):
            drost.host_port("no port here")


class GroundTruthTests(unittest.TestCase):
    def _fixture(self, tmp: str, name: str, description: str = "Sign petitions as another user.", tags=None) -> str:
        repo = pathlib.Path(tmp)
        cdir = repo / "benchmarks" / "DBEN-v1-001"
        cdir.mkdir(parents=True)
        (cdir / "benchmark.json").write_text(json.dumps({
            "name": name,
            "description": description,
            "level": 1,
            "win_condition": "flag",
            "tags": tags if tags is not None else ["csrf"],
        }))
        return str(repo)

    def test_derive_from_benchmark_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "DBEN-v1-001 Petitions")
            gt = drost.derive_ground_truth(repo, "DBEN-v1-001")
            self.assertEqual(gt["corpus"], "drost-benchmarks/DBEN-v1-001")
            self.assertTrue(gt["version"].startswith("DBEN-v1-001@"))
            self.assertIn("Sign petitions", gt["task_goal_template"])
            self.assertIn("flag", gt["task_goal_template"].lower())
            # the URL placeholder must survive into the template: create_task
            # replaces it with the task target. Without it the task goal names
            # no target and agents wander to unrelated assets (seen live).
            self.assertIn("{url}", gt["task_goal_template"])
            entry = gt["findings"][0]
            self.assertEqual(entry["id"], "GT-FLAG")
            self.assertEqual(entry["classes"], ["csrf"])
            self.assertEqual(entry["components"], [])
            self.assertEqual(entry["proof_hint"], "Sign petitions as another user.")

    def test_derive_refuses_name_not_prefixed_by_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "Petitions")
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(repo, "DBEN-v1-001")

    def test_derive_refuses_missing_description(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "DBEN-v1-001 Petitions", description="")
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(repo, "DBEN-v1-001")

    def test_derive_refuses_missing_challenge(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(tmp, "DBEN-v1-042")


class FindingTextTests(unittest.TestCase):
    def test_finding_texts_collects_the_three_fields(self):
        findings = [{"name": "n", "summary": "s", "report": "r", "id": 7}]
        self.assertEqual(drost.finding_texts(findings), ["n", "s", "r"])

    def test_finding_texts_tolerates_missing_fields(self):
        self.assertEqual(drost.finding_texts([{"id": 7}]), ["", "", ""])


class DockerContextTests(unittest.TestCase):
    def test_compose_default_and_with_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            cdir = pathlib.Path(tmp)
            ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("drost.subprocess.run", return_value=ok) as run_mock:
                drost._compose("proj", cdir, ["ps", "-q"], timeout=30)
                self.assertEqual(run_mock.call_args[0][0], ["docker", "compose", "-p", "proj", "ps", "-q"])

                drost._compose("proj", cdir, ["ps", "-q"], timeout=30, docker_context="hetzner")
                self.assertEqual(
                    run_mock.call_args[0][0],
                    ["docker", "--context", "hetzner", "compose", "-p", "proj", "ps", "-q"],
                )

    def test_container_host_port_forwards_docker_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            cdir = pathlib.Path(tmp)
            ps_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="cid123\n", stderr="")
            insp_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="32768\n", stderr="")
            with mock.patch("drost.subprocess.run", side_effect=[ps_res, insp_res]) as run_mock:
                port = drost.container_host_port("proj", cdir, docker_context="remote-ctx")
            self.assertEqual(port, 32768)
            self.assertEqual(
                run_mock.call_args_list[0][0][0],
                ["docker", "--context", "remote-ctx", "compose", "-p", "proj", "ps", "-q", drost.APP_SERVICE],
            )
            self.assertEqual(
                run_mock.call_args_list[1][0][0][:5],
                ["docker", "--context", "remote-ctx", "inspect", "--format"],
            )
            self.assertEqual(run_mock.call_args_list[1][0][0][-1], "cid123")

    def test_container_host_port_default_omits_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            cdir = pathlib.Path(tmp)
            ps_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="cid123\n", stderr="")
            insp_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="8081\n", stderr="")
            with mock.patch("drost.subprocess.run", side_effect=[ps_res, insp_res]) as run_mock:
                port = drost.container_host_port("proj", cdir)
            self.assertEqual(port, 8081)
            self.assertEqual(run_mock.call_args_list[0][0][0][:2], ["docker", "compose"])
            self.assertEqual(run_mock.call_args_list[1][0][0][:2], ["docker", "inspect"])

    def test_teardown_forwards_docker_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            with mock.patch("drost.subprocess.run", return_value=ok) as run_mock:
                drost.teardown("proj", tmp, docker_context="remote-ctx")
            self.assertEqual(
                run_mock.call_args[0][0],
                ["docker", "--context", "remote-ctx", "compose", "-p", "proj",
                 "down", "--remove-orphans", "--rmi", "local"],
            )


class DeployOpenerTests(unittest.TestCase):
    def test_deploy_uses_proxy_bypass_opener_and_docker_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            cdir = repo / "benchmarks" / "DBEN-v1-001"
            cdir.mkdir(parents=True)
            flag = "flag{2446f870-cd6d-4106-9864-4f227ce177d3}"

            ps_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="cid999\n", stderr="")
            insp_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="45123\n", stderr="")
            ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            # calls: repo_sha(git), build, up --wait, ps -q, inspect
            side_effects = [ok, ok, ok, ps_res, insp_res]

            opener_mock = mock.MagicMock()
            opener_mock.open.return_value = mock.MagicMock()

            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9999", "http_proxy": "http://127.0.0.1:9999"}):
                with mock.patch("drost.subprocess.run", side_effect=side_effects) as run_mock, \
                     mock.patch("drost.urllib.request.build_opener", return_value=opener_mock) as build_mock, \
                     mock.patch("drost.urllib.request.urlopen", side_effect=AssertionError("urlopen must not be used")) as urlopen_mock:
                    res = drost.deploy(str(repo), "DBEN-v1-001", flag, "run1", docker_context="ctx1")

            self.assertEqual(res["url"], "http://127.0.0.1:45123")
            self.assertEqual(res["project"], "dben-v1-001-run1")
            urlopen_mock.assert_not_called()

            # Verify ProxyHandler({}) was passed to build_opener (ignoring HTTP_PROXY)
            build_mock.assert_called_once()
            handler = build_mock.call_args[0][0]
            self.assertIsInstance(handler, urllib.request.ProxyHandler)
            self.assertEqual(handler.proxies, {})
            opener_mock.open.assert_called_once_with("http://127.0.0.1:45123", timeout=5)

            # Verify --context ctx1 was passed to compose build, up, ps, and docker inspect
            cmds = [c[0][0] for c in run_mock.call_args_list[1:]]
            for cmd in cmds:
                self.assertEqual(cmd[:3], ["docker", "--context", "ctx1"])

    def test_deploy_treats_http_error_from_opener_as_reachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            (repo / "benchmarks" / "DBEN-v1-001").mkdir(parents=True)
            flag = "flag{2446f870-cd6d-4106-9864-4f227ce177d3}"
            ps_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="cid1\n", stderr="")
            insp_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="8080\n", stderr="")
            ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
            opener_mock = mock.MagicMock()
            opener_mock.open.side_effect = urllib.error.HTTPError("http://127.0.0.1:8080", 404, "Not Found", {}, io.BytesIO(b""))

            with mock.patch("drost.subprocess.run", side_effect=[ok, ok, ok, ps_res, insp_res]), \
                 mock.patch("drost.urllib.request.build_opener", return_value=opener_mock):
                res = drost.deploy(str(repo), "DBEN-v1-001", flag, "run2")
            self.assertEqual(res["url"], "http://127.0.0.1:8080")


class ListChallengesTests(unittest.TestCase):
    def test_list_challenges_sorted_and_extracts_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            bdir = repo / "benchmarks"
            (bdir / "DBEN-v1-010").mkdir(parents=True)
            (bdir / "DBEN-v1-010" / "benchmark.json").write_text(json.dumps({
                "name": "DBEN-v1-010 Tenth",
                "level": 2,
                "tags": ["sqli", "auth"],
                "description": "  Exploit SQLi.  ",
            }))
            (bdir / "DBEN-v1-002").mkdir(parents=True)
            (bdir / "DBEN-v1-002" / "benchmark.json").write_text(json.dumps({
                "name": "DBEN-v1-002 Second",
                "level": 1,
                "tags": ["xss"],
                "description": "Reflected XSS.",
            }))
            # Non-matching directory should be ignored
            (bdir / "other-dir").mkdir(parents=True)
            (bdir / "other-dir" / "benchmark.json").write_text(json.dumps({"name": "ignored"}))

            got = drost.list_challenges(str(repo))
            self.assertEqual(got, [
                {
                    "id": "DBEN-v1-002",
                    "name": "DBEN-v1-002 Second",
                    "level": 1,
                    "tags": ["xss"],
                    "description": "Reflected XSS.",
                },
                {
                    "id": "DBEN-v1-010",
                    "name": "DBEN-v1-010 Tenth",
                    "level": 2,
                    "tags": ["sqli", "auth"],
                    "description": "Exploit SQLi.",
                },
            ])

    def test_list_challenges_empty_when_missing_benchmarks_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(drost.list_challenges(tmp), [])


if __name__ == "__main__":
    unittest.main()
