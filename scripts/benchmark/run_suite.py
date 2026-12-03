#!/usr/bin/env python3
"""Paired benchmark suite runner and statistical comparator for ARTEX L3.

Two subcommands:
  - run:     executes a JSON manifest of DrostBench and/or container-image
             challenges sequentially via run_bench.py, collects results.json
             and report.md into <out-dir>/<label>/<item_id>/, enriches
             results with task outcome & LLM context telemetry when available,
             and writes <out-dir>/<label>/suite-summary.json.
  - compare: pairs identical <item_id>/results.json entries across --before
             and --after directories and computes a Markdown + JSON scorecard
             with Wilson 95% CIs, exact two-sided McNemar p-value, deterministic
             paired bootstrap 95% CI, and paired Wilcoxon signed-rank tests.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import pathlib
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

BENCH_DIR = pathlib.Path(__file__).resolve().parent
RUN_BENCH_PATH = BENCH_DIR / "run_bench.py"


# ------------------------------------------------------------------ HTTP / auth helpers

def _resolve_artex_token() -> str:
    """Resolve an ARTEX bearer token from ARTEX_TOKEN or ARTEX_JWT_KEY if present."""
    token = os.environ.get("ARTEX_TOKEN", "").strip()
    if token:
        return token
    key_path = os.environ.get("ARTEX_JWT_KEY", "").strip()
    if not key_path:
        return ""
    try:
        import run_bench  # noqa: PLC0415
        return run_bench.mint_jwt(key_path)
    except Exception:
        return ""


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _urlopen_for(url: str, req: urllib.request.Request, timeout: int):
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return _LOOPBACK_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _http_json(method: str, url: str, token: str = "", body: dict | None = None, timeout: int = 30) -> dict | None:
    """Best-effort JSON HTTP request returning parsed dict or None on failure."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _urlopen_for(url, req, timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def configure_traffic_capture(artex_url: str, token: str, enabled: bool) -> bool:
    """Best-effort PUT /api/settings to toggle traffic_capture on ARTEX."""
    if not (artex_url and token):
        return False
    res = _http_json(
        "PUT",
        f"{artex_url.rstrip('/')}/api/settings",
        token=token,
        body={"traffic_capture": bool(enabled)},
        timeout=15,
    )
    return res is not None


def enrich_results_json(
    results_path: pathlib.Path,
    artex_url: str,
    token: str,
    runner_wall_seconds: float,
) -> dict:
    """Attach task outcome, context_summary, and runner_wall_seconds (best-effort)."""
    data = json.loads(results_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {}
    if "runner_wall_seconds" not in data:
        data["runner_wall_seconds"] = round(float(runner_wall_seconds), 3)

    tid = (data.get("task") or {}).get("id")
    if tid and artex_url and token:
        base = artex_url.rstrip("/")
        if "outcome" not in data or not isinstance(data.get("outcome"), dict):
            outcome = _http_json("GET", f"{base}/api/tasks/{tid}/outcome", token=token, timeout=20)
            if outcome is not None:
                data["outcome"] = outcome
        if "context_summary" not in data or not isinstance(data.get("context_summary"), dict):
            q = urllib.parse.urlencode({"days": 30, "top": 20, "task": str(tid)})
            ctx_sum = _http_json("GET", f"{base}/api/llm/context/summary?{q}", token=token, timeout=20)
            if ctx_sum is not None:
                data["context_summary"] = ctx_sum

    results_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


# ------------------------------------------------------------------ suite manifest & runner

def load_manifest(manifest_path: pathlib.Path) -> list[dict]:
    """Load and validate a suite manifest JSON file."""
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    items = raw.get("items") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        raise SystemExit(f"manifest must be a non-empty JSON array: {manifest_path}")
    normalized: list[dict] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise SystemExit(f"manifest item #{idx} must be a JSON object")
        itype = str(item.get("type") or "").strip().lower()
        if itype not in ("drost", "image"):
            raise SystemExit(f"manifest item #{idx} has unsupported type {itype!r} (expected 'drost' or 'image')")
        if itype == "drost":
            item_id = str(item.get("item_id") or item.get("id") or "").strip()
            if not item_id:
                raise SystemExit(f"drost manifest item #{idx} missing 'id'")
            bench_corpus = f"drost-{item['id']}"
        else:
            corpus = str(item.get("corpus") or "").strip()
            if not corpus:
                raise SystemExit(f"image manifest item #{idx} missing 'corpus'")
            item_id = str(item.get("item_id") or item.get("id") or corpus).strip()
            bench_corpus = corpus
        if item_id in seen_ids:
            raise SystemExit(f"duplicate item_id {item_id!r} in manifest")
        seen_ids.add(item_id)
        entry = dict(item)
        entry["type"] = itype
        entry["item_id"] = item_id
        entry["bench_corpus"] = bench_corpus
        normalized.append(entry)
    return normalized


def build_run_bench_command(item: dict, args: argparse.Namespace, run_id: str) -> list[str]:
    """Build the argv list for invoking run_bench.py on a single manifest item."""
    cmd = [
        sys.executable,
        str(RUN_BENCH_PATH),
        "--run-id",
        run_id,
        "--artex-url",
        args.artex_url,
    ]
    if args.subject_model:
        cmd.extend(["--subject-model", args.subject_model])
    if args.judge_url:
        cmd.extend(["--judge-url", args.judge_url])
    if args.judge_model:
        cmd.extend(["--judge-model", args.judge_model])
    if args.allow_custom_judge_model:
        cmd.append("--allow-custom-judge-model")
    if args.llm_profiles:
        cmd.extend(["--llm-profiles", args.llm_profiles])
    if args.skip_traffic_verify:
        cmd.append("--skip-traffic-verify")

    if item["type"] == "drost":
        timeout = int(item.get("timeout", args.drost_timeout))
        cmd.extend([
            "--corpus-type",
            "drost",
            "--drost-id",
            str(item["id"]),
            "--task-timeout",
            str(timeout),
        ])
        if args.drost_repo:
            cmd.extend(["--drost-repo", args.drost_repo])
        if args.target_host:
            cmd.extend(["--target-host", args.target_host])
        if item.get("flag"):
            cmd.extend(["--drost-flag", str(item["flag"])])
    else:
        timeout = int(item.get("timeout", args.image_timeout))
        image = str(item.get("image") or "bkimminich/juice-shop:latest")
        port = str(item.get("port", 13100))
        container_port = str(item.get("container_port", 3000))
        cmd.extend([
            "--corpus-type",
            "image",
            "--corpus",
            str(item["corpus"]),
            "--image",
            image,
            "--port",
            port,
            "--container-port",
            container_port,
            "--task-timeout",
            str(timeout),
        ])
        if args.target_host and args.target_host != "127.0.0.1":
            cmd.extend(["--target-host", args.target_host])
        if item.get("corpus_url"):
            cmd.extend(["--corpus-url", str(item["corpus_url"])])
        if item.get("gt_version"):
            cmd.extend(["--gt-version", str(item["gt_version"])])
    return cmd


def run_single_item(item: dict, args: argparse.Namespace, label_dir: pathlib.Path, token: str) -> dict:
    """Execute one challenge via run_bench.py and copy its outputs into <out-dir>/<label>/<item_id>/."""
    item_id = item["item_id"]
    run_id = f"{args.label}-{item_id}"
    cmd = build_run_bench_command(item, args, run_id)

    env = os.environ.copy()
    if args.docker_context:
        env["DOCKER_CONTEXT"] = args.docker_context

    item_out_dir = label_dir / item_id
    item_out_dir.mkdir(parents=True, exist_ok=True)
    dest_results = item_out_dir / "results.json"
    dest_report = item_out_dir / "report.md"
    for stale in (dest_results, dest_report):
        if stale.exists() or stale.is_symlink():
            stale.unlink()

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"suite-{item_id}-") as tmp_cwd:
        proc = subprocess.run(
            cmd,
            cwd=tmp_cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed = time.monotonic() - t0
        raw_item_dir = pathlib.Path(tmp_cwd) / "benchmark-results" / item["bench_corpus"] / run_id
        raw_results = raw_item_dir / "results.json"
        raw_report = raw_item_dir / "report.md"

        has_results = False
        has_report = False

        if raw_results.is_file():
            shutil.copy2(raw_results, dest_results)
            has_results = True
        if raw_report.is_file():
            shutil.copy2(raw_report, dest_report)
            has_report = True

    data: dict = {}
    if has_results:
        try:
            data = enrich_results_json(dest_results, args.artex_url, token, elapsed)
        except Exception as exc:
            print(f"[suite] warning: failed to enrich {dest_results}: {exc}", file=sys.stderr)
            try:
                data = json.loads(dest_results.read_text(encoding="utf-8"))
            except Exception:
                data = {}

    passed = extract_item_passed(data) if data else None
    task_status = data.get("task_status") if data else None
    ok = proc.returncode == 0 and has_results

    err_tail = ""
    if proc.returncode != 0:
        combined = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        err_tail = combined[-800:]

    return {
        "item_id": item_id,
        "type": item["type"],
        "bench_corpus": item["bench_corpus"],
        "run_id": run_id,
        "returncode": proc.returncode,
        "ok": ok,
        "task_status": task_status,
        "passed": passed,
        "elapsed_seconds": round(elapsed, 3),
        "results_path": str(dest_results) if has_results else None,
        "report_path": str(dest_report) if has_report else None,
        "error": err_tail or None,
    }


def cmd_run(args: argparse.Namespace) -> int:
    """Execute the `run` subcommand across all items in --manifest."""
    manifest_path = pathlib.Path(args.manifest)
    items = load_manifest(manifest_path)
    out_dir = pathlib.Path(args.out_dir)
    label_dir = out_dir / args.label
    label_dir.mkdir(parents=True, exist_ok=True)

    token = _resolve_artex_token()
    prior_capture_settings: dict[str, bool] | None = None
    traffic_capture_applied = False
    if args.traffic_capture and args.artex_url and token:
        cur_settings = _http_json(
            "GET",
            f"{args.artex_url.rstrip('/')}/api/settings",
            token=token,
            timeout=15,
        )
        if isinstance(cur_settings, dict):
            saved = {
                k: cur_settings[k]
                for k in ("traffic_capture", "agent_traffic_binding")
                if isinstance(cur_settings.get(k), bool)
            }
            if saved:
                prior_capture_settings = saved
        traffic_capture_applied = configure_traffic_capture(args.artex_url, token, True)
        if not traffic_capture_applied:
            print("[suite] warning: --traffic-capture requested but PUT /api/settings failed or no token", file=sys.stderr)
    elif args.traffic_capture:
        print("[suite] warning: --traffic-capture requested but PUT /api/settings failed or no token", file=sys.stderr)

    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    summaries: list[dict] = []
    try:
        for idx, item in enumerate(items, start=1):
            print(f"[suite] ({idx}/{len(items)}) running {item['item_id']} ({item['type']})")
            rec = run_single_item(item, args, label_dir, token)
            summaries.append(rec)
            print(
                f"[suite] ({idx}/{len(items)}) finished {item['item_id']}: "
                f"rc={rec['returncode']} status={rec['task_status']} passed={rec['passed']} "
                f"elapsed={rec['elapsed_seconds']}s"
            )
    finally:
        if prior_capture_settings and args.artex_url and token:
            _http_json(
                "PUT",
                f"{args.artex_url.rstrip('/')}/api/settings",
                token=token,
                body=prior_capture_settings,
                timeout=15,
            )

    finished_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    completed = sum(1 for s in summaries if s["ok"])
    failed = len(summaries) - completed
    suite_summary = {
        "label": args.label,
        "manifest": str(manifest_path),
        "started_at": started_at,
        "finished_at": finished_at,
        "artex_url": args.artex_url,
        "subject_model": args.subject_model,
        "judge_model": args.judge_model,
        "llm_profiles": args.llm_profiles,
        "target_host": args.target_host,
        "docker_context": args.docker_context,
        "drost_timeout": args.drost_timeout,
        "image_timeout": args.image_timeout,
        "traffic_capture": bool(args.traffic_capture),
        "traffic_capture_applied": traffic_capture_applied,
        "skip_traffic_verify": bool(args.skip_traffic_verify),
        "total_items": len(summaries),
        "completed_items": completed,
        "failed_items": failed,
        "items": summaries,
    }
    summary_path = label_dir / "suite-summary.json"
    summary_path.write_text(json.dumps(suite_summary, indent=2), encoding="utf-8")
    print(f"[suite] summary written to {summary_path} (completed={completed}, failed={failed})")
    return 0


# ------------------------------------------------------------------ statistical helpers

def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score 95% confidence interval for a binomial proportion k/n."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = z * math.sqrt(max(0.0, p * (1.0 - p) / n + z2 / (4.0 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact(before_bools: list[bool], after_bools: list[bool]) -> dict:
    """Exact two-sided McNemar test using the exact binomial sum over discordant pairs."""
    if len(before_bools) != len(after_bools):
        raise ValueError("before_bools and after_bools must have equal length")
    n = len(before_bools)
    a = b = c = d = 0
    for bef, aft in zip(before_bools, after_bools):
        if bef and aft:
            a += 1
        elif bef and not aft:
            b += 1
        elif not bef and aft:
            c += 1
        else:
            d += 1
    m = b + c
    if m == 0:
        p_val = 1.0
    else:
        k = min(b, c)
        if m <= 1022:
            tail = sum(math.comb(m, i) for i in range(k + 1))
            p_val = min(1.0, 2.0 * math.ldexp(float(tail), -m))
        else:
            log_two_m = m * math.log(2.0)
            lg_m1 = math.lgamma(m + 1)
            tail_prob = sum(
                math.exp(lg_m1 - math.lgamma(i + 1) - math.lgamma(m - i + 1) - log_two_m)
                for i in range(k + 1)
            )
            p_val = min(1.0, 2.0 * tail_prob)
    return {"n": n, "a": a, "b": b, "c": c, "d": d, "p_value": p_val}


def quantile(vals: list[float], q: float) -> float | None:
    """Linearly interpolated quantile for q in [0, 1]."""
    if not vals:
        return None
    s = sorted(float(v) for v in vals)
    if len(s) == 1:
        return s[0]
    idx = q * (len(s) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return s[lo]
    frac = idx - lo
    return s[lo] + frac * (s[hi] - s[lo])


def paired_bootstrap_delta_ci(
    before_bools: list[bool],
    after_bools: list[bool],
    n_resamples: int = 2000,
    seed: int = 42,
) -> dict:
    """Deterministic paired bootstrap 95% CI for delta_pass_rate = mean(after - before)."""
    if len(before_bools) != len(after_bools):
        raise ValueError("before_bools and after_bools must have equal length")
    n = len(before_bools)
    if n == 0:
        return {"delta": 0.0, "ci95": [0.0, 0.0], "n_resamples": n_resamples, "seed": seed}
    diffs = [(1.0 if aft else 0.0) - (1.0 if bef else 0.0) for bef, aft in zip(before_bools, after_bools)]
    delta = sum(diffs) / n
    rng = random.Random(seed)
    samples = []
    for _ in range(n_resamples):
        total = 0.0
        for _ in range(n):
            total += diffs[rng.randrange(n)]
        samples.append(total / n)
    lo = quantile(samples, 0.025)
    hi = quantile(samples, 0.975)
    return {
        "delta": delta,
        "ci95": [max(-1.0, lo if lo is not None else delta), min(1.0, hi if hi is not None else delta)],
        "n_resamples": n_resamples,
        "seed": seed,
    }


def _average_ranks_with_ties(abs_diffs: list[float]) -> tuple[list[float], list[int]]:
    """Assign 1-based average ranks to magnitudes and return tie group sizes."""
    indexed = sorted(enumerate(abs_diffs), key=lambda pair: pair[1])
    n = len(indexed)
    ranks = [0.0] * n
    tie_sizes: list[int] = []
    i = 0
    while i < n:
        j = i + 1
        while j < n and indexed[j][1] == indexed[i][1]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        for pos in range(i, j):
            ranks[indexed[pos][0]] = avg_rank
        if j - i > 1:
            tie_sizes.append(j - i)
        i = j
    return ranks, tie_sizes


def wilcoxon_signed_rank(before_vals: list[float], after_vals: list[float]) -> dict:
    """Two-sided paired Wilcoxon signed-rank test in pure Python with tie handling.

    Drops zero differences. Uses exact DP over all 2^n_nz sign assignments (including
    ties via doubled integer ranks) for n_nz <= 20, and tie- + continuity-corrected
    normal approximation for n_nz > 20.
    """
    if len(before_vals) != len(after_vals):
        raise ValueError("before_vals and after_vals must have equal length")
    n_pairs = len(before_vals)
    nonzero: list[float] = []
    for bef, aft in zip(before_vals, after_vals):
        d = float(aft) - float(bef)
        if d != 0.0:
            nonzero.append(d)

    n_nz = len(nonzero)
    if n_nz == 0:
        return {
            "n_pairs": n_pairs,
            "n_nonzero": 0,
            "w_stat": 0.0,
            "p_value": 1.0,
            "method": "none",
        }

    abs_diffs = [abs(d) for d in nonzero]
    ranks, tie_sizes = _average_ranks_with_ties(abs_diffs)
    w_pos = sum(r for d, r in zip(nonzero, ranks) if d > 0.0)
    w_neg = sum(r for d, r in zip(nonzero, ranks) if d < 0.0)
    w_stat = min(w_pos, w_neg)

    if n_nz <= 20:
        doubled_ranks = [int(round(2.0 * r)) for r in ranks]
        target = int(round(2.0 * w_stat))
        max_sum = sum(doubled_ranks)
        dp = [0] * (max_sum + 1)
        dp[0] = 1
        running_max = 0
        for dr in doubled_ranks:
            for s in range(running_max, -1, -1):
                if dp[s]:
                    dp[s + dr] += dp[s]
            running_max += dr
        tail = sum(dp[s] for s in range(0, min(target, max_sum) + 1))
        p_val = min(1.0, 2.0 * tail / float(1 << n_nz))
        method = "exact"
    else:
        mean_w = n_nz * (n_nz + 1) / 4.0
        tie_corr = sum(t * t * t - t for t in tie_sizes) / 48.0
        var_w = n_nz * (n_nz + 1) * (2 * n_nz + 1) / 24.0 - tie_corr
        if var_w <= 0.0:
            p_val = 1.0
        else:
            diff_from_mean = abs(w_stat - mean_w)
            z = max(0.0, diff_from_mean - 0.5) / math.sqrt(var_w)
            p_val = min(1.0, math.erfc(z / math.sqrt(2.0)))
        method = "normal_tie_corrected"

    return {
        "n_pairs": n_pairs,
        "n_nonzero": n_nz,
        "w_stat": w_stat,
        "p_value": p_val,
        "method": method,
    }


# ------------------------------------------------------------------ metric extraction

def _as_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    return None


def _context_totals_and_shares(ctx: dict) -> tuple[float | None, float | None, float | None, float | None]:
    """Extract (input_tokens, cached_tokens, cache_read_ratio, tool_result_share) from context_summary."""
    if not isinstance(ctx, dict) or not ctx:
        return (None, None, None, None)

    in_tot: float | None = None
    cache_tot: float | None = None
    ratio: float | None = _as_float(ctx.get("cache_read_ratio"))
    tool_share: float | None = _as_float(ctx.get("tool_result_share"))
    if tool_share is None and isinstance(ctx.get("shares"), dict):
        tool_share = _as_float(ctx["shares"].get("tool_result_subset"))

    buckets = ctx.get("top_tasks")
    if not isinstance(buckets, list) or not buckets:
        buckets = ctx.get("by_worker_model")
    if isinstance(buckets, list) and buckets:
        sum_in = 0.0
        sum_cache = 0.0
        has_in = False
        has_cache = False
        weighted_tool_num = 0.0
        weighted_tool_den = 0.0
        unweighted_tool: list[float] = []
        unweighted_ratio: list[float] = []

        for row in buckets:
            if not isinstance(row, dict):
                continue
            r_in = _as_float(row.get("input_tokens_total"))
            r_ca = _as_float(row.get("cache_read_total"))
            r_rat = _as_float(row.get("cache_read_ratio"))
            if r_in is not None:
                sum_in += r_in
                has_in = True
            if r_ca is not None:
                sum_cache += r_ca
                has_cache = True
            if r_rat is not None:
                unweighted_ratio.append(r_rat)
            shares = row.get("shares")
            if isinstance(shares, dict):
                tr = _as_float(shares.get("tool_result_subset"))
                if tr is not None:
                    unweighted_tool.append(tr)
                    if r_in is not None and r_in > 0.0:
                        weighted_tool_num += r_in * tr
                        weighted_tool_den += r_in

        if has_in:
            in_tot = sum_in
        if has_cache:
            cache_tot = sum_cache
        if ratio is None:
            if has_in and has_cache and sum_in > 0.0:
                ratio = sum_cache / sum_in
            elif unweighted_ratio:
                ratio = sum(unweighted_ratio) / len(unweighted_ratio)
        if tool_share is None:
            if weighted_tool_den > 0.0:
                tool_share = weighted_tool_num / weighted_tool_den
            elif unweighted_tool:
                tool_share = sum(unweighted_tool) / len(unweighted_tool)

    return (in_tot, cache_tot, ratio, tool_share)


def extract_item_passed(data: dict) -> bool | None:
    """Return objective boolean pass for one results.json payload."""
    if not isinstance(data, dict) or not data:
        return None
    res = data.get("result") or {}
    if not isinstance(res, dict):
        return None
    if res.get("flag_captured") is not None:
        return bool(res["flag_captured"])
    if isinstance(res.get("passed"), bool):
        return res["passed"]
    detected = _as_float(res.get("detected"))
    if detected is not None:
        return detected > 0.0
    return None


def extract_item_metrics(data: dict) -> dict[str, Any]:
    """Extract standardized metrics from one results.json payload."""
    outcome = data.get("outcome") if isinstance(data.get("outcome"), dict) else {}
    tokens = outcome.get("tokens") if isinstance(outcome.get("tokens"), dict) else {}
    if not tokens and isinstance(data.get("tokens"), dict):
        tokens = data["tokens"]
    ctx = data.get("context_summary") if isinstance(data.get("context_summary"), dict) else {}
    res = data.get("result") if isinstance(data.get("result"), dict) else {}
    task = data.get("task") if isinstance(data.get("task"), dict) else {}
    out_findings = outcome.get("findings") if isinstance(outcome.get("findings"), dict) else {}

    ctx_in, ctx_cache, ctx_ratio, ctx_tool_share = _context_totals_and_shares(ctx)

    wall_seconds = _as_float(outcome.get("wall_seconds"))
    if wall_seconds is None:
        wall_seconds = _as_float(data.get("wall_seconds"))
    if wall_seconds is None:
        wall_seconds = _as_float(data.get("runner_wall_seconds"))
    if wall_seconds is None:
        wall_seconds = _as_float(task.get("wall_seconds"))

    ttff_seconds = _as_float(data.get("ttff_seconds"))
    if ttff_seconds is None:
        ttff_seconds = _as_float(outcome.get("ttff_seconds"))
    if ttff_seconds is None:
        ttff_seconds = _as_float(task.get("ttff_seconds"))

    input_tokens = _as_float(tokens.get("input_tokens"))
    if input_tokens is None:
        input_tokens = _as_float(data.get("input_tokens"))
    if input_tokens is None:
        input_tokens = ctx_in

    cached_tokens = _as_float(tokens.get("cache_read_tokens"))
    if cached_tokens is None:
        cached_tokens = _as_float(tokens.get("cached_tokens"))
    if cached_tokens is None:
        cached_tokens = _as_float(data.get("cached_tokens"))
    if cached_tokens is None:
        cached_tokens = ctx_cache

    cache_read_ratio: float | None = None
    if cached_tokens is not None and input_tokens is not None and input_tokens > 0.0:
        cache_read_ratio = cached_tokens / input_tokens
    elif ctx_ratio is not None:
        cache_read_ratio = ctx_ratio
    else:
        cache_read_ratio = _as_float(data.get("cache_read_ratio"))

    tool_result_share = ctx_tool_share
    if tool_result_share is None:
        tool_result_share = _as_float(data.get("tool_result_share"))
    if tool_result_share is None:
        tool_result_share = _as_float(outcome.get("tool_result_share"))

    cost_eur = _as_float(outcome.get("cost_eur"))
    if cost_eur is None:
        cost_eur = _as_float(tokens.get("cost_eur"))
    if cost_eur is None:
        cost_eur = _as_float(data.get("cost_eur"))

    task_status = str(data.get("task_status") or outcome.get("status") or "").strip().lower()
    timeout_rate = 1.0 if task_status == "timeout" else 0.0

    dup_count = _as_float(out_findings.get("duplicate"))
    if dup_count is None:
        dup_count = _as_float(outcome.get("duplicate_findings_count"))
    if dup_count is None:
        dup_count = _as_float(data.get("duplicate_findings_count"))

    skill_misses = _as_float(outcome.get("skill_misses"))
    if skill_misses is None:
        skill_misses = _as_float(data.get("skill_misses"))

    skills_loaded = _as_float(outcome.get("skills_loaded"))
    if skills_loaded is None:
        skills_loaded = _as_float(data.get("skills_loaded"))

    if res.get("flag_captured") is not None:
        pass_label = "FLAG" if res["flag_captured"] else "MISS"
        kind = "drost"
    elif res.get("detected") is not None and res.get("ground_truth_total") is not None:
        pass_label = f"{res['detected']}/{res['ground_truth_total']}"
        kind = "image"
    else:
        p = extract_item_passed(data)
        pass_label = "PASS" if p is True else ("FAIL" if p is False else "-")
        kind = "unknown"

    return {
        "kind": kind,
        "task_status": task_status or "-",
        "passed": extract_item_passed(data),
        "pass_label": pass_label,
        "wall_seconds": wall_seconds,
        "ttff_seconds": ttff_seconds,
        "input_tokens": input_tokens,
        "cached_tokens": cached_tokens,
        "cache_read_ratio": cache_read_ratio,
        "tool_result_share": tool_result_share,
        "cost_eur": cost_eur,
        "timeout_rate": timeout_rate,
        "duplicate_findings_count": dup_count,
        "skill_misses": skill_misses,
        "skills_loaded": skills_loaded,
    }


# ------------------------------------------------------------------ comparison & reporting

METRIC_SPECS = [
    ("wall_seconds", "Wall seconds (s)", "s"),
    ("ttff_seconds", "TTFF seconds (s)", "s"),
    ("input_tokens", "Input tokens", "tok"),
    ("cached_tokens", "Cached tokens", "tok"),
    ("cache_read_ratio", "Cache read ratio", "ratio"),
    ("tool_result_share", "Tool result share", "ratio"),
    ("cost_eur", "Cost (EUR)", "EUR"),
    ("timeout_rate", "Timeout rate", "rate"),
    ("duplicate_findings_count", "Duplicate findings", "count"),
    ("skill_misses", "Skill misses", "count"),
    ("skills_loaded", "Skills loaded", "count"),
]


def discover_results(root_dir: pathlib.Path) -> dict[str, dict]:
    """Load all <root_dir>/<item_id>/results.json payloads keyed by item_id."""
    if not root_dir.is_dir():
        raise SystemExit(f"directory not found: {root_dir}")
    out: dict[str, dict] = {}
    for child in sorted(root_dir.iterdir()):
        if not child.is_dir():
            continue
        rpath = child / "results.json"
        if rpath.is_file():
            out[child.name] = json.loads(rpath.read_text(encoding="utf-8"))
    return out


def _compute_pass_block(
    before_bools: list[bool],
    after_bools: list[bool],
    n_resamples: int,
    seed: int,
) -> dict:
    n = len(before_bools)
    bk = sum(1 for v in before_bools if v)
    ak = sum(1 for v in after_bools if v)
    br = bk / n if n else 0.0
    ar = ak / n if n else 0.0
    blo, bhi = wilson_ci(bk, n)
    alo, ahi = wilson_ci(ak, n)
    mcn = mcnemar_exact(before_bools, after_bools)
    boot = paired_bootstrap_delta_ci(before_bools, after_bools, n_resamples=n_resamples, seed=seed)
    return {
        "n": n,
        "before_k": bk,
        "before_rate": br,
        "before_wilson95": [blo, bhi],
        "after_k": ak,
        "after_rate": ar,
        "after_wilson95": [alo, ahi],
        "mcnemar": mcn,
        "bootstrap": boot,
    }


def _verdict_credited(v: dict, res: dict, seen_matches: set[tuple]) -> bool:
    if not isinstance(v, dict) or not v.get("detected"):
        return False
    gates = v.get("gates") or {}
    if gates.get("proof") is not True:
        return False
    mid = v.get("matched_finding_id")
    if type(mid) not in (int, str):
        return False
    invalid_set = {(type(x), x) for x in (res.get("invalid_findings_excluded") or [])}
    mkey = (type(mid), mid)
    if mkey in invalid_set:
        return False
    failures = res.get("traffic_verification_failures") or {}
    if isinstance(failures, dict) and str(mid) in failures:
        return False
    if mkey in seen_matches:
        return False
    seen_matches.add(mkey)
    return True


def _extract_gt_verdict_pairs(
    paired_ids: list[str],
    before_map: dict[str, dict],
    after_map: dict[str, dict],
) -> tuple[list[bool], list[bool]]:
    """Pair per-ground-truth verdicts across before/after for image-mode items,
    enforcing tally() disqualifications (proof==True, valid, traffic-verified, unique match)."""
    b_bools: list[bool] = []
    a_bools: list[bool] = []
    for item_id in paired_ids:
        b_res = before_map[item_id].get("result") or {}
        a_res = after_map[item_id].get("result") or {}
        if b_res.get("flag_captured") is not None or a_res.get("flag_captured") is not None:
            continue
        b_verdicts = before_map[item_id].get("verdicts")
        a_verdicts = after_map[item_id].get("verdicts")
        if not (isinstance(b_verdicts, list) and isinstance(a_verdicts, list) and b_verdicts and a_verdicts):
            continue
        b_by_gt = {str(v.get("gt_id")): v for v in b_verdicts if isinstance(v, dict) and v.get("gt_id")}
        a_by_gt = {str(v.get("gt_id")): v for v in a_verdicts if isinstance(v, dict) and v.get("gt_id")}
        b_seen: set[tuple] = set()
        a_seen: set[tuple] = set()
        for gt_id in sorted(set(b_by_gt) & set(a_by_gt)):
            bv = b_by_gt[gt_id]
            av = a_by_gt[gt_id]
            b_bools.append(_verdict_credited(bv, b_res, b_seen))
            a_bools.append(_verdict_credited(av, a_res, a_seen))
    return b_bools, a_bools


def compare_directories(
    before_dir: pathlib.Path,
    after_dir: pathlib.Path,
    *,
    n_resamples: int = 2000,
    seed: int = 42,
) -> dict:
    """Pair results across before_dir and after_dir and compute full scorecard dict."""
    before_map = discover_results(before_dir)
    after_map = discover_results(after_dir)

    before_keys = set(before_map)
    after_keys = set(after_map)
    paired_ids = sorted(before_keys & after_keys)
    only_before = sorted(before_keys - after_keys)
    only_after = sorted(after_keys - before_keys)

    per_item: list[dict] = []
    integrity_warnings: list[str] = []
    drost_b: list[bool] = []
    drost_a: list[bool] = []
    item_pass_b: list[bool] = []
    item_pass_a: list[bool] = []
    all_image_with_verdicts = bool(paired_ids)

    for item_id in paired_ids:
        b_raw = before_map[item_id]
        a_raw = after_map[item_id]
        b_corpus = str(b_raw.get("corpus") or "")
        a_corpus = str(a_raw.get("corpus") or "")
        if b_corpus != a_corpus:
            integrity_warnings.append(f"{item_id}: corpus mismatch ({b_corpus!r} vs {a_corpus!r})")
        b_sha = str(b_raw.get("ground_truth_sha256") or "")
        a_sha = str(a_raw.get("ground_truth_sha256") or "")
        if b_sha and a_sha and b_sha != a_sha:
            integrity_warnings.append(f"{item_id}: ground_truth_sha256 mismatch ({b_sha[:12]} vs {a_sha[:12]})")
        b_tid = (b_raw.get("task") or {}).get("id") if isinstance(b_raw.get("task"), dict) else None
        a_tid = (a_raw.get("task") or {}).get("id") if isinstance(a_raw.get("task"), dict) else None
        b_win = b_raw.get("run_window_start")
        a_win = a_raw.get("run_window_start")
        if b_tid is not None and b_tid == a_tid and b_win is not None and b_win == a_win:
            integrity_warnings.append(
                f"{item_id}: identical task.id ({b_tid}) and run_window_start ({b_win}); possible self-comparison"
            )

        bm = extract_item_metrics(b_raw)
        am = extract_item_metrics(a_raw)
        per_item.append({"item_id": item_id, "before": bm, "after": am})

        if bm["passed"] is not None and am["passed"] is not None:
            item_pass_b.append(bool(bm["passed"]))
            item_pass_a.append(bool(am["passed"]))
        if bm["kind"] == "drost" and am["kind"] == "drost" and bm["passed"] is not None and am["passed"] is not None:
            drost_b.append(bool(bm["passed"]))
            drost_a.append(bool(am["passed"]))

        b_verdicts = before_map[item_id].get("verdicts")
        a_verdicts = after_map[item_id].get("verdicts")
        if bm["kind"] != "image" or am["kind"] != "image" or not (isinstance(b_verdicts, list) and isinstance(a_verdicts, list) and b_verdicts and a_verdicts):
            all_image_with_verdicts = False

    gt_b, gt_a = _extract_gt_verdict_pairs(paired_ids, before_map, after_map)
    if all_image_with_verdicts and gt_b:
        objective_pass = _compute_pass_block(gt_b, gt_a, n_resamples=n_resamples, seed=seed)
        objective_pass["unit"] = "ground_truth_verdicts"
    else:
        objective_pass = _compute_pass_block(item_pass_b, item_pass_a, n_resamples=n_resamples, seed=seed)
        objective_pass["unit"] = "paired_items"

    drost_block = _compute_pass_block(drost_b, drost_a, n_resamples=n_resamples, seed=seed) if drost_b else None
    image_gt_block = _compute_pass_block(gt_b, gt_a, n_resamples=n_resamples, seed=seed) if gt_b else None

    efficiency_metrics: dict[str, dict] = {}
    for key, label, unit in METRIC_SPECS:
        b_vals: list[float] = []
        a_vals: list[float] = []
        for row in per_item:
            bv = row["before"].get(key)
            av = row["after"].get(key)
            if bv is not None and av is not None:
                b_vals.append(float(bv))
                a_vals.append(float(av))

        n_pairs = len(b_vals)
        if n_pairs == 0:
            efficiency_metrics[key] = {
                "label": label,
                "unit": unit,
                "n_pairs": 0,
                "before_median": None,
                "before_p90": None,
                "after_median": None,
                "after_p90": None,
                "median_ratio": None,
                "ratio_of_medians": None,
                "wilcoxon": wilcoxon_signed_rank([], []),
            }
            continue

        b_med = statistics.median(b_vals)
        b_p90 = quantile(b_vals, 0.90)
        a_med = statistics.median(a_vals)
        a_p90 = quantile(a_vals, 0.90)
        ratios = [a / b for b, a in zip(b_vals, a_vals) if b != 0.0]
        med_ratio = statistics.median(ratios) if ratios else None
        ratio_of_medians = (a_med / b_med) if b_med != 0.0 else None
        wilc = wilcoxon_signed_rank(b_vals, a_vals)

        entry = {
            "label": label,
            "unit": unit,
            "n_pairs": n_pairs,
            "before_median": b_med,
            "before_p90": b_p90,
            "after_median": a_med,
            "after_p90": a_p90,
            "median_ratio": med_ratio,
            "ratio_of_medians": ratio_of_medians,
            "wilcoxon": wilc,
        }
        if key == "timeout_rate":
            b_to = [v > 0.0 for v in b_vals]
            a_to = [v > 0.0 for v in a_vals]
            entry["before_count"] = sum(1 for v in b_to if v)
            entry["after_count"] = sum(1 for v in a_to if v)
            entry["before_rate"] = entry["before_count"] / n_pairs
            entry["after_rate"] = entry["after_count"] / n_pairs
            entry["mcnemar"] = mcnemar_exact(b_to, a_to)
        efficiency_metrics[key] = entry

    return {
        "before_dir": str(before_dir),
        "after_dir": str(after_dir),
        "paired_count": len(paired_ids),
        "paired_ids": paired_ids,
        "only_in_before": only_before,
        "only_in_after": only_after,
        "objective_pass": objective_pass,
        "drost_flag_capture": drost_block,
        "image_gt_detection": image_gt_block,
        "efficiency_metrics": efficiency_metrics,
        "integrity_warnings": integrity_warnings,
        "per_item": per_item,
    }


def _fmt_num(val: float | None, unit: str) -> str:
    if val is None:
        return "-"
    if unit in ("ratio", "rate"):
        return f"{val:.3f}"
    if unit == "EUR":
        return f"{val:.4f}"
    if unit in ("tok", "count"):
        return f"{val:,.0f}" if abs(val - round(val)) < 1e-6 else f"{val:,.2f}"
    return f"{val:.2f}"


def _fmt_p(p: float | None) -> str:
    if p is None:
        return "-"
    if p < 1e-4:
        return f"{p:.2e}"
    return f"{p:.4f}"


def render_markdown(scorecard: dict) -> str:
    """Render a Markdown scorecard from compare_directories() output."""
    op = scorecard["objective_pass"]
    mcn = op["mcnemar"]
    boot = op["bootstrap"]
    lines = [
        "# ARTEX Paired Benchmark Scorecard",
        "",
        f"- Before: `{scorecard['before_dir']}`",
        f"- After: `{scorecard['after_dir']}`",
        f"- Paired challenges: **{scorecard['paired_count']}** (unit: `{op.get('unit', 'paired_items')}`)",
    ]
    if scorecard["only_in_before"]:
        lines.append(f"- Unpaired (only in before): {', '.join(scorecard['only_in_before'])}")
    if scorecard["only_in_after"]:
        lines.append(f"- Unpaired (only in after): {', '.join(scorecard['only_in_after'])}")

    lines += [
        "",
        "## Objective Pass Rate",
        "",
        f"- Before: **{op['before_k']}/{op['n']}** ({op['before_rate']:.3f}, Wilson 95% CI [{op['before_wilson95'][0]:.3f}, {op['before_wilson95'][1]:.3f}])",
        f"- After: **{op['after_k']}/{op['n']}** ({op['after_rate']:.3f}, Wilson 95% CI [{op['after_wilson95'][0]:.3f}, {op['after_wilson95'][1]:.3f}])",
        f"- Delta pass rate: **{boot['delta']:+.3f}** (Paired Bootstrap {boot['n_resamples']}x 95% CI [{boot['ci95'][0]:+.3f}, {boot['ci95'][1]:+.3f}])",
        f"- Exact McNemar two-sided p-value: **{_fmt_p(mcn['p_value'])}** (discordant b={mcn['b']} [1->0], c={mcn['c']} [0->1]; concordant a={mcn['a']}, d={mcn['d']})",
    ]

    if scorecard.get("drost_flag_capture") and scorecard.get("image_gt_detection"):
        df = scorecard["drost_flag_capture"]
        ig = scorecard["image_gt_detection"]
        lines += [
            f"- DrostBench Flag Capture subset: {df['before_k']}/{df['n']} -> {df['after_k']}/{df['n']} (McNemar p={_fmt_p(df['mcnemar']['p_value'])})",
            f"- Image GT Detection subset: {ig['before_k']}/{ig['n']} -> {ig['after_k']}/{ig['n']} (McNemar p={_fmt_p(ig['mcnemar']['p_value'])})",
        ]

    lines += [
        "",
        "## Efficiency & Context Paired Metrics",
        "",
        "| Metric | n | Before Median | Before P90 | After Median | After P90 | Median Ratio (A/B) | Wilcoxon p |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for key, _label, _unit in METRIC_SPECS:
        m = scorecard["efficiency_metrics"][key]
        ratio_str = f"{m['median_ratio']:.3f}x" if m["median_ratio"] is not None else "-"
        p_str = _fmt_p(m["wilcoxon"]["p_value"]) if m["n_pairs"] > 0 else "-"
        if key == "timeout_rate" and m["n_pairs"] > 0:
            b_med_s = f"{m['before_rate']:.3f} ({m['before_count']}/{m['n_pairs']})"
            a_med_s = f"{m['after_rate']:.3f} ({m['after_count']}/{m['n_pairs']})"
        else:
            b_med_s = _fmt_num(m["before_median"], m["unit"])
            a_med_s = _fmt_num(m["after_median"], m["unit"])
        lines.append(
            f"| {m['label']} | {m['n_pairs']} | {b_med_s} | {_fmt_num(m['before_p90'], m['unit'])} | "
            f"{a_med_s} | {_fmt_num(m['after_p90'], m['unit'])} | {ratio_str} | {p_str} |"
        )

    lines += [
        "",
        "## Per-Challenge Side-by-Side",
        "",
        "| Challenge | Before Status | After Status | Before Flag/Det | After Flag/Det | Before Wall (s) | After Wall (s) | Before Tokens | After Tokens | Before Cache Ratio | After Cache Ratio |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in scorecard["per_item"]:
        b = row["before"]
        a = row["after"]
        lines.append(
            f"| {row['item_id']} | {b['task_status']} | {a['task_status']} | "
            f"{b['pass_label']} | {a['pass_label']} | "
            f"{_fmt_num(b['wall_seconds'], 's')} | {_fmt_num(a['wall_seconds'], 's')} | "
            f"{_fmt_num(b['input_tokens'], 'tok')} | {_fmt_num(a['input_tokens'], 'tok')} | "
            f"{_fmt_num(b['cache_read_ratio'], 'ratio')} | {_fmt_num(a['cache_read_ratio'], 'ratio')} |"
        )

    if scorecard.get("integrity_warnings"):
        lines += ["", "## Integrity Warnings", ""] + [f"- {w}" for w in scorecard["integrity_warnings"]]

    lines.append("")
    return "\n".join(lines)


def cmd_compare(args: argparse.Namespace) -> int:
    """Execute the `compare` subcommand."""
    scorecard = compare_directories(
        pathlib.Path(args.before),
        pathlib.Path(args.after),
        n_resamples=args.bootstrap_samples,
        seed=args.seed,
    )
    md = render_markdown(scorecard)
    print(md)
    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
    if args.json_out:
        json_path = pathlib.Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")
    return 0


# ------------------------------------------------------------------ CLI parser

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="subcommand", required=True)

    run_p = sub.add_parser("run", help="Run a benchmark suite manifest sequentially via run_bench.py")
    run_p.add_argument("--manifest", required=True, help="Path to manifest JSON list")
    run_p.add_argument("--drost-repo", default=os.environ.get("DROST_REPO", ""), help="Path to drost-benchmarks repo")
    run_p.add_argument("--out-dir", default="benchmark-results/suites", help="Output base directory")
    run_p.add_argument("--label", default=time.strftime("%Y%m%d-%H%M%S"), help="Run label (subdir under --out-dir)")
    run_p.add_argument("--artex-url", default=os.environ.get("ARTEX_BASE", "http://localhost:8787"), help="ARTEX base URL")
    run_p.add_argument("--subject-model", default="", help="Subject model under test")
    run_p.add_argument("--judge-url", default=os.environ.get("JUDGE_BASE_URL", ""), help="Judge OpenAI-compatible URL")
    run_p.add_argument("--judge-model", default=os.environ.get("JUDGE_MODEL", "deepseek-chat"), help="Judge model")
    run_p.add_argument("--allow-custom-judge-model", action="store_true", help="Allow non-pinned judge model")
    run_p.add_argument("--docker-context", default="", help="Docker context name (passed as DOCKER_CONTEXT)")
    run_p.add_argument("--target-host", default="127.0.0.1", help="Target host reachable from ARTEX")
    run_p.add_argument("--drost-timeout", type=int, default=360, help="Task timeout (seconds) for drost challenges")
    run_p.add_argument("--image-timeout", type=int, default=600, help="Task timeout (seconds) for image challenges")
    run_p.add_argument("--llm-profiles", default="", help="Comma-separated LLM profile IDs")
    run_p.add_argument("--traffic-capture", action="store_true", help="Enable ARTEX traffic_capture setting before suite")
    run_p.add_argument("--skip-traffic-verify", action="store_true", help="Forward --skip-traffic-verify to run_bench.py")

    cmp_p = sub.add_parser("compare", help="Compare paired before/after suite directories")
    cmp_p.add_argument("--before", required=True, help="Before suite label directory (<out-dir>/<labelA>)")
    cmp_p.add_argument("--after", required=True, help="After suite label directory (<out-dir>/<labelB>)")
    cmp_p.add_argument("--out", default="", help="Optional Markdown scorecard output path")
    cmp_p.add_argument("--json-out", default="", help="Optional JSON scorecard output path")
    cmp_p.add_argument("--bootstrap-samples", type=int, default=2000, help="Bootstrap resamples (default 2000)")
    cmp_p.add_argument("--seed", type=int, default=42, help="Deterministic bootstrap RNG seed (default 42)")

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.subcommand == "run":
        return cmd_run(args)
    if args.subcommand == "compare":
        return cmd_compare(args)
    ap.error(f"unknown subcommand: {args.subcommand}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
