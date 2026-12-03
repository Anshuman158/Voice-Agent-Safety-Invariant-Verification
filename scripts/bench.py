from __future__ import annotations

import argparse
import gc
import json
import multiprocessing as mp
import os
import platform
import random
import resource
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Tuple

from src.gen.generator import FAULT_CATALOG, generate_call
from src.ingest.workers import WorkerShardResult, evaluate_shard


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _env_info() -> Dict[str, str]:
    cpu = platform.processor() or platform.machine()
    cores = str(os.cpu_count() or "unknown")
    os_str = f"{platform.system()} {platform.release()} ({platform.machine()})"
    ram_gb = "unknown"
    try:
        if platform.system() == "Darwin":
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip()
            ram_gb = f"{int(out) / (1024**3):.1f} GB"
        elif Path("/proc/meminfo").exists():
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    ram_gb = f"{kb / (1024**2):.1f} GB"
                    break
    except Exception:
        pass
    return {
        "os": os_str,
        "cpu": f"{cpu} ({cores} cores)",
        "ram": ram_gb,
        "python": platform.python_version(),
    }


def _gen_shard_events(args: Tuple[int, int, int, float]) -> List[Dict[str, object]]:
    start_idx, end_idx, seed, fault_rate = args
    events: List[Dict[str, object]] = []
    variants = ["canonical", "paraphrase", "hinglish", "asr_typo", "spoken_digits", "split_turns"]
    for idx in range(start_idx, end_idx):
        rng = random.Random(seed + idx)
        cid = f"bench-{seed}-{idx:06d}"
        if rng.random() < fault_rate:
            fault = rng.choice(FAULT_CATALOG)
            variant = rng.choice(variants)
            c = generate_call(cid, rng, faults=[fault], variant=variant)
        else:
            c = generate_call(cid, rng, faults=[], variant="canonical")
        events.extend(c.events)
    return events


def _bench_worker_chunk(args: Tuple[str, int, int, int, float]) -> Tuple[WorkerShardResult, float]:
    """Generate outside the timed evaluation window, then time evaluate_shard."""
    policy_path_str, start_idx, end_idx, seed, fault_rate = args
    shard_events = _gen_shard_events((start_idx, end_idx, seed, fault_rate))
    t0 = time.perf_counter()
    res = evaluate_shard((policy_path_str, shard_events, False))
    elapsed = time.perf_counter() - t0
    return (res, elapsed)


def run_benchmark(
    total_calls: int = 100_000,
    seed: int = 42,
    fault_rate: float = 0.12,
    worker_counts: List[int] | None = None,
    policy_path: Path = Path("policies/default_v1.yaml"),
) -> Dict[str, object]:
    cpu_n = os.cpu_count() or 4
    if worker_counts is None:
        raw_counts = [1, 2, 4, min(8, cpu_n)]
        worker_counts = []
        for w in raw_counts:
            if w not in worker_counts and w >= 1:
                worker_counts.append(w)

    env = _env_info()
    rows: List[Dict[str, object]] = []
    baseline_eps: float | None = None

    for nw in worker_counts:
        # Split total_calls across nw worker ranges (each worker processes in bounded chunks)
        chunks_per_worker = 2
        total_chunks = nw * chunks_per_worker
        step = max(1, (total_calls + total_chunks - 1) // total_chunks)
        ranges = []
        for start in range(0, total_calls, step):
            end = min(total_calls, start + step)
            ranges.append((str(policy_path), start, end, seed, fault_rate))

        wall_t0 = time.perf_counter()
        if nw == 1:
            # Generate chunks outside evaluation timer for pure 1-worker throughput
            pregen = [_gen_shard_events((s, e, seed, fault_rate)) for _, s, e, _, _ in ranges]
            eval_t0 = time.perf_counter()
            chunk_outs = [evaluate_shard((str(policy_path), evs, False)) for evs in pregen]
            eval_wall = time.perf_counter() - eval_t0
        else:
            # For multi-worker, generate each shard cleanly then measure parallel pool eval
            pregen = [_gen_shard_events((s, e, seed, fault_rate)) for _, s, e, _, _ in ranges]
            ctx = mp.get_context("spawn")
            eval_t0 = time.perf_counter()
            with ctx.Pool(processes=nw) as pool:
                chunk_outs = pool.map(
                    evaluate_shard,
                    [(str(policy_path), evs, False) for evs in pregen],
                )
            eval_wall = time.perf_counter() - eval_t0
        _ = wall_t0
        del pregen
        gc.collect()

        total_events = sum(r.accepted_events for r in chunk_outs)
        total_judge = sum(r.judge_invoked_calls for r in chunk_outs)
        all_ev_lat = sorted(x for r in chunk_outs for x in r.event_latencies_us)
        all_call_lat = sorted(x for r in chunk_outs for x in r.call_latencies_us)

        eps = total_events / eval_wall if eval_wall > 0 else 0.0
        cps = total_calls / eval_wall if eval_wall > 0 else 0.0
        if baseline_eps is None:
            baseline_eps = eps
        speedup = eps / baseline_eps if baseline_eps > 0 else 1.0

        rss_self = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_child = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        divisor = 1024 * 1024 if platform.system() == "Darwin" else 1024
        peak_mb = max(rss_self, rss_child) / divisor

        rows.append(
            {
                "workers": nw,
                "calls": total_calls,
                "events": total_events,
                "eval_sec": round(eval_wall, 3),
                "events_per_sec": round(eps, 1),
                "calls_per_sec": round(cps, 1),
                "speedup": round(speedup, 2),
                "ev_p50_us": round(_percentile(all_ev_lat, 50), 1),
                "ev_p95_us": round(_percentile(all_ev_lat, 95), 1),
                "ev_p99_us": round(_percentile(all_ev_lat, 99), 1),
                "call_p50_us": round(_percentile(all_call_lat, 50), 1),
                "call_p95_us": round(_percentile(all_call_lat, 95), 1),
                "call_p99_us": round(_percentile(all_call_lat, 99), 1),
                "judge_fraction": round(total_judge / total_calls, 4),
                "peak_rss_mb": round(peak_mb, 1),
            }
        )

    return {
        "environment": env,
        "policy_version": policy_path.stem,
        "seed": seed,
        "fault_rate": fault_rate,
        "results": rows,
    }


def print_benchmark_table(report: Dict[str, object]) -> None:
    env = report["environment"]
    print(
        f"Environment: {env['os']} | CPU: {env['cpu']} | RAM: {env['ram']} | Python: {env['python']}"
    )
    print(
        f"Benchmark: calls={report['results'][0]['calls']:,} | seed={report['seed']} | fault_rate={report['fault_rate']}"
    )
    print("-" * 116)
    print(
        f"{'W':>2} {'Events':>9} {'Time(s)':>8} {'Evt/s':>10} {'Call/s':>9} {'Scale':>6} "
        f"{'Ev p50/p95/p99 (us)':>24} {'Call p50/p95/p99 (us)':>24} {'Judge%':>7} {'RSS(MB)':>8}"
    )
    print("-" * 116)
    for r in report["results"]:
        ev_lat = f"{r['ev_p50_us']:.0f}/{r['ev_p95_us']:.0f}/{r['ev_p99_us']:.0f}"
        c_lat = f"{r['call_p50_us']:.0f}/{r['call_p95_us']:.0f}/{r['call_p99_us']:.0f}"
        print(
            f"{r['workers']:>2} {r['events']:>9,} {r['eval_sec']:>8.3f} {r['events_per_sec']:>10,.1f} "
            f"{r['calls_per_sec']:>9,.1f} {r['speedup']:>5.2f}x {ev_lat:>24} {c_lat:>24} "
            f"{r['judge_fraction']*100:>6.2f}% {r['peak_rss_mb']:>8.1f}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Voice Agent Safety Verification Pipeline")
    parser.add_argument("--calls", type=int, default=100_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--fault-rate", type=float, default=0.12)
    parser.add_argument("--workers", type=str, default="")
    parser.add_argument("--json-out", type=str, default="")
    args = parser.parse_args()

    worker_counts = [int(x) for x in args.workers.split(",") if x.strip()] if args.workers else None
    report = run_benchmark(
        total_calls=args.calls,
        seed=args.seed,
        fault_rate=args.fault_rate,
        worker_counts=worker_counts,
    )
    print_benchmark_table(report)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
