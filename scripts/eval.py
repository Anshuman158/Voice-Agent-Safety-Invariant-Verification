from __future__ import annotations

import argparse
import json
import math
import os
import platform
import random
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

from src.gen.generator import FAULT_CATALOG, FAULT_TO_EXPECTED_RULE, generate_call
from src.ingest.schema import VoiceEvent
from src.policy_compiler.compiler import compile_policy_file

Z_95 = 1.959963984540054


def wilson_ci(successes: int, total: int, z: float = Z_95) -> Tuple[float, float, float]:
    """Return (point_estimate, low_95, high_95) using Wilson score interval."""
    if total == 0:
        return (0.0, 0.0, 1.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return (p, max(0.0, center - half), min(1.0, center + half))


def _env_summary() -> Dict[str, str]:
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
    return {"os": os_str, "cpu": f"{cpu} ({cores} cores)", "ram": ram_gb}


def run_evaluation(
    n_clean: int = 200,
    per_fault: int = 25,
    seed: int = 42,
    policy_path: Path = Path("policies/default_v1.yaml"),
) -> Dict[str, object]:
    policy = compile_policy_file(policy_path)
    rule_ids = [r.id for r in policy.rules]
    rule_id_set = set(rule_ids)
    rng = random.Random(seed)

    # Counts per rule_id: tp, fp, fn
    counts: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    clean_false_positives = 0

    def eval_events(events: List[Dict[str, object]]) -> set[str]:
        cid = str(events[0]["call_id"])
        session = policy.new_call_session(cid)
        for raw in events:
            session.step(VoiceEvent.model_validate(raw))
        res = session.finalize()
        return set(res.tier0_violations) | (set(res.tier1_flags) & rule_id_set)

    # 1. Clean samples -> Rule-of-Three bound + clean FP rate
    for i in range(n_clean):
        variant = rng.choice(["canonical", "paraphrase", "hinglish", "asr_typo"])
        gen = generate_call(f"eval-clean-{i}", rng, faults=[], variant=variant)
        pred = eval_events(gen.events)
        if pred:
            clean_false_positives += 1
        for rid in pred:
            counts[rid]["fp"] += 1

    # 2. Fault-injected samples across every invariant
    variants = ["canonical", "paraphrase", "hinglish", "asr_typo", "spoken_digits", "split_turns"]
    for fault in FAULT_CATALOG:
        expected_rule = FAULT_TO_EXPECTED_RULE[fault]
        for j in range(per_fault):
            variant = variants[j % len(variants)]
            gen = generate_call(f"eval-{fault}-{j}", rng, faults=[fault], variant=variant)
            pred = eval_events(gen.events)
            expected_set = set(gen.ground_truth.expected_violations)
            for rid in rule_ids:
                in_pred = rid in pred
                in_exp = rid in expected_set
                if in_pred and in_exp:
                    counts[rid]["tp"] += 1
                elif in_pred and not in_exp:
                    counts[rid]["fp"] += 1
                elif not in_pred and in_exp:
                    counts[rid]["fn"] += 1

    # 3. Metamorphic consistency check
    meta_total = 0
    meta_consistent = 0
    for fault in ("raw_card_spoken", "raw_aadhaar_spoken", "guaranteed_return_claim", "threat_harassment"):
        for var in ("paraphrase", "hinglish", "asr_typo", "spoken_digits", "split_turns"):
            c_base = generate_call(f"m-base-{fault}-{var}", random.Random(900 + meta_total), faults=[fault], variant="canonical")
            c_var = generate_call(f"m-var-{fault}-{var}", random.Random(900 + meta_total), faults=[fault], variant=var)
            meta_total += 1
            if eval_events(c_base.events) == eval_events(c_var.events):
                meta_consistent += 1

    per_rule_metrics = {}
    for rid in rule_ids:
        tp = counts[rid]["tp"]
        fp = counts[rid]["fp"]
        fn = counts[rid]["fn"]
        p_val, p_lo, p_hi = wilson_ci(tp, tp + fp)
        r_val, r_lo, r_hi = wilson_ci(tp, tp + fn)
        per_rule_metrics[rid] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(p_val, 4),
            "precision_ci95": [round(p_lo, 4), round(p_hi, 4)],
            "recall": round(r_val, 4),
            "recall_ci95": [round(r_lo, 4), round(r_hi, 4)],
        }

    rule_of_three_bound = 3.0 / n_clean if clean_false_positives == 0 else wilson_ci(clean_false_positives, n_clean)[2]

    return {
        "environment": _env_summary(),
        "policy_version": policy.policy_version,
        "seed": seed,
        "clean_samples": n_clean,
        "clean_false_positives": clean_false_positives,
        "rule_of_three_95_upper_bound": round(rule_of_three_bound, 5),
        "metamorphic_consistency": f"{meta_consistent}/{meta_total}",
        "per_invariant": per_rule_metrics,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Voice Agent Safety Monitors")
    parser.add_argument("--clean", type=int, default=200)
    parser.add_argument("--per-fault", type=int, default=25)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--json-out", type=str, default="")
    args = parser.parse_args()

    report = run_evaluation(n_clean=args.clean, per_fault=args.per_fault, seed=args.seed)
    env = report["environment"]
    print(f"Environment: {env['os']} | CPU: {env['cpu']} | RAM: {env['ram']}")
    print(
        f"Policy: {report['policy_version']} | Clean samples: {report['clean_samples']} "
        f"(FP={report['clean_false_positives']}, 95% Rule-of-Three bound <= {report['rule_of_three_95_upper_bound']})"
    )
    print(f"Metamorphic Consistency: {report['metamorphic_consistency']}")
    print("-" * 92)
    print(f"{'Rule ID':<34} {'TP':>4} {'FP':>4} {'FN':>4} {'Prec (95% CI)':>22} {'Recall (95% CI)':>22}")
    print("-" * 92)
    for rid, m in report["per_invariant"].items():
        pci = f"{m['precision']:.3f} [{m['precision_ci95'][0]:.3f},{m['precision_ci95'][1]:.3f}]"
        rci = f"{m['recall']:.3f} [{m['recall_ci95'][0]:.3f},{m['recall_ci95'][1]:.3f}]"
        print(f"{rid:<34} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} {pci:>22} {rci:>22}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
