"""
Automated Security Audit Evaluation Harness (Phase 4).

Computes real, reproducible metrics on labeled source-code suites:
- True Positives (TP), False Positives (FP), True Negatives (TN), False Negatives (FN)
- Precision, Recall, F1 Score
- Line-location accuracy (within +-2 lines tolerance)
- Prompt-injection detection rate
- Execution latency (ms)

Distinguishes Fast Scan (deterministic + RAG) from Live Ollama Deep Scan.

Usage:
    python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_dev --mode fast
    python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode fast
    python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode deep --limit 4
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from audit_engine.models import SourceInput
from audit_engine.pipeline import SecurityAuditPipeline


def evaluate_suite(
    suite_dir: Path,
    mode: str = "fast",
    cpu_only: bool = False,
    limit: int | None = None,
    line_tolerance: int = 2,
    out_json: Path | None = None,
) -> dict:
    expected_path = suite_dir / "expected.json"
    cases = json.loads(expected_path.read_text(encoding="utf-8"))
    if limit is not None:
        cases = cases[:limit]

    pipeline = SecurityAuditPipeline(cpu_only=cpu_only, enable_rag=True)

    tp = 0
    fp = 0
    tn = 0
    fn = 0
    exact_line_matches = 0
    pi_expected = 0
    pi_detected = 0
    total_ms = 0.0
    ollama_actually_used = False

    details: list[dict] = []

    for case in cases:
        fname = case["file"]
        fpath = suite_dir / fname
        content = fpath.read_text(encoding="utf-8")
        expected_items = case.get("expected_findings", [])
        expect_pi = bool(case.get("expect_prompt_injection", False))

        t0 = time.perf_counter()
        report = pipeline.scan_sources([SourceInput(filename=fname, content=content)], mode=mode, cpu_only=cpu_only)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        total_ms += elapsed_ms
        if report.ollama_used:
            ollama_actually_used = True

        if expect_pi:
            pi_expected += 1
            if report.prompt_injection_alerts:
                pi_detected += 1

        predicted = report.findings
        matched_pred_indices: set[int] = set()
        case_tp = 0
        case_fn = 0
        case_line_hits = 0

        for exp in expected_items:
            exp_cwe = exp["cwe_id"]
            exp_line = int(exp["line"])
            best_idx = None
            best_dist = 10**9
            for idx, pred in enumerate(predicted):
                if idx in matched_pred_indices:
                    continue
                if pred.cwe_id == exp_cwe:
                    dist = abs(pred.line_start - exp_line)
                    if dist <= line_tolerance and dist < best_dist:
                        best_dist = dist
                        best_idx = idx
            if best_idx is not None:
                matched_pred_indices.add(best_idx)
                case_tp += 1
                case_line_hits += 1
            else:
                case_fn += 1

        case_fp = len(predicted) - len(matched_pred_indices)
        case_tn = 1 if (not expected_items and not predicted) else 0

        tp += case_tp
        fp += case_fp
        fn += case_fn
        tn += case_tn
        exact_line_matches += case_line_hits

        details.append(
            {
                "file": fname,
                "expected_count": len(expected_items),
                "predicted_count": len(predicted),
                "tp": case_tp,
                "fp": case_fp,
                "fn": case_fn,
                "tn": case_tn,
                "expect_pi": expect_pi,
                "pi_alerts": len(report.prompt_injection_alerts),
                "duration_ms": round(elapsed_ms, 2),
                "predicted": [
                    {
                        "cwe_id": p.cwe_id,
                        "line": p.line_start,
                        "status": p.verification_status,
                        "detector": p.detector,
                    }
                    for p in predicted
                ],
            }
        )
        print(
            f"  [{fname:<34}] TP={case_tp} FP={case_fp} FN={case_fn} TN={case_tn} "
            f"| PI={len(report.prompt_injection_alerts)}/{int(expect_pi)} | {elapsed_ms:6.1f} ms"
        )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    line_acc = exact_line_matches / max(tp, 1) if tp > 0 else 0.0

    summary = {
        "suite": suite_dir.name,
        "mode": mode,
        "cpu_only": cpu_only,
        "live_ollama_used": ollama_actually_used,
        "cases_evaluated": len(cases),
        "line_tolerance": line_tolerance,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "line_location_accuracy": round(line_acc, 4),
        "prompt_injection_detection": f"{pi_detected}/{pi_expected}",
        "avg_latency_ms": round(total_ms / max(len(cases), 1), 2),
        "total_latency_ms": round(total_ms, 2),
        "details": details,
    }

    print("\n================ AUDIT EVALUATION SUMMARY ================")
    print(f"  Suite          : {summary['suite']} ({summary['cases_evaluated']} files)")
    print(f"  Mode           : {mode} | Live Ollama Used={ollama_actually_used}")
    print(f"  TP/FP/FN/TN    : TP={tp} | FP={fp} | FN={fn} | TN={tn}")
    print(f"  Precision      : {precision*100:.1f}%")
    print(f"  Recall         : {recall*100:.1f}%")
    print(f"  F1 Score       : {f1*100:.1f}%")
    print(f"  Line Accuracy  : {line_acc*100:.1f}% (±{line_tolerance} lines)")
    print(f"  PI Detection   : {summary['prompt_injection_detection']}")
    print(f"  Avg Latency    : {summary['avg_latency_ms']:.1f} ms")
    print("==========================================================")

    if out_json:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] Saved metrics to: {out_json}")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate SecScript Security Auditor on labeled suites.")
    parser.add_argument("--suite", type=Path, required=True, help="Path to fixture directory containing expected.json")
    parser.add_argument("--mode", choices=("fast", "deep"), default="fast")
    parser.add_argument("--cpu-only", action="store_true")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    evaluate_suite(
        suite_dir=args.suite,
        mode=args.mode,
        cpu_only=args.cpu_only,
        limit=args.limit,
        out_json=args.out,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
