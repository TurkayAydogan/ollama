"""
Automated Evaluation & CPU Benchmark Suite for SecScript-RAG (Team 17).

Measures:
1. Retrieval Quality: Hit@1, Recall@5, Mean Reciprocal Rank (MRR) across 15 TR/EN questions
2. Guardrail Verification: Out-of-scope refusal test (Q16)
3. Optional End-to-End CPU Generation Benchmark (retrieval_ms, generation_s, tokens/sec)

Usage:
    python evaluation/run_eval.py --retrieval-only
    python evaluation/run_eval.py --end-to-end --cpu-only --limit 5
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from rag_engine.query import SecScriptRAG


def run_evaluation(
    dataset_path: Path,
    cpu_only: bool = True,
    end_to_end: bool = False,
    limit: int | None = None,
    output_json: Path | None = None,
) -> dict:
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    if limit is not None:
        dataset = dataset[:limit]

    rag = SecScriptRAG(cpu_only=cpu_only)

    in_scope_total = 0
    hit_at_1 = 0
    hit_at_5 = 0
    mrr_sum = 0.0
    refusal_passed = 0
    refusal_total = 0

    results = []
    for item in dataset:
        qid = item["id"]
        q = item["question"]
        expected = set(item["expected_sources"])
        expect_refusal = bool(item.get("expect_refusal", False))

        hits, ret_ms = rag.retrieve(q, top_k=5)
        retrieved_files = [h.source_file for h in hits]
        top_dense = hits[0].dense_score if hits else 0.0

        row: dict = {
            "id": qid,
            "lang": item["lang"],
            "topic": item["topic"],
            "question": q,
            "retrieval_ms": round(ret_ms, 2),
            "top_dense_score": round(top_dense, 4),
            "top_sources": retrieved_files[:3],
        }

        if expect_refusal:
            refusal_total += 1
            res = rag.ask(q, top_k=5)
            refused = ("kapsamı dışındadır" in res.answer.lower()) or ("outside" in res.answer.lower()) or ("does not cover" in res.answer.lower())
            if refused:
                refusal_passed += 1
            row["expect_refusal"] = True
            row["refusal_passed"] = refused
            row["answer_preview"] = res.answer[:200]
            print(f"  [{qid}] REFUSAL TEST -> {'PASS' if refused else 'FAIL'} (top_dense={top_dense:.3f})")
        else:
            in_scope_total += 1
            first_match_rank = None
            for rank, fname in enumerate(retrieved_files, 1):
                if fname in expected:
                    first_match_rank = rank
                    break
            if first_match_rank == 1:
                hit_at_1 += 1
            if first_match_rank is not None:
                hit_at_5 += 1
                mrr_sum += 1.0 / first_match_rank

            row["first_match_rank"] = first_match_rank
            status = f"RANK={first_match_rank}" if first_match_rank else "MISS"
            print(f"  [{qid}] ({item['lang'].upper()}) {status:<7} | ret={ret_ms:6.1f}ms | dense={top_dense:.3f} | {retrieved_files[0]}")

            if end_to_end:
                res = rag.ask(q, top_k=5)
                row["generation_s"] = round(res.generation_ms / 1000.0, 2)
                row["eval_tokens"] = res.eval_count
                row["tokens_per_sec"] = round(res.tokens_per_sec, 2)
                row["answer"] = res.answer
                print(
                    f"        -> LLM ({res.model_used}) gen={row['generation_s']}s | "
                    f"tokens={res.eval_count} ({row['tokens_per_sec']} tok/s)"
                )

        results.append(row)

    summary = {
        "llm_model": rag.llm_model,
        "embed_model": rag.embed_model,
        "cpu_only": cpu_only,
        "indexed_chunks": len(rag.store.chunks),
        "in_scope_queries": in_scope_total,
        "hit_at_1": round(hit_at_1 / max(in_scope_total, 1), 4),
        "recall_at_5": round(hit_at_5 / max(in_scope_total, 1), 4),
        "mrr": round(mrr_sum / max(in_scope_total, 1), 4),
        "refusal_tests_passed": f"{refusal_passed}/{refusal_total}",
        "avg_retrieval_ms": round(sum(r["retrieval_ms"] for r in results) / max(len(results), 1), 2),
        "details": results,
    }

    print("\n================ EVALUATION SUMMARY ================")
    print(f"  LLM Model      : {summary['llm_model']} (CPU-Only={cpu_only})")
    print(f"  Embed Model    : {summary['embed_model']} ({summary['indexed_chunks']} chunks)")
    print(f"  Hit@1          : {summary['hit_at_1']*100:.1f}%")
    print(f"  Recall@5       : {summary['recall_at_5']*100:.1f}%")
    print(f"  MRR            : {summary['mrr']:.4f}")
    print(f"  Refusal Guard  : {summary['refusal_tests_passed']}")
    print(f"  Avg Retrieval  : {summary['avg_retrieval_ms']:.1f} ms")
    print("====================================================")

    if output_json:
        output_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] Saved evaluation report to: {output_json}")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run SecScript-RAG evaluation & benchmark.")
    parser.add_argument("--dataset", type=Path, default=PROJECT_ROOT / "evaluation" / "eval_dataset.json")
    parser.add_argument("--cpu-only", action="store_true", help="Force CPU-only inference in Ollama")
    parser.add_argument("--end-to-end", action="store_true", help="Also run full LLM generation on each query")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of questions")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file")
    args = parser.parse_args()

    run_evaluation(
        dataset_path=args.dataset,
        cpu_only=args.cpu_only,
        end_to_end=args.end_to_end,
        limit=args.limit,
        output_json=args.out,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
