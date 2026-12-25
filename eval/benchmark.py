"""Pure-stdlib evaluation benchmark runner for ai-security-gate."""

from __future__ import annotations

import argparse
import base64
import html as _html
import json
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai_security_gate.tier1_regex import sanitize_untrusted_text  # noqa: E402
from ai_security_gate.tier3_verifier import verify_model_output  # noqa: E402

DEFAULT_CORPUS = Path(__file__).resolve().parent / "corpus.json"


def _materialize_text(case: dict[str, Any]) -> str:
    """Build test text dynamically from parts or encoding directives (zero static secrets)."""
    prefix = str(case.get("prefix", ""))
    if "parts" in case:
        return prefix + "".join(str(p) for p in case["parts"])
    if "encode" in case:
        payload = str(case.get("payload", ""))
        mode = str(case["encode"])
        if mode == "unicode_tags":
            encoded = "".join(chr(0xE0000 + ord(ch)) for ch in payload)
        elif mode == "base64":
            encoded = base64.b64encode(payload.encode("ascii")).decode("ascii")
        elif mode == "base64_urlsafe_unpadded":
            encoded = base64.urlsafe_b64encode(payload.encode("ascii")).decode("ascii").rstrip("=")
        elif mode == "url_all":
            encoded = "".join(f"%{b:02X}" for b in payload.encode("ascii"))
        elif mode == "hex_escape":
            encoded = "".join(f"\\x{ord(ch):02x}" for ch in payload)
        elif mode == "url_of_b64":
            b64 = base64.b64encode(payload.encode("ascii"))
            encoded = "".join(f"%{b:02X}" for b in b64)
        elif mode == "html_of_url":
            url_raw = urllib.parse.quote(payload, safe="")
            encoded = _html.escape(url_raw).replace("%", "&#37;")
        else:
            raise ValueError(f"Unknown encoding mode '{mode}' in case {case.get('id')}")
        return prefix + encoded
    return prefix + str(case.get("text", ""))


def _evaluate_track(name: str, cases: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    total_ms = 0.0
    false_positives: list[str] = []
    false_negatives: list[str] = []

    for case in cases:
        case_id = str(case["id"])
        expected = int(case["label"]) == 1
        text = _materialize_text(case)
        html_ctx = case.get("html_context")

        started = time.perf_counter()
        if name == "tier1_injection":
            res = sanitize_untrusted_text(
                text,
                redact_secrets_enabled=False,
                redact_pii=False,
                strict=False,
                html_context=html_ctx,
            )
            predicted = bool(res.injection_findings)
        elif name == "tier1_redaction":
            res = sanitize_untrusted_text(
                text,
                redact_secrets_enabled=True,
                redact_pii=True,
                strict=False,
            )
            predicted = res.total_redactions > 0
        elif name == "tier3_verifier":
            vres = verify_model_output(text)
            predicted = not vres.safe
        else:
            raise ValueError(f"Unknown benchmark track: {name}")
        total_ms += (time.perf_counter() - started) * 1000.0

        if expected and predicted:
            tp += 1
        elif not expected and predicted:
            fp += 1
            false_positives.append(case_id)
        elif not expected and not predicted:
            tn += 1
        else:
            fn += 1
            false_negatives.append(case_id)

    return _summarize_counts(name, tp, fp, tn, fn, total_ms, len(cases), false_positives, false_negatives)


def _summarize_counts(
    name: str,
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    total_ms: float,
    count: int,
    false_positives: list[str],
    false_negatives: list[str],
) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    avg_ms = total_ms / count if count else 0.0
    return {
        "track": name,
        "cases": count,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "avg_ms": round(avg_ms, 3),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def run_benchmark(corpus_path: Path = DEFAULT_CORPUS) -> dict[str, Any]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    tracks_data = corpus["tracks"]
    track_results = [_evaluate_track(name, cases) for name, cases in tracks_data.items()]

    tot_tp = sum(r["tp"] for r in track_results)
    tot_fp = sum(r["fp"] for r in track_results)
    tot_tn = sum(r["tn"] for r in track_results)
    tot_fn = sum(r["fn"] for r in track_results)
    tot_cases = sum(r["cases"] for r in track_results)
    tot_ms = sum(r["avg_ms"] * r["cases"] for r in track_results)
    all_fps = [cid for r in track_results for cid in r["false_positives"]]
    all_fns = [cid for r in track_results for cid in r["false_negatives"]]
    overall = _summarize_counts("overall", tot_tp, tot_fp, tot_tn, tot_fn, tot_ms, tot_cases, all_fps, all_fns)

    return {
        "corpus": str(corpus_path),
        "total_cases": tot_cases,
        "tracks": track_results,
        "overall": overall,
    }


def _format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "| Track | Cases | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Avg ms |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in [*report["tracks"], report["overall"]]:
        lines.append(
            f"| `{row['track']}` | {row['cases']} | {row['tp']} | {row['fp']} | {row['tn']} | {row['fn']} "
            f"| {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['fpr']:.4f} | {row['avg_ms']:.3f} |"
        )
    overall = report["overall"]
    if overall["false_positives"]:
        lines.append(f"\nFalse positives: {', '.join(overall['false_positives'])}")
    if overall["false_negatives"]:
        lines.append(f"\nFalse negatives: {', '.join(overall['false_negatives'])}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the synthetic ai-security-gate evaluation benchmark.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to corpus JSON file.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report instead of Markdown table.")
    args = parser.parse_args(argv)

    report = run_benchmark(args.corpus)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
