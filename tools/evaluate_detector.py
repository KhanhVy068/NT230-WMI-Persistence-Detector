"""Đánh giá Detector TV3 theo labels dataset, tách khỏi logic phát hiện.

Detector không gọi module này và không đọc labels.json. Script chỉ dùng labels
sau khi Detector đã tạo report để tổng hợp metric tái hiện được.
"""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import platform
import sys
from typing import Any, Dict, Iterable, List

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collections import Counter
from time import perf_counter
from hashlib import sha256
from integration.pipeline import scan_offline
from collector.normalizer import load_json
from detector.engine import write_json_atomic
from detector.rules import ENABLED_RULE_IDS


def _ratio(numerator: int, denominator: int):
    return None if denominator == 0 else numerator / denominator


def _metric_counts(items: Iterable[Dict[str, bool]]) -> Dict[str, int]:
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for item in items:
        expected = item["expected"]
        predicted = item["predicted"]
        if expected and predicted:
            counts["tp"] += 1
        elif predicted:
            counts["fp"] += 1
        elif expected:
            counts["fn"] += 1
        else:
            counts["tn"] += 1
    return counts


def _metrics(items: Iterable[Dict[str, bool]]) -> Dict[str, Any]:
    counts = _metric_counts(items)
    precision = _ratio(counts["tp"], counts["tp"] + counts["fp"])
    recall = _ratio(counts["tp"], counts["tp"] + counts["fn"])
    # Do not derive F1 from precision/recall: either individual denominator
    # can be zero even though the F1 denominator is non-zero.
    f1 = _ratio(
        2 * counts["tp"],
        2 * counts["tp"] + counts["fp"] + counts["fn"],
    )
    return {
        **counts,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": _ratio(counts["fp"], counts["fp"] + counts["tn"]),
    }


def _validate_label(subscription_id: str, metadata: Dict[str, Any]) -> None:
    if not isinstance(metadata, dict) or not isinstance(metadata.get("label"), str):
        raise ValueError(f"{subscription_id}: thiếu nhãn hợp lệ")
    if metadata.get("label") not in {"suspicious", "benign"}:
        raise ValueError(f"{subscription_id}: label phải là suspicious hoặc benign")
    if not isinstance(metadata.get("file"), str) or not metadata["file"]:
        raise ValueError(f"{subscription_id}: thiếu file")
    expected = metadata.get("expected_rule_ids")
    if metadata.get("sample_id", subscription_id) != subscription_id:
        raise ValueError("sample_id không khớp khóa trong manifest")
    if type(metadata.get("vm_verified", False)) is not bool:
        raise ValueError("vm_verified phải là boolean")
    if (not isinstance(expected, list) or any(rule_id not in ENABLED_RULE_IDS for rule_id in expected)
            or len(set(expected)) != len(expected)):
        raise ValueError(f"{subscription_id}: expected_rule_ids không hợp lệ cho TV3")


def evaluate(labels: Dict[str, Any], dataset_root: Path, split: str, baseline: str) -> Dict[str, Any]:
    """Chạy Detector trên split đã chọn rồi đối chiếu labels bên ngoài Detector."""
    start = perf_counter()
    selected = []
    for subscription_id, metadata in sorted(labels.items()):
        if not isinstance(metadata, dict) or not isinstance(metadata.get("split"), str):
            raise ValueError(f"{subscription_id}: thiếu thông tin tập dữ liệu")
        if metadata.get("split") != split:
            continue
        _validate_label(subscription_id, metadata)
        selected.append((subscription_id, metadata))
    if not selected:
        raise ValueError(f"Không có label nào thuộc split {split!r}")

    if any(not isinstance(m.get("source", ""), str) for _,m in selected):
        raise ValueError("Nguồn phải là văn bản")
    origins = {(m.get("source"), m.get("vm_verified", False)) for _, m in selected}
    if len(origins) != 1:
        raise ValueError("Không gộp các nguồn hoặc trạng thái xác minh")
    source, verified = next(iter(origins))
    if split == "vm_pending" or (source == "vm" and (split != "vm" or not verified)):
        raise ValueError("Mẫu VM phải được duyệt và tách riêng")
    if (split == "vm" and (source != "vm" or verified is not True)) or (verified and source != "vm"):
        raise ValueError("Nguồn VM chưa được xác nhận hoặc khai báo sai")
    timings = Counter()
    subscriptions = []
    subscription_pairs = []
    rule_pairs = {rule_id: [] for rule_id in ENABLED_RULE_IDS}
    results = []
    for subscription_id, metadata in selected:
        raw_path = (dataset_root / metadata["file"]).resolve()
        if not raw_path.is_relative_to(dataset_root.resolve()):
            raise ValueError("Tệp nằm ngoài thư mục dữ liệu")
        if verified and (not metadata.get("reviewer") or not metadata.get("evidence_reference")
                         or metadata.get("sha256") != sha256(raw_path.read_bytes()).hexdigest()):
            raise ValueError("Không xác minh được minh chứng VM")
        if verified:
            evidence = (dataset_root / metadata.get("evidence_file", "")).resolve()
            if (not evidence.is_relative_to(dataset_root.resolve()) or not evidence.is_file()
                    or not evidence.stat().st_size or evidence == raw_path
                    or metadata.get("evidence_sha256") != sha256(evidence.read_bytes()).hexdigest()):
                raise ValueError("Thiếu minh chứng VM hoặc hash đã thay đổi")
        raw = load_json(raw_path)
        scan = scan_offline(raw)
        timings.update(scan["timing_ms"])
        normalized, report = scan["normalized"], scan["report"]
        if len(report["analyses"]) != 1:
            raise ValueError(f"{subscription_id}: mẫu phải tạo đúng một analysis")
        analysis = report["analyses"][0]
        if analysis["subscription_id"] != subscription_id:
            raise ValueError(
                f"{subscription_id}: Subscription ID từ mẫu là {analysis['subscription_id']!r}"
            )
        predicted_rule_ids = analysis["matched_rule_ids"]
        expected_rule_ids = metadata["expected_rule_ids"]
        expected_subscription = metadata["label"] == "suspicious"
        predicted_subscription = bool(predicted_rule_ids)
        subscription_pairs.append({
            "expected": expected_subscription,
            "predicted": predicted_subscription,
        })
        for rule_id in ENABLED_RULE_IDS:
            rule_pairs[rule_id].append({
                "expected": rule_id in expected_rule_ids,
                "predicted": rule_id in predicted_rule_ids,
            })
        outcome = ("TP" if expected_subscription else "FP") if predicted_subscription else (
            "FN" if expected_subscription else "TN")
        reason = metadata.get("label_reason", metadata.get("reason", ""))
        if outcome == "FP":
            reason += " | " + " ".join(a["reason"] for a in report["alerts"])
        if outcome == "FN":
            reason += " | " + ("Thiếu dữ liệu." if analysis["data_status"] == "incomplete"
                                else "Không có điều kiện nào trong phạm vi luật khớp.")
        decision = "alert" if predicted_subscription else (
            "unresolved" if report["detector_status"] == "partial" else "no_alert")
        results.append({
            "decision": decision,
            "outcome": outcome, "explanation": reason, "timing_ms": scan["timing_ms"],
            "evidence_reference": metadata.get("evidence_reference"),
            "subscription_id": subscription_id,
            "file": metadata["file"],
            "label": metadata["label"],
            "data_quality": metadata.get("data_quality"),
            "expected_rule_ids": expected_rule_ids,
            "predicted_rule_ids": predicted_rule_ids,
            "predicted_alert": predicted_subscription,
            "data_status": analysis["data_status"],
            "unavailable_fields": analysis["unavailable_fields"],
            "unanalysed_forms": analysis["unanalysed_forms"],
            "normalization_status": normalized["normalization_status"],
            "detector_status": report["detector_status"],
            "analysis": analysis,
            "alerts": report["alerts"],
        })
        subscriptions.append(subscription_id)

    all_rule_pairs = [pair for pairs in rule_pairs.values() for pair in pairs]
    incomplete = [item["subscription_id"] for item in results if item["data_status"] == "incomplete"]
    with_unanalysed = [item["subscription_id"] for item in results if item["unanalysed_forms"]]
    return {
        "evaluation_format_version": "1.2",
        "decision_coverage": _ratio(sum(r["decision"] != "unresolved" for r in results), len(results)),
        "resolved_metrics": _metrics(pair for pair, r in zip(subscription_pairs, results)
                                     if r["decision"] != "unresolved"),
        "decision_counts": dict(Counter(r["decision"] for r in results)),
        "decision_matrix": {label: {decision: sum(r["decision"] == decision and r["label"] == label
                                                for r in results)
                                    for decision in ("alert", "no_alert", "unresolved")}
                            for label in ("benign", "suspicious")},
        "timing_ms": {**timings, "evaluation": (perf_counter() - start) * 1000},
        "dataset_provenance": {"source": source, "vm_verified_declared": verified},
        "confusion_matrix": _metric_counts(subscription_pairs),
        "errors": [{k: r[k] for k in ("subscription_id", "outcome", "explanation")}
                   for r in results if r["outcome"] in ("FP", "FN")],
        "baseline": baseline,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "split": split,
        "enabled_rule_ids": list(ENABLED_RULE_IDS),
        "metrics_policy": {
            "subscription_positive": "Một subscription là predicted positive khi matched_rule_ids không rỗng.",
            "rule_positive": "Mỗi cặp subscription/rule được so sánh với expected_rule_ids của label.",
            "zero_denominator": "Precision, recall và FPR là null khi mẫu số riêng bằng 0. F1 dùng 2*TP/(2*TP+FP+FN) và chỉ là null khi mẫu số F1 bằng 0; không thay bằng 0 hoặc 1.",
            "incomplete_data": "Metric nhị phân đo có cảnh báo. Xem decision_matrix để tách hồ sơ chưa kết luận khỏi nhóm không có cảnh báo.",
            "unanalysed_forms": "Không loại mẫu có unanalysed_forms; coverage báo riêng để diễn giải giới hạn.",
        },
        "coverage": {
            "subscriptions": len(results),
            "incomplete_count": len(incomplete),
            "unresolved_count": sum(r["decision"] == "unresolved" for r in results),
            "unresolved_ids": [r["subscription_id"] for r in results if r["decision"] == "unresolved"],
            "outside_scope_count": len(with_unanalysed),
            "labels": dict(Counter(r["label"] for r in results)),
            "by_rule": {k: dict(Counter(r["analysis"]["rule_results"][k]["status"] for r in results))
                        for k in ENABLED_RULE_IDS},
            "complete_subscriptions": len(results) - len(incomplete),
            "incomplete_subscription_ids": incomplete,
            "subscriptions_with_unanalysed_forms": with_unanalysed,
        },
        "subscription_metrics": _metrics(subscription_pairs),
        "rule_metrics": {
            rule_id: _metrics(rule_pairs[rule_id]) for rule_id in ENABLED_RULE_IDS
        },
        "rule_metrics_micro": _metrics(all_rule_pairs),
        "results": results,
        "subscription_ids": subscriptions,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, default=Path("dataset/labels.json"))
    parser.add_argument("--dataset-root", type=Path, default=Path("dataset"))
    parser.add_argument("--split", default="evaluation")
    parser.add_argument("--baseline", required=True, help="Commit SHA hoặc baseline ID đã chốt")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.labels.resolve() == args.output.resolve():
            raise ValueError("--output phải khác --labels")
        labels = load_json(args.labels)
        if not isinstance(labels, dict):
            raise ValueError("labels.json phải là object ánh xạ subscription ID")
        if any(isinstance(m, dict) and isinstance(m.get("file"), str)
               and (args.dataset_root / m["file"]).resolve() == args.output.resolve()
               for m in labels.values()):
            raise ValueError("Không ghi đè mẫu dữ liệu")
        result = evaluate(labels, args.dataset_root, args.split, args.baseline)
        write_json_atomic(args.output, result)
        print(
            f"Đã đánh giá {result['coverage']['subscriptions']} Subscription: {args.output}",
            file=sys.stderr,
        )
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"Evaluation thất bại: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
