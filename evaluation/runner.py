"""TV4 wrapper for TV3 evaluation. Ground truth stays outside Detector."""
from pathlib import Path
from uuid import uuid4
from integration.pipeline import ROOT, REPORTS, parse_json
from tools.evaluate_detector import evaluate, write_json_atomic


def run_evaluation(split='evaluation', dataset_root=None):
    if dataset_root is None and split in ('vm', 'independent'):
        dataset_root = ROOT / 'dataset' / split
    root = Path(dataset_root or ROOT / 'dataset').resolve()
    if not (root / 'labels.json').is_file():
        raise ValueError(f'Chưa có manifest cho tập {split!r}')
    labels = parse_json((root / 'labels.json').read_bytes())
    if not isinstance(labels, dict):
        raise ValueError('labels.json must be an object')
    if any(not isinstance(m,dict) or not isinstance(m.get("split"),str) for m in labels.values()):
        raise ValueError("Manifest có bản ghi thiếu tập dữ liệu")
    selected = {k: v for k, v in labels.items() if isinstance(v, dict) and v.get('split') == split}
    if not selected:
        raise ValueError(f'Chưa có mẫu trong tập {split!r}')
    for key, meta in selected.items():
        path = meta.get('file')
        if not isinstance(path, str) or not path:
            raise ValueError(f'{key}: missing file')
        target = (root / path).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise ValueError(f'{key}: dataset file must stay inside dataset directory')
        if target.stat().st_size > 16 * 1024 * 1024:
            raise ValueError(f'{key}: sample too large')
    report = evaluate(selected, root, split, baseline='d12-source')
    report['dataset_provenance']['note'] = 'Nguồn theo manifest. Cần kiểm tra minh chứng gốc.'
    report['run_id'] = uuid4().hex
    return report


def save_evaluation(report, root=REPORTS):
    if len(report['run_id']) != 32 or any(c not in '0123456789abcdef' for c in report['run_id']):
        raise ValueError("Mã lần chạy không hợp lệ")
    path = Path(root) / ('evaluation-' + report['run_id'] + '.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, report)
    return path
