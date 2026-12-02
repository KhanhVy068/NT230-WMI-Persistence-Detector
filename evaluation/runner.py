"""TV4 wrapper for TV3 evaluation. Ground truth stays outside Detector."""
from pathlib import Path
from uuid import uuid4
from integration.pipeline import ROOT, REPORTS, parse_json
from tools.evaluate_detector import evaluate, write_json_atomic


def run_evaluation(split='evaluation', dataset_root=None):
    root = Path(dataset_root or ROOT / 'dataset').resolve()
    labels = parse_json((root / 'labels.json').read_bytes())
    if not isinstance(labels, dict):
        raise ValueError('labels.json must be an object')
    selected = {k: v for k, v in labels.items() if isinstance(v, dict) and v.get('split') == split}
    if not selected:
        raise ValueError(f'No samples in split {split!r}')
    for key, meta in selected.items():
        path = meta.get('file')
        if not isinstance(path, str) or not path:
            raise ValueError(f'{key}: missing file')
        target = (root / path).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise ValueError(f'{key}: dataset file must stay inside dataset directory')
        if target.stat().st_size > 16 * 1024 * 1024:
            raise ValueError(f'{key}: sample too large')
    # Avoid mixing synthetic and VM provenance in one reported metric.
    provenance = {(str(v.get('source', 'unknown')), v.get('vm_verified') is True) for v in selected.values()}
    if len(provenance) != 1:
        raise ValueError('Keep synthetic and VM-verified samples in separate splits')
    source, verified = next(iter(provenance))
    report = evaluate(selected, root, split, baseline='tv4-local')
    report['dataset_provenance'] = {'source': source, 'vm_verified_declared': verified, 'note': 'Provenance from manifest, not independently verified by TV4.'}
    report['run_id'] = uuid4().hex
    for result in report['results']:
        truth = result['label'] == 'suspicious'
        pred = result['predicted_alert']
        result['outcome'] = ('TP' if truth else 'FP') if pred else ('FN' if truth else 'TN')
    return report


def save_evaluation(report, root=REPORTS):
    path = Path(root) / ('evaluation-' + report['run_id'] + '.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, report)
    return path
