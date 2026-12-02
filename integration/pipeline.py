"""TV4 read-only orchestration. No collected command or script is executed."""
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from functools import lru_cache

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from collector.normalizer import normalize_data
from collector.wmi_collector import collect_subscriptions
from collector.eventlog_collector import collect_eventlogs
from detector.engine import analyze_normalized, write_json_atomic

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / 'reports'
MAX_BYTES = 16 * 1024 * 1024


def parse_json(data):
    if len(data) > MAX_BYTES:
        raise ValueError('JSON exceeds 16 MiB')
    def invalid(value):
        raise ValueError(f'Invalid JSON number: {value}')
    return json.loads(data, parse_constant=invalid)


@lru_cache(maxsize=1)
def validators():
    schemas = {p.name: json.loads(p.read_text(encoding='utf-8')) for p in (ROOT / 'schemas').glob('*.schema.json')}
    registry = Registry()
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(schema['$id'], Resource.from_contents(schema))
    return {name: Draft202012Validator(schema, registry=registry) for name, schema in schemas.items()}


def validate(name, obj):
    error = next(validators()[name].iter_errors(obj), None)
    if error:
        raise ValueError(f'{name} / {error.json_path}: {error.message}')


def scan_offline(wmi, eventlogs=None):
    if wmi is None:
        raise ValueError('WMI JSON is required')
    if isinstance(wmi, dict) and 'normalization_status' in wmi:
        if eventlogs is not None:
            raise ValueError('A normalized bundle already contains its telemetry; do not attach another log file.')
        normalized = wmi
    else:
        normalized = normalize_data(wmi_data=wmi, eventlog_data=eventlogs)
    return _scan(normalized, 'offline', wmi, eventlogs)


def _scan(normalized, mode, raw_wmi, raw_logs):
    if not isinstance(normalized.get('subscriptions'), list):
        raise ValueError('subscriptions must be a list')
    for subscription in normalized['subscriptions']:
        validate('subscription.schema.json', subscription)
    report = analyze_normalized(normalized)
    validate('detection-report.schema.json', report)
    return {'run_id': uuid4().hex, 'created_at': datetime.now(timezone.utc).isoformat(),
            'mode': mode, 'normalized': normalized, 'report': report,
            'raw_wmi': raw_wmi, 'raw_eventlogs': raw_logs}


def scan_live(hours=24, max_events=1000, sources=('wmi', 'sysmon', 'security')):
    if platform.system() != 'Windows':
        raise RuntimeError('Live scan requires Windows VM. Offline scan works on any supported OS.')
    if type(hours) is not int or not 1 <= hours <= 168:
        raise ValueError('hours must be an integer 1–168')
    if type(max_events) is not int or not 1 <= max_events <= 5000:
        raise ValueError('max_events must be an integer 1–5000')
    if not isinstance(sources, (list, tuple)) or not sources or any(s not in ('wmi', 'sysmon', 'security') for s in sources):
        raise ValueError('Select at least one supported log source')
    raw = collect_subscriptions(namespace=r'root\subscription', timeout=30)
    try:
        logs = collect_eventlogs(sources=sources, hours=hours, max_events=max_events, timeout=30)
    except (RuntimeError, OSError, ValueError) as exc:
        logs = {'collection_status': 'failed', 'events': [], 'sources': [], 'error': str(exc)}
    return _scan(normalize_data(wmi_data=raw, eventlog_data=logs), 'live', raw, logs)


def save_scan(bundle, root=REPORTS):
    run_id = bundle['run_id']
    if len(run_id) != 32 or any(c not in '0123456789abcdef' for c in run_id):
        raise ValueError('Invalid run ID')
    folder = Path(root) / ('scan-' + run_id)
    folder.mkdir(parents=True, exist_ok=False)
    for name, key in [('wmi_snapshot.json', 'raw_wmi'), ('eventlogs.json', 'raw_eventlogs'), ('normalized.json', 'normalized'), ('detection-report.json', 'report')]:
        if bundle[key] is not None:
            write_json_atomic(folder / name, bundle[key])
    return folder
