"""TV4 CLI for headless operation and reproducible evidence."""
import argparse
from pathlib import Path
import sys
from integration.pipeline import parse_json, scan_offline, scan_live, save_scan
from evaluation.runner import run_evaluation, save_evaluation
from application.exports import alerts_csv, evaluation_csv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    offline = sub.add_parser('offline'); offline.add_argument('wmi', type=Path); offline.add_argument('--eventlogs', type=Path)
    live = sub.add_parser('live'); live.add_argument('--hours', type=int, default=24); live.add_argument('--max-events', type=int, default=1000)
    ev = sub.add_parser('evaluate'); ev.add_argument('--split', default='evaluation'); ev.add_argument('--dataset', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'evaluate':
            result = run_evaluation(args.split, args.dataset)
            path = save_evaluation(result)
            path.with_suffix('.csv').write_text(evaluation_csv(result), encoding='utf-8')
            print(result['subscription_metrics']); print(path)
            return 0
        if args.command == 'offline':
            result = scan_offline(parse_json(args.wmi.read_bytes()), parse_json(args.eventlogs.read_bytes()) if args.eventlogs else None)
        else:
            result = scan_live(args.hours, args.max_events)
        path = save_scan(result)
        (path / 'alerts.csv').write_text(alerts_csv(result), encoding='utf-8')
        print(result['report']['summary']); print(path)
        return 2 if result['report']['detector_status'] == 'partial' else 0
    except Exception as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
