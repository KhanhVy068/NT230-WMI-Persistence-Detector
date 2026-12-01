"""Local read-only TV4 web UI: python -m application.app"""
import argparse
import json
import platform
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
from integration.pipeline import ROOT, MAX_BYTES, parse_json, scan_offline, scan_live, save_scan
from evaluation.runner import run_evaluation, save_evaluation
from application.exports import alerts_csv, evaluation_csv

STATIC = Path(__file__).resolve().parent / 'static'
RUN_LOCK = Lock()


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, port=8501):
        super().__init__(('127.0.0.1', port), Handler)
        self.token = secrets.token_urlsafe(32)


class Handler(BaseHTTPRequestHandler):
    def send_bytes(self, status, content, mime):
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(content)

    def reply(self, status, value):
        self.send_bytes(status, json.dumps(value, ensure_ascii=False, allow_nan=False).encode('utf-8'), 'application/json; charset=utf-8')

    def allowed_host(self):
        return self.headers.get('Host') in {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}

    def do_GET(self):
        if not self.allowed_host():
            return self.reply(403, {'error': 'Local host only'})
        path = urlsplit(self.path).path
        static = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'), '/style.css': ('style.css', 'text/css')}
        if path in static:
            filename, mime = static[path]
            return self.send_bytes(200, (STATIC / filename).read_bytes(), mime + '; charset=utf-8')
        if path == '/api/info':
            labels = parse_json((ROOT / 'dataset' / 'labels.json').read_bytes())
            splits = sorted({v['split'] for v in labels.values() if isinstance(v, dict) and isinstance(v.get('split'), str)})
            return self.reply(200, {'token': self.server.token, 'platform': platform.system(), 'live_available': platform.system() == 'Windows', 'splits': splits})
        return self.reply(404, {'error': 'Not found'})

    def do_POST(self):
        if not self.allowed_host() or not secrets.compare_digest(self.headers.get('X-TV4-Token', ''), self.server.token):
            return self.reply(403, {'error': 'Invalid local session; reload page'})
        if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
            return self.reply(415, {'error': 'Expected application/json'})
        try:
            size = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= size <= MAX_BYTES:
                return self.reply(413, {'error': 'Request must be at most 16 MiB'})
            payload = parse_json(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError('Expected JSON object')
        except (ValueError, UnicodeError) as exc:
            return self.reply(400, {'error': str(exc)})
        if not RUN_LOCK.acquire(blocking=False):
            return self.reply(409, {'error': 'A scan/evaluation is already running'})
        try:
            route = urlsplit(self.path).path
            if route == '/api/offline':
                if payload.get('demo') is True:
                    wmi = parse_json((ROOT / 'dataset' / 'benign' / 'sample_s004.json').read_bytes())
                    logs = None
                    # Fixed bundled, synthetic input. Never executed.
                    wmi = [wmi, parse_json((ROOT / 'dataset' / 'suspicious' / 'sample_s001.json').read_bytes())]
                else:
                    wmi, logs = payload.get('wmi'), payload.get('eventlogs')
                result = scan_offline(wmi, logs)
            elif route == '/api/live':
                result = scan_live(payload.get('hours', 24), payload.get('max_events', 1000), payload.get('sources', ['wmi', 'sysmon', 'security']))
            elif route == '/api/evaluate':
                split = payload.get('split', 'evaluation')
                if not isinstance(split, str):
                    raise ValueError('Invalid split')
                result = run_evaluation(split)
                path = save_evaluation(result)
                csv = evaluation_csv(result)
                path.with_suffix('.csv').write_text(csv, encoding='utf-8')
                return self.reply(200, {'evaluation': result, 'saved': str(path.relative_to(ROOT)), 'csv': csv})
            else:
                return self.reply(404, {'error': 'Unknown endpoint'})
            path = save_scan(result)
            csv = alerts_csv(result)
            (path / 'alerts.csv').write_text(csv, encoding='utf-8')
            return self.reply(200, {'scan': result, 'saved': str(path.relative_to(ROOT)), 'csv': csv})
        except (ValueError, RuntimeError, OSError, TypeError, KeyError) as exc:
            return self.reply(400, {'error': str(exc)})
        except Exception as exc:
            return self.reply(500, {'error': f'{type(exc).__name__}: {exc}'})
        finally:
            RUN_LOCK.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8501)
    args = parser.parse_args()
    with LocalServer(args.port) as server:
        print(f'TV4 dashboard: http://127.0.0.1:{server.server_port}', flush=True)
        print('Local-only. Read-only WMI scan. Ctrl+C to stop.', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
