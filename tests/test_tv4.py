"""TV4 integration, evaluation, export and HTTP tests; no Windows writes."""
import copy
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import urlopen, Request
from urllib.error import HTTPError

from application.app import LocalServer
from application.exports import alerts_csv, evaluation_csv, cell
from integration.pipeline import ROOT, parse_json, scan_offline, scan_live, save_scan
from evaluation.runner import run_evaluation


def sample(name='benign/sample_s004.json'):
    return parse_json((ROOT / 'dataset' / name).read_bytes())


class PipelineTests(unittest.TestCase):
    def test_benign(self):
        self.assertEqual(scan_offline(sample())['report']['summary']['alerts'], 0)

    def test_both_classes(self):
        r = scan_offline([sample(), sample('suspicious/sample_s001.json')])['report']
        self.assertEqual(r['summary']['subscriptions'], 2)
        self.assertEqual(r['summary']['subscriptions_with_alerts'], 1)
        self.assertEqual(r['summary']['alerts'], 1)
        self.assertTrue(r['alerts'][0]['evidence'])

    def test_normalized_reuse(self):
        r = scan_offline(sample())
        self.assertEqual(scan_offline(r['normalized'])['report'], r['report'])
        with self.assertRaises(ValueError):
            scan_offline(r['normalized'], {'events': []})

    def test_partial(self):
        raw = sample(); raw['consumer'] = None
        r = scan_offline(raw)['report']
        self.assertEqual(r['detector_status'], 'partial')
        self.assertEqual(r['summary']['incomplete_subscriptions'], 1)

    def test_failed_telemetry_preserved(self):
        r = scan_offline(sample(), {'events': [], 'collection_status': 'failed'})['report']
        self.assertEqual(r['detector_status'], 'partial')
        self.assertTrue(r['upstream']['issues'])

    def test_invalid(self):
        for value in (None, {}, 3, {'normalization_status': 'ok', 'subscriptions': [{}]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                scan_offline(value)
        with self.assertRaises(ValueError):
            parse_json(b'{"x": NaN}')

    def test_empty_snapshot(self):
        self.assertEqual(scan_offline({'subscriptions': []})['report']['summary']['subscriptions'], 0)

    def test_all_dataset_samples(self):
        labels = parse_json((ROOT/'dataset'/'labels.json').read_bytes())
        for key, meta in labels.items():
            with self.subTest(sample=key):
                r = scan_offline(sample(meta['file']))['report']
                self.assertEqual(r['analyses'][0]['subscription_id'], key)

    def test_live_on_linux(self):
        with patch('integration.pipeline.platform.system', return_value='Linux'), self.assertRaises(RuntimeError):
            scan_live()

    def test_mock_live(self):
        with patch('integration.pipeline.platform.system', return_value='Windows'), patch('integration.pipeline.collect_subscriptions', return_value={'subscriptions': [sample()]}), patch('integration.pipeline.collect_eventlogs', return_value={'events': []}) as logs:
            r = scan_live(hours=12, max_events=100, sources=['wmi'])
            self.assertEqual(r['mode'], 'live')
            self.assertEqual(r['report']['summary']['subscriptions'], 1)
            self.assertEqual(logs.call_args.kwargs['hours'], 12)

    def test_mock_live_failed_log(self):
        with patch('integration.pipeline.platform.system', return_value='Windows'), patch('integration.pipeline.collect_subscriptions', return_value={'subscriptions': [sample()]}), patch('integration.pipeline.collect_eventlogs', side_effect=RuntimeError('Access denied')):
            r = scan_live()
            self.assertEqual(r['report']['detector_status'], 'partial')
            self.assertEqual(r['raw_eventlogs']['collection_status'], 'failed')

    def test_live_input_validation(self):
        with patch('integration.pipeline.platform.system', return_value='Windows'), patch('integration.pipeline.collect_subscriptions') as collector:
            for kwargs in ({'hours': 0}, {'max_events': 5001}, {'sources': ['unsupported']}, {'hours': True}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    scan_live(**kwargs)
            collector.assert_not_called()

    def test_save(self):
        r = scan_offline(sample())
        with tempfile.TemporaryDirectory() as temp:
            folder = save_scan(r, Path(temp))
            self.assertEqual(parse_json((folder/'detection-report.json').read_bytes()), r['report'])
            self.assertTrue((folder/'wmi_snapshot.json').is_file())
            self.assertFalse((folder/'eventlogs.json').exists())

    def test_input_unchanged(self):
        raw = sample(); original = copy.deepcopy(raw)
        scan_offline(raw)
        self.assertEqual(raw, original)


class EvaluationTests(unittest.TestCase):
    def test_eval_metrics(self):
        r = run_evaluation()
        self.assertEqual(r['coverage']['subscriptions'], 8)
        self.assertEqual(r['subscription_metrics'], {'tp':4,'fp':0,'tn':4,'fn':0,'precision':1.0,'recall':1.0,'f1':1.0,'fpr':0.0})
        self.assertEqual(r['dataset_provenance']['source'], 'synthetic')
        self.assertFalse(r['dataset_provenance']['vm_verified_declared'])
        self.assertEqual({v['outcome'] for v in r['results']}, {'TP','TN'})
        self.assertIn('outcome', evaluation_csv(r))

    def test_development(self):
        self.assertEqual(run_evaluation('development')['coverage']['subscriptions'], 16)

    def test_unknown_split(self):
        with self.assertRaises(ValueError): run_evaluation('missing')

    def test_manifest_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp); (p/'labels.json').write_text(json.dumps({'X':{'file':'../escape.json','split':'vm'}}))
            with self.assertRaisesRegex(ValueError, 'inside dataset'): run_evaluation('vm', p)

    def test_csv_formula(self):
        self.assertEqual(cell('=1+1'), "'=1+1")
        self.assertEqual(cell('  +1'), "'  +1")
        self.assertTrue(alerts_csv(scan_offline(sample())).startswith('\ufeffalert_id,'))


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True); cls.thread.start()
        cls.url=f'http://127.0.0.1:{cls.server.server_port}'
        cls.temp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.temp.name)
        cls.patches=[patch('application.app.save_scan', side_effect=lambda r: save_scan(r, cls.root)), patch('application.app.ROOT', ROOT)]
        # Report path must be relative to ROOT for HTTP display; use temp inside project.
        cls.temp.cleanup(); cls.temp=tempfile.TemporaryDirectory(dir=ROOT); cls.root=Path(cls.temp.name)
        from evaluation.runner import save_evaluation
        cls.patches.append(patch('application.app.save_evaluation', side_effect=lambda r: save_evaluation(r, cls.root)))
        for p in cls.patches: p.start()
        cls.token=json.load(urlopen(cls.url+'/api/info'))['token']

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join()
        for p in reversed(cls.patches): p.stop()
        cls.temp.cleanup()

    def post(self, route, payload, token=True):
        headers={'Content-Type':'application/json'}
        if token: headers['X-TV4-Token']=self.token
        req=Request(self.url+route, data=json.dumps(payload).encode(), headers=headers)
        with urlopen(req, timeout=10) as r: return json.load(r)

    def test_static(self):
        with urlopen(self.url) as r:
            self.assertIn(b'Offline Scan', r.read())
            self.assertIn('frame-ancestors', r.headers['Content-Security-Policy'])

    def test_offline_demo(self):
        r=self.post('/api/offline', {'demo':True})
        self.assertEqual(r['scan']['report']['summary']['alerts'],1)
        self.assertTrue((ROOT/r['saved']/'alerts.csv').exists())

    def test_offline_upload(self):
        r=self.post('/api/offline', {'wmi': sample()})
        self.assertEqual(r['scan']['report']['summary']['subscriptions'],1)

    def test_eval(self):
        r=self.post('/api/evaluate', {'split':'evaluation'})
        self.assertEqual(r['evaluation']['subscription_metrics']['tp'],4)
        self.assertTrue((ROOT/r['saved']).exists())

    def test_no_token(self):
        with self.assertRaises(HTTPError) as cm: self.post('/api/offline', {'demo':True}, False)
        self.assertEqual(cm.exception.code,403)

    def test_bad_input(self):
        with self.assertRaises(HTTPError) as cm: self.post('/api/offline', {'wmi':{}})
        self.assertEqual(cm.exception.code,400)

    def test_path_traversal(self):
        with self.assertRaises(HTTPError) as cm: urlopen(self.url+'/../dataset/labels.json')
        self.assertEqual(cm.exception.code,404)
