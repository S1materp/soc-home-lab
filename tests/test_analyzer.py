import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta
from analyzer import detect, load_events


def events(seconds, action='auth_failure', host='lab', ip='192.0.2.1'):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [(base + timedelta(seconds=s), dict(host=host, source_ip=ip, user='demo', action=action)) for s in seconds]


class DetectionTests(unittest.TestCase):
    def test_sample(self):
        rows, errors = load_events('samples/auth.jsonl')
        self.assertEqual(errors, [])
        self.assertEqual([a['rule'] for a in detect(rows)], ['repeated_auth_failure', 'success_after_failures'])

    def test_below_threshold(self):
        self.assertEqual(detect(events([0, 1, 2, 3])), [])

    def test_window_boundary(self):
        self.assertEqual(len(detect(events([0, 1, 2, 3, 300]))), 1)
        self.assertEqual(detect(events([0, 1, 2, 3, 301])), [])

    def test_hosts_are_separate(self):
        self.assertEqual(detect(sorted(events([0, 1, 2]) + events([3, 4], host='other'))), [])

    def test_success_without_failures(self):
        self.assertEqual(detect(events([0], 'auth_success')), [])

    def test_invalid_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'bad.jsonl'
            path.write_text('not json\n{}\n')
            rows, errors = load_events(path)
            self.assertEqual(rows, [])
            self.assertEqual(len(errors), 2)

    def test_invalid_config(self):
        with self.assertRaises(ValueError):
            detect([], 0)


if __name__ == '__main__':
    unittest.main()
