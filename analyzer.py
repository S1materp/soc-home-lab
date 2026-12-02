"""Offline triage of synthetic normalized authentication events."""
import argparse
import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path


def load_events(path):
    events, errors = [], []
    for number, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError('expected object')
            stamp = datetime.fromisoformat(event['timestamp'])
            if stamp.tzinfo is None:
                raise ValueError('timezone required')
            event['source_ip'] = str(ipaddress.ip_address(event['source_ip']))
            if not all(isinstance(event[k], str) and event[k].strip() for k in ('host', 'user')):
                raise ValueError('host and user required')
            if event['action'] not in ('auth_failure', 'auth_success'):
                raise ValueError('unsupported action')
            events.append((stamp, event))
        except (ValueError, KeyError, TypeError) as exc:
            errors.append({'line': number, 'error': str(exc)})
    return sorted(events, key=lambda x: x[0]), errors


def detect(events, threshold=5, window=300):
    if threshold < 1 or window < 1:
        raise ValueError('threshold and window must be positive')
    buckets = defaultdict(deque)
    alerts = []
    for stamp, event in events:
        key = (event['host'], event['source_ip'])
        queue = buckets[key]
        while queue and (stamp - queue[0][0]).total_seconds() > window:
            queue.popleft()
        if event['action'] == 'auth_failure':
            queue.append((stamp, event))
            if len(queue) == threshold:
                alerts.append(dict(rule='repeated_auth_failure', severity='medium', timestamp=stamp.isoformat(), host=key[0], source_ip=key[1], count=len(queue), users=sorted({e['user'] for _, e in queue})))
        elif len(queue) >= threshold:
            alerts.append(dict(rule='success_after_failures', severity='high', timestamp=stamp.isoformat(), host=key[0], source_ip=key[1], count=len(queue), user=event['user']))
            queue.clear()
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input')
    parser.add_argument('--threshold', type=int, default=5)
    parser.add_argument('--window', type=int, default=300)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.threshold < 1 or args.window < 1:
        parser.error('threshold and window must be positive')
    events, errors = load_events(args.input)
    report = json.dumps({'events': len(events), 'invalid_lines': errors, 'alerts': detect(events, args.threshold, args.window)}, indent=2)
    if args.output:
        args.output.write_text(report + '\n', encoding='utf-8')
    else:
        print(report)


if __name__ == '__main__':
    main()
