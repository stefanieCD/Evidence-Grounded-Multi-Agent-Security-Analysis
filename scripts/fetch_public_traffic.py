#!/usr/bin/env python3
"""Verify bundled public PCAPs, or fetch exact pinned bytes (no replay/probing)."""
import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard.traffic_engine import sample_catalog, load_sample, analyze


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--download', type=Path, help='Download into this directory; fixed URLs and SHA-256 only')
    args = parser.parse_args()
    results = []
    for row in sample_catalog()['samples']:
        if args.download is not None:
            args.download.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(row['source_url'], timeout=30) as response:
                raw = response.read(row['input_bytes'] + 1)
            if len(raw) != row['input_bytes'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
                raise ValueError('Pinned sample hash mismatch: ' + row['id'])
            target = args.download / row['filename']
            if target.exists() and target.read_bytes() != raw:
                raise ValueError('Refusing to replace different existing file: ' + str(target))
            target.write_bytes(raw)
        else:
            raw = load_sample(row['id'])['raw']
        report = analyze(raw, row['format'], row['filename'])
        results.append({'id': row['id'], 'sha256_verified': True,
                        'overview': report['overview'], 'coverage': report['coverage']})
    print(json.dumps({'samples': results}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
