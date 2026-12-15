#!/usr/bin/env python3
"""Fetch only original public logs when explicitly requested; verify exact excerpts.

Default: inspect the bundled catalog. --verify checks existing whole sources.
--fetch downloads up to 664,289,082 compressed bytes from the pinned source URLs.
Only compressed log data is read; dataset content is never executed.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard import paired_data


def _file_sha(path):
    h = hashlib.sha256()
    with path.open('rb') as reader:
        for chunk in iter(lambda: reader.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def verify(cache, manifest):
    report = []
    for kind, source in manifest['sources'].items():
        path = cache / source['file']
        if not path.is_file() or path.is_symlink():
            raise ValueError('需要本地原始压缩日志：' + str(path))
        if path.stat().st_size != source['compressed_bytes'] or _file_sha(path) != source['compressed_sha256']:
            raise ValueError('上游压缩档摘要不一致：' + source['file'])
        wanted = {}
        for item in manifest['datasets']:
            for raw, _, locator in paired_data._records(item, kind):
                wanted[locator['source_record']] = locator
        h, offset, found = hashlib.sha256(), 0, set()
        with gzip.open(path, 'rb') as reader:
            for number, line in enumerate(reader, 1):
                h.update(line)
                if number in wanted:
                    loc = wanted[number]; raw = line.rstrip(b'\r\n')
                    if (offset != loc['source_byte_start'] or offset + len(raw) != loc['source_byte_end']
                            or hashlib.sha256(raw).hexdigest() != loc['original_record_sha256']):
                        raise ValueError('上游原始坐标或记录摘要不一致：' + source['file'])
                    found.add(number)
                offset += len(line)
                if offset > source['bytes']:
                    raise ValueError('解压后的上游日志超出固定大小')
        if number != source['line_count'] or offset != source['bytes'] or h.hexdigest() != source['sha256'] or found != set(wanted):
            raise ValueError('上游原始日志整体摘要或选取范围不一致')
        report.append({'source': source['file'], 'compressed_sha256': source['compressed_sha256'],
                       'source_sha256': source['sha256'], 'verified_original_records': len(found),
                       'verified_source_bytes': offset, 'coordinates_verified': True})
    return report


def fetch(cache, manifest):
    cache.mkdir(parents=True, exist_ok=True)
    for source in manifest['sources'].values():
        path = cache / source['file']
        if path.exists():
            if path.is_symlink() or path.stat().st_size != source['compressed_bytes'] or _file_sha(path) != source['compressed_sha256']:
                raise ValueError('现有缓存不匹配；不会覆盖：' + str(path))
            continue
        url = source['source_url']
        if not url.startswith('https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/'):
            raise ValueError('上游日志 URL 不在固定来源范围')
        partial = path.with_suffix(path.suffix + '.download')
        if partial.exists() or partial.is_symlink():
            raise ValueError('存在未完成下载，请先检查该文件：' + str(partial))
        h, count = hashlib.sha256(), 0
        try:
            with urllib.request.urlopen(url, timeout=45) as response, partial.open('xb') as writer:
                if response.geturl() != url:
                    raise ValueError('上游地址发生重定向，已停止下载')
                for chunk in iter(lambda: response.read(1024 * 1024), b''):
                    count += len(chunk)
                    if count > source['compressed_bytes']:
                        raise ValueError('下载超出原始日志固定大小')
                    h.update(chunk); writer.write(chunk)
            if count != source['compressed_bytes'] or h.hexdigest() != source['compressed_sha256']:
                raise ValueError('下载日志摘要不一致')
            partial.rename(path)
        except Exception:
            if partial.is_file() and not partial.is_symlink():
                partial.unlink()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache-dir', type=Path, default=Path('.paired-source-cache'))
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    manifest = paired_data._manifest()
    if args.fetch:
        fetch(args.cache_dir, manifest)
    result = {'datasets': [{k: r[k] for k in ('id', 'title', 'counts', 'traffic_format', 'paired_capture')}
                           for r in paired_data.catalog()['datasets']],
              'manifest_sha256': paired_data.PINNED_MANIFEST_SHA256,
              'compressed_download_bytes': sum(s['compressed_bytes'] for s in manifest['sources'].values())}
    if args.fetch or args.verify:
        result['verification'] = verify(args.cache_dir, manifest)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
