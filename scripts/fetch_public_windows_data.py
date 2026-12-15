#!/usr/bin/env python3
"""Verify bundled logs or reacquire the pinned upstream log files.

No upstream code or capture commands are executed. Network retrieval is opt-in.
The retained whole log files make excerpt coordinates independently reproducible.
"""
import argparse
import hashlib
from pathlib import Path
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard.public_data import MAX_SOURCE_BYTES, catalog, load_dataset


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", type=Path,
                        help="将固定版本原始日志下载到指定目录；默认仅离线验证随包数据")
    args = parser.parse_args()
    rows = catalog()["datasets"]
    if args.download is not None:
        args.download.mkdir(parents=True, exist_ok=True)
    for row in rows:
        source = row["source"]
        if args.download is not None:
            url = source["download_url"]
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme != "https" or parsed.hostname not in {"raw.githubusercontent.com", "media.githubusercontent.com"}:
                raise ValueError("仅接受清单固定的 GitHub 官方 HTTPS 日志地址")
            request = urllib.request.Request(url, headers={"User-Agent": "AgentGuard-Public-Log-Verifier/1"})
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(MAX_SOURCE_BYTES + 1)
            if len(data) != source["download_bytes"] or hashlib.sha256(data).hexdigest() != source["download_sha256"]:
                raise ValueError("上游文件字节摘要不匹配；未覆盖随包数据")
            suffix = ".zip" if source["compression"] == "zip" else ".xml"
            target = args.download / (row["id"] + suffix)
            if target.exists() and target.read_bytes() != data:
                raise ValueError("目标文件已存在且内容不同；未覆盖")
            target.write_bytes(data)
        loaded = load_dataset(row["id"])
        print("{}: verified {} selected / {} source records; source_sha256={}".format(
            row["id"], len(loaded["records"]), row["source_event_count"], source["sha256"]))
    print("Verified complete original log bytes, exact excerpt positions, event normalization, licenses and pinned metadata.")


if __name__ == "__main__":
    main()
