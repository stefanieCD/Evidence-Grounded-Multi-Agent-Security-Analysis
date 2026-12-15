"""Rebuild the fixed Sigma subset; PyYAML is a build-time dependency only.

No network access, manifest refresh or upstream-file modification is performed.
Default/--check compares an independent SafeLoader build with current JSON.
--output PATH explicitly writes a rebuilt JSON; title_zh is preserved from the
existing compiled file (or --metadata FILE), while source metadata is regenerated
from fixed pins. Changing a source or pin requires separate deliberate review.
"""

import argparse
from datetime import date, datetime
import json
from pathlib import Path

try:
    from .verify_sources import ROOT, SIGMA_PINS, SourceVerificationError, canonical_digest, load_sigma_sources, safe_path
except ImportError:
    from verify_sources import ROOT, SIGMA_PINS, SourceVerificationError, canonical_digest, load_sigma_sources, safe_path


def _normalize(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise SourceVerificationError("Sigma YAML mapping keys must be strings")
        return {key: _normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise SourceVerificationError("unsupported YAML value type: " + type(value).__name__)


def build_document(root=ROOT, metadata_path=None):
    # Verify bytes before YAML processing; this does not accept arbitrary rules.
    manifest, sources = load_sigma_sources(root)
    try:
        import yaml
    except ImportError as exc:
        raise SourceVerificationError("PyYAML is required only for this build/check command; runtime and verify_sources.py do not need it") from exc
    metadata_file = Path(metadata_path) if metadata_path is not None else safe_path(root, "agentguard/data/sigma_rules.json")
    metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    local_by_path = {}
    for rule in metadata.get("rules", []):
        path = rule.get("upstream_path") if isinstance(rule, dict) else None
        if path not in SIGMA_PINS or path in local_by_path:
            raise SourceVerificationError("localized metadata has an unknown or duplicate source path")
        title = rule.get("title_zh")
        if not isinstance(title, str) or not title.strip():
            raise SourceVerificationError("localized title is missing for: " + path)
        local_by_path[path] = title
    if set(local_by_path) != set(SIGMA_PINS):
        raise SourceVerificationError("localized metadata does not cover the complete fixed subset")
    rules = []
    for item in manifest["files"]:
        path = item["path"]
        rule = _normalize(yaml.safe_load(sources[path].decode("utf-8")))
        source_hash, semantic_hash, rule_id = SIGMA_PINS[path]
        if not isinstance(rule, dict) or rule.get("id") != rule_id or canonical_digest(rule) != semantic_hash:
            raise SourceVerificationError("parsed YAML differs from reviewed canonical semantics: " + path)
        # Copy upstream author, conditions, tags, false positives and other fields
        # without rewriting. Local metadata is separate from those source fields.
        rule.update({
            "title_zh": local_by_path[path],
            "source_url": "https://github.com/SigmaHQ/sigma/blob/" + manifest["commit"] + "/" + path,
            "license": manifest["license"],
            "source_sha256": source_hash,
            "upstream_path": path,
        })
        rules.append(rule)
    return {"component": manifest, "rules": rules}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--metadata", type=Path, help="existing JSON providing only local title_zh values")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="compare against runtime JSON without writing (default)")
    group.add_argument("--output", type=Path, help="explicit destination for rebuilt JSON")
    args = parser.parse_args()
    try:
        rebuilt = build_document(args.root, args.metadata)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(rebuilt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"valid": True, "rules": len(rebuilt["rules"]), "output": str(args.output)}, ensure_ascii=False))
            return 0
        current = json.loads(safe_path(args.root, "agentguard/data/sigma_rules.json").read_text(encoding="utf-8"))
        equal = rebuilt == current
        print(json.dumps({"valid": equal, "rules": len(rebuilt["rules"]),
                          "check": "all upstream YAML fields and retained local metadata equal runtime JSON",
                          "errors": [] if equal else ["runtime JSON differs from fixed-source rebuild"]}, ensure_ascii=False))
        return 0 if equal else 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"valid": False, "errors": [str(exc)]}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
