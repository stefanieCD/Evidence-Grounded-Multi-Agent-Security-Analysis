"""Verify reviewed third-party source pins using only the Python standard library.

This is local consistency verification, not a signature or an external trust
anchor. Updates require deliberate review of these pins, not an automatic
manifest/hash refresh. Sigma YAML hashes and canonical rule hashes were checked
against an independent SafeLoader build; normal verification needs no YAML parser.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PINS = {
    "drain3": ("third_party/drain3/drain3.json", "ed74cf708c270746b32761d3a469cfe6e47717f78634929db9f792410c9b0af5", "78d3cae4bcac329c4e4f275d416562e10c5c446e"),
    "camel": ("third_party/camel/PROVENANCE.json", "948c0e3d7600b08dc96d7d514a4e93b2a94a5f1b74344806ca89a596ee81d28d", "f083b6b396399d3b3c7f2ddaf613a5945eaf32d8"),
    "sigma": ("third_party/sigma/PROVENANCE.json", "f0e7ee63a86c4d96b60b88a0ecbab5f758a61642a0d0ba68e47373dddf5ef0dc", "05d1031f537e830b76da53bae2400c5814c89165"),
}
SIGMA_EXTRA_KEYS = frozenset(("title_zh", "source_url", "license", "source_sha256", "upstream_path"))
# Original YAML SHA-256 and normalized full upstream-rule semantics, established
# from the fixed official source, not from a runtime match or desired result.
SIGMA_PINS = {
    "rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml": ("8e0302ef07eabcb04ee3d63ffcedce173270ca20e6b6213c83a3d7db8630ce9e", "b2878fbfacc025e18760d6c87d327920839a831ca6e97dd67bcdf84a0862d33b", "e76b413a-83d0-4b94-8e4c-85db4a5b8bdc"),
    "rules/linux/builtin/syslog/lnx_syslog_security_tools_disabling_syslog.yml": ("98bd182838ebfff1398cbb287557f07cf070926ee5dfaee9a95b053ba915a8bb", "daf0ce286a828462a95daaf9474ae96762f4ef1390db2e566e686bc856f6f717", "49f5dfc1-f92e-4d34-96fa-feba3f6acf36"),
    "rules/linux/builtin/cron/lnx_cron_crontab_file_modification.yml": ("57fae599a26cc85cc62453bdbff9c226cbffc940bf4e66dc2933244abe937f3e", "c1e8f24c9b733f8dab5cd415d8540c76e14f805c6fa524f757629fb694c1aafd", "af202fd3-7bff-4212-a25a-fb34606cfcbe"),
    "rules/linux/builtin/clamav/lnx_clamav_relevant_message.yml": ("ee7a303e38cd842a556d10aa86cb0985853bc869fae1fc425aa11fee0fa695db", "da85dbb25324ef46001ae798944fbe5aa851e36cc49a895ff6330f083a1ea5d1", "36aa86ca-fd9d-4456-814e-d3b1b8e1e0bb"),
    "rules/linux/builtin/vsftpd/lnx_vsftpd_susp_error_messages.yml": ("955277148926b4fd458ba9152a2ff52c6b076af9b57b172c191e744a7ca69d96", "96129e2f862622ab41f90e783889826330d01c2044492c1e4299679e649a28e9", "377f33a1-4b36-4ee1-acee-1dbe4b43cfbe"),
    "rules/linux/builtin/lnx_privileged_user_creation.yml": ("d3077e7863686f8da3428c8b3d5ab819648fc0dbeead29ac1792ab138a28f967", "11f599d98ce972b466e1a6b5e62952df468512ed2bf9553baa2e700b734f18a7", "0ac15ec3-d24f-4246-aa2a-3077bb1cf90e"),
    "rules/windows/builtin/security/win_security_audit_log_cleared.yml": ("ac270c491cfcd9f5ed3b69f3d7cd73b7e87166d761ca0b5ded4238e5117476b9", "e9ec872226976bab4df3ab394224adca6d85ad137e534f872c80c9c890f14146", "d99b79d2-0a6f-4f46-ad8b-260b6e17f982"),
    "rules/windows/builtin/security/win_security_user_creation.yml": ("07e4a4b8899f265946a0f17b524526e3350fb64e0a6751975272df84ef96df85", "15db197565d772d42efe95b935d138006afca219b0c9efd8522e828546141ef9", "66b6be3d-55d0-4f47-9855-d69df21740ea"),
    "rules/windows/builtin/security/account_management/win_security_member_added_security_enabled_global_group.yml": ("736fb719c542cf616e84ad34ac086aed1288c42a7ef82fae945abb1e5c4908ea", "72d7971c6998d7bc72b3551688bf29efdc0602e4212d8847476c78c5df9ca760", "c43c26be-2e87-46c7-8661-284588c5a53e"),
    "rules/windows/builtin/security/win_security_susp_scheduled_task_delete_or_disable.yml": ("00d85d1f9ce41f74063b9f7b7c91bf4a687e04ed81e80d91f32bfe29729e1599", "5ff0edaa425af387a46dd4be36541e546a806783821e6e0655e3be48193316aa", "7595ba94-cf3b-4471-aa03-4f6baa9e5fad"),
    "rules/windows/builtin/security/win_security_disable_event_auditing.yml": ("99ac00be54aede209446f25755eda6b8a754fdf3ac4a0166b39acc881fd6abd6", "f69203c1f09936e80c590045ea9eefcfec8039d96c14921cf5592b5f302e2301", "69aeb277-f15f-4d2d-b32a-55e883609563"),
}


class SourceVerificationError(ValueError):
    pass


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def safe_path(root, relative):
    if not isinstance(relative, str) or Path(relative).is_absolute():
        raise SourceVerificationError("source path must be a relative string")
    base = Path(root).resolve()
    path = (base / relative).resolve()
    try:
        path.relative_to(base)
    except ValueError as exc:
        raise SourceVerificationError("source path escapes selected project: " + relative) from exc
    return path


def checked_bytes(root, relative, expected_hash, checked=None):
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise SourceVerificationError("invalid SHA-256 pin: " + relative)
    path = safe_path(root, relative)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SourceVerificationError("cannot read pinned source: " + relative) from exc
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise SourceVerificationError("SHA-256 mismatch: " + relative)
    if checked is not None:
        checked.add(relative)
    return data


def fixed_manifest(root, component, checked=None):
    path, expected_hash, commit = MANIFEST_PINS[component]
    result = json.loads(checked_bytes(root, path, expected_hash, checked))
    commit_key = "upstream_commit" if component == "drain3" else "commit"
    if result.get(commit_key) != commit:
        raise SourceVerificationError("fixed commit mismatch: " + component)
    return result


def load_sigma_sources(root=ROOT, checked=None):
    """Return fixed manifest and byte-verified original YAML, without parsing it."""
    manifest = fixed_manifest(root, "sigma", checked)
    if manifest.get("license") != "DRL-1.1":
        raise SourceVerificationError("Sigma rule license must be DRL-1.1")
    checked_bytes(root, "third_party/sigma/LICENSE.Detection.Rules.md", manifest["license_sha256"], checked)
    checked_bytes(root, "third_party/sigma/UPSTREAM_LICENSE", "4213ed7e21d9435b0aa0aa7d11016e6ab3e4664fa71738ff507306fadce79597", checked)
    files = manifest.get("files", [])
    if len(files) != len(SIGMA_PINS) or {item.get("path") for item in files} != set(SIGMA_PINS):
        raise SourceVerificationError("Sigma subset paths differ from reviewed pins")
    sources = {}
    for item in files:
        path = item["path"]
        expected_hash, _semantic_hash, _rule_id = SIGMA_PINS[path]
        if item.get("sha256") != expected_hash or item.get("modified") is not False:
            raise SourceVerificationError("Sigma original-file metadata changed: " + path)
        sources[path] = checked_bytes(root, "third_party/sigma/original/" + path, expected_hash, checked)
    return manifest, sources


def verify_sigma_compiled(root, manifest, checked=None):
    relative = "agentguard/data/sigma_rules.json"
    document = json.loads(safe_path(root, relative).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"component", "rules"}:
        raise SourceVerificationError("malformed compiled Sigma document")
    if document["component"] != manifest:
        raise SourceVerificationError("compiled Sigma component differs from pinned manifest")
    rules = document["rules"]
    if not isinstance(rules, list) or len(rules) != len(SIGMA_PINS):
        raise SourceVerificationError("compiled Sigma rule count differs from reviewed subset")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise SourceVerificationError("compiled Sigma rule is not an object")
        path = rule.get("upstream_path")
        if not isinstance(path, str) or path not in SIGMA_PINS or path in seen:
            raise SourceVerificationError("unknown or repeated compiled Sigma source path")
        seen.add(path)
        source_hash, semantic_hash, rule_id = SIGMA_PINS[path]
        core = {key: value for key, value in rule.items() if key not in SIGMA_EXTRA_KEYS}
        if canonical_digest(core) != semantic_hash or rule.get("id") != rule_id:
            raise SourceVerificationError("compiled Sigma semantics differ from fixed YAML: " + path)
        expected_url = "https://github.com/SigmaHQ/sigma/blob/" + manifest["commit"] + "/" + path
        if rule.get("source_url") != expected_url or rule.get("source_sha256") != source_hash or rule.get("license") != "DRL-1.1":
            raise SourceVerificationError("compiled Sigma source/attribution metadata mismatch: " + path)
        if not isinstance(rule.get("title_zh"), str) or not rule["title_zh"].strip():
            raise SourceVerificationError("compiled Sigma localized title missing: " + path)
    if checked is not None:
        checked.add(relative)
    return len(rules)


def _verify_drain(root, checked):
    manifest = fixed_manifest(root, "drain3", checked)
    if manifest.get("license_expression") != "MIT AND Apache-2.0":
        raise SourceVerificationError("Drain3 distribution license expression changed")
    if manifest["dependencies"][0]["upstream_commit"] != "16c77042c5734fa465788a386be84fc63cb68e71":
        raise SourceVerificationError("cachetools commit changed")
    for item in manifest["files"]:
        checked_bytes(root, item["path"], item["sha256"], checked)
    for item in manifest["licenses"]:
        checked_bytes(root, item["path"], item["sha256"], checked)
    copies = (
        ("agentguard/_vendor/drain3/LICENSE.txt", 0),
        ("agentguard/_vendor/cachetools/LICENSE", 1),
        ("agentguard/_vendor/drain3/LICENSE-SimpleProfiler-Apache-2.0.txt", 2),
    )
    for path, index in copies:
        checked_bytes(root, path, manifest["licenses"][index]["sha256"], checked)
    for path in manifest["local_adapters"]:
        if not safe_path(root, path).is_file():
            raise SourceVerificationError("missing declared local adapter: " + path)
    return {"id": "drain3", "commit": manifest["upstream_commit"], "source_files": len(manifest["files"]), "license_files": 6}


def _verify_camel(root, checked):
    manifest = fixed_manifest(root, "camel", checked)
    if manifest.get("license") != "Apache-2.0":
        raise SourceVerificationError("CaMeL license changed")
    for item in manifest["files"]:
        data = checked_bytes(root, item["local_path"], item["local_sha256"], checked)
        if len(data) != item["local_bytes"]:
            raise SourceVerificationError("CaMeL local byte count mismatch: " + item["local_path"])
    checked_bytes(root, "third_party/camel/LICENSE", manifest["upstream_license_sha256"], checked)
    checked_bytes(root, "third_party/camel/NOTICE", "ba416651e0906bc044aaf56b7a522f24f4fc871bba13bd4e856029d84a4e0cb5", checked)
    checked_bytes(root, "third_party/camel/adaptations.patch", "9187624131d4d0a021fc5bf07a698c55a4129945614ce19487833e0b8b04a6a9", checked)
    return {"id": "camel", "commit": manifest["commit"], "source_files": len(manifest["files"]), "license_files": 2}


def verify_catalog(root, checked=None):
    relative = "agentguard/data/components.json"
    document = json.loads(safe_path(root, relative).read_text(encoding="utf-8"))
    items = document.get("components")
    if not isinstance(items, list) or len(items) != 3:
        raise SourceVerificationError("component catalog must contain exactly three reviewed components")
    seen = set()
    for item in items:
        component = item.get("id") if isinstance(item, dict) else None
        if component not in MANIFEST_PINS or component in seen:
            raise SourceVerificationError("unknown or duplicate component catalog entry")
        seen.add(component)
        manifest = fixed_manifest(root, component)
        expected_license = manifest["license_expression"] if component == "drain3" else manifest["license"]
        expected_source = manifest.get("upstream_repository", manifest.get("source_url"))
        if item.get("commit") != MANIFEST_PINS[component][2] or item.get("license") != expected_license:
            raise SourceVerificationError("component catalog commit/license mismatch: " + component)
        if item.get("files") != manifest["files"] or item.get("source_url") != expected_source:
            raise SourceVerificationError("component catalog files/source mismatch: " + component)
        if "version" in manifest and item.get("version") != manifest["version"]:
            raise SourceVerificationError("component catalog version mismatch: " + component)
    if checked is not None:
        checked.add(relative)


def verify_sources(root=ROOT):
    checked, errors, components = set(), [], []
    for component, handler in (("drain3", _verify_drain), ("camel", _verify_camel)):
        try:
            components.append(handler(root, checked))
        except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
            errors.append(component + ": " + str(exc))
    try:
        manifest, sources = load_sigma_sources(root, checked)
        rule_count = verify_sigma_compiled(root, manifest, checked)
        components.append({"id": "sigma", "commit": manifest["commit"], "source_files": len(sources), "license_files": 2, "compiled_rules": rule_count})
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        errors.append("sigma: " + str(exc))
    try:
        verify_catalog(root, checked)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        errors.append("catalog: " + str(exc))
    return {"valid": not errors, "errors": errors, "components": components,
            "checked_file_count": len(checked), "checked_files": sorted(checked),
            "note": "Local files match reviewed commit/hash/semantic pins. Standard-library verification; no network or YAML parser. Pins are not an external signature or proof of upstream authenticity."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    result = verify_sources(args.root)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
