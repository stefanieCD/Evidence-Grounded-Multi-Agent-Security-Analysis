"""Host-created evidence capabilities derived from the official CaMeL primitives.

This is a limited capability-module adaptation, not the CaMeL interpreter or
its security proof. Model-returned JSON is never an authorization object.
Callers must mint from registered evidence and recompute finding capabilities
from validated evidence IDs; do not accept model-supplied source/reader fields.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable

from ._vendor.camel import Capabilities, get_all_readers, get_all_sources
from ._vendor.camel.readers import Public
from ._vendor.camel.sources import Tool


SCHEMA = "camel-capabilities-derived-v1"
READERS = MappingProxyType({
    "auth": frozenset({"log", "critic", "reporter"}),
    "event": frozenset({"log", "critic", "reporter"}),
    "config": frozenset({"config", "critic", "reporter"}),
})
WINDOWS_READERS = frozenset({"windows", "process", "network", "correlator", "critic", "reporter"})
KNOWN_READERS = frozenset().union(*READERS.values(), WINDOWS_READERS)
MAX_COMBINE_INPUTS = 10000
_HOST_TOKEN = object()


@dataclass(frozen=True)
class _Value:
    metadata: Capabilities
    dependencies: tuple = ()

    def get_dependencies(self, visited_objects=frozenset()):
        return self.dependencies, visited_objects | {id(self)}


class Capability:
    """Opaque, immutable host object. ``public`` returns its display-only JSON."""

    __slots__ = ("_value",)

    def __init__(self, value, token=None):
        if token is not _HOST_TOKEN:
            raise TypeError("授权对象必须由宿主依据已登记证据创建")
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name, value):
        raise AttributeError("授权对象不可修改；派生结果应使用 combine")


def _create(sources_set, readers_set):
    return Capability(_Value(Capabilities(sources_set, readers_set)), _HOST_TOKEN)


def _require(cap):
    if type(cap) is not Capability:
        raise TypeError("不接受模型 JSON 或序列化字典作为授权对象")
    return cap._value


def mint(evidence_id: str, kind: str) -> Capability:
    """Called by the host after registering evidence; never exposed as a tool."""
    if (not isinstance(evidence_id, str) or not 1 <= len(evidence_id) <= 200
            or evidence_id.strip() != evidence_id
            or any(ord(char) < 32 or ord(char) == 127 for char in evidence_id)):
        raise ValueError("证据 ID 应为非空、无控制字符的宿主标识")
    if not isinstance(kind, str) or kind not in READERS:
        raise ValueError("授权仅支持 auth、event 或 config 证据")
    source = Tool(tool_name=kind, inner_sources=frozenset({evidence_id}))
    return _create(frozenset({source}), READERS[kind])


def mint_scoped(evidence_id: str, kind: str, readers) -> Capability:
    """Host-only Windows or traffic grant; task scope is checked before minting.

    This function is never a model tool or a deserializer. The caller derives
    the reader set from its validated case, never from generated JSON.
    """
    if (not isinstance(evidence_id, str) or not 1 <= len(evidence_id) <= 200
            or evidence_id.strip() != evidence_id
            or any(ord(char) < 32 or ord(char) == 127 for char in evidence_id)):
        raise ValueError("证据 ID 应为非空、无控制字符的宿主标识")
    if kind not in ("windows_record", "traffic_record") or not isinstance(readers, (set, frozenset, tuple, list)):
        raise ValueError("作用域授权仅支持宿主 Windows/流量记录与明确读者集合")
    if not readers or any(not isinstance(reader, str) or reader not in WINDOWS_READERS for reader in readers):
        raise ValueError("Windows 读者超出宿主允许范围")
    source = Tool(tool_name=kind, inner_sources=frozenset({evidence_id}))
    return _create(frozenset({source}), frozenset(readers))


def combine(caps: Iterable[Capability]) -> Capability:
    """Union origins and intersect readers using the upstream algorithms.

    Flatten each result so repeated forwarding cannot construct an unbounded
    recursive dependency graph. Empty inputs have no authorized readers.
    """
    dependencies = []
    for cap in caps:
        if len(dependencies) >= MAX_COMBINE_INPUTS:
            raise ValueError("单次合并的授权对象过多")
        dependencies.append(_require(cap))
    if not dependencies:
        return _create(frozenset(), frozenset())
    derived = _Value(Capabilities(frozenset(), Public()), tuple(dependencies))
    sources_set, _ = get_all_sources(derived)
    readers_set, _ = get_all_readers(derived)
    if not sources_set or isinstance(readers_set, Public):
        # Public is only the upstream intersection identity, not a grant that
        # can be created through this host adapter.
        return _create(sources_set, frozenset())
    return _create(sources_set, readers_set)


def authorize(cap, reader) -> bool:
    """Fail closed on display JSON, unknown roles, and missing provenance."""
    if type(cap) is not Capability or not isinstance(reader, str) or reader not in KNOWN_READERS:
        return False
    value = cap._value
    return bool(value.metadata.sources_set) and reader in value.metadata.readers_set


def public(cap: Capability) -> dict:
    """Stable JSON for audit binding/display; intentionally has no inverse API."""
    value = _require(cap)
    sources = [{"evidence_id": evidence_id, "kind": source.tool_name}
               for source in value.metadata.sources_set
               for evidence_id in source.inner_sources]
    return {"schema": SCHEMA,
            "sources": sorted(sources, key=lambda item: (item["evidence_id"], item["kind"])),
            "readers": sorted(value.metadata.readers_set)}
