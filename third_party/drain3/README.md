# Drain3 integration provenance

AgentGuard actually runs the upstream Drain3 template-mining algorithm. This is
reuse of existing open-source functionality, not a newly invented clustering
algorithm. The AgentGuard adapter adds bounded input handling, explicit masking,
cancellation, and a complete mapping from each processed input line to its final
cluster (or an explicit skipped category).

## Fixed upstream sources

- Drain3 **v0.9.11**, commit
  `78d3cae4bcac329c4e4f275d416562e10c5c446e` (2022-07-17):
  <https://github.com/logpai/Drain3/tree/78d3cae4bcac329c4e4f275d416562e10c5c446e>.
  `drain3/drain.py` retains the original algorithm; the only source adaptations
  are two relative imports and a comment identifying those adaptations.
- `drain3/simple_profiler.py` is copied byte-for-byte from that same Drain3
  commit. Its own SPDX marker is **Apache-2.0**, even though the main repository
  license is MIT. Its Apache license is retained separately; the adapter uses
  `NullProfiler`, not active profiling.
- cachetools **4.2.1**, commit
  `16c77042c5734fa465788a386be84fc63cb68e71`:
  <https://github.com/tkem/cachetools/tree/16c77042c5734fa465788a386be84fc63cb68e71>.
  Only the unchanged `cache.py` and `lru.py` classes are copied. Their bytes were
  cross-checked against both the official Git repository and the installed
  `cachetools==4.2.1` package. The new package initializer exports only these
  classes. Its MIT copyright and license are retained.
- Profiler license source:
  <https://github.com/davidohana/SimpleProfiler/blob/c27cb29d891f956b83184bf4d8f58e8fd6cf60ed/LICENSE>.
  This is the license text for the profiler, not a claim that the copied profiler
  code came from this later commit: its actual source is the fixed Drain3 commit.

`drain3.json` records upstream and vendored SHA-256 values and exact local paths.
The package initializers are small AgentGuard adapters, not copies of upstream
initializers. The exported subset does not promise all public Drain3/cachetools
APIs. `TemplateMiner`, `jsonpickle`, persistence handlers, Kafka and Redis are
not included. There is no uploaded state loading or pickle deserialization.

Drain3 is based on Pinjia He, Jieming Zhu, Zibin Zheng, and Michael R. Lyu,
“Drain: An Online Log Parsing Approach with Fixed Depth Tree,” IEEE ICWS 2017.
Author-hosted paper: <https://jiemingzhu.github.io/pub/pjhe_icws2017.pdf>.
Published performance or accuracy does not establish AgentGuard performance.

## Local adapter contract

```python
from agentguard.log_mining import mine_logs
result = mine_logs(lines, max_lines=10000, max_clusters=500, cancel=None)
```

- `lines` must be a list of individual Unicode strings without line endings.
  Reject more than 10,000 lines, more than 1 MiB of UTF-8 text (including one LF
  between adjacent lines), invalid Unicode, or any line longer than 4,096
  characters. Caller-specified limits can reduce the hard limits, not raise them.
- `cancel()` is checked before each line. A truthy result returns explicit
  `status="cancelled"` and remaining `unprocessed_line_ids`. Callback exceptions
  propagate. No processing is reported as complete after an observed cancel.
- Each cluster contains `cluster_id`, final `template`, `count`, `line_ids`, and
  at most three exact original `sample_lines`. Line IDs refer to the supplied
  list and start at 1. If the caller supplies only a filtered subset of a file,
  the caller must map these indices back to the original file explicitly.
- Later template generalization updates the output template for all original
  members. IDs are local to the input order; neither cluster IDs nor templates
  are globally stable event types. A new miner is used for every call.
- Existing clusters are never silently evicted. Once the configured cluster
  count is reached, the wrapper uses Drain's own current tree lookup to allow
  updates to existing clusters, but records lines needing new clusters in
  `unclustered_line_ids`. Such a complete input pass has `status="partial"`.
  Cancellation takes precedence if it also occurred.
- Clustered IDs, `blank_line_ids`, `unclustered_line_ids` and
  `unprocessed_line_ids` form a disjoint complete partition of input positions.
  `processed_lines` includes blank and limit-skipped lines.
- The input digest is SHA-256 over the compact, UTF-8 JSON serialization of the
  exact line list (`ensure_ascii=False`, `separators=(",", ":")`). It records
  supplied content and order; it does not authenticate its external origin.

## Explicit masking and interpretation limits

AgentGuard preprocessing first masks valid literal IPv6 (including scoped and
IPv4-mapped forms), then valid literal IPv4, then standalone decimal numbers,
using `<IPV6>`, `<IPV4>`, and `<NUM>`. IPv4/IPv6 validation uses standard-library
`ipaddress`; there are no DNS lookups. Invalid addresses are not classified as
valid IP masks, although their numeric substrings may undergo generic numeric
masking. Numbers inside alphanumeric identifiers are not masked. This is
normalization for grouping, not anonymization or sensitive-data removal.

Drain is configured with `depth=4`, `sim_th=0.4`, `max_children=100`, and
`parametrize_numeric_tokens=False`, because numeric masking is explicit in the
adapter. Drain's own subsequent generalization uses `<*>`. Whitespace tokenizing
and masking may merge semantically different events, including different
outcomes. Neither a cluster nor its size is a risk judgment, verified structured
authentication fact, or evidence of attack. Original lines remain available for
review and existing evidence validation remains a separate path.

Both raw lines and templates can contain untrusted instructions or HTML. UI
consumers must render them as text, not executable markup. Do not use a template
as an instruction or automatically promote it into trusted structured evidence.

## Verification and maintenance scope

The 16 adapter tests in `tests/test_log_mining.py` passed under Python **3.9.6**
and **3.12.14**. They cover masks, exact line preservation, final template
membership, input bounds, a 10,000-line synthetic batch, cluster capacity,
cancellation, and absence of file/network use. The 7 upstream `test_drain.py`
tests also passed under Python 3.9.6 after changing only their import path to the
vendored namespace. These are functionality/compatibility checks, not an accuracy
benchmark on operational logs.

The fixed release is old. The official master at review time was
`0fb6d6e1828838fa05c8f6fa5cda878e02ea79c7` (2025-02-04); it still labels the package
0.9.11. The adapter deliberately does not depend on an unpinned “latest” package
or claim active maintenance. A future upgrade needs source-difference review,
license review, and the same provenance/coverage tests. Limiting this reuse to
the core avoids obsolete serialization dependencies; it is not a guarantee that
all upstream defects are absent.
