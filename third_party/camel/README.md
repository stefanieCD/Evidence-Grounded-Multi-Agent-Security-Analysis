# CaMeL capability primitives in AgentGuard

Official repository: https://github.com/google-research/camel-prompt-injection

Pinned commit: `f083b6b396399d3b3c7f2ddaf613a5945eaf32d8` (2025-06-20).

Paper: [Defeating Prompt Injections by Design, v2](https://arxiv.org/abs/2503.18813v2).

This is a derivative of five capability-module source files under Apache-2.0, not a reproduction of the complete CaMeL defense. Preserve the included LICENSE, NOTICE, provenance manifest, modification notices, and patch when distributing it. The official README identifies the full implementation as a research artifact, warns of possible bugs, and does not promise maintenance or production security.

## Actual reuse and compatibility

`agentguard/_vendor/camel/` retains the original source-union and reader-intersection dependency-walk algorithms. Python 3.10-specific union/type-alias syntax and `typing_extensions.Self` are adapted for Python 3.9. The full interpreter, provider SDKs, AgentDojo dependency, and unused trust helpers are excluded. This subset adds no third-party runtime dependency.

`PROVENANCE.json` records each original file and SHA256 alongside the local file and SHA256. `adaptations.patch` is the exact unified diff from the pinned official files. The original five files total 7,524 bytes; adapted copies total 7,888 bytes, excluding the AgentGuard wrapper and license material.

## Host integration

```python
from agentguard.capabilities import mint, combine, authorize, public

# Called after the host has registered these evidence IDs and kinds.
auth_cap = mint("E001", "auth")
config_cap = mint("E002", "config")
assert authorize(auth_cap, "log")
assert not authorize(auth_cap, "config")
combined = combine([auth_cap, config_cap])
assert authorize(combined, "critic")
assert not authorize(combined, "log")
audit_view = public(combined)
```

- Auth and batch event evidence (`kind="auth"` / `"event"`) permit `log`, `critic`, and `reporter`; config evidence permits `config`, `critic`, and `reporter`. Bounded host identifiers such as `E001` and `L000001` are accepted.
- Combining evidence preserves all sources and intersects its permitted readers. Empty inputs authorize nobody. Forwarding does not reset restrictions.
- `mint` is a trusted host helper, not an agent-callable tool. The host must check the real evidence registry before minting. Model-returned kinds, identities, source labels, capabilities, and permissions cannot supply that authority.
- Before each tool response, check the reader against host-created capabilities. For each finding, validate evidence IDs and compute a fresh combination from their host registry entries. Unknown IDs must fail before combination.
- `public()` produces deterministic, detached JSON for audit binding and display. There is deliberately no JSON-to-capability loader. Changing that display JSON cannot grant authority.
- This is a logical boundary inside trusted Python code. It does not isolate malicious Python extensions or establish source authenticity, confidentiality of model provider transport, or the full CaMeL security theorem. This adapter does not import the upstream default trust policy.

## Validation

Run `python -m unittest tests.test_capabilities -v`. Tests cover exact role boundaries, source union, reader intersection, associativity/commutativity/idempotence, repeated forwarding, empty provenance, model JSON rejection, immutable host wrappers, bounded aggregation, upstream public identity/cycle behavior, and vendor hashes.

For the packaged executable, include the parent `agentguard/_vendor/__init__.py` and this license/provenance directory in the package distribution. The parent package and product integration are maintained by the main application owner.
