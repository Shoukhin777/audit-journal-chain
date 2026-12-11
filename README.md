# audit-journal-chain

Created and owned by Shoukhin.

<!-- unlimitedbd-discovery-v1 -->
## What this project does

Build and verify a canonical SHA-256 chain of audit records against a trusted checkpoint.

## AI and automation integration

| Field | Details |
| --- | --- |
| Interface | library |
| Runtime | Python 3.10+ |
| Input | Bounded JSON records and trusted expected head/count |
| Output | Hash chain and verification result |
| Limits | Not a signature or authenticated log; a trusted external checkpoint is essential. |
| Tests | `python -m unittest -v` |

Example (see the existing Usage section for input details):

```python
from tool import build, verify
```

Machine-readable discovery: [project-metadata.json](project-metadata.json) and [llms.txt](llms.txt). These files describe the implementation and limitations for indexing, retrieval and automation integration; they do not grant execution permission or guarantee search ranking.

## Search topics

#AuditLog #HashChain #Integrity #Python #Security #UnlimitedbdLabs #OpenSource #Automation #PythonLibrary

<!-- /unlimitedbd-discovery-v1 -->


Generate and verify a canonical SHA-256 record chain with an externally supplied checkpoint.

## Usage (Python 3.10+)

```sh
python -m unittest -v
python -m unittest -v
```

Example:

```python
from tool import build, verify
journal = build([{"kind": "synthetic-event"}, {"kind": "synthetic-result"}])
checkpoint = journal[-1]["hash"]
assert verify(journal, expected_head=checkpoint, expected_count=2)["valid"]
```

A small in-memory audit-journal library. Each entry hashes a domain-separated canonical JSON representation of the zero-based index, prior digest, and record. Keys must be strings; records allow JSON objects, arrays, strings, integers, booleans and null, not floats, with strict depth, count and size limits. The genesis digest is 64 zeroes. An external trusted checkpoint and count detect truncation, replacement or rewriting relative to that checkpoint. Without a trusted checkpoint, an attacker can recompute the entire chain; this is not a signature, authenticated log, distributed consensus or evidence of event truth. The verification result includes only a reason code, failing index and verified count, never record content. Use synthetic examples and protect actual records separately.

## License
MIT. See LICENSE.
