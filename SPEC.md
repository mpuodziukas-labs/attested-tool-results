# Spec

Goal: accept a tool result in an agent transcript only when its signed receipt is valid, fresh, unseen and tied to a call the agent actually issued. Every other receipt is rejected with a named reason.

Inputs: a recorded transcript (`cases.jsonl` holds the labeled cases); receipts carrying a signature, nonce, timestamp, tool, args hash and result hash. All data is synthetic.

Outputs: one row per case with its outcome as labeled; `mutants killed K/K`; command line exit codes as documented in the README.

Invariants: a forged signature, a result swapped after signing, a replayed or stale receipt, a spoofed output for a call never made, an args or tool mismatch, a missing receipt, clock skew and garbage input are each rejected, and a verifier error fails closed.

Limits: it does not check that a signed answer is true, does not cover a compromised runner that holds the key, and does not bind sessions across transcripts. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | every labeled case gives its expected outcome |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each removed defense turns the tests red, exit 0 only when all are killed |
| results block | `make check` | the README results table equals what `report.py` prints from the code |
