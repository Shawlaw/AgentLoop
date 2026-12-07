# AgentLoop

AgentLoop is a Python project for processing authorized GitHub Issue tasks in public repositories. This bootstrap provides the Issue Task v1 fixture suite and a read-only contract check. Live execution defaults to disabled and merges require manual action.

## Verify the contract

Use CPython 3.14.3 on Windows x64 or Linux x64. Install the pinned verification dependencies in an isolated virtual environment, then run the verifier.

```text
python -m venv .venv
```

With that environment active, run:

```text
python -m pip install --require-hashes --only-binary=:all: -r requirements-contract.txt
python contracts/issue-task/v1/verify_contract.py
```

The bundled Issue Task 1.0.0 manifest has SHA-256 `bdaff671c15819434da84adce211ec20ffad945ab4de9ec4d433c95e3ec61240`. UpstreamSync maintains the contract. The manifest identifies the bootstrap snapshot. A published upstream commit must be verified and pinned before external integration.
