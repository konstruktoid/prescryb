# prescryb

Instructions for any coding agent, and human contributors. `CLAUDE.md` only
imports this file, so make every content change here.

MCP server for CVE/config remediation orchestration: SSH inventory, OSV/NVD
lookups, CIS/DISA STIG-mapped Ansible playbook suggestions. Suggest-only —
`prescryb` never mutates the target host; every tool is read-only or pure
text/data generation. See `README.md` for the full tool list and design
rationale before making behavioral changes.

## Layout

- `src/prescryb/server.py` — MCP server entrypoint, tool registration.
- `src/prescryb/ssh.py` — SSH inventory (paramiko), no password args ever.
- `src/prescryb/cve.py` — OSV.dev matching.
- `src/prescryb/advisories.py` — NVD lookups.
- `src/prescryb/epss.py` — EPSS exploit-probability scores from FIRST.org.
- `src/prescryb/compliance.py` — CIS/DISA STIG topic mapping via GitHub API.
- `src/prescryb/cce.py` — NIST CCE lookups, read from the JSON exports in
  `konstruktoid/cce-web`.
- `src/prescryb/attack.py` — MITRE ATT&CK technique/mitigation mapping,
  keyed to the same topic slugs as `compliance.py`.
- `src/prescryb/playbook.py` — Ansible playbook rendering.
- `src/prescryb/models.py` — shared data models.
- `src/prescryb/docs.py` — RAG-style local-document search (`LOCAL_DOCS_DIR`,
  gitignored); embeddings computed locally, never sent over the network.

## Required checks

Every change to `src/` or `tests/` must pass all of these before you
consider the work done — run them yourself, don't just describe them:

```console
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pytest
```

Fix reported issues in the code rather than suppressing them (`# noqa`,
`# type: ignore` or ty equivalents) unless the suppression is narrowly
justified with a one-line comment explaining why the check is a false
positive. Do not weaken `pyproject.toml` lint/type config to make a failure
go away.

A change that adds behavior, fixes a bug, or changes a public interface
needs a test per the `python-testing` skill below; if none was added, say
why. `.github/workflows/lint.yml` runs all four checks above (plus
`pip-audit`) on every push/PR — see `README.md` "Development".

## Agent skills and instructions

Skills live in `.agents/skills/`, with `.claude/skills/<name>` symlinked to
each so Claude Code still discovers them. Both are vendored from
[konstruktoid/agent-instructions-skills](https://github.com/konstruktoid/agent-instructions-skills)
and carry the upstream commit in a header comment — re-vendor rather than
editing them locally.

- `python-secure-coding` / `python-testing` — extend the ruff/ty baseline in
  `instructions/python_coding_instructions.md`, which is the source of truth
  for it. Consult them before changing anything under `src/`.
- `github-actions-security` — applies to `.github/workflows/**`, to any `action.yml` or
  `action.yaml`, to a workflow that calls a reusable workflow, and to `.github/dependabot.yml`
  entries for the `github-actions` ecosystem. Routing it at workflows alone would let a change
  to any of the others skip the action-pinning, least-privilege, trigger, runner, and
  supply-chain checks.

## Conventions

- Python >=3.12, managed with `uv` (`uv sync`, `uv run ...`).
- No secrets/passwords ever flow through MCP tool arguments (see README
  "SSH auth model") — keep new tools consistent with that.
- Keep `prescryb` suggest-only: new tools must not execute or apply anything
  on the target host.
