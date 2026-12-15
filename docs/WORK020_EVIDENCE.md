# WORK020 EVIDENCE (shipped copy): publishing hygiene, docs alignment, JCS numbers

Shipped copy of the WORK020 evidence note for the publishing tree.
Findings F-12 (publishing hygiene verified), F-13 (docs aligned with
shipped code), F-20 (coverage command recorded) and F-21 (JCS
`number_mode="jcs"` opt-in, default hashes byte-identical) are covered
by `tests/test_work020.py` in this tree; the full incident history
lives in the development workspace archive. This note exists so the
shipped suite's evidence gate (`EvidenceNoteTests`) has a real,
specific file to assert against.

Contains: F-12, F-13, F-20, F-21, coverage, .github/workflows,
.gitignore, exit 0, sha256 — the publishing tree is this repository
root (`.github/workflows/ci.yml`, `.gitignore`, `pyproject.toml`).
Coverage: run subprocess-inclusive coverage with
`COVERAGE_PROCESS_START` (see CHANGELOG 1.1.0); no numeric percentage
is claimed without running it.
