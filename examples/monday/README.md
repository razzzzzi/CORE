# Monday experiment (checklist)

A runnable checklist version of the monday_experiment idea: freeze a
prep stage, then execute exactly what prep predicted. Docs only —
no code runs from this folder.

1. Bootstrap a virgin root and verify it:
   `python -m core3 bootstrap --root <dir>` then
   `python -m core3 verify --root <dir> --json` (expect `ok: true`).
2. Retrieve the need for your block (text first, boosts second):
   `python -m core3 get "<need>" --k 3 --json`. Read the score
   components; a high total with near-zero `text` is a bad match.
3. Optionally ask the predictor — cold by design: a fresh root has
   no `predictor.json`, so `predict` returns `mode=search` honestly
   until trained (`python -m core3 train 1.2.1 1.1.1`).
4. Execute against the matched entry's workflow/tools, then run its
   acceptance gate. The gate is the verdict, not your claim.
5. Record what was actually consumed vs predicted (`d < 1` always):
   `python -m core3 measure --predicted A,B --consumed A,B --json`.
6. If the block taught something reusable: sign a new entry, `put`
   it, regenerate the index (`python -m core3 index`), and confirm
   `get` finds it.

Full protocol: `docs/WORKFLOW.md` and
`examples/work-packages/WORKFLOW.json`.
