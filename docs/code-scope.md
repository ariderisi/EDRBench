# Selected source modules — review edition

This candidate portfolio extract contains original files from the EDRBench academic research framework, selected for their non-operational data management and evidence integrity responsibilities. It is not a full framework distribution. Publication remains subject to authorization and privacy/licensing review.

## Included components

- `src/edrbench/models.py`, `outcome_models.py`, `run_types.py`: typed metadata and outcome models.
- `src/edrbench/storage/run_store.py`: validated metadata persistence and atomic file replacement.
- `src/edrbench/artifact_manifest.py`: deterministic SHA-256 artifact inventory and verification.
- Supporting package initializers and original unit tests for persistence and manifest integrity.

## Verification

The selected storage and manifest suites ran successfully in a separate Linux environment using Python 3.13.5 and Pydantic 2.13.5 (83 tests). This is not a runtime verification of the full EDRBench laboratory. The original model-test file is included as a fixture dependency; one of its tests imports an omitted framework component and is not part of the supported test command.

In PowerShell, from the extract root with Python 3.13 and Pydantic 2 available:

```powershell
$env:PYTHONPATH = Join-Path (Get-Location).Path "src"
python -m unittest tests.unit.test_run_store tests.unit.test_artifact_manifest
```

Dependencies: `requirements-portfolio.txt`. Two empty test package initializers were added for reliable imports; original Python files were copied without modification. No operational evasion implementations, original experimental data, VM configurations or executables are included. No new license is assigned by this extract.

### Cross-Platform Verification

| Environment | Python | Tests Passed |
| --- | --- | --- |
| Linux | 3.13.5 | 83/83 |
| Windows | 3.13.3 | 83/83 |

Windows verification performed on December 2, 2026.

- Pydantic: 2.14.4
- Execution time: 1.676 seconds
- Result: PASS

These results apply exclusively to the selected storage
and artifact integrity unit tests.
