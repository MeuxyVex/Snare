# Contributing to Snare

Use [ROADMAP.md](ROADMAP.md) to choose a task with completed dependencies.
Keep each pull request focused on one task and describe how you verified it.

Install [uv](https://docs.astral.sh/uv/) and use Python 3.11 or newer.

```sh
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy --strict
uv run pytest
```

Use synthetic fixtures for tests. Keep samples, guest captures, memory dumps,
license keys, and credentials out of the repository. Follow the
[roadmap's lab safety rules](ROADMAP.md#1-hard-rules-never-break-these)
when working on features that handle samples.

## Build the Python distributions

Use an empty output directory so the checker can identify the exact pair:

```sh
uv build --out-dir dist
uv run --no-project python scripts/check_distribution.py dist
```

The checker validates the wheel and source archive metadata and writes
`SHA256SUMS`. On a tagged CI run, `v<version>` must match Snare's package
version. A tag or a manual CI run makes the verified files available in the
`snare-python-dist` workflow artifact after the test matrix passes.

The source archive contains Snare's Python package and build metadata.
Keep a checkout for the development test suite and the lab configuration
examples.
