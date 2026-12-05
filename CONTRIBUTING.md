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

## Fuzz saved evidence parsers

Run the portable seed and mutation checks on Windows or Linux:

```sh
uv run --locked python fuzz/run.py --smoke
```

For the [Atheris](https://github.com/google/atheris) campaign on Linux with
Python 3.13, run the three targets in separate processes. This example runs
each target for 24 hours in parallel and leaves the generated artifacts in a
dedicated temporary directory:

```bash
work="$(mktemp -d)"
pids=()
for target in events findings profile; do
  uv run --locked --python 3.13 --with atheris==3.1.0 python fuzz/run.py "$target" \
    -max_total_time=86400 -timeout=10 -artifact_prefix="$work/$target-" \
    > "$work/$target.log" 2>&1 &
  pids+=("$!")
done
failed=0
for pid in "${pids[@]}"; do
  wait "$pid" || failed=1
done
printf '%s\n' "$work"
exit "$failed"
```

Each target starts from an existing synthetic fixture and calls the production
reader. The harness treats documented input rejection as a normal outcome
and lets other exceptions fail the run. Keep generated corpora and failures
outside the checkout. The Ubuntu CI job exercises each target in a short campaign.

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

## Run the offline CLI in a container

Build the Python distributions first. Export the locked runtime dependencies,
then build the non-root image:

```sh
uv export --locked --no-dev --no-emit-project --output-file dist/runtime-requirements.txt
docker build --file Containerfile --tag snare:offline .
docker run --rm --network none --read-only snare:offline doctor
```

To render a report from a saved session, set `run_id` to its directory name:

```sh
docker run --rm --network none --read-only --mount "type=bind,source=$(pwd)/runs,target=/evidence,readonly" snare:offline report run "/evidence/$run_id" > report.html
```

The image contains the Python CLI. Acquisition tools and libvirt stay on the
analysis host. CI is configured to build a Linux x86-64 OCI archive and check
a recorded replay with networking disabled. A successful run makes the
archive and its checksum available in the `snare-oci-image` workflow artifact.
