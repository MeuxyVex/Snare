# Synthetic detector fixtures

Use this dataset to test code that consumes normalized Snare events. All events
are fabricated. `observed.jsonl` starts with the same baseline events and adds a
cross-process read handle, an image integrity change and an outbound flow. The
network destination is from the documentation address range.

`expected-findings.json` describes the target results for these inputs. A
`timeline#N` reference in this fixture uses a zero-based index into
`observed.jsonl`. A changed image is represented as a generic integrity finding
because these events provide no evidence about how the change happened.

The tests verify the fixture contracts, evidence references and the findings
produced by the offline observation rules. Use a new version directory for
incompatible changes to the fixture format.

From the checkout, compare the synthetic timelines without starting a VM:

```sh
uv run snare timeline diff tests/fixtures/detectors/v1/baseline.jsonl tests/fixtures/detectors/v1/observed.jsonl
```

The expected output is three JSONL rows in observed order. The command matches
events on source, kind, and their exact data. Timestamps do not affect
matching, and repeated events are counted. Run-specific data such as PIDs can
differ between real runs. This command reports event differences without
classifying them as findings.

To view the fixture findings in a browser, generate an HTML report:

```sh
uv run snare report render tests/fixtures/detectors/v1/expected-findings.json > report.html
```

Open `report.html` locally. Use `--metadata PATH` to include a compatible
`metadata.json` from a run. Add `--timeline tests/fixtures/detectors/v1/observed.jsonl`
to link timeline references to the recorded events within the same page.
File evidence stays as text.

To produce findings from the timelines and render them directly:

```sh
uv run snare timeline analyze tests/fixtures/detectors/v1/baseline.jsonl tests/fixtures/detectors/v1/observed.jsonl --format html > report.html
```

Omit `--format html` to emit JSON. The rules look for cross-process handles
with read or write permissions, recorded image integrity changes, and outbound
flows above 1 MiB. These observations can occur during normal activity.
Confidence describes the match to the rule. The rules require usable fields
in the normalized event and skip other events. Evidence uses positions in the
complete observed file.

The HTML view embeds the referenced events automatically. Click a
`timeline#N` link to see its timestamp, source and payload.

To save this comparison in the [run directory layout](../../../ROADMAP.md#run-directory-layout-contract-between-all-components),
run the following from the checkout. Then list the saved runs or open a report:

```sh
uv run snare timeline save-run tests/fixtures/detectors/v1/baseline.jsonl tests/fixtures/detectors/v1/observed.jsonl --metadata tests/fixtures/detectors/v1/metadata.json
uv run snare runs list
uv run snare report run runs/20261120-120000-cheat-a1b2c3d4 > report.html
```

The save command uses the observed run ID and refuses to overwrite an existing
folder. Use `--runs-dir` to choose a separate directory for additional runs. The
report reads `metadata.json`, `findings.json`, and `timeline.jsonl`. All three
commands work without a running VM.

Add a note to the third event in the saved timeline and regenerate its report:

```sh
uv run snare marker add runs/20261120-120000-cheat-a1b2c3d4 "Review this observation" --event 2
uv run snare marker timeline runs/20261120-120000-cheat-a1b2c3d4
uv run snare report run runs/20261120-120000-cheat-a1b2c3d4 > report.html
```

Notes are saved separately in `markers.jsonl`, using the selected event's
timestamp. Existing evidence references keep their original positions.
The annotated view prints events and notes in timestamp order. At equal
timestamps, it shows the recorded events before the notes.

To view the saved run in the local dashboard, run `uv run snare dashboard` and
open **http://127.0.0.1:8765**. Click the run ID to open the report with its
evidence and notes. The dashboard reads the same folder as `runs list` and can
display results on Windows without starting the lab.

Once you have two saved runs, select a reference run and a compared run on the
dashboard and choose **Compare**. To get the same groups in JSON, use
`uv run snare compare PATH_TO_REFERENCE_RUN PATH_TO_COMPARED_RUN`.

Findings match on type, severity, target, destination, and behaviour. Run-local
IDs, timestamps, confidence scores, and evidence references are ignored when
matching. Repeated findings are counted separately. Open each run's report to
inspect its original evidence.

The comparison also previews the first 12 events in each saved timeline.
Times are relative to the first event in each run. The destination comparison
uses all recorded outbound flow events, including events beyond the preview.
It lists observed addresses from the data and does not classify their intent.

The YAML [demo profile](v1/profile.yaml) labels the synthetic integrity finding.
Validate it or apply it during offline analysis:

```sh
uv run snare profile check tests/fixtures/detectors/v1/profile.yaml
uv run snare timeline analyze tests/fixtures/detectors/v1/baseline.jsonl tests/fixtures/detectors/v1/observed.jsonl --profile tests/fixtures/detectors/v1/profile.yaml
```

Rules match a finding type and optionally its target module, compared without
distinguishing case. The first matching rule supplies a label for an unlabeled
finding. The label expresses the profile's interpretation of the existing evidence.
Use the same `--profile` option with `timeline save-run` to keep labels in the
saved findings and report. The [JSON Schema](../../../schemas/profile.schema.json)
describes this format. Quote version strings such as `"1.0"`.
