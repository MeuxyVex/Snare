# Offline findings

Snare records evidence for each finding. A finding describes an observation or
a difference in the available data. Confirm its significance using the run's
profile, collection settings, and evidence before drawing conclusions.

| Type | Observation |
| --- | --- |
| `access.cross_process` | A recorded handle-open event grants access to another process, or a Volatility snapshot shows read or write rights absent from the corresponding reference inventory. Snapshot findings link to the captured handle and describe its granted rights. |
| `driver.new` | A named driver object appears in a recorded driver scan with no matching name or service key in the corresponding reference scan. The finding links to the original pool scan observation. |
| `memory.image_changed` | The recording reports a change in a module image. The cause is unknown. |
| `memory.private_executable` | A process image covered by the reference has another private region with executable protection. The comparison matches by image name, region size and base protection. Legitimate code generators can create these regions. |
| `memory.watch_changed` | Comparable digests for a named memory watch differ across recorded captures. The finding carries both hashes, the byte width and the observed timeline reference. |
| `memory.watch_transition` | The digest of a named watch with the same byte width differs between consecutive captures in one recorded session. Both timeline rows are linked. |
| `network.suspicious_upload` | An additional recorded outbound flow exceeds the offline byte threshold of 1 MiB. Large reference flows match by destination IP, destination port, and protocol when available. This rule alone does not determine whether the transfer was unauthorized. |
| `network.suricata_alert` | One more Suricata alert occurrence was recorded for the same rule generator, signature ID, source IP, destination IP, destination port, and protocol. Snare reports it as informational and preserves the engine's classification and severity for review. |
| `process.new` | One more occurrence of a named process was recorded in the selected snapshot than in the reference inventory. Process IDs and timestamps are outside the match. |
| `module.new` | One more occurrence of a named module was recorded for a process image. Comparison uses the process name, module name and recorded path. It does not identify how a module was loaded. |
| `kernel.module_new` | One more occurrence of a named kernel module appeared in a recorded loaded-module inventory. Comparison uses the module name and recorded path. Review the observation with the capture configuration and other evidence. |
| `module.version_new` | A complete PE product version appears for a named module with known versions in the reference. The match uses scope, process image when available, and module name. The version does not establish binary identity or integrity. |
| `file.hash_changed` | A captured Windows file path has a SHA-256 value absent from that path in the reference inventory. Path matching treats case and slash direction as equivalent. |
| `file.pe_sections_changed` | An inspection has added, removed, or changed executable sections relative to a uniquely identified reference image at the same Windows path, PE format, and machine type. The finding lists both file hashes and the changes, and links to the observed inspection. |

Inventory findings are informational. Compare inventories taken at a similar
point in equivalent sessions. If the reference timeline contains no named rows
of an inventory kind, Snare suppresses that kind of finding. Missing module
names are skipped. Windows names and paths match without distinguishing case,
and slash direction does not affect paths. Missing paths can change the match.
The version rule reports a distinct added version once per module identity.

To inspect the recorded evidence, follow a `timeline#N` reference in an HTML
report. The number identifies a zero-based row in the observed timeline.

## JSON contract

Each recorded run stores an array of findings in `findings.json`. The
[v1 schema](../schemas/finding.schema.json) describes one finding. Its
`target` and nullable `destination` carry details defined by the finding
type. The type list above describes the values emitted by Snare today.

```sh
uv run --locked snare schema diff v1 current
uv run --locked snare schema diff v1 candidate.schema.json
```

The comparison reports changed JSON Pointers and exits with status 1 when
there is a structural difference. It ignores documentation annotations and
ordering of values in `required`, `enum`, and `type` arrays. Structural
changes require review even when they may preserve compatibility. The check
compares documents directly, without resolving external references.
[JSON Schema annotations](https://json-schema.org/understanding-json-schema/reference/annotations)

## Explain behaviour labels

Offline profiles apply their first matching rule to an unlabeled finding.
A rule selects a finding type and may also constrain a module name or
recorded `target` and `destination` fields:

```yaml
when:
  type: memory.image_changed
  module: DemoGame.exe
  target:
    pid: 42
means: memory_patch
```

The module selector matches without distinguishing case. Target and
destination selectors require exact scalar values. A null selector requires
the field to be present with a null value. Quote YAML strings where needed
to distinguish them from numbers, booleans and null.

```sh
uv run --locked snare profile explain profile.yaml "runs/<run_id>/findings.json"
```

The command shows the recorded label and the rules that match the supplied
profile, in order. The first listed rule is the one that would label an
unlabeled finding. The output describes the supplied profile and leaves the
saved findings intact.
