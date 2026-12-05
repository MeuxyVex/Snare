# Analyze a recorded session offline

Try the import from a Snare checkout on Windows using synthetic exports. The
import reads existing Volatility JSON inventories, Zeek JSON logs, Suricata
EVE logs, and static file fingerprints.

```powershell
$runs = Join-Path ([System.IO.Path]::GetTempPath()) ("snare-recorded-" + [guid]::NewGuid())
uv run --locked snare runs import-recording tests/fixtures/recorded-session.toml --runs-dir "$runs"
uv run --locked snare dashboard --runs-dir "$runs"
```

Open the dashboard address printed by Snare and select the imported run. Its
report shows eight findings covering process and module differences, a private
executable region, a changed file fingerprint, and network observations.
Open the evidence links to see the corresponding timeline
rows. See the [finding definitions](findings.md) when interpreting results from
real sessions.

Use **Timeline** in the report to browse all observations or jump to a
specific event index. Filter by event source, exact event kind, or PID to
narrow the view while retaining original evidence indices. Open **Network
indicators** to see DNS, HTTP, outbound IP, and TLS observations with links
to their source rows and the JSON export.

Use **Processes** to search saved memory snapshots by image name or PID.
The view uses the capture timestamp and process identity to link available
parent, module, and memory region observations. The first observation in
each available group links back to the timeline.
Select the process name to browse all modules or memory regions from that
capture. Each row preserves its original timeline evidence index.

After copying a run, use `uv run --locked snare runs verify "runs/<run_id>"` to
check that its saved files can be parsed and its finding references resolve.
The verification reads the metadata, timeline, findings, and any marker file.
It checks for the presence of other referenced files without reading them.
The command exits with status 1 if it encounters an issue.

To confirm a transfer byte for byte, save a fingerprint from the original run
before copying it. Keep the fingerprint with your transfer notes.

```powershell
uv run --locked snare runs fingerprint "runs/<run_id>" |
    Set-Content -Encoding utf8 -LiteralPath fingerprint.json
uv run --locked snare runs fingerprint "copied-runs/<run_id>" --against fingerprint.json
```

This compares the saved metadata, timeline, findings, and optional markers.
The comparison lists missing, changed, and added files and exits with status
1 when any differ. Verify against a fingerprint you obtained from the
original run.

### Sign a transferred run fingerprint

With Cosign 3.1.6 and a local Cosign key pair, sign the fingerprint file
created above and verify it on the receiving machine:

```powershell
uv run --locked snare runs sign-fingerprint fingerprint.json --key owner.key --bundle fingerprint.sigstore.json
uv run --locked snare runs verify-signature "copied-runs/<run_id>" fingerprint.json --key owner.pub --bundle fingerprint.sigstore.json
```

Keep the private key on the signing machine. Provide its passphrase to
Cosign through `COSIGN_PASSWORD` in the signing session. On the receiving
machine, obtain the trusted public key through an independent channel.
Transfer the exact fingerprint bytes along with the bundle and the run.
You can use `--cosign` to select an installed executable.

Snare uses a local-key bundle and verifies the signature before computing
the transferred run's hashes. A signature failure appears on stderr.
With a valid signature, the JSON output lists changed, missing and added
normalized run files, and the command returns exit code 1 for a mismatch.
The trusted public key is the sole trust anchor for this workflow.
[Sigstore blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/)

Choose **Verify evidence** in the dashboard report to see unresolved references.
Choose **Download HTML** to keep a standalone report with its timeline evidence.
**Network observations** lists outbound destination IPs, DNS questions and
answer IPs, HTTP hosts, TLS names and fingerprints, and recorded Suricata
alerts when those values are present. Each table shows the first 20 distinct
values in timeline order, the observation count for each value shown, and a
link to its first event. Use the dashboard or indicator export to inspect more
values. The report can show observations even when the comparison found no
differences.

**Recorded flows** shows the first 20 flows in timeline order, including inbound
and unclassified traffic. The table displays the originator and responder
addresses, ports when available, and recorded byte counts for each endpoint.
Follow a row's evidence link to its original timeline record and Wireshark
filter when both endpoints and ports are available for TCP or UDP. In the
dashboard report, **Browse flow events in the timeline** opens the full list.

For each outbound destination shown, the report sums the recorded bytes sent
and gives the number of flows with a byte count out of the total. The same
destination can have measured and unmeasured flows. An unavailable total means
all flows for that destination lack a valid count. Use **First flow with byte
count** when the first event for the destination lacks a measurement.

From the CLI, pass the directory printed by `snare runs import-recording`
to `snare report run`:

```powershell
$run = Get-ChildItem -LiteralPath "$runs" -Directory | Select-Object -First 1
uv run --locked snare report run "$($run.FullName)" |
    Set-Content -Encoding utf8 -LiteralPath "$runs/report.html"
Invoke-Item -LiteralPath "$runs/report.html"
```

## Prepare a comparison from the lab

1. Copy the [manifest example](../tests/fixtures/recorded-session.toml) to your
   local evidence directory. Keep the manifest and real session exports out
   of Git.
2. Set `metadata` to the JSON file describing the observed run. Use the
   [example metadata](../tests/fixtures/memory/recorded-run.json) as a template
   and choose a unique run ID. The import preserves an existing run with the
   same ID.
3. For each of `[baseline]` and `[observed]`, set the paths to `pslist` and
   Zeek `conn` exports, and set `guest_ips` for that session. Relative paths
   start at the manifest directory. A connection log can be empty if capture
   confirmed there was no traffic.
4. Record `memory_observed_at` with the actual time and UTC offset of each
   memory capture. Use synchronized clocks within each session as described
   in the [lab guide](lab-setup.md). For comparable coverage, include each
   optional export (`dlllist`, `modules`, `threads`, `vadinfo`, `verinfo`, `dns`, `ssl`,
   `http`, `eve`) for both sessions or
   omit it from both. Point `eve` to the original alert-enabled Suricata logs
   and use the same rules and configuration for both captures. Add
   `file_hashes` to both sessions when comparing static inventories.
5. Run `uv run --locked snare runs import-recording recording.toml --check` to
   see each session's time range, event counts, and the findings the import
   would save. This step reads the exports and leaves the runs directory
   untouched. Run the command again without `--check` to save the run. The saved
   comparison is available in the dashboard. Pass `--runs-dir` to use a
   different run directory and `--profile` to apply a YAML findings profile.

Use `snare memory --help`, `snare network --help`, and `snare timeline --help`
to work with individual sources or normalized timelines.

### Replay captures directly from the manifest

For recorded memory dumps, replace the Volatility JSON paths with a
`memory_dump` table. Use the same inventory plugins on both sides. For
packet replay, use `pcap` on both sides in place of `conn`, `dns`, `ssl`,
`http`, and `files`. The existing JSON export format continues to work.

```toml
[baseline]
memory_observed_at = 2026-11-30T12:00:00Z
guest_ips = ["192.0.2.10"]
pcap = "reference.pcapng"

[baseline.memory_dump]
path = "reference.dmp"
plugins = ["pslist", "dlllist", "vadinfo", "threads"]
```

Add the matching `[observed]` and `[observed.memory_dump]` tables and the
top-level `version` and `metadata` fields. Paths are relative to the
manifest. Volatility needs local Windows symbols for the capture. Use
`--config snare.toml` to select configured analysis executables
and `--timeout` to set the wait per invocation. The `--check` option replays
the inputs and previews the results before saving. An analyzer or parser
error stops the import before publishing the run.

When both sessions use `pcap`, pass your local Suricata configuration and
rules to replay both captures with the same settings:

```text
uv run --locked snare runs import-recording captures.toml --suricata-config suricata.yaml --suricata-rules local.rules --check
```

Omit the session `eve` paths when using these options. Configure Suricata
to write alerts to an unthreaded `eve.json` in its default log directory.
Snare enables Zeek Community ID logging for this replay. Enable Community ID
in Suricata with seed `0` to match Zeek's default and link alerts to flows.

### Compare two snapshots from a disconnected guest

For a guest with no network adapter, capture the reference state and then an
observed state after a benign change. For example, open Notepad before taking
the observed dump. Save the JSON emitted for each capture and let Snare
generate the manifest and metadata. Run the following from the Snare checkout
on the Linux host with an existing evidence directory outside Git:

```sh
uv run --locked snare vm capture-memory /path/to/lab/reference.elf --config snare.toml > /path/to/lab/reference.json
# Open Notepad in the guest before taking the next capture.
uv run --locked snare vm capture-memory /path/to/lab/observed.elf --config snare.toml > /path/to/lab/observed.json
uv run --locked snare runs prepare-memory-recording /path/to/lab/reference.json /path/to/lab/observed.json /path/to/lab/comparison
uv run --locked snare runs import-recording /path/to/lab/comparison/captures.toml --config snare.toml --check
uv run --locked snare runs import-recording /path/to/lab/comparison/captures.toml --config snare.toml
```

Use fresh filenames for the dumps and receipts. The `comparison` directory
must be new. Snare checks the guest UUID, the capture order, and each ELF
header and size. It writes paths to the original dumps and uses `pslist`
by default. To include another inventory, pass `--plugin pslist --plugin
threads` when preparing the comparison.

For existing dumps without capture receipts, prepare the manifest manually.
Use the `requested_at` timestamp if available and keep both dumps and the
following files together outside the checkout.

```toml
version = 1
metadata = "metadata.json"

[baseline]
memory_observed_at = 2026-12-04T08:00:00Z

[baseline.memory_dump]
path = "reference.elf"

[observed]
memory_observed_at = 2026-12-04T08:05:00Z

[observed.memory_dump]
path = "observed.elf"
```

Save the manifest as `captures.toml`. Create `metadata.json` with
`"network": "cut"` and a unique ID for the observed session. Replace these
example times and the Snare version with the values from your session.

```json
{
  "run_id": "20261204-080500-baseline-3e2807c4",
  "profile": "windows-reference",
  "mode": "baseline",
  "network": "cut",
  "started_at": "2026-12-04T08:05:00Z",
  "snare_version": "0.1.0"
}
```

```sh
uv run --locked snare runs import-recording /path/to/lab/captures.toml --config snare.toml --check
uv run --locked snare runs import-recording /path/to/lab/captures.toml --config snare.toml
```

The default inventory is `pslist`. Windows symbols must already be available
locally to Volatility. A new process appears in the comparison if it was present
in the observed snapshot and absent from the reference. Both sessions must
declare the same inventories and matching network input coverage.

### Compare recorded process handles

Use `--plugin handles` with `snare memory inspect-dump` to read a saved
memory image, or import an existing Volatility JSON export:

```text
uv run --locked snare memory import-handles handles.json --observed-at 2026-12-04T08:00:00Z
```

For comparisons, include `handles` in both sessions' dump plugin lists or
add a `handles` JSON path alongside each session's `pslist` export. The
comparison matches process image names case-insensitively and reports added
read or write rights once per process pair and capture position. Each
finding points to the original snapshot row. The event records the rights
granted to the handle at the time of capture.
[Volatility handles](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/windows/handles.html) ·
[Windows process access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)

### Compare kernel driver objects

Run `snare memory import-driverscan drivers.json --observed-at <timestamp>`
for a Volatility JSON export, or pass `--plugin driverscan` to
`snare memory inspect-dump`. Use `driverscan` on both sides of a recording
manifest. Snare compares reported names and service keys, and links a new
driver observation to its original scan row. These records describe driver
objects found by the pool scan. [Volatility driverscan](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.driverscan.html)

### Compare two capture series

To compare two directories produced by `vm capture-series`, pass the
directories directly to the preparation command:

```sh
uv run --locked snare runs prepare-memory-recording /path/to/lab/reference /path/to/lab/observed /path/to/lab/comparison
uv run --locked snare runs import-recording /path/to/lab/comparison/captures.toml --config snare.toml --check
```

Capture both series on the same guest and finish the reference series before
starting the observed one. Keep each numbered JSON receipt next to its ELF
dump when transferring a series. Snare verifies the recorded names, guest UUID,
timestamps, dump headers and file sizes, then points the manifest at the local
copies. Add the lifecycle log options if you recorded those events separately.

To write a manifest by hand, put one `memory_series` table per dump in the
manifest. Use each receipt's `requested_at` for its `observed_at` and repeat
these tables in capture order:

```toml
[[baseline.memory_series]]
path = "reference/capture-0001.elf"
observed_at = 2026-12-04T08:00:00Z
plugins = ["pslist", "dlllist"]

[[observed.memory_series]]
path = "observed/capture-0001.elf"
observed_at = 2026-12-04T09:00:00Z
plugins = ["pslist", "dlllist"]
```

Both sessions need the same number of dumps, distinct paths, strictly
increasing snapshot times, and the same inventories per capture. Omit
`memory_observed_at` and the single-snapshot memory inputs when using this
format. The importer keeps all observations in wall-clock order, but compares
the first observed snapshot with the first reference snapshot, the second
with the second, and so on. The timeline records the one-based position as
`capture_index`.

In the dashboard timeline, enter a number in the **Capture** filter or
follow **Memory capture** from a timeline entry or finding. The filter can
be combined with process and event filters, and evidence links still use
the original timeline indices.

### Include VM lifecycle events

Add `--event` to `snare vm start`, `pause`, `resume`, `stop`, or `revert`
to print a single JSONL row after the action is confirmed. Keep one log per
session. For example, start an already prepared, powered-off lab guest and
append its event to the reference log:

```sh
uv run --locked snare vm start --config snare.toml --event >> /path/to/lab/reference.jsonl
```

Keep each log on the same host and boot so the monotonic timestamps are
comparable. Add `--reference-events /path/to/lab/reference.jsonl` and
`--observed-events /path/to/lab/observed.jsonl` to
`runs prepare-memory-recording`. For a hand-written manifest, add a
`lifecycle = "reference.jsonl"` path in `[baseline]` and a corresponding
path in `[observed]`.

The importer orders the lifecycle events and memory or network observations
by wall time. The saved timeline can be filtered by the **Orchestrator**
source. The capture receipts still determine the window in the generated run
metadata.

### Verify comparison inputs

Create a fingerprint before copying a recording to another host. Snare prints
SHA-256 digests by input role and skips the analysis tools.

```powershell
uv run --locked snare runs import-recording captures.toml --fingerprint-inputs |
  Set-Content -Encoding utf8 recording-inputs.json
uv run --locked snare runs import-recording captures.toml --expect-inputs recording-inputs.json
```

Pass the same input files to both commands if using `--config`, `--profile`,
`--suricata-config`, or `--suricata-rules`. The fingerprint covers the exact
manifest bytes and the files explicitly selected for the comparison. It
contains no file paths. Relative paths in the manifest still need to point to
the copied files. Tool binaries, symbol caches, and files loaded indirectly
by a tool are outside this check.

With `--expect-inputs`, Snare reads all the fingerprinted files before and
after replay, including large dumps. A difference stops preview or publication
and identifies the affected input. Preserve the fingerprint independently
from the files it verifies.

## Inspect files observed on the network

Use `--files` to import the structured metadata from a Zeek
[`files.log`](https://docs.zeek.org/en/current/reference/logs/files.html):

```text
uv run --locked snare network import-zeek --conn conn.log --files files.log
```

For a saved comparison, add a `files` path under both `[baseline]` and
`[observed]` alongside their Zeek exports. For a PCAP, Snare imports any
`files.log` Zeek produces during replay.

A `network.file` event includes the Zeek file ID, connection UIDs, MIME
type, byte counts and SHA-256 when reported. Use **Related network events**
in the timeline to follow the recorded connection IDs. Snare imports
metadata and leaves file contents out of the timeline.

When the same run also contains a static file inventory, use **Matching
file fingerprints** on a timeline entry to search the other source for the
same recorded SHA-256. The results link to both observations. Snare excludes
known incomplete transfers and pairs with conflicting byte counts when both
sizes are known.

## Rebuild the saved-run index

Snare updates `runs/index.sqlite` when it publishes a saved run. To rebuild
the index after moving or copying analyses, run:

```sh
uv run --locked snare runs reindex --runs-dir runs
```

The index is derived from each run's `metadata.json` and stores its SHA-256.
The dashboard and `snare runs list` read the run directories, so copied
runs are visible immediately.

## Export indicators from a saved run

```powershell
uv run --locked snare export "runs/<run_id>" | Set-Content -Encoding utf8 iocs.json
uv run --locked snare export "runs/<run_id>" --format yara |
    Set-Content -Encoding ascii files.yara
```

The JSON includes recorded network observations and a separate list of
SHA-256 values for file-change findings. Each file hash has a matching
recorded path, a source finding ID, and a timeline reference. Snare stops the
export if a file-change finding cannot be resolved to a matching
observation. A hash identifies bytes from the observed revision.

The YARA export uses whole-file hashes for exact file matching. Run the rules
against authorized files in the analysis environment with a YARA build
that includes the [hash module](https://yara.readthedocs.io/en/latest/modules/hash.html).

Search a different saved timeline using the JSON export:

```powershell
uv run --locked snare match "runs/<observed_run_id>" --indicators iocs.json
```

The result gives the source and observed run IDs, the SHA-256 of the exact
JSON input, and the evidence references on both sides of each match. Source
references come from the export. Observed references resolve in the run being
searched. File hashes match across saved inventory, PE, and network file
observations regardless of filename. Network observations match on kind and
normalized value. The schemas are available through `snare schema export
--kind run-indicators --kind indicator-matches`.

Keep exports you want to reuse in the local signature catalogue:

```powershell
uv run --locked snare signatures add iocs.json --notes "Reference build"
uv run --locked snare signatures list --query "Reference build"
uv run --locked snare match "runs/<observed_run_id>" --signature "<sha256>"
```

Use the full SHA-256 returned by `signatures add`. Registering the same
export preserves its import time. Pass `--notes` again to replace its note.
`snare signatures export "<sha256>"` writes the original bytes to standard
output. The catalogue lives in `snare-signatures.sqlite` in the current
directory. Use `--catalog` to select a different local database. The
catalogue is independent of the run index rebuilt by `snare runs reindex`.

In the dashboard, open **Signature catalogue**, choose an export, and select
a saved run to search. Match results link to observed timeline entries.
References from the export are still listed when its source run is absent.
Launch `snare dashboard --catalog <path>` to browse a different catalogue.

## Inspect and compare PE files

Run these commands in the isolated analysis environment on project-owned or
authorized PE files:

```text
uv run --locked snare static inspect-pe app.exe
uv run --locked snare static compare-pe reference.exe observed.exe
```

The inspection reports the whole-file SHA-256, machine type, entry point RVA,
and section headers and hashes. A section hash covers the raw bytes on disk,
including any alignment padding. Sections without raw data have no section
hash. The commands read file contents without executing or loading them.

When a PE contains a readable CodeView RSDS record, Snare includes its GUID
and age in the inspection. These are the fields a debugger uses to verify
the matching PDB. Embedded build paths are excluded from the inspection.
[LLVM PDB matching](https://llvm.org/docs/PDB/PdbStream.html#matching-a-pdb-to-its-executable)

Check a local native Windows PDB against the saved inspection:

```powershell
uv run --locked snare static verify-pdb inspection.json local-copy.pdb
```

The command reads the PDB identity header and reports the observed and expected
GUIDs and ages in JSON. Exit code 0 means both fields match the same CodeView
record. A valid comparison that differs returns exit code 1 and
`"matched": false`. An unreadable input or an inspection without a CodeView
identity returns exit code 1 with a diagnostic on stderr. The command supports
native MSF 7 PDBs and works offline. It only checks identity metadata.

Export the public symbol addresses from a matching native PDB:

```powershell
$publics = uv run --locked snare static pdb-publics inspection.json local-copy.pdb
if ($LASTEXITCODE -eq 0) { $publics | Set-Content -Encoding utf8 publics.json }
uv run --locked snare static resolve-symbols inspection.json publics.json 0x1010
```

The symbol map carries the SHA-256 of the inspected executable. Public records
contain a name and an address, so
each entry covers exactly one RVA. Aliases at the same address are preserved.
The command omits addresses outside the PE sections and rejects PDBs that
use OMAP address remapping or have a symbol stream larger than 64 MiB. The
recording manifest accepts this map through the PE inspection's `symbols` field.
[Microsoft PDB symbol records](https://github.com/microsoft/pdb-rs/blob/main/docs/pdb/globals.md)

The comparison pairs sections by their recorded name and occurrence in the
section table. It lists added, removed, and changed sections that are
executable in either file, with the changed fields named explicitly. Machine
type and whole-file hashes identify the inputs. Differences in hashes or
layout alone do not establish a change in runtime behavior.
[Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

To add the inspection to a session, copy the JSON export to the analysis host.
For a standalone timeline event, run:

```text
uv run --locked snare static import-pe inspection.json --guest-path C:/Demo/app.exe --observed-at 2026-12-04T12:00:00Z
```

To include the same export when replaying a recording, add:

```toml
[[observed.pe_inspections]]
path = "inspection.json"
guest_path = "C:/Demo/app.exe"
observed_at = 2026-12-04T12:00:00Z
```

Repeat the table for each file. Use `[[baseline.pe_inspections]]` for reference
session exports. Input fingerprints cover each inspection JSON. The recorded
guest path is metadata. Snare reads the JSON export without opening the
guest path. In the dashboard timeline, use **Matching file fingerprints**
to navigate between a PE inspection, a guest inventory entry, and a network
file observation with the same SHA-256 and compatible reported sizes.

Choose **PE inspections** in the dashboard file search to find a recorded
inspection by path or SHA-256. From a module observation, **Find recorded PE
inspections** preselects its path. The detail view shows the section table
and raw section hashes, and links back to the original timeline index.

If both sessions contain an inspection for the same Windows path, PE
format and machine type, Snare compares the recorded executable sections.
The finding lists the changes and both file hashes and links to the
observed inspection. Multiple conflicting reference inspections for the
same file and architecture leave the expected revision ambiguous. Snare
reports section changes only when it has a single reference revision.

## Resolve recorded symbol ranges

For an authorized PE image with known symbols, provide a JSON map tied to
the file SHA-256 reported by `snare static inspect-pe`. Each symbol has an
image-relative start address and an explicit size in bytes:

```json
{
  "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "symbols": [{"name": "DemoFunction", "rva": 4096, "size": 32}]
}
```

```text
uv run --locked snare static resolve-symbols inspection.json symbols.json 0x1004 4112
```

For each queried RVA, Snare reports its matching name and offset, all
overlapping candidates, or an unmapped result. A range includes its start
and excludes its end. The map must describe the same PE SHA-256 and every
range must fit inside one recorded section. The command uses metadata
already supplied by the analyst.

To retain the map with a saved PE inspection, add `symbols = "symbols.json"`
to its `[[observed.pe_inspections]]` or `[[baseline.pe_inspections]]` table.
For a standalone `snare static import-pe` event, pass `--symbols symbols.json`.

To derive the public symbol map during import, set `pdb = "local-copy.pdb"`
instead of `symbols` in the same manifest table, or pass `--pdb local-copy.pdb`
to `snare static import-pe`. Snare checks the GUID and age and saves the
derived map in the event. The manifest resolves the PDB path relative to itself.
`--fingerprint-inputs` includes the PDB's SHA-256 and `--expect-inputs` verifies it.
Snare validates the map against the inspection before recording it and
includes the map in the input fingerprint.

## Compare recorded memory watches

Use a JSON array of named digest observations from each capture. Export each
digest over the same byte span for that watch in the reference and observed
session:

```json
[
  {
    "name": "Demo counters",
    "size_bytes": 32,
    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
]
```

Add `[baseline.watch_digests]` and `[observed.watch_digests]` to the recording
manifest. Each table takes a JSON `path` and an `observed_at` timestamp with
an offset. Replay fingerprints include both exports. You can also import
one export as timeline JSONL with `snare memory import-watch-digests snapshot.json
--observed-at 2026-11-30T12:00:00Z`.

Snare matches watch names without regard to case and compares observations of
the same byte width. Changed digests produce `memory.watch_changed`, with both
hashes and a link to the observed row. A mismatch records that the captured
bytes differed. Identifying a read or attributing a write requires additional
evidence.

To compare a sequence within the observed session, use at least two
`[[observed.watch_series]]` tables with increasing timestamps at a precision
of up to one microsecond:

```toml
[[observed.watch_series]]
path = "memory/watches-1.json"
observed_at = 2026-11-30T12:00:00.100000Z

[[observed.watch_series]]
path = "memory/watches-2.json"
observed_at = 2026-11-30T12:00:00.200000Z
```

Use the series in place of the paired `watch_digests` tables. Snare reports
`memory.watch_transition` when a watch with the same name and byte width
changes in adjacent captures. Each transition links both rows and carries
both hashes. An empty capture can record a gap. The input fingerprint covers
each export in capture order.

## Compare exported file fingerprints

Use an [exported JSON inventory](../tests/fixtures/memory/file-hashes-observed.json)
with `path` and `sha256` on each row. `size_bytes` is optional. The path is an
absolute Windows guest path and serves as the identity used in the comparison.

```powershell
uv run --locked snare static import-file-hashes files.json --observed-at 2026-11-30T12:00:00Z
```

For a saved comparison, add a table for each session as in the manifest:

```toml
[observed.file_hashes]
path = "observed-files.json"
observed_at = 2026-11-30T12:00:00Z
```

Supply the observed timestamp and the matching `[baseline.file_hashes]`
export from the reference session. Snare reads the JSON inventory. Its
`file.hash_changed` finding links a new digest to a path covered by the reference.

Open **File fingerprints** in the dashboard report to search by path or
SHA-256. In the process module view, **Find recorded file fingerprints**
shows static observations with the same recorded Windows path. Each result
links to its timeline row.
To compare two saved runs, select both in the dashboard. **File fingerprint
differences** shows changed digests for paths observed on both sides,
with evidence links into each run's timeline.

## Inspect recorded kernel modules

Import a saved JSON export from the [Volatility Windows modules plugin](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/modules.html):

```powershell
uv run --locked snare memory import-modules modules.json --observed-at 2026-11-30T12:00:00Z
```

Use the actual capture time and add `modules` to both manifest sections to
compare the inventories. If Volatility and the symbols for the capture are
available locally, `snare memory inspect-dump --plugin modules` can read its
loaded modules from a saved dump. The report treats an additional module as
informational, with the recorded path and address in timeline evidence.

## Inspect recorded Windows memory regions

Import the JSON output of the [Volatility VAD inventory](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/vadinfo.html):

```powershell
uv run --locked snare memory import-vadinfo vadinfo.json --observed-at 2026-11-30T12:00:00Z
```

Add `vadinfo` in both manifest sections for a comparison. When Volatility
and local symbols are available, `snare memory inspect-dump --plugin vadinfo`
can also read the metadata from a saved dump. The report links each additional
private executable region to the recorded address range and protection.

## Inspect recorded Windows threads

Import the JSON output of the [Volatility threads plugin](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.threads.html):

```powershell
uv run --locked snare memory import-threads threads.json --observed-at 2026-11-30T12:00:00Z
```

Add `threads` to both manifest sections. Use **Processes → Threads** in the
dashboard to browse the thread IDs, recorded start addresses, and available
timestamps. Thread ownership is scoped to a unique process PID in that capture.
The thread view links the Win32 start address, or the recorded native start
address when the Win32 value is unavailable, to module and VAD rows for that
process. It highlights linked private executable regions and shows overlapping
ranges as ambiguous. Interpret each address using the saved capture evidence.
When a unique module covers the address, Snare shows its RVA. If a saved PE
inspection has the same Windows path and one section covers that RVA, the
thread view links to the section. This is a candidate based on the recorded
path and PE layout. File identity and runtime permissions require separate
memory evidence. Conflicting inspection versions or overlapping sections
are shown as ambiguous.

If the matching PE inspection carries a symbol map, the thread view can
show a candidate name and offset, linked to the event that holds the map.
When saved maps disagree or symbol ranges overlap at the same address,
the view reports ambiguity.

From a module or VAD row with recorded bounds, open **Thread starts in this
range** to find recorded start addresses covered by those bounds. The view
requires a unique matching owner in the same snapshot. The dashboard report
also links finding evidence for recorded ranges to their thread starts.

## Inspect Suricata alerts and TLS evidence

Read an existing [EVE JSON log](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html)
with `uv run --locked snare network import-suricata eve.json`. The command
prints normalized alerts and TLS observations as Event JSONL, including the packet number when Suricata
recorded it.

When an alert includes a packet number, the dashboard timeline and standalone
report provide a filter such as `frame.number == 42`. Open the original
capture used by Suricata and paste the expression into the Wireshark display
filter bar. Frame numbers refer to that file's packet order. Use the
[Suricata EVE reference](https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-format.html#pcap-fields)
and the [Wireshark frame fields](https://www.wireshark.org/docs/dfref/f/frame.html)
for the field definitions.

For other network evidence, Snare shows a **Wireshark conversation filter**
when the event includes both IP addresses, both ports and the TCP or UDP
protocol. Paste the expression into Wireshark while viewing the corresponding
capture. The filter matches both directions and can also match a later
conversation that reused the same addresses and ports.

With Suricata installed on the analysis host, inspect a saved capture using a
local rules file and analyst-managed Suricata configuration:

```text
uv run --locked snare network inspect-suricata-pcap traffic.pcapng --engine-config suricata.yaml --rules suricata.rules
```

Configure EVE alerts as a regular, unthreaded `eve.json` in the engine's
default log directory. Snare sets the log directory to a temporary location
for the replay and prints normalized events. Use `--config snare.toml` to
select a configured executable. The replay flags are described in the
[Suricata CLI guide](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html).

To check your local installation, set `SNARE_TEST_SURICATA` to the absolute
path of the executable and run `uv run --locked pytest -q tests/test_suricata_engine.py`.
The test writes two temporary PCAPs with synthetic UDP payloads and verifies
that only the matching capture produces an alert.

To also check the official [ET Open IDS test signature](https://docs.suricata.io/en/suricata-8.0.0/quickstart.html#alerting),
set `SNARE_TEST_SURICATA_ET_RULES` to a local ET Open rules file containing
the enabled rule SID 2100498, such as the rules file produced by
[`suricata-update`](https://docs.suricata.io/en/latest/rule-management/suricata-update.html).
Run the same pytest command. It replays matching and control HTTP responses
from generated captures, using the named rule without live traffic. Suricata
can report the frame that triggered inspection of the reassembled stream
after the frame carrying the HTTP body. Snare links to the frame Suricata reports.

## Inspect recorded TLS handshakes

Read a [Zeek JSON `ssl.log`](https://docs.zeek.org/en/current/reference/logs/ssl.html):

```powershell
uv run --locked snare network import-zeek --ssl ssl.log --guest-ip 192.0.2.10
```

The resulting `network.tls` events preserve the connection UID, TLS version,
server name, negotiated application protocol, and handshake state when the
log includes them. Add `ssl` to both manifest sections to keep the events in
a saved comparison. Offline Zeek replay also reads `ssl.log` when Zeek writes it.
Fingerprint values are imported when the upstream logger provides them.
[Zeek JA3 fields](https://docs.zeek.org/en/v6.1.1/logs/ssl.html) and
[Zeek JA4 plugin](https://github.com/FoxIO-LLC/ja4/tree/main/zeek).

Suricata can also compute passive fingerprints while replaying a saved capture.
In the Suricata YAML, enable `ja3-fingerprints` and `ja4-fingerprints` under
`app-layer.protocols.tls`. In the EVE logger's `types`, add a `tls` entry with
`custom: [sni, version, ja3, ja3s, ja4]`. Enable `community-id` in that logger
to link related observations.
[Suricata TLS log fields](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html#event-type-tls)

```powershell
uv run --locked snare network inspect-suricata-pcap traffic.pcap --engine-config suricata.yaml --rules suricata.rules --guest-ip 192.0.2.10
uv run --locked snare network import-suricata eve.json --guest-ip 192.0.2.10
```

For a saved comparison, use `eve` or configure Suricata replay as usual and set
`guest_ips` in the manifest. Outbound JA3, JA4 and server names appear in the
network indicator export and HTML report. JA3S is retained in the timeline.

## Inspect recorded HTTP transactions

Use `uv run --locked snare network import-zeek --http http.log --guest-ip 192.0.2.10`
to import a [Zeek HTTP JSON log](https://docs.zeek.org/en/current/scripts/base/protocols/http/main.zeek.html).
The timeline includes connection IDs, host, method, version, status, and
recorded body lengths. It keeps these fields while excluding credentials,
request URIs, and request or response contents. Set `http` in both manifest
sections to include those observations in saved comparisons. Zeek replay
also imports `http.log` when present.

On a host with Zeek installed, set `SNARE_TEST_ZEEK` to its absolute executable
path and run `uv run --locked pytest -q tests/test_zeek_engine.py`. The test
generates a temporary capture and checks the DNS, HTTP, file and connection
events produced by `snare network import-pcap`. Linux CI uses the official
Zeek container with networking disabled during replay.

## Review a saved finding's evidence

In the dashboard report, select **Review evidence** beside a finding. Use
**Rows around each evidence event** to adjust its context, select a row to
open it in the timeline, or choose **JSON** for the structured review.

For a large outbound transfer, the review lists recorded process starts up to
60 seconds before the flow timestamp. It shows the closest 20 starts with
links to the original snapshots. The timestamps provide context for
investigating the flow. Identifying its owner requires separate evidence.

For the command line, copy the finding ID from the report or `findings.json`
and choose the saved run:

```powershell
uv run --locked snare report explain "runs/<run_id>" "<finding_id>"
uv run --locked snare report explain "runs/<run_id>" "<finding_id>" --radius 3 --format markdown
```

The review includes the recorded finding and events near its linked timeline
rows. Direct evidence retains the original references, and context rows keep
their absolute indices. Unresolved timeline references and references to
other artifacts are listed separately. The command reads the saved metadata,
findings and timeline and prints the review to standard output.

Use `--profile profile.yaml` to evaluate a local profile against the saved
finding. The result preserves the saved behaviour label and reports which
rules in the supplied profile match, in profile order. Use the
[`explain_finding` MCP tool](saved-run-api.md#read-saved-results-through-mcp)
to read the same saved evidence through a local client.

## Export observed network indicators

Replace `runs/<run_id>` with the saved directory printed by
`snare runs import-recording`:

```powershell
uv run --locked snare network export-indicators "runs/<run_id>"
```

The export groups outbound observations as `outbound_ip`, `dns_query`,
`dns_answer_ip`, `http_host`, `tls_server_name`, `ja3`, or `ja4`. It uses events classified
as outbound when the capture was imported. DNS answer addresses come from
recorded A and AAAA responses.
An outbound destination and a DNS answer can share the same address and have
separate evidence. Each indicator includes the first and last observation
times in UTC and the corresponding `timeline#N` references.

These values describe what the guest contacted, queried, or received in a
DNS answer. Review the evidence before treating any value as an indicator
of compromise. The same export is available through the
[local JSON API](saved-run-api.md).

Select two saved runs on the dashboard to compare their DNS and TLS
indicators. Each link opens the first matching timeline row in that run.
Use the individual indicator views to see the full lists.

## Correlate Zeek and Suricata events

On a timeline row, open **Related network events** to find observations
within 120 seconds with the same recorded Zeek connection UID or Community
ID. When a matching flow record provides both identifiers, Snare can link
a TLS event to a Suricata alert. If several connection IDs share a Community
ID in that window, Snare shows the direct matches and skips the ambiguous link.

For captures replayed with Zeek, add `--community-id` to
`snare network import-pcap` to enable the default Zeek Community ID policy.
For Suricata, enable `community-id` in the EVE logger and use the same seed.
Use the same capture for both tools and confirm the timestamps before
interpreting the matches. A Community ID can recur when endpoints reuse the
same flow tuple. [Zeek policy](https://docs.zeek.org/en/master/scripts/policy/protocols/conn/community-id-logging.zeek.html) · [Suricata EVE configuration](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-output.html) · [Community ID specification](https://github.com/corelight/community-id-spec)
