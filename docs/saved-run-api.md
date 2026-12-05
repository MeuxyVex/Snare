# Local JSON API for saved analyses

Start `uv run --locked snare dashboard`. It serves JSON under
`http://127.0.0.1:8765/api/v1/runs` and reads the same directory as the HTML
dashboard. Use `--runs-dir` or `--port` to change the directory or port.

| GET route | Response |
| --- | --- |
| `/api/v1/runs` | Saved run metadata, newest first |
| `/api/v1/runs/{run_id}` | Metadata for one saved run |
| `/api/v1/runs/{run_id}/findings` | The run's findings and their evidence references |
| `/api/v1/runs/{run_id}/finding-context?finding_id={id}&radius=2` | One finding, nearby timeline rows, and unresolved references |
| `/api/v1/runs/{run_id}/indicators` | [Observed network indicators](recorded-workflow.md#export-observed-network-indicators) with their timeline references |
| `/api/v1/runs/{run_id}/verification` | Run file counts and a report of duplicate finding IDs or unresolved evidence |
| `/api/v1/runs/{run_id}/processes?q=demo&offset=0&limit=100` | Recorded process observations and their available parent and memory evidence indices |
| `/api/v1/runs/{run_id}/processes/{index}?kind=modules&offset=0&limit=100` | Module or region observations for the process snapshot at the given timeline index |
| `/api/v1/runs/{run_id}/files?q=assets.dll&offset=0&limit=100` | Recorded file paths, SHA-256 values, capture times, and original evidence indices |
| `/api/v1/runs/{run_id}/files?kind=pe` | Recorded PE inspections with the same search, pagination and evidence indices |
| `/api/v1/runs/{run_id}/timeline?offset=0&limit=100` | A page of timeline rows with zero-based indices |
| `/api/v1/runs/{run_id}/timeline/{index}/related` | A selected timeline row and up to 100 nearby network events sharing recorded identifiers |
| `/api/v1/runs/{run_id}/timeline/{index}/file-matches?offset=0&limit=100` | Matching SHA-256 observations from the other source, Zeek or static inventory, in the same run |
| `/api/v1/runs/{run_id}/timeline/{index}/thread-starts?offset=0&limit=100` | Recorded thread start addresses inside the selected module or VAD row |

For example, use PowerShell to read the run list and then inspect the findings
of the newest run:

```powershell
$api = "http://127.0.0.1:8765/api/v1/runs"
$saved = Invoke-RestMethod $api
$latest = $saved | Select-Object -First 1
if ($latest) {
    Invoke-RestMethod "$api/$($latest.run_id)/findings"
}
```

A finding reference of `timeline#4` points to the event returned by
`/api/v1/runs/{run_id}/timeline?offset=4&limit=1`. The timeline response has
`items`, each with an `index` and `event`, and `next_offset`. Pass that offset
to fetch the next page. A null offset indicates the end, and the page size can
range from 1 to 500.

The timeline route also accepts `source`, `kind`, numeric `pid`, and
`capture` filters. For a saved memory series, `capture=2` returns the
observations from its second snapshot.
An `offset` or `next_offset` always refers to the original timeline row.
Keep the same filters when requesting the next page.

For file matches, `offset` counts matching rows, while each row's `index`
still refers to the original timeline. An event without a comparable recorded
digest returns HTTP 404.
For process detail, select `kind=modules`, `kind=regions`, or `kind=threads`. Its offsets count
matching observations, and each returned item includes its original timeline index.
For `kind=threads`, `thread_context` maps each thread's timeline index to
the recorded address and available module or region indices. Overlap flags
identify ambiguous matches. When a unique module covers the address,
`module_rva` gives the relative address as hexadecimal. A
`pe_section_candidate` gives the inspection's timeline index and the one-based
section number for a path-based match. `ambiguous_pe_section` is set when
conflicting PE inspections or overlapping virtual sections prevent a match.
When a symbol map resolves the relative address, `pe_symbol_candidate`
reports its name, offset, and the map's inspection index.
`ambiguous_pe_symbol` signals competing maps or symbol ranges.
The file view accepts `q` to search paths or digests and `path` to restrict
results to one exact Windows guest path, with case and slash direction normalized.

An unknown or unpublished run returns HTTP 404. Missing or invalid saved
artifacts for a published run return HTTP 422. The API binds to loopback with
the dashboard and provides read-only routes for local clients.

The verification route reports evidence issues in the response with
`"ok": false`. It returns HTTP 422 when a run file cannot be read or parsed.

## Export response schemas

Use `snare schema export --help` to see the available schema names. Export
only the contracts your client uses by repeating `--kind`:

```powershell
uv run --locked snare schema export --kind timeline-page --kind process-page --kind indicator-export --output-dir schemas
```

The default export continues to provide the event, finding, and profile
schemas.

## Serve the API with scoped tokens

Use the standalone API to require authentication for HTTP access to saved runs.
Launch only this service for the directory you want to protect. The dashboard
has its own local listener and grants access to its runs to same-host clients.

Generate one token per client. In PowerShell, capture the command output
so the token stays available to your client without printing it:

```powershell
$credential = uv run --locked snare api generate-token | ConvertFrom-Json
$credential.sha256
```

Put the displayed digest in an operator-controlled TOML file outside the
checkout. Give the plaintext token to the client through its secret store.

```toml
[[tokens]]
sha256 = "<paste the 64 lowercase hex digits here>"
scopes = ["runs:read", "evidence:read"]
```

Use only `runs:read` for a client that needs the list and details of runs.
The two scopes together also grant access to findings, timeline rows and all
other evidence routes in the table above. Add a `[[tokens]]` entry for each
client. To revoke or change access, edit the file and restart the service.

```powershell
uv run --locked snare api serve --tokens "$env:USERPROFILE/snare-api-tokens.toml" --runs-dir runs
```

The service binds to `127.0.0.1:8766` by default. To test it, run this
in the PowerShell session where you saved `$credential`:

```powershell
$api = "http://127.0.0.1:8766"
Invoke-RestMethod "$api/api/v1/runs" -Headers @{
    Authorization = "Bearer $($credential.token)"
}
```

Requests with missing or invalid credentials return HTTP 401. Requests with
a valid token but insufficient scope return HTTP 403. The OpenAPI contract at
`/openapi.json` is public on loopback and describes request and response shapes.
Restrict access to the saved-run directory separately with OS permissions.

### Annotate a saved event

Add `markers:write` alongside `runs:read` and `evidence:read` for a client
that can add notes. Use `POST /api/v1/runs/{run_id}/marker` on the
authenticated service. The dashboard's listener has no marker write route.
Pass the zero-based index from the saved timeline and up to 4096 characters of
note text. Snare uses the saved event's timestamps and returns the marker as
JSON.

```powershell
$runId = "20260101-120000-baseline-0123abcd" # Replace with a saved run ID
$note = @{ event_index = 0; text = "Reviewed this observation." } | ConvertTo-Json
$request = @{
    Uri = "$api/api/v1/runs/$runId/marker"
    Method = "Post"
    ContentType = "application/json"
    Headers = @{ Authorization = "Bearer $($credential.token)" }
    Body = $note
}
Invoke-RestMethod @request
```

HTTP 200 returns the saved marker, including when the same timestamps and text
are already present. HTTP 404 signals a missing run or event. HTTP 409 signals
that another writer holds the lock and the client can retry after the writer
finishes. HTTP 422 signals an invalid note or a saved file that could not be
read or updated.

Notes appear in the saved run's HTML report and annotated CLI timeline.
Evidence indices still refer to the original recorded events. Adding a note
changes the run fingerprint because it covers `markers.jsonl`. Generate and
sign a fresh fingerprint if you want to transfer the annotated version.

## Read saved results through MCP

Configure a local MCP client to launch Snare as a stdio subprocess. From a
checkout with uv, use `uv` as the executable and the following arguments
(replace the paths with your checkout and saved-run directory):

```json
[
  "--directory", "D:/snare",
  "run", "--locked", "--extra", "mcp",
  "snare", "mcp", "serve", "--runs-dir", "D:/snare/runs"
]
```

With the wheel, install the `mcp` extra and launch the installed `snare`
executable with arguments `mcp serve --runs-dir <absolute-runs-directory>`.
Once the extra is installed, the server runs offline over stdin and stdout.
Select a directory containing only the recorded analyses you want that client
to read.

| Tool | Result |
| --- | --- |
| `list_runs` | Run metadata in newest-first order |
| `get_run` | Validated metadata for a run ID |
| `list_findings` | Findings in saved order, including their evidence references |
| `read_timeline` | Timeline rows with absolute indices and optional source and kind filters |
| `explain_finding` | One finding, its linked timeline rows and nearby context, using `run_id`, `finding_id` and optional `radius` |

Pageable tools return `items` and `next_offset`. Pass that offset back with
the same filters to continue. Page sizes range from 1 to 100, with a default
of 25. For evidence `timeline#42`, call `read_timeline` with the same run ID,
`offset: 42` and `limit: 1`. The tool returns saved structured evidence and
leaves the run files intact.

To prepare one finding for review, pass its ID to `explain_finding`. The
default radius is two rows on either side of each linked event. Set it to
zero for linked events only. Rows with a populated `evidence_references` list
are direct evidence. See the
[offline CLI review and profile matching](recorded-workflow.md#review-a-saved-findings-evidence)
for Markdown export and optional rule evaluation.
