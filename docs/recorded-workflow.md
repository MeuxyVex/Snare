# Analyze a recorded session offline

Try the import from a Snare checkout on Windows using synthetic exports. The
import reads existing Volatility JSON inventories and Zeek JSON logs.

```powershell
$runs = Join-Path ([System.IO.Path]::GetTempPath()) ("snare-recorded-" + [guid]::NewGuid())
uv run --locked snare runs import-recording tests/fixtures/recorded-session.toml --runs-dir "$runs"
uv run --locked snare dashboard --runs-dir "$runs"
```

Open the dashboard address printed by Snare and select the imported run. Its
report shows four findings: an additional process, an additional module, a
different PE version, and a large outbound flow with no equivalent large flow
in the baseline. Open the evidence links to see the corresponding timeline
rows. See the [finding definitions](findings.md) when interpreting results from
real sessions.

To save the report directly, capture the directory printed by
`snare runs import-recording` and pass it to `snare report run`:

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
   optional export (`dlllist`, `verinfo`, `dns`) for both sessions or omit it
   from both.
5. Run `uv run --locked snare runs import-recording recording.toml`. The saved
   comparison is available in the dashboard. Pass `--runs-dir` to use a
   different run directory and `--profile` to apply a YAML findings profile.

Use `snare memory --help`, `snare network --help`, and `snare timeline --help`
to work with individual sources or normalized timelines.
