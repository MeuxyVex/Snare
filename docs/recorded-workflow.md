# Analyze a recorded session offline

This walkthrough uses synthetic exports from Volatility and Zeek. It works
from a Snare checkout on Windows without a VM, Volatility, or Zeek installed.
Run the PowerShell commands from the project directory.

## Import baseline and observed data

Each side needs its own process, module, version, and network exports. Use the
capture time measured by the lab for real snapshot data. Use synchronized wall
clocks within each session, as described in the [lab guide](lab-setup.md).

```powershell
$demo = Join-Path ([System.IO.Path]::GetTempPath()) ("snare-recorded-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
$memory = "tests/fixtures/memory"
$zeek = "tests/fixtures/network/zeek"
$captureTime = "2026-11-30T12:00:00Z"

function Save-DemoOutput([string]$File, [string[]]$Command) {
    $rows = uv run --locked snare @Command
    if ($LASTEXITCODE -ne 0) { throw "Snare failed while creating $File." }
    Set-Content -LiteralPath $File -Value $rows -Encoding utf8
}

foreach ($side in @("baseline", "observed")) {
    $pslist = if ($side -eq "baseline") { "pslist.json" } else { "pslist-observed.json" }
    $conn = if ($side -eq "baseline") { "conn-baseline.log" } else { "conn.log" }
    Save-DemoOutput "$demo/$side-processes.jsonl" @("memory", "import-pslist", "$memory/$pslist", "--observed-at", $captureTime)
    Save-DemoOutput "$demo/$side-modules.jsonl" @("memory", "import-dlllist", "$memory/dlllist-$side.json", "--observed-at", $captureTime)
    Save-DemoOutput "$demo/$side-versions.jsonl" @("memory", "import-verinfo", "$memory/verinfo-$side.json", "--observed-at", $captureTime)
    Save-DemoOutput "$demo/$side-network.jsonl" @("network", "import-zeek", "--conn", "$zeek/$conn", "--dns", "$zeek/dns.log", "--guest-ip", "192.0.2.10")
    Save-DemoOutput "$demo/$side.jsonl" @("timeline", "merge-recorded", "$demo/$side-processes.jsonl", "$demo/$side-modules.jsonl", "$demo/$side-versions.jsonl", "$demo/$side-network.jsonl")
}
```

## Save the comparison and open its report

```powershell
$run = uv run --locked snare timeline save-run "$demo/baseline.jsonl" "$demo/observed.jsonl" --metadata "$memory/recorded-run.json" --runs-dir "$demo/runs"
if ($LASTEXITCODE -ne 0) { throw "Snare failed to save the comparison." }
Save-DemoOutput "$demo/report.html" @("report", "run", $run)
Invoke-Item -LiteralPath "$demo/report.html"
```

The report contains four findings: an additional process, an additional module,
a different PE version, and a large outbound flow with no equivalent large
flow in the baseline. Open each timeline link to examine the corresponding
observation. These are synthetic findings. When comparing real sessions, use
equivalent collection settings and review the [finding definitions](findings.md).

To see the recorded DNS questions and network destinations in JSON, use
`uv run --locked snare network summarize "$run/timeline.jsonl"`. The generated
files stay in the temporary folder printed by `$demo`.
