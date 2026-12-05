<div align="center">

<a href="#snare">
  <img src="./src/logo.jpg" alt="Snare — a mint-green sandbox with an eye and a coral lightning bolt" width="280" />
</a>

# Snare

### See exactly how a cheat attacks your game.

Agentless, game-aware cheat analysis.  
Built for game developers and small anti-cheat teams.

[![License: Apache 2.0](https://img.shields.io/badge/Apache_2.0-00E5B0?style=for-the-badge&label=License&labelColor=171B24)](LICENSE)
![Status: offline prototype](https://img.shields.io/badge/Offline_prototype-FF625C?style=for-the-badge&label=Status&labelColor=171B24)
![Python 3.11+](https://img.shields.io/badge/3.11%2B-00E5B0?style=for-the-badge&label=Python&labelColor=171B24)

![Host: Linux](https://img.shields.io/badge/Linux-363D4D?style=flat-square&label=Host&labelColor=171B24)
![Guest: Windows 10/11](https://img.shields.io/badge/Windows_10%2F11-363D4D?style=flat-square&label=Guest&labelColor=171B24)
![Approach: agentless](https://img.shields.io/badge/Agentless-00E5B0?style=flat-square&label=Approach&labelColor=171B24)

**[Why Snare?](#why-snare)** &nbsp; / &nbsp; **[Architecture](#architecture)** &nbsp; / &nbsp; **[Game profiles](#game-profiles)** &nbsp; / &nbsp; **[Roadmap](#roadmap)** &nbsp; / &nbsp; **[Safety](#safety)**

<sub>Observe from the outside. Compare against a baseline. Understand the impact.</sub>

</div>

---

Snare is an open-source analysis sandbox built for game developers and small anti-cheat teams. You run a cheat next to your game inside an isolated virtual machine. Snare watches everything **from outside the VM**: memory, processes, kernel drivers and network traffic. It compares the result against a clean baseline and tells you what the cheat did to *your* game: which functions it hooks, which data it reads or writes, how it gets into memory, and who it talks to.

> [!NOTE]
> **Status: working offline prototype.** On Windows or Linux, Snare can import recorded telemetry, compare two sessions, and show the findings in a local dashboard. The full lab and live analysis are still in development. See the [roadmap](#roadmap) and the [recorded evidence walkthrough](./docs/recorded-workflow.md).

## At a glance

| Observe | Compare | Understand |
| :--- | :--- | :--- |
| Inspect memory, processes, drivers and traffic **from outside the guest**. | Run the same game with and without the cheat to isolate **what changed**. | Map findings to your game's symbols and data to explain **what the cheat does**. |

<details>
<summary><strong>Explore the design</strong></summary>

- [Core principles](#core-principles)
- [Architecture and analysis flow](#architecture)
- [Game profiles](#game-profiles)
- [Example finding](#example-finding-json)
- [Planned repository layout](#planned-repository-layout)
- [Roadmap](#roadmap)
- [Requirements](#requirements-target)
- [Safety](#safety) and [responsible use](#responsible-use)
- [Contributing](#contributing) and [license](#license)

</details>

---

## Why Snare?

Large studios have dedicated anti-cheat teams and commercial solutions. Small studios usually have nothing: they see cheaters in their game, and that's it. General-purpose malware sandboxes (CAPE, DRAKVUF Sandbox) are powerful, but they don't know anything about your game, and their reports aren't written for game developers.

Snare aims to close that gap. Instead of raw API logs, you get findings like:

- `Weapon::Fire` hooked inline → aim manipulation (silent aim)
- `IDXGISwapChain::Present` hooked via vtable → ESP overlay
- External process reading the player list every frame → wallhack
- Vulnerable signed driver loaded, then an unsigned driver manually mapped into kernel memory
- 2 MB uploaded to an unknown host right after launch → probable stealer bundled with the cheat

---

## Core principles

Every design decision in Snare follows three principles.

### 01 / Stay invisible to the sample

Serious cheats check whether they run in a VM or under analysis, and refuse to work (or behave differently) if they do. Snare is built to give them as little as possible to detect:

- **No agent inside the guest.** All monitoring happens at the hypervisor level. There is no analysis process, driver, hook or injected DLL in the VM for the cheat to find.
- **Hardened VM profile.** Hypervisor CPUID bit and vendor strings hidden, realistic SMBIOS/ACPI tables, disk and NIC models and serial numbers, a non-virtual MAC address prefix, and no guest additions or virtual-device drivers.
- **Real hardware where it matters.** GPU passthrough (VFIO), so the game renders on a real graphics card and no virtual display adapter is exposed.
- **A believable machine.** Realistic CPU core count, RAM and disk size, and an aged user profile (installed software, documents, browser history, uptime).
- **Network capture outside the guest.** Traffic is recorded on the host side, so nothing in the VM reveals it.

Perfect invisibility is not possible (timing side-channels in particular can never be fully hidden). Snare treats anti-detection as an ongoing, measurable effort: the repository will include a test suite of known VM/sandbox detection checks, so every release can show which ones still trigger.

### 02 / Open the guest from the outside

Everything happening inside the VM should be easy to inspect from the host, live or after the fact:

- **Virtual machine introspection (VMI)** through LibVMI / DRAKVUF: processes, threads, loaded modules, memory regions (VAD), handles and kernel drivers, read straight from guest memory.
- **Live and on-demand memory snapshots**: periodic dumps, dumps triggered by events (module load, driver load, new executable memory), or a button in the UI.
- **Fine-grained memory watches**: EPT-based monitoring of specific pages (for example, the game's player list) to see exactly who reads or writes them, without touching the guest.
- **Familiar forensics tooling**: snapshots are compatible with Volatility 3, and can be mounted as a filesystem with MemProcFS.
- **Symbols everywhere**: Windows PDB symbols and the game's own symbols are resolved automatically, so addresses become function names.

### 03 / A complete toolkit, readable by humans and by AI

Snare should cover the whole analysis, from launching the cheat to explaining it, and expose every result in a structured way:

- **Interactive desktop**: the analyst sees and controls the VM in the browser (noVNC/SPICE), to enter a license key, log in to a loader or toggle cheat features, while all collection keeps running. Analysts can drop **markers** ("key entered", "ESP enabled") that appear in the timeline.
- **Network analysis**: full PCAP (open it directly in Wireshark), protocol and flow extraction (Zeek / tshark), signature matching (Suricata), TLS fingerprints (JA3/JA4), and TLS decryption where possible (mitmproxy, or session keys recovered from guest memory).
- **Differential analysis**: every cheat run is compared against a clean run of the same game, so findings only show what the cheat changed.
- **Detectors**: inline / vtable / IAT hooks, injected and manually mapped modules, foreign executable memory, cross-process memory access, suspicious or vulnerable kernel drivers, threads starting outside known modules.
- **Game-aware reports**: map your game's functions and data structures once, and Snare translates low-level findings into cheat behaviour (ESP, aimbot, speed hack…).
- **Unified timeline**: memory, kernel, process and network events on a single timeline.
- **Structured output**: every finding is JSON with a stable schema, plus an HTML report and exportable indicators (YARA rules, byte patterns, network IOCs).
- **AI-ready**: an **MCP server** exposes the analysis to AI assistants (Claude, etc.). An assistant can list processes, read guest memory, query hooks, search the timeline, filter the PCAP or request a disassembly, and explain how the cheat works step by step. AI access is **read-only by default**.

---

## Architecture

```mermaid
flowchart TB
    analyst["Analyst · browser / AI assistant"]
    interface["Web UI · REST API · MCP server"]
    orchestrator["Orchestrator<br/>Snapshots · runs · baseline comparison"]

    subgraph host["HOST · collection outside the guest"]
        direction LR
        vmi["Introspection<br/>LibVMI / DRAKVUF<br/>Memory dumps · EPT watches"]
        network["Network<br/>PCAP · Zeek · Suricata · TLS"]
        desktop["Interactive desktop<br/>noVNC / SPICE · analyst markers"]
    end

    subgraph hypervisor["HYPERVISOR · Xen / KVM"]
        guest["Hardened Windows guest<br/>Game + cheat · GPU passthrough<br/>No analysis agent"]
    end

    analysis["Analysis<br/>Detectors · game profile · unified timeline"]
    report["Evidence & reports<br/>HTML · JSON · YARA · PCAP · memory dumps"]

    analyst --> interface --> orchestrator
    orchestrator --> vmi & network & desktop
    orchestrator -->|restore / run| guest
    guest -.->|host-side observation| vmi & network
    desktop <-->|interaction| guest
    vmi & network & desktop --> analysis --> report

    classDef mint fill:#00E5B0,stroke:#00E5B0,color:#11151D
    classDef dark fill:#171B24,stroke:#00E5B0,color:#F0F4F8
    classDef coral fill:#FF625C,stroke:#FF625C,color:#11151D
    class analyst,interface,report mint
    class orchestrator,vmi,network,desktop,analysis dark
    class guest coral
    style host fill:#171B24,stroke:#00E5B0,color:#F0F4F8
    style hypervisor fill:#171B24,stroke:#FF625C,color:#F0F4F8
```

<div align="center">
<sub>Mint: observation and evidence &nbsp; · &nbsp; Coral: the isolated sample environment</sub>
</div>

### Analysis flow

| Step | Action | Purpose |
| :--- | :--- | :--- |
| **01** | Restore | Start from a clean snapshot of the hardened guest with the game installed. |
| **02** | Baseline | Run the game alone and record its normal state. |
| **03** | Cheat run | Restore again, then start the game and cheat. Interact with the loader when needed. |
| **04** | Collect | Capture memory, kernel events, traffic and analyst markers throughout the session. |
| **05** | Diff & detect | Compare against the baseline and run the detectors. |
| **06** | Translate | Apply the game profile and build the unified timeline. |
| **07** | Report | Export HTML, JSON, PCAP, memory dumps and indicators; query results through the API or MCP. |

---

## Game profiles

The offline CLI supports [declarative profile rules](./tests/fixtures/detectors/README.md)
that label existing findings by type and module. The example below illustrates the
planned profile with symbols and game data.

A game profile tells Snare what matters in your game. You write it once per build (or generate it from your symbols):

```yaml
game: MyGame
version: 1.4.2
process: MyGame.exe
symbols: ./symbols/MyGame.pdb

functions:
  - name: Weapon::Fire
    tags: [combat, aim]
  - name: Player::UpdateMovement
    tags: [movement]

data:
  - name: EntityList
    path: "MyGame.exe+0x2A4F10"     # or a symbol name
    tags: [players, positions]
  - name: LocalPlayer.health
    path: "MyGame.exe+0x2A5000 -> 0x1C8"
    tags: [health]

rules:
  - when: read(EntityList) by foreign code
    means: ESP / wallhack
  - when: hook(Weapon::Fire)
    means: aim manipulation
```

---

## Example finding (JSON)

```json
{
  "id": "hook-0007",
  "type": "hook.inline",
  "severity": "high",
  "target": { "module": "MyGame.exe", "symbol": "Weapon::Fire", "rva": "0x1A3F20" },
  "destination": { "region": "0x1F3A0000", "kind": "private_rwx", "module": null },
  "behaviour": "aim manipulation",
  "first_seen": "2026-11-10T18:02:16Z",
  "evidence": ["extracted/4820_0x1F3A0000.bin", "timeline#212"],
  "source": "hooks",
  "confidence": 0.96
}
```

The [finding](./schemas/finding.schema.json) and [event](./schemas/event.schema.json)
schemas are generated with `uv run snare schema export`.
To see which profile rules match a saved finding, use
`snare profile explain`. [Profile rule guide](./docs/findings.md#explain-behaviour-labels)

---

## Planned repository layout

```
snare/
├── orchestrator/    # VM lifecycle, snapshots, runs
├── introspection/   # LibVMI / DRAKVUF backends, memory dumps
├── network/         # capture, Zeek / Suricata, TLS handling
├── detectors/       # hooks, injection, drivers, memory access…
├── profiles/        # game profile format and examples
├── report/          # timeline, HTML report, YARA / JSON export
├── mcp/             # MCP server for AI assistants
├── web/             # web UI and interactive desktop
├── stealth/         # VM hardening configs and detection test suite
├── demo/            # demo game + test cheats written for it
└── docs/
```

---

## Roadmap

**Current stage · Working offline prototype.** You can try the full recorded
workflow on Windows without a VM. It combines recorded process, memory, PE and
network observations into a timeline and generates an HTML report with linked
evidence. The local dashboard compares saved runs. The standalone API provides
scoped access to evidence and analyst notes, and the read-only MCP server exposes
saved results to local clients.

The checks below mark the parts that are implemented. A phase stays open until
its remaining work is done. See [ROADMAP.md](./ROADMAP.md) for the detailed
milestones and [the walkthrough](./docs/recorded-workflow.md) to try the prototype.

- [ ] **Phase 0 · Lab**
  - [x] Linux setup guide, offline Windows guest XML, device isolation checks, and a read-only libvirt preflight. The preflight was tested with simulated libvirt responses.
  - [x] Check exported domain and snapshot XML for drift in the documented single-disk baseline layout.
  - [x] Check status, start and gracefully stop the configured offline guest. Covered by simulated libvirt tests.
  - [x] Restore the configured internal snapshot and pause or resume the offline guest. Covered by simulated libvirt tests.
  - [x] Add timestamped VM lifecycle events to the saved analysis timeline.
  - [ ] Validate guest boot, isolation, snapshot restoration, and host-side packet capture together on a Linux lab host. The hardened lab configuration is still planned.
- [ ] **Phase 1 · MVP analysis**
  - [x] Import matching Volatility and Zeek exports from two sessions with one manifest and save their comparison.
  - [x] Check a recording manifest and preview its event coverage and findings before saving a run.
  - [x] Replay a saved memory dump and packet capture directly from a comparison manifest using offline analysis tools.
  - [x] Compare Suricata alerts by replaying both captures with the same local rules.
  - [x] Capture an on-demand memory-only ELF dump from the isolated Linux lab guest. The capture command is covered by simulated libvirt tests.
  - [x] Compare two memory captures from a disconnected guest without a network capture.
  - [x] Generate a comparison manifest from the results of two lab memory captures.
  - [x] Check that Volatility can read a saved Windows dump before importing inventories.
  - [x] Collect a bounded series of memory dumps with a receipt and timeline event per capture.
  - [x] Compare two ordered series of memory dumps and retain all snapshots in the timeline.
  - [x] Generate a comparison manifest directly from two capture-series directories.
  - [x] Record a disconnected reference session with VM startup, memory capture, and graceful shutdown.
  - [x] Verify a saved run's files and resolve finding evidence from the CLI or local API.
  - [x] Compare run file fingerprints before and after transferring a saved analysis.
  - [x] Maintain a SQLite index of saved analyses and rebuild it from existing runs.
  - [x] Verify the original capture, export, and rule files before replaying a recorded comparison.
  - [x] Compare recorded reference and observed sessions, save runs, and render HTML reports with linked evidence.
  - [x] Import Volatility process, module, and PE version inventories and detect differences in comparable snapshots.
  - [x] Compare recorded VAD inventories for additional private executable regions in process images covered by the reference.
  - [x] Compare recorded process handles for additional read or write rights between processes.
  - [ ] Automate capture from the guest and validate executable-memory and hook detection on real lab captures.
- [ ] **Phase 2 · Game-aware analysis**
  - [x] Validate YAML profiles, label matching offline findings, export JSON, and merge recorded timelines by wall time.
  - [x] Export observed DNS names and IP addresses from a saved run with linked timeline evidence.
  - [ ] Resolve game symbols and data structures and align live events on the host clock.
- [ ] **Phase 3 · Interface and network**
  - [x] Browse and compare saved runs in a local dashboard, see timeline and network differences, and annotate saved events.
  - [x] Browse all saved timeline events and follow links from the network indicator view to their source rows.
  - [x] Filter timeline pages by source, event kind, or PID while keeping original evidence references.
  - [x] Open the observations from one memory capture directly from the timeline or report.
  - [x] Search recorded processes by image or PID and open parent, module, and memory region evidence.
  - [x] Browse the recorded modules and memory regions of an individual process snapshot.
  - [x] Browse recorded Windows threads under the process identified by their capture time and PID.
  - [x] Match recorded thread start addresses to module and memory-region evidence in the same snapshot.
  - [x] Open a module or memory region to see the recorded threads with start addresses in that range.
  - [x] Verify saved evidence and download a standalone HTML report from the dashboard.
  - [x] Compare DNS and TLS indicators across saved runs and open their first recorded events on each side.
  - [x] Follow recorded Zeek connection UIDs and Community IDs between TLS events, flows, and Suricata alerts.
  - [x] Find the packet referenced by a saved Suricata alert using a Wireshark display filter.
  - [x] Import Zeek connection and DNS data, summarize destinations, and read saved PCAPs through Zeek. The PCAP wrapper was tested with simulated tool output.
  - [x] Import Suricata EVE alerts into saved comparisons and link the matching timeline evidence. Offline PCAP replay was tested with Suricata 8.0.8 on synthetic traffic.
  - [x] Verify Suricata's ET Open IDS test signature and its packet evidence on generated HTTP captures.
  - [x] Import Zeek TLS handshake metadata and export observed server names and recorded client fingerprints with evidence links.
  - [x] Import JA3, JA3S and JA4 from Suricata's TLS logs and offline PCAP replay.
  - [x] Import HTTP transaction metadata from Zeek and include outbound hosts in saved network indicators.
  - [x] Import Zeek file observations and navigate to their recorded connections.
  - [x] Include outbound indicators and Suricata alerts in standalone HTML reports with links to timeline evidence.
  - [x] Show individual flows in HTML reports with endpoints, byte counts and Wireshark evidence links.
  - [x] Show nearby recorded process starts when reviewing a large outbound transfer.
  - [x] Locate recorded TCP and UDP conversations in Wireshark from the timeline or HTML report.
  - [x] Show outbound byte totals and measurement coverage by destination in saved HTML reports.
  - [ ] Validate Suricata replay on the Linux lab with real rules and a benign capture. Add the live VM desktop and deeper protocol and TLS analysis.
- [ ] **Phase 4 · Live introspection**
  - [x] Compare recorded Windows kernel module inventories with linked evidence.
  - [x] Compare recorded Windows driver scans by name and link new driver objects to their evidence.
  - [ ] Add live VMI, EPT memory watches, and deeper kernel driver analysis.
- [ ] **Phase 5 · AI and deep static analysis**
  - [x] Read metadata, findings, and paginated timeline evidence through the [local JSON API](./docs/saved-run-api.md).
  - [x] Serve saved runs through a [standalone loopback API with scoped tokens](./docs/saved-run-api.md#serve-the-api-with-scoped-tokens).
  - [x] Annotate saved events through the [authenticated API](./docs/saved-run-api.md#annotate-a-saved-event) with an explicit write scope.
  - [x] Browse saved runs, findings and timeline evidence through [local read-only MCP](./docs/saved-run-api.md#read-saved-results-through-mcp).
  - [x] Export a finding's evidence, neighboring timeline rows and optional profile matches for review.
  - [x] Open a finding's evidence review from the dashboard and retrieve it through the local JSON API.
  - [x] Sign saved run fingerprints with Cosign and verify transferred files against a trusted public key.
  - [x] Document current trust boundaries and portable HTML controls in the [threat model](./docs/threat-model.md).
  - [x] Compare exported guest file hashes and link changes to their static observations.
  - [x] Inspect PE section metadata and compare executable sections of two on-disk images.
  - [x] Compare named memory watch digests across recorded captures with linked evidence.
  - [x] Trace changes across consecutive captures in an observed watch series.
  - [x] Resolve module-relative addresses using symbol ranges recorded for an exact PE revision.
  - [x] Link recorded thread starts to candidate names from saved symbol maps.
  - [x] Verify a local native PDB against a PE inspection using the CodeView GUID and age.
  - [x] Export public addresses from a matching native PDB to a reusable symbol map.
  - [x] Import local PDB symbols with a recorded PE inspection and fingerprint the source for replay.
  - [x] Import PE inspections into recorded sessions and find file and network evidence with the same SHA-256.
  - [x] Report executable section changes between recorded PE inspections of the same guest file.
  - [x] Export file-change SHA-256 indicators as JSON or exact-file YARA rules from saved runs.
  - [x] Search another saved run for exported file and network indicators, with evidence on both sides.
  - [x] Store and reuse indicator exports with analyst notes in a local catalogue.
  - [x] Browse the catalogue in the dashboard and open matching evidence in saved timelines.
  - [x] Browse recorded PE section details from the dashboard timeline or from a loaded module's path.
  - [x] Locate a recorded thread start in a module and link to the candidate section in a saved PE inspection.
  - [x] Link recorded thread starts to candidate PE sections by module path and relative address.
  - [x] Browse recorded file fingerprints and look them up from a process module by its path.
  - [x] Compare saved file fingerprints across runs and open the original evidence on each side.
  - [x] Find matching SHA-256 observations across Zeek and the guest file inventory in a saved run.
  - [x] Export JSON schemas for the local API and import preview on demand.
  - [ ] Extend MCP beyond the saved-result tools and integrate Ghidra for authorized offline analysis.
- [ ] **Ongoing · Lab hardening**
  - [x] Configure CI to audit locked Python dependencies on Windows and Ubuntu.
  - [x] Add portable parser checks for saved events, findings and YAML profiles.
  - [ ] Complete the Linux coverage-guided fuzzing campaign and validate containment on the dedicated lab host.

**Next milestone.** Confirm the Linux test suite and the short Atheris campaigns,
then record a benign reference session on a dedicated libvirt host. Verify
restoration of the `clean` snapshot, compare two memory captures, and check
host-side packet capture on the isolated lab network.

---

## Local installation

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then run
the following in PowerShell from the checkout:

```powershell
.\install.ps1
```

The script installs the locked Python dependencies, verifies `snare --version`
and creates `snare.toml` if needed. Run `.\install.ps1 -WithVolatility` to also
install [Volatility 3](https://github.com/volatilityfoundation/volatility3) as a
separate uv tool for your user. If `vol` is missing from PATH after installation,
run `uv tool update-shell` and reopen PowerShell.

On Linux, run `uv sync --locked` and copy `snare.example.toml` to `snare.toml`
on first setup. On either platform, run `uv run snare config check` to validate
the configuration and list unavailable external tools. Use `--config PATH`
to check a different file. The command exits with status 1 if the file is
invalid or a configured executable is unavailable.

Try the [offline demo](./tests/fixtures/detectors/README.md) to compare synthetic
events, generate findings, and open an HTML report from a Windows or Linux checkout.
Try the one-command import of synthetic process, module, PE version, and
network exports from the [recorded evidence walkthrough](./docs/recorded-workflow.md):

```powershell
uv run --locked snare runs import-recording tests/fixtures/recorded-session.toml
```

To browse saved analyses in a local dashboard, run `uv run snare dashboard`
and open **http://127.0.0.1:8765** in your browser. The dashboard reads the
`runs/` directory by default. Pass `--runs-dir PATH` to use another location.

The offline CLI has a non-root container build.
See the [container build and report commands](./CONTRIBUTING.md#run-the-offline-cli-in-a-container).

## Requirements (target)

The full analysis lab targets Linux. See the [lab setup guide](./docs/lab-setup.md)
to prepare the host and verify the clean Windows snapshot. Install external tools as you enable their
integrations on the analysis host. Use the official instructions for
[MemProcFS](https://github.com/ufrisk/MemProcFS/releases),
[Zeek](https://docs.zeek.org/en/lts/install.html) and
[Suricata](https://docs.suricata.io/en/latest/install.html). Add their commands
to PATH or provide executable paths in `snare.toml`.

Run `uv run --locked snare doctor` to check an offline workstation. On the
Linux lab host, run `uv run --locked snare doctor --mode lab` to check local KVM
access and the configured libvirt connection.

- Linux host with hardware virtualization (Intel VT-x with EPT recommended; the DRAKVUF backend requires Intel)
- KVM/libvirt (first backend), Xen (introspection backend)
- A spare GPU for passthrough (recommended for games)
- Windows 10/11 guest image
- Python 3.11+

---

## Safety

> [!WARNING]
> Cheats frequently bundle stealers, RATs and miners. Treat every sample as live malware.

- Run Snare on a **dedicated analysis host**, never on your daily machine.
- The guest must **never reach your local network**. When a loader needs internet access, route the guest through a **dedicated VPN**, never your studio's IP.
- Use a **"cut" mode** (no network or simulated services) whenever the analysis doesn't need the real internet.
- Never put real credentials in the guest (Steam, Discord, browsers).
- License keys are often bound to hardware IDs. Use keys dedicated to analysis.

## Responsible use

Snare is a **defensive** tool: it exists to help developers understand and stop cheats.

- This repository does **not** and will **never** host cheat samples. The only "cheats" included are minimal test programs written against the bundled demo game, used to validate the detectors.
- Detection signatures produced from real cheats belong to the studios that run Snare, not to this repository.
- Contributions that help cheats evade detection, or that target real games' anti-cheat systems, will not be accepted.

## Contributing

Contributions are welcome, especially new detectors, engine integrations (Unity / IL2CPP, Unreal, Godot), stealth improvements, and documentation. Please open an issue to discuss larger changes first.

## License

[Apache License 2.0](LICENSE). Third-party tools Snare integrates with (Volatility 3, DRAKVUF, LibVMI, Zeek, Suricata…) keep their own licenses and are used as external dependencies.


---

<div align="center">

**SNARE** · Observe. Compare. Understand.

[Back to top ↑](#snare)

</div>
