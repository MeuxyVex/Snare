# Snare — Roadmap

> This file is the **single source of truth for what to build next**.
> It is written so that any developer or AI coding agent can open it, find the next task, and complete it without extra context.
> Read [README.md](README.md) first for the vision and the three core principles.

---

## 0. How to use this file (instructions for AI agents)

1. **Read** `README.md`, then this file entirely, before writing any code.
2. **Pick the next task**: the first task (in document order) whose status is `[ ]` and whose **Depends on** tasks are all `[x]`.
3. **Mark it in progress** (`[~]`) before starting.
4. **Do only that task.** One task = one branch = one pull request. Do not start unrelated work.
5. **Meet every acceptance criterion.** If one cannot be met, stop, leave the task `[~]`, and write the blocker under the task in a `Blocker:` line.
6. **Mark it done** (`[x]`) and add a one-line `Done:` note (date + PR/commit) under the task.
7. If you discover missing work, **add a new task** in the right phase with the next free ID. Never renumber existing tasks.
8. Architecture decisions that change section 2 must be recorded as an ADR in `docs/adr/` (see task P0.5) and reflected here.

Status legend: `[ ]` todo · `[~]` in progress · `[x]` done · `[-]` dropped (explain why)

---

## 1. Hard rules (never break these)

**Safety**
- Never execute, open, unpack or emulate a sample on the **host**. Samples run only inside the guest VM.
- Never commit samples, memory dumps, PCAPs, license keys or credentials. `samples/`, `runs/`, `*.dmp`, `*.raw`, `*.elf`, `*.pcap*`, `*.vmem` must stay in `.gitignore`.
- Samples at rest are stored as password-protected zips (password `infected`, industry convention).
- The guest must never reach the host's LAN. Every network mode must be enforced by host firewall rules, not by guest configuration.

**Scope**
- Snare is defensive. The only cheats in this repository are the minimal **test cheats in `demo/`**, which target **only the bundled demo game**.
- No code whose purpose is to bypass a real game's anti-cheat, evade antivirus, or make cheats harder to detect.

**Stealth (principle 1)**
- Nothing Snare-specific may run inside the guest during an analysis run: no agent, no driver, no service, no injected DLL. The only guest-side Snare program is the calibration checker (P1.3), and it must never be present in analysis snapshots.

**Quality**
- Every module has unit tests. Every detector has at least one integration test against the demo game (once P2.1 exists).
- Code must pass `ruff`, `mypy --strict` (Python) and `cargo clippy -D warnings` (Rust) in CI.

---

## 2. Fixed technical decisions

| Topic | Decision |
|---|---|
| Host OS | Linux (Ubuntu 24.04 LTS or Debian 12) |
| First hypervisor | KVM + QEMU + libvirt |
| Introspection hypervisor | Chosen in P5.2 (memflow on KVM, LibVMI/KVM-VMI, or DRAKVUF on Xen) |
| Guest | Windows 10 22H2 / Windows 11, x64 |
| Main language | Python 3.11+ (orchestration, analysis logic, reports, API, MCP) |
| Performance core | Rust crate `snare-core`, exposed to Python with PyO3 + maturin (from P5.1) |
| Python tooling | `uv` (env + deps), `ruff`, `mypy --strict`, `pytest` |
| CLI | Typer — entry point `snare` |
| API / Web | FastAPI + Jinja2 templates; noVNC for the desktop |
| Data models | pydantic v2; JSON Schema files in `schemas/` generated from the models |
| Game profiles | YAML, validated against `schemas/profile.schema.json` |
| Storage | One directory per run on disk + SQLite index (`runs/index.sqlite`) |
| Disassembly | Capstone (Python bindings); Ghidra headless for deep analysis (P6.2) |
| Memory forensics | Volatility 3 and MemProcFS, called as **external tools** (license isolation) |
| Network | dumpcap on the host bridge, Zeek, Suricata (ET Open rules), mitmproxy |
| License | Apache-2.0 |

### Source layout (target)

```
snare/
├── src/snare/
│   ├── cli.py
│   ├── config.py
│   ├── models/          # pydantic: Finding, Event, Run, Profile
│   ├── orchestrator/    # libvirt, snapshots, runs
│   ├── acquisition/     # memory dumps, volatility / memprocfs wrappers
│   ├── introspection/   # live VMI backends (phase 5)
│   ├── network/         # capture, zeek, suricata, tls
│   ├── detectors/       # one file per detector
│   ├── profiles/        # profile loading, symbol resolution, behaviour rules
│   ├── timeline/
│   ├── report/          # html, json, yara export
│   ├── web/             # FastAPI app, noVNC proxy
│   └── mcp/             # MCP server
├── core/                # Rust crate snare-core (phase 5)
├── schemas/
├── stealth/             # libvirt XML templates, calibration checker
├── demo/                # demo game + test cheats + expected findings
├── docs/                # lab setup, ADRs, user guide
└── tests/
```

### Run directory layout (contract between all components)

```
runs/<run_id>/
├── metadata.json        # run id, profile, sample hash, mode, timings, snare version
├── timeline.jsonl       # one Event per line, ordered by host monotonic time
├── findings.json        # list of Finding objects
├── markers.jsonl        # analyst markers
├── memory/              # full dumps: <t_ms>_<reason>.elf
├── extracted/           # dumped modules / regions: <pid>_<base>.bin
├── volatility/          # raw plugin outputs (json)
├── network/
│   ├── capture.pcapng
│   ├── zeek/
│   └── suricata/eve.json
└── report/index.html
```

`run_id` format: `YYYYMMDD-HHMMSS-<mode>-<8 hex>` (e.g. `20261110-180210-cheat-a1b2c3d4`).

---

## 3. Glossary

- **Baseline run**: the game alone, started from the clean snapshot.
- **Cheat run**: the game plus the cheat, from the same snapshot.
- **Diff**: anything present in the cheat run and absent from the baseline.
- **Finding**: one detected fact (a hook, an injected region, a driver…), see `schemas/finding.schema.json`.
- **Event**: one timestamped timeline entry (any source).
- **Game profile**: YAML description of a game's important functions and data.
- **Marker**: an analyst-created timeline event ("key entered").

---

## Phase 0 — Repository foundation

### [x] P0.1 Project scaffold
- **Depends on:** —
- **Goal:** A clean, installable, tested Python project.
- **Deliverables:** `pyproject.toml` (uv), `src/snare/__init__.py`, `src/snare/cli.py` with `snare --version`, `tests/test_cli.py`, `.gitignore` (with the patterns from section 1), `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `.github/workflows/ci.yml` (ruff, mypy, pytest).
- **Acceptance:** `uv run snare --version` prints the version; CI is green on an empty change.
- **Done:** 2026-11-20, local validation on Python 3.12 accepted by the project owner. GitHub Actions can run after manual upload.

### [x] P0.2 Agent instructions file
- **Depends on:** P0.1
- **Goal:** Give coding agents permanent project rules.
- **Deliverables:** `CLAUDE.md` and `AGENTS.md` (same content) summarising section 1, section 2, the run directory contract, and "follow ROADMAP.md".
- **Acceptance:** Files exist and reference this roadmap; no rule contradicts section 1.
- **Done:** 2026-11-20, integrated and verified locally in AGENTS.md and CLAUDE.md.

### [x] P0.3 Core data models and schemas
- **Depends on:** P0.1
- **Goal:** Stable contracts used by every component.
- **Deliverables:** `src/snare/models/` with pydantic models `Run`, `Event`, `Finding`, `Marker`; `schemas/finding.schema.json`, `schemas/event.schema.json` generated by `snare schema export`; unit tests.
- **Finding fields (minimum):** `id`, `type` (dotted, e.g. `hook.inline`, `memory.private_exec`, `driver.vulnerable`, `access.cross_process`, `network.suspicious_upload`), `severity` (`info|low|medium|high|critical`), `target`, `destination`, `behaviour` (nullable), `first_seen`, `evidence` (list of run-relative paths or `timeline#<n>`), `source` (detector name), `confidence` (0–1).
- **Event fields (minimum):** `t_ns` (host monotonic), `wall_time`, `source` (`memory|kernel|process|network|analyst|orchestrator`), `kind`, `data` (object).
- **Acceptance:** Round-trip tests (model → JSON → model); exported schemas validate the README example finding.
- **Done:** 2026-11-20, commit d91f28c. Verified locally on Python 3.11, 3.12, and 3.13.

### [x] P0.4 Configuration
- **Depends on:** P0.1
- **Goal:** One config file for the host lab.
- **Deliverables:** `snare.example.toml`; `src/snare/config.py` (pydantic-settings). Keys: `libvirt.uri`, `vm.name`, `vm.clean_snapshot`, `paths.runs`, `paths.samples`, `network.default_mode`, `network.bridge`, `tools.volatility`, `tools.memprocfs`, `tools.zeek`, `tools.suricata`.
- **Acceptance:** `snare config check` validates the file and reports missing tools on PATH.
- **Done:** 2026-11-20, commit 72238ab. Verified the example configuration and missing-tool reporting locally.

### [x] P0.5 ADR process
- **Depends on:** P0.1
- **Goal:** Trace architecture decisions.
- **Deliverables:** `docs/adr/0000-template.md`, `docs/adr/0001-python-plus-rust-core.md`, `docs/adr/0002-external-forensics-tools.md`.
- **Acceptance:** ADRs follow the template (context, decision, consequences).
- **Done:** 2026-11-20, commit 54d4868. Verified the ADR structure and roadmap links.

---

## Phase 1 — Analysis lab

### [x] P1.1 Lab setup guide
- **Depends on:** P0.1
- **Goal:** Anyone can reproduce the lab.
- **Deliverables:** `docs/lab-setup.md`: BIOS (VT-x, VT-d), kernel params (`intel_iommu=on iommu=pt`), KVM/libvirt install, VFIO GPU passthrough (bind the spare GPU to `vfio-pci`), Windows guest install, creating snapshot `clean`, verification commands.
- **Acceptance:** Every step has a verification command and its expected output.
- **Done:** 2026-11-20, commit 8914852. Verified guide structure; hardware bring-up remains to be run on a Linux lab host.

### [ ] P1.2 Stealth VM template v0
- **Depends on:** P1.1
- **Goal:** Principle 1 — a guest that looks like real hardware.
- **Deliverables:** `stealth/libvirt/guest.xml.j2` + `snare vm render-xml`. Must include: `<kvm><hidden state='on'/></kvm>`, Hyper-V enlightenments with a custom `vendor_id`, `cpu mode='host-passthrough'` with the `hypervisor` feature disabled, `<sysinfo type='smbios'>` populated from a real-looking hardware profile (`stealth/profiles/*.yaml`), realistic disk model and serial, NIC with a real vendor OUI, no virtio-serial / guest-agent channel, no QXL/virtio-gpu when passthrough is enabled, RAM ≥ 16 GB, ≥ 6 vCPUs.
- **Acceptance:** Rendered XML validates with `virt-xml-validate`; guest boots; the hardware profile values appear in `msinfo32`.

### [ ] P1.3 Calibration checker (detection test suite)
- **Depends on:** P1.2
- **Goal:** Measure how detectable the guest is.
- **Deliverables:** `stealth/checker/` — a small Windows console program (C or Rust) that runs common VM/sandbox checks and outputs JSON: CPUID hypervisor bit and vendor leaf, SMBIOS strings, disk/NIC/GPU device names, MAC OUI, known VM registry keys, files and drivers, process names, RDTSC/CPUID timing ratio, uptime, user-activity artifacts. `snare stealth report <checker.json>` prints a pass/fail table.
- **Acceptance:** Runs on the guest; report lists every check with its result. **The checker is used only in a separate calibration snapshot, never in `clean`.**

### [ ] P1.4 Orchestrator v0
- **Depends on:** P0.3, P0.4, P1.2
- **Goal:** Drive the VM lifecycle.
- **Deliverables:** `src/snare/orchestrator/vm.py` (libvirt-python): `revert(snapshot)`, `start()`, `pause()`, `resume()`, `stop()`, `state()`. CLI: `snare vm revert|start|stop|status`. Every action writes an `orchestrator` Event.
- **Acceptance:** Tests with a mocked libvirt connection; manual test log in the PR showing revert → start → stop.
- **Progress:** P1.11 and P1.12 implement checked start, graceful stop, status, revert, pause and resume for the offline lab. P1.13 exports confirmed actions for the recorded run timeline. Live verification remains open.

### [ ] P1.5 Sample delivery without a guest agent
- **Depends on:** P1.4
- **Goal:** Put the game launcher/cheat into the guest without any Snare component inside.
- **Deliverables:** `snare` builds a per-run ISO (`pycdlib`) with the sample and attaches it as a virtual CD-ROM before start; the analyst runs it through the desktop (P4.1) or an autorun scheduled task baked into the snapshot (documented, optional).
- **Acceptance:** The ISO appears in the guest; it is detached and deleted at the end of the run.

### [ ] P1.6 Network modes and host-side capture
- **Depends on:** P1.4
- **Goal:** Isolated, controllable guest networking, captured outside the guest.
- **Deliverables:** `src/snare/network/modes.py` with three modes:
  - `cut`: isolated libvirt network, no route out;
  - `sim`: isolated network + INetSim (fake DNS/HTTP/HTTPS);
  - `vpn`: guest traffic routed through a dedicated network namespace with a WireGuard tunnel.
  For all modes: nftables rules dropping any traffic to RFC1918 ranges and the host (except the simulated services). `src/snare/network/capture.py`: `dumpcap` on the guest bridge for the whole run → `network/capture.pcapng`.
- **Acceptance:** Integration test script proving: in `cut` mode a ping to 1.1.1.1 fails; in every mode the host LAN is unreachable; the PCAP is written and readable by `tshark`.

### [x] P1.7 Offline guest definition
- **Depends on:** P1.1
- **Goal:** Generate a standard libvirt VM definition for the offline lab smoke test.
- **Deliverables:** `snare vm render-xml`, tests, and usage in the lab guide.
- **Acceptance:** The command renders libvirt domain XML for a local qcow2 disk and an optional read-only installer ISO. Automated checks cover local display, boot order, and absence of guest networking and host shares.
- **Done:** 2026-11-20, commit f843dd0. Both XML variants passed the libvirt 10.0 schema. Boot verification requires the lab host.

### [x] P1.8 Offline guest isolation checks
- **Depends on:** P1.7
- **Goal:** Catch configuration drift before starting the offline guest.
- **Deliverables:** `snare vm check-xml`, tests, and guidance for validating a saved domain definition.
- **Acceptance:** The generated offline definition passes. Definitions with guest networking, host shares, passthrough devices, or a listening console fail with a diagnostic.
- **Done:** 2026-11-30, commit dca8124. Verified generated and modified XML on Python 3.11 and 3.13.

### [x] P1.9 Read-only libvirt preflight
- **Depends on:** P0.4, P1.8
- **Goal:** Verify the configured local guest and its powered-off baseline before a lab session.
- **Deliverables:** `snare vm preflight`, mocked libvirt command tests, and a lab procedure.
- **Acceptance:** Query only local libvirt in read-only mode. Check saved and active device policy, require an offline baseline snapshot, and report failures without changing the VM.
- **Done:** 2026-11-30, commit 434a0a1. Verified local read-only commands and drift handling with mocked libvirt.

---

### [x] P1.10 Validate the disposable lab baseline layout

- **Depends on:** P1.1, P1.9
- **Deliverables:** Check saved domain and snapshot exports for the same local qcow2 system disk and the documented powered-off baseline layout.
- **Acceptance:** Offline XML validation works without libvirt. It detects changed disk sources, attached media, and external snapshot metadata. Live preflight can run the same check using read-only queries.
- **Done:** 2026-12-03, commit `08080aa`. Verified synthetic XML and read-only preflight with mocked libvirt.

---

### [x] P1.11 Start and stop the disconnected lab guest

- **Depends on:** P1.9, P1.10
- **Deliverables:** Add `vm start`, `vm stop` and `vm status` for the configured local offline guest. Boot paused, verify the active definition, and request a graceful shutdown.
- **Acceptance:** Only the verified UUID can receive the lifecycle commands. Incorrect state, a managed save image, and isolation drift prevent a guest from being started or resumed. Shutdown waits for the guest to stop within a bounded interval.
- **Done:** 2026-12-04, commit `ec36940`. Verified with simulated libvirt responses, including managed save, isolation drift after start, and a shutdown timeout. P1.4 tracks live validation.

---

### [x] P1.12 Restore and control the offline baseline guest

- **Depends on:** P1.10, P1.11
- **Deliverables:** Add checked pause, resume, and restoration of the configured powered-off internal snapshot.
- **Acceptance:** Restore requires explicit authorization to discard guest changes, only targets the configured UUID and snapshot, and verifies the post-restore snapshot and state. Pause and resume recheck the requested transition on the same guest.
- **Done:** 2026-12-04, commit `20c9bc7`. Tested simulated restore, pause, resume, and rejection paths. P1.4 tracks the live sequence.

---

### [x] P1.13 Record VM lifecycle evidence

- **Depends on:** P1.11, P1.12, P2.31
- **Deliverables:** Export confirmed VM actions as orchestrator events and import the logs with paired memory captures.
- **Acceptance:** Failed actions emit no success event. Checked and saved timelines include the same lifecycle events in wall-clock order and fingerprinting covers the source logs.
- **Done:** 2026-12-04, commit `561c924`. Verified simulated action export, comparison preview and publication, fingerprint coverage, and rejection of an input with the wrong event source.

---

## Phase 2 — MVP analysis

### [ ] P2.1 Demo game and test cheats (ground truth)
- **Depends on:** P0.1
- **Goal:** Known targets to validate every detector.
- **Deliverables:** `demo/game/` — a minimal Windows C++ game (D3D11 window, a few moving "players", functions `Weapon::Fire`, `Player::UpdateMovement`, a global `EntityList`), built with PDB. `demo/cheats/` — test programs that target **only this demo game**:
  - `internal_hook.dll`: inline hook on `Weapon::Fire`;
  - `present_hook.dll`: vtable hook on `IDXGISwapChain::Present` drawing boxes;
  - `external_reader.exe`: reads `EntityList` with `ReadProcessMemory`;
  - `manual_map_loader.exe`: manually maps a small DLL into the game.
  `demo/expected/*.json`: expected findings per cheat. `demo/profile.yaml`: game profile.
- **Acceptance:** Everything builds from `demo/build.ps1`; each cheat visibly works on the demo game only (it looks for the demo's window/process name and exits otherwise).

### [ ] P2.2 Run command and run directory
- **Depends on:** P1.4, P1.5, P1.6, P0.3
- **Goal:** One command produces one complete run directory.
- **Deliverables:** `snare run --profile <yaml> [--sample <file>] --mode baseline|cheat --network cut|sim|vpn --duration <s>`; creates the run directory (section 2 contract), writes `metadata.json`, the timeline and the index entry; `snare runs list`.
- **Acceptance:** A baseline run of the demo game produces a valid run directory; the index lists it.
- **Progress:** P7.19 indexes published offline runs. P2.37 records a disconnected reference session from startup through capture and shutdown. General live run orchestration remains open.

### [ ] P2.3 Memory acquisition v0
- **Depends on:** P2.2
- **Goal:** Full guest memory snapshots from the host.
- **Deliverables:** `src/snare/acquisition/dump.py`: pause → `virsh dump --memory-only --format elf` (or QMP `dump-guest-memory`) → resume. Triggers: interval (`--dump-every`), end of run, CLI/API on demand (`snare dump <run_id>`). Each dump emits an Event.
- **Acceptance:** Dumps are readable by Volatility 3 (`windows.info`); the guest is paused less than 5 s per dump of 16 GB (document the measured value).
- **Progress:** P2.29 adds standalone capture. P2.33 adds ELF segment and Volatility readability checks. P2.34 adds periodic captures with receipt and event output. Run-integrated triggers are pending.
- **Verification pending:** A running Windows guest on a local KVM host is needed to verify Volatility readability and measure guest pause time for a 16 GB dump.

### [ ] P2.4 Volatility wrapper
- **Depends on:** P2.3
- **Goal:** Normalised forensic data from each dump.
- **Deliverables:** `src/snare/acquisition/volatility.py` running plugins `windows.pslist`, `windows.dlllist`, `windows.vadinfo`, `windows.malfind`, `windows.modules`, `windows.driverscan`, `windows.handles`, `windows.threads` with `-r json`, saved in `volatility/` and parsed into typed models.
- **Acceptance:** Parsers tested against recorded JSON fixtures in `tests/fixtures/`.
- **Progress:** The offline wrapper accepts process, module, thread, VAD, version and handle inventories, plus driver scans. P2.38 adds linked handle findings, and P2.39 adds linked driver observations.

### [ ] P2.5 Differential engine
- **Depends on:** P2.4
- **Goal:** Only show what the cheat changed.
- **Deliverables:** `src/snare/detectors/diff.py`: compare a cheat run with a baseline run (same profile) and emit Findings for: new processes; new modules in the game process; private executable regions in the game process (`memory.private_exec`); new kernel modules (`driver.new`); handles to the game process opened by foreign processes with `PROCESS_VM_READ`/`PROCESS_VM_WRITE` (`access.cross_process`). CLI: `snare analyze <cheat_run> --baseline <baseline_run>`.
- **Acceptance:** On the demo, `manual_map_loader` yields a `memory.private_exec` finding and `external_reader` yields an `access.cross_process` finding, matching `demo/expected/`.

### [ ] P2.6 Hook detector v0
- **Depends on:** P2.4
- **Goal:** Detect inline, vtable and IAT hooks.
- **Deliverables:** `src/snare/detectors/hooks.py`:
  - extract the in-memory image of the game module and key system DLLs (`dxgi.dll`, `d3d11.dll`, `kernel32.dll`, `ntdll.dll`) from the dump;
  - load the matching on-disk PE (copied from the clean snapshot image, cached in `cache/pe/`), apply relocations for the in-memory base, compare executable sections byte by byte;
  - decode patched sites with Capstone and resolve the jump/call destination to a module or region;
  - IAT: every entry must point into its exporting module;
  - vtables: check `IDXGISwapChain` vtable entries point into `dxgi.dll` (locate via the profile or a known pattern).
  Emits `hook.inline`, `hook.iat`, `hook.vtable`.
- **Acceptance:** `internal_hook.dll` → `hook.inline` on `Weapon::Fire`; `present_hook.dll` → `hook.vtable` on `Present`; zero hook findings on a baseline run.

### [ ] P2.7 Report v0
- **Depends on:** P2.5, P2.6
- **Goal:** A readable result for developers.
- **Deliverables:** `src/snare/report/html.py` (Jinja2): summary, findings table grouped by type and severity, evidence links, run metadata. `findings.json` written alongside. `snare report <run_id>`.
- **Acceptance:** The demo report renders offline (no external assets) and lists all expected findings.

### [ ] P2.8 End-to-end demo test
- **Depends on:** P2.1, P2.7
- **Goal:** Lock the MVP behaviour.
- **Deliverables:** `tests/e2e/test_demo.py` (marked `lab`, skipped in CI without a lab) running baseline + each test cheat and comparing findings with `demo/expected/`.
- **Acceptance:** All four cheats detected; no unexpected high-severity findings in baseline.

### [x] P2.9 Synthetic detector fixtures
- **Depends on:** P0.3
- **Goal:** Give defensive detector tests reproducible input and expected findings without executing sample binaries.
- **Deliverables:** Versioned baseline and observed event fixtures, expected findings, and contract tests under `tests/`.
- **Acceptance:** The fixtures validate against the event and finding contracts. Expected findings reference existing events in the observed fixture. Both timelines are ordered by monotonic time.
- **Done:** 2026-11-20, commit 01b5a29. Verified with the local Python test suite.

### [x] P2.10 Offline timeline comparison
- **Depends on:** P0.3, P2.9
- **Goal:** Compare normalized event timelines without a VM or sample binaries.
- **Deliverables:** `snare timeline diff`, contract tests, and an example in the detector fixture guide.
- **Acceptance:** Comparing the synthetic timelines emits the additional observed events in order. Identical timelines produce no output and invalid inputs yield an actionable error.
- **Done:** 2026-11-20, commit 68641db. Verified with the synthetic fixtures and local test suite.

### [x] P2.11 Offline findings report
- **Depends on:** P0.3, P2.9
- **Goal:** Turn existing findings into a portable HTML report before live detectors are available.
- **Deliverables:** `snare report render`, a packaged HTML template, tests, and an example using synthetic findings.
- **Acceptance:** The report includes every fixture finding grouped by severity and type, works without external assets, and rejects invalid input.
- **Done:** 2026-11-30, commit 04cc3ec. Verified on Python 3.11, 3.12, and 3.13; the HTML template ships in the wheel.

### [x] P2.12 Findings from offline telemetry
- **Depends on:** P2.10, P2.11
- **Goal:** Exercise the path from normalized timelines through findings to the HTML report.
- **Deliverables:** `snare timeline analyze`, three observation rules, and an end-to-end fixture test.
- **Acceptance:** The synthetic timelines produce the three expected findings with references into the original observed timeline. The same command can render them as HTML.
- **Done:** 2026-11-30, commit 9cce04b. Verified JSON and HTML on Python 3.11 and 3.13.

### [x] P2.13 Timeline evidence in offline reports
- **Depends on:** P2.11, P2.12
- **Goal:** Let readers inspect the recorded events behind findings within the HTML report.
- **Deliverables:** Inline event context, an optional `--timeline` input for `snare report render`, and tests for resolved and unresolved references.
- **Acceptance:** Valid references link to events in the same HTML file, unresolved references are visible, and event text is escaped.
- **Done:** 2026-11-30, commit d10f98a. Verified both report commands, missing references, and escaped event data.

### [x] P2.14 Inspect saved offline runs
- **Depends on:** P0.3, P2.13
- **Goal:** Browse and report on saved run directories using the existing artifact layout.
- **Deliverables:** A local `snare runs list` and a `snare report run` command with tests and usage notes.
- **Acceptance:** The list validates run metadata and sorts runs by start time. A report renders the selected run metadata, findings and linked timeline events. Both commands work without a VM.
- **Done:** 2026-11-30, commit 24ab350. Verified with saved synthetic runs.

### [x] P2.15 Save offline comparisons as runs
- **Depends on:** P2.12, P2.14
- **Goal:** Save a comparison of existing timelines in the standard run layout.
- **Deliverables:** `snare timeline save-run`, synthetic metadata, tests, and a worked example.
- **Acceptance:** An offline comparison saves metadata, timeline and findings together. The saved run appears in `runs list`, renders with `report run`, and cannot overwrite an existing run.
- **Done:** 2026-11-30, commit 023417d. Verified the complete offline workflow on Python 3.11 and 3.13.

### [x] P2.16 Import recorded process inventories
- **Depends on:** P0.3, P2.10
- **Goal:** Inspect already generated Windows process metadata in the offline workflow.
- **Deliverables:** `snare memory import-pslist`, synthetic Volatility JSON, and tests.
- **Acceptance:** Valid rows become snapshot observations with an explicit capture time. Invalid input fails without partial output.
- **Done:** 2026-11-30, commit dca8124. Verified synthetic Volatility JSON on Python 3.11 and 3.13.

### [x] P2.17 Compare recorded process and module inventories
- **Depends on:** P2.16, P2.12
- **Goal:** Identify additional Windows processes and loaded modules in comparable snapshots.
- **Deliverables:** `snare memory import-dlllist`, snapshot comparison rules, synthetic fixtures, and finding documentation.
- **Acceptance:** ASLR and process ID changes alone yield no inventory finding. Additional named processes and modules produce findings with observed evidence references. Missing baseline inventory is not treated as proof of a change.
- **Done:** 2026-11-30, commit 434a0a1. Verified comparable synthetic process and module snapshots.

### [x] P2.18 Read recorded memory captures with Volatility
- **Depends on:** P2.16, P2.17, P6.6
- **Goal:** Run a fixed inventory plugin against an existing lab memory capture and normalize its output.
- **Deliverables:** `snare memory inspect-dump` with offline Volatility invocation and tests.
- **Acceptance:** Only the supported inventory plugins are accepted. Volatility runs offline, and the command validates its output before emitting events.
- **Done:** 2026-11-30, commit 434a0a1. Verified the offline inventory invocation and parsing with mocked Volatility.

### [x] P2.19 Recorded lab workflow smoke test
- **Depends on:** P2.17, P3.10, P4.7, P4.9, P6.6
- **Goal:** Exercise the complete offline evidence path for a recorded session.
- **Deliverables:** Synthetic baseline and observed exports, a walkthrough, and an integration test.
- **Acceptance:** The imports merge into comparable timelines and produce a saved analysis with linked process, module, version, and network evidence.
- **Done:** 2026-11-30, commit 434a0a1. Verified the saved report and PowerShell walkthrough with synthetic data.

---

### [x] P2.20 Import recorded session comparisons from a manifest

- **Depends on:** P2.19, P2.15
- Import equivalent Volatility and Zeek exports for two sessions with one command.
- **Acceptance:** A synthetic manifest produces a saved, reportable run with the same findings and evidence references as the separate commands. Invalid inputs leave no published run.
- **Done:** 2026-12-03 · `f6c9b4e`

---

### [x] P2.21 Preview a recorded comparison before saving

- **Depends on:** P2.20
- **Deliverables:** A validation mode that reports input time ranges, event counts, and expected finding counts for a recorded comparison.
- **Acceptance:** The preview matches a subsequent import with the same inputs and profiles. Successful and failed previews leave the run directory untouched.
- **Done:** 2026-12-03, commit `6f8b4e6`. Verified the preview and subsequent saved comparison with the recorded demo.

---

### [x] P2.22 Compare private executable regions in recorded memory inventories

- **Depends on:** P2.18, P2.20
- **Deliverables:** Import Volatility VAD metadata and report additional private executable regions for process images covered by the reference capture.
- **Acceptance:** Synthetic reference and observed captures distinguish new executable regions from relocated equivalents and rows with incomplete evidence. Reports link to the original region observation.
- **Done:** 2026-12-03, commit `0d0cdd8`. Verified the recorded workflow, malformed inventory handling, and mocked Volatility invocation.

### [x] P2.23 Verify saved analysis files and evidence references

- **Depends on:** P2.15, P3.8, P6.7
- **Deliverables:** Validate saved run data and report unresolved evidence references through the CLI and local JSON API.
- **Acceptance:** Valid runs are readable without changing saved files. Missing evidence and duplicate IDs are reported, and links outside the run cannot satisfy an evidence reference.
- **Done:** 2026-12-03, commit `9aaeab5`. Verified CLI and API responses and handling of damaged files.

---

### [x] P2.24 Verify copied run artifacts with SHA-256 fingerprints

- **Depends on:** P2.23
- **Deliverables:** Emit a portable fingerprint manifest and compare a copied run against it using read-only local operations.
- **Acceptance:** The comparison reports changed, missing, and added normalized artifacts without following linked files.
- **Done:** 2026-12-03, commit `be2f0ae`. Verified an intact copy and each kind of artifact change.

---

### [x] P2.25 Import recorded Windows thread inventories

- **Depends on:** P2.18, P2.20, P7.15
- **Deliverables:** Preserve thread IDs, start addresses, and timestamps in normalized events and expose them under the recorded owner process.
- **Acceptance:** Thread observations retain exact 64-bit addresses and only attach to a unique PID in the same capture. Invalid inputs leave no partial timeline.
- **Done:** 2026-12-03, commit `d2ce498`. Verified synthetic thread exports, manifest integration, and mocked Volatility invocation.

### [x] P2.26 Resolve recorded thread starts against captured memory ranges

- **Depends on:** P2.22, P2.25
- **Deliverables:** Link a recorded thread start address to module and VAD evidence in the same process snapshot.
- **Acceptance:** Range boundaries are enforced, ambiguous overlaps are visible, and missing context is distinct from a resolved range.
- **Done:** 2026-12-03, commit `af416eb`. Verified address boundaries, overlapping ranges, and capture-scoped links.

### [x] P2.27 Find recorded thread starts in a selected memory range

- **Depends on:** P2.26, P7.15
- **Deliverables:** Navigate from a recorded module or VAD range to thread starts in that range, with a paginated API and dashboard view.
- **Acceptance:** Results preserve original row indices and require a unique matching owner process. Addresses outside the selected range are excluded.
- **Done:** 2026-12-03, commit `d2f1431`. Verified range-to-thread links from the dashboard and report, with missing and ambiguous owner fixtures.

---

### [x] P2.28 Replay recorded captures directly from a comparison manifest

- **Depends on:** P2.18, P2.20, P4.8
- **Deliverables:** Accept saved memory dumps and packet captures in a manifest and reuse the offline Volatility and Zeek adapters.
- **Acceptance:** Both sessions declare equivalent analyzer coverage. The checked and saved results agree, and failed replay leaves no published run.
- **Done:** 2026-12-04, commit `a3e2f0d`. Verified the full import workflow with simulated Volatility and Zeek replays and tested legacy manifests.

---

### [x] P2.29 Acquire an on-demand dump of the isolated lab guest

- **Depends on:** P1.9, P2.28
- **Deliverables:** A CLI command captures memory from the explicitly configured offline guest and supplies a capture timestamp for the comparison manifest.
- **Acceptance:** The capture runs only after the saved and active guest checks pass. A completed ELF dump is published without replacing existing evidence. Tests verify error handling and the post-capture guest state.
- **Done:** 2026-12-04, commit `cd9f072`. Verified with simulated libvirt responses on Python 3.11 and 3.13.

---

### [x] P2.30 Verify recorded comparison inputs

- **Depends on:** P2.20, P2.28, P4.14
- **Deliverables:** Export SHA-256 fingerprints of explicitly supplied comparison inputs and optionally enforce them on a subsequent import.
- **Acceptance:** Moving unchanged inputs preserves verification. Alternate data or rules and changes during replay prevent publication. Existing imports still work without a fingerprint.
- **Done:** 2026-12-04, commit `d9d543d`. Verified portable hashes, altered rules, and a capture changed during replay on Python 3.11 and 3.13.

---

### [x] P2.31 Compare memory captures from a disconnected guest

- **Depends on:** P2.20, P2.28, P2.29
- **Deliverables:** Import two recorded memory snapshots from a cut-mode run without requiring network input when the guest has no adapter.
- **Acceptance:** The import invokes only Volatility for raw dumps, produces linked memory findings, and rejects asymmetric network coverage or missing network data in a connected mode.
- **Done:** 2026-12-04, commit `5de84ce`. Verified preview, saved findings, and rejection cases using simulated Volatility. P2.3 tracks validation against a real guest dump.

---

### [x] P2.32 Prepare a comparison from lab capture receipts

- **Depends on:** P2.29, P2.31
- **Deliverables:** Generate a cut-mode recording manifest and metadata from the two JSON outputs of the memory capture command.
- **Acceptance:** Compatible receipts produce an importable comparison without copying the dumps. Inconsistent capture identity, timing, or size is rejected and existing files are preserved.
- **Done:** 2026-12-04, commit `93d64a7`. Verified compatible, incompatible, and interrupted preparations, plus import with simulated Volatility.

---

### [x] P2.33 Verify dump readability before comparison

- **Depends on:** P2.28, P2.29
- **Deliverables:** Validate ELF memory segments and provide an offline Volatility Windows kernel probe.
- **Acceptance:** Incomplete segments are rejected before publication. The probe reports validated Windows version and architecture data and fails on incomplete or invalid Volatility output.
- **Done:** 2026-12-04, commit `9bad95a`. Verified simulated kernel rows, truncated ELF segments, and rejection of a synthetic ELF without a Windows kernel by Volatility 3 2.28.2.

---

### [x] P2.34 Collect a series of offline VM memory dumps

- **Depends on:** P2.29, P2.32, P2.33
- **Deliverables:** Capture a finite series with independent receipts and timestamped host events for each completed memory dump.
- **Acceptance:** Dumps never overlap within a series. Each capture revalidates the same guest UUID. Failed captures preserve all completed dump and receipt pairs.
- **Done:** 2026-12-04, commit `fcf1b91`. Verified sequencing, UUID drift, dump failures, and receipt conflicts with simulated libvirt. P2.3 tracks live validation.

---

### [x] P2.35 Compare a sequence of recorded memory snapshots

- **Depends on:** P2.28, P2.31, P2.34
- **Deliverables:** Replay a memory series per side and pair the snapshots in capture order while retaining every observation in the saved timeline.
- **Acceptance:** An observation at one capture position can only match its counterpart in the reference series. Validate times and inventory coverage, preserve evidence indices, and fingerprint every dump.
- **Done:** 2026-12-04, commit `aee7613`. Verified simulated snapshot replay, corresponding-position matching, preview, saved evidence, and input fingerprinting.

---

### [x] P2.36 Prepare a comparison directly from capture-series directories

- **Depends on:** P2.32, P2.34, P2.35
- **Deliverables:** Generate a comparison manifest from two relocated or local directories produced by `vm capture-series`.
- **Acceptance:** Pair numbered dumps with their receipts, reject incomplete or incompatible series, and import a generated manifest without manual edits.
- **Done:** 2026-12-04, commit `608778c`. Verified moved series, receipt and sequence validation, and preview with simulated Volatility.

---

### [x] P2.37 Record a complete disconnected reference session

- **Depends on:** P1.11, P1.13, P2.34, P2.36
- **Deliverables:** Start the verified powered-off VM, capture a finite memory series, write lifecycle evidence and request a graceful shutdown.
- **Acceptance:** A complete session produces replayable receipts and lifecycle events. Failed collection preserves completed captures and attempts an orderly shutdown only for the verified guest.
- **Done:** 2026-12-04, commit `d8d2e9d`. Verified complete collection, partial capture, UUID drift, and shutdown failure with simulated libvirt.

---

### [x] P2.38 Compare recorded Windows process handles

- **Depends on:** P2.4, P2.28, P2.35
- **Deliverables:** Normalize Volatility process handle inventories and identify additional read or write rights between processes.
- **Acceptance:** Equivalent observed rights are suppressed despite PID changes. Self-handles and unresolvable targets produce no finding. New rights link to the recorded handle and require corresponding baseline coverage.
- **Done:** 2026-12-04, commit `2dd9781`. Verified recorded comparisons, linked handle evidence, and simulated offline Volatility replay.

---

### [x] P2.39 Compare recorded kernel driver objects

- **Depends on:** P2.28, P2.35
- **Deliverables:** Normalize Volatility driver scans and compare named driver objects against the corresponding reference capture.
- **Acceptance:** Changes in offsets and name casing do not create findings. Results link to the recorded driver object and require a reference scan.
- **Done:** 2026-12-04, commit `d21f72d`. Verified recorded scan comparison and simulated offline Volatility replay.

---

## Phase 3 — Game-aware analysis

### [ ] P3.1 Symbol resolution
- **Depends on:** P2.6
- **Goal:** Addresses become names.
- **Deliverables:** `src/snare/profiles/symbols.py`: load the game's PDB (profile `symbols`), fetch Windows PDBs from the Microsoft symbol server (cached), resolve `module+rva` → `symbol+offset`. All findings get resolved names when available.
- **Acceptance:** Demo findings show `Weapon::Fire` and `CDXGISwapChain::Present` instead of raw addresses.
- **Progress:** P3.16 resolves RVAs using a symbol map matched by SHA-256. P3.17 shows candidate names beside saved thread starts. P3.18 records CodeView identifiers and P3.19 uses them to verify local PDB identities. P3.20 exports exact public addresses. P3.21 derives and archives these maps directly during recorded imports.

### [ ] P3.2 Profile engine and behaviour rules
- **Depends on:** P0.3, P3.1
- **Goal:** Translate findings into cheat behaviour.
- **Deliverables:** `schemas/profile.schema.json`; profile loader; address expressions (`Module.exe+0x1234 -> 0x1C8` pointer chains, or symbol names) resolved against a dump; rule engine (`when` conditions on finding type/target/tags, `means` strings mapped to a controlled vocabulary in `src/snare/profiles/behaviours.py` — `esp`, `wallhack`, `aimbot`, `silent_aim`, `trigger_bot`, `speed_hack`, `fly_hack`, `no_recoil`, `radar`, `overlay`, `memory_patch`, `injection`, `driver_abuse`, `stealer`, `rat`, `miner`); findings gain a `behaviour` field (nullable) populated by the engine.
- **Acceptance:** Demo rules fire: `hook(Weapon::Fire)` → `aim manipulation`, `read(EntityList) by foreign code` → `esp`; a malformed profile fails loading with a line/column error.
- **Progress:** P3.9 labels offline findings. P3.15 adds target and destination selectors and an explanation of matching rule order.

### [ ] P3.3 Memory watches via post-hoc diff
- **Depends on:** P3.2, P2.3
- **Goal:** Catch reads/writes of profile data between two dumps, even without VMI.
- **Deliverables:** `src/snare/detectors/data_access.py`: resolve every profile `data` address in both dumps, hash the surrounding region, compare; cross-reference with any process holding a handle to the game with `VM_READ`/`VM_WRITE` at the second dump; emit `access.data_read`/`access.data_write` with the foreign process name. Dump cadence raised automatically when a profile declares `watch: hot` items.
- **Acceptance:** `external_reader.exe` yields `access.data_read` on `EntityList`.
- **Progress:** P3.22 compares analyst-provided digests across a baseline and observed capture. P3.23 tracks matching watches across consecutive captures within one session.

### [ ] P3.4 Timeline
- **Depends on:** P2.4, P2.5, P1.6
- **Goal:** One ordered stream of everything that happened.
- **Deliverables:** `src/snare/timeline/build.py`: merge `orchestrator`, `process` (from Volatility pslist deltas), `memory` (dumps, new regions, hook sites), `network` (from PCAP: TCP/UDP flows, DNS queries, TLS handshakes) and `analyst` events into `timeline.jsonl`, sorted by `t_ns` (host monotonic). Guest-time events are translated with the clock offset recorded at snapshot start.
- **Acceptance:** The demo cheat run's timeline contains, in order: VM revert → start → game pid seen → cheat loader pid → first `access.cross_process` → `hook.inline`.
- **Progress:** P1.13 adds recorded lifecycle observations to comparisons ordered by host wall time.

### [ ] P3.5 Analyst markers
- **Depends on:** P3.4
- **Goal:** Humans annotate the timeline live.
- **Deliverables:** `POST /api/runs/<id>/marker` + CLI `snare marker add <run_id> "<text>"`; markers persisted to `markers.jsonl` and merged into the timeline with `source=analyst`.
- **Acceptance:** A marker added mid-run appears in the timeline and the report, at the right position.
- **Progress:** P3.8 stores annotations for saved events. P6.16 exposes the same operation through the authenticated API and preserves the recorded timeline. Live-session markers remain open.

### [ ] P3.6 YARA and IOC export
- **Depends on:** P2.6, P2.5
- **Goal:** Produce reusable indicators from one run.
- **Deliverables:** `src/snare/report/indicators.py`: dump each injected/manually-mapped region to `extracted/`, generate a YARA rule per region (hash + two most distinctive 32-byte sequences chosen by entropy), a `iocs.json` with network IOCs (domains, IPs, JA3/JA4 hashes) and file IOCs (SHA-256 of samples dropped on disk). `snare export <run_id> --yara --iocs`.
- **Acceptance:** YARA rules compile with `yara -c`; running them against the extracted region matches, against a baseline dump does not.
- **Progress:** P3.11 exports recorded network indicators. P3.13 combines them with file-change SHA-256 evidence and provides exact-file YARA rules.

### [ ] P3.7 JSON findings schema freeze v1
- **Depends on:** P3.1, P3.2, P3.6
- **Goal:** External consumers (CI, studio tooling, MCP) can rely on the contract.
- **Deliverables:** Bump `schemas/finding.schema.json` to `$id: .../v1`; document every `type` slug in `docs/findings.md`; add `snare schema diff` to detect breaking changes between versions; CHANGELOG entry.
- **Acceptance:** `snare schema diff v1 v1` returns clean; a hand-crafted broken schema fails the check.
- **Progress:** P3.14 publishes the saved finding envelope as v1, documents the emitted types, and adds structural drift checks. The broader detector dependencies remain tracked above.

### [x] P3.8 Markers for saved offline runs
- **Depends on:** P2.15
- **Goal:** Annotate a saved event and view the note in the offline report.
- **Deliverables:** `snare marker add`, saved `markers.jsonl`, an annotated timeline view, report integration, and tests.
- **Acceptance:** A note records the selected event's time, survives reopening the run, and appears in the report and annotated view without changing existing timeline references.
- **Done:** 2026-11-30, commit cf39404. Verified with saved runs on Python 3.11 and 3.13.

### [x] P3.9 Profiles for offline findings
- **Depends on:** P0.3, P2.12
- **Goal:** Apply declarative game profiles to normalized findings.
- **Deliverables:** A YAML loader, profile schema, `snare profile check`, and optional profile rules for offline analysis and saved runs.
- **Acceptance:** The demo profile validates and labels a matching finding in JSON and HTML. Invalid profiles fail with a field or location, and findings retain their evidence.
- **Done:** 2026-11-30, commit a9d8dba. Verified the exported schema, saved findings and report on Python 3.11 and 3.13.

### [x] P3.10 Merge recorded timelines
- **Depends on:** P2.16, P4.6
- **Goal:** Join exported process and network observations on a common offline timeline.
- **Deliverables:** `snare timeline merge-recorded` and a worked example using the existing importers.
- **Acceptance:** Merge by UTC wall time with deterministic ordering for ties, rebase elapsed time, and reject invalid input without emitting partial output.
- **Done:** 2026-11-30, commit 434a0a1. Verified UTC rebasing, error handling and stable order.

---

### [x] P3.11 Export recorded network indicators

- **Depends on:** P4.7, P6.7
- **Deliverables:** Export observed DNS names, DNS answer addresses, and outbound destinations from a saved run as JSON through the CLI and local API.
- **Acceptance:** Equivalent values are deduplicated by observation type. Each result has timestamps and resolvable timeline evidence. Invalid timelines cannot produce a partial export.
- **Done:** 2026-12-03, commit `393bb04`. Verified CLI and API parity and timeline links on Python 3.11 and 3.13.

---

### [x] P3.12 Export schemas for saved analysis responses

- **Depends on:** P0.3, P6.7, P2.23, P7.11
- **Deliverables:** Export JSON Schema for saved run metadata, preview results, and local API response types on demand.
- **Acceptance:** The default schema export remains compatible. Selected schemas validate representative payloads on both supported Python CI versions.
- **Done:** 2026-12-03, commit `88125c9`. Verified default schema stability and the recorded preview response against the generated schema.

### [x] P3.13 Export recorded file indicators and exact YARA rules

- **Depends on:** P3.11, P6.8, P6.12
- **Deliverables:** Export recorded network observations with SHA-256 indicators for evidenced file changes. Provide an exact-file YARA representation of the validated hashes.
- **Acceptance:** File hashes are deduplicated and retain resolvable evidence. Broken file finding references prevent export. Rules match the observed file bytes and exclude a different file.
- **Done:** 2026-12-04, commit `250756c`. Verified both output formats, evidence validation, and exact matching including an empty file with YARA 4.5.4.

### [x] P3.14 Baseline the saved finding schema

- **Depends on:** P3.12
- **Deliverables:** Publish and package a versioned finding schema, document the emitted finding types, and provide a structural diff against the published baseline.
- **Acceptance:** The installed CLI compares the bundled v1 schema with the current model. Annotation-only changes pass. A narrower candidate schema exits nonzero and identifies the changed validation path.
- **Done:** 2026-12-04, commit `ff49756`. Verified bundled v1 in a wheel built from the source archive and exercised unchanged and breaking comparisons on Python 3.11 and 3.13.

### [x] P3.15 Match and explain offline profile rules

- **Depends on:** P3.9, P3.14
- **Deliverables:** Allow rules to constrain recorded target and destination fields and show which rules would match saved findings in priority order.
- **Acceptance:** Existing profiles retain first-match precedence and preserve behaviour labels already recorded. A rule can distinguish absent fields, null values, booleans and numbers. Explanation covers overlapping rules without rewriting findings.
- **Done:** 2026-12-04, commit `bda8636`. Verified overlapping selectors, priority, preserved labels, schema export, and offline timeline analysis on Python 3.11 and 3.13.

### [x] P3.16 Resolve relative addresses from recorded symbol ranges

- **Depends on:** P6.10
- **Deliverables:** Read analyst-supplied symbol ranges tied to a PE SHA-256 and resolve module-relative addresses to recorded names and offsets.
- **Acceptance:** Reject a map from a different PE revision or a range outside the recorded section layout. Preserve unmapped and ambiguous results without inferring a symbol.
- **Done:** 2026-12-04, commit `1b26995`. Verified offsets, overlap and section boundaries, and mismatched exports with synthetic PE metadata on Python 3.11 and 3.13.

### [x] P3.17 Show recorded symbol candidates beside thread starts

- **Depends on:** P3.16, P6.11, P7.21
- **Deliverables:** Carry validated symbol maps in PE inspection events and use them to label recorded thread start candidates in the local dashboard and API.
- **Acceptance:** A matching symbol links to the inspection that carries its map. Conflicting maps and overlapping names produce an ambiguity indication. Replays fingerprint the supplied symbol maps.
- **Done:** 2026-12-04, commit `141ba1d`. Verified CLI and manifest import, source fingerprints, ambiguity handling, and dashboard and API evidence links on Python 3.11 and 3.13.

### [x] P3.18 Record PE CodeView identities

- **Depends on:** P6.10, P6.11
- **Deliverables:** Capture the GUID and age from PE CodeView RSDS records and show them in saved inspections.
- **Acceptance:** PE32 and PE32+ inspections decode the expected GUID and age. Malformed or unsupported debug records do not create identities. Embedded filesystem paths are excluded.
- **Done:** 2026-12-04, commit `5fdda62`. Verified synthetic PE32 and PE32+ images, compared two Windows executables against .NET PEReader, and checked saved inspection rendering.

### [x] P3.19 Match a local PDB to a PE inspection

- **Depends on:** P3.18
- **Deliverables:** Read the GUID and age from a native MSF 7 PDB and compare both against a saved PE inspection.
- **Acceptance:** Match independent of filename, distinguish GUID and age mismatches from unreadable or unsupported inputs, and handle a split stream directory.
- **Done:** 2026-12-04, commit `388aec5`. Verified valid and unrelated native PDBs built with MSVC, plus synthetic split directories, malformed metadata and GUID or age mismatches.

### [x] P3.20 Export public symbol addresses from a native PDB

- **Depends on:** P3.16, P3.19
- **Deliverables:** Convert named public addresses from a matching local PDB into a reusable symbol map tied to the inspected image.
- **Acceptance:** Resolve public names at their exact RVAs, preserve aliases, reject mismatched and address-remapped inputs, and avoid assigning inferred function sizes.
- **Done:** 2026-12-04, commit `868f1b4`. Matched function and data RVAs against a native MSVC linker map. Synthetic coverage verifies split symbol records, aliases, exact resolution, malformed records and OMAP rejection.

### [x] P3.21 Import a native PDB with a recorded PE inspection

- **Depends on:** P3.17, P3.20
- **Deliverables:** Accept a local PDB in standalone PE event imports and recording manifests, store the derived symbol map, and fingerprint the PDB with the other recording inputs.
- **Acceptance:** Resolve a recorded thread start from a matching PDB and reject conflicting inputs, mismatched PDB identities and replay input changes.
- **Done:** 2026-12-04, commit `5b79aeb`. Verified a native MSVC PDB import and a synthetic recording through replay fingerprinting, the saved event, and the process API and dashboard after the PDB was removed.

### [x] P3.22 Compare recorded memory watch digests

- **Depends on:** P2.12, P2.13, P2.20
- **Deliverables:** Import analyst-named SHA-256 memory observations and compare the same watch and byte width across baseline and observed recordings.
- **Acceptance:** Report changed digests with an evidence link, suppress unpaired widths and ambiguous reference digests, and include the exports in replay fingerprints.
- **Done:** 2026-12-05, commit `f1f67c1`. Verified synthetic manifest replay, SHA-256 input fingerprints, ambiguity rejection and linked HTML evidence.

### [x] P3.23 Compare consecutive captures in a watch series

- **Depends on:** P3.22, P6.14
- **Deliverables:** Replay ordered watch digest exports and report changes between adjacent captures from the same observed session.
- **Acceptance:** Link both timeline rows, distinguish gaps and changed widths, and fingerprint each source export.
- **Done:** 2026-12-05, commit `707a029`. Verified a four-capture replay, ordered input hashes, unchanged and missing observations, size changes, duplicate evidence rejection and both HTML evidence anchors.

---

## Phase 4 — Interactive desktop and deep network

### [ ] P4.1 noVNC / SPICE desktop
- **Depends on:** P1.4, P2.2
- **Goal:** Analyst drives the guest from the browser without breaking stealth.
- **Deliverables:** `src/snare/web/desktop.py`: proxy the libvirt SPICE/VNC socket over websockets to a noVNC frontend at `/runs/<id>/desktop`; connection auth via a per-run token; keyboard/mouse enabled; file transfer disabled (would need a guest agent, forbidden by section 1).
- **Acceptance:** Analyst can log into a loader interactively; no new device appears in the guest device tree while the desktop is open.

### [ ] P4.2 Zeek integration
- **Depends on:** P1.6
- **Goal:** Structured protocol logs out of every PCAP.
- **Deliverables:** `src/snare/network/zeek.py`: run Zeek offline against `network/capture.pcapng`, parse `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log` into Events (`source=network`); emit findings for suspicious uploads (`network.suspicious_upload`: outbound bytes > 1 MB to a non-CDN destination within 60 s of process start).
- **Acceptance:** Sample PCAPs in `tests/fixtures/network/` produce the recorded Events; the upload rule matches the staged fixture, not the baseline browsing fixture.
- **Progress:** Imports cover connection, DNS, HTTP, TLS and file logs. P4.16 links file observations to their recorded connections. The Linux CI replay in P4.21 is ready for its first run.
- **Upload context:** P4.23 links nearby recorded process starts from an upload finding's evidence review.

### [~] P4.3 Suricata integration
- **Depends on:** P4.2
- **Goal:** Signature-based detection on the captured traffic.
- **Deliverables:** `src/snare/network/suricata.py`: run Suricata offline with ET Open rules (vendored path configurable); parse `eve.json` alerts into Events; findings `network.suricata_alert` with signature id and classification.
- **Acceptance:** A canned PCAP containing a benign EICAR-over-HTTP flow triggers at least one alert in the Event stream.
- **Progress:** P4.10 implements offline replay and EVE import. Suricata 8.0.8 replayed generated positive and negative UDP captures against a local test rule. The CI workflow runs this integration test on Ubuntu with the distribution package.
- **HTTP replay:** P4.24 verifies the published ET Open IDS test signature on a generated TCP/HTTP capture and verifies the absence of alerts in the control capture.
- **Verification pending:** Replay the EICAR-over-HTTP capture with the selected ET Open ruleset.

### [ ] P4.4 TLS fingerprints and decryption
- **Depends on:** P4.2
- **Goal:** Identify and, where possible, read encrypted traffic.
- **Deliverables:** JA3/JA4 computed from `ssl.log` and attached to flow Events; mitmproxy transparent proxy mode wired as an optional mode (`--mitm`) that installs the mitmproxy CA into the clean snapshot once (documented, baked at snapshot build time, not at run time); recovery of TLS session keys from guest memory dumps using `volatility windows.sslkey` (community plugin) when the key material is still resident, written to `network/sslkeys.log` and auto-attached to Wireshark.
- **Acceptance:** With `--mitm`, a known HTTPS GET from the demo shows a decrypted record in the PCAP viewer; without `--mitm`, JA3/JA4 are still populated.
- **Progress:** P4.11 imports recorded Zeek TLS fingerprints. P4.20 imports fingerprints computed during passive Suricata replay and exposes the client values in saved reports.

### [ ] P4.5 Network IOCs in the report
- **Depends on:** P4.2, P4.3, P4.4, P2.7
- **Goal:** Network findings land in the HTML report next to memory findings.
- **Deliverables:** Report section "Network": flow table, DNS queries, HTTP(S) targets with JA3/JA4, Suricata alerts, suspicious uploads; each row links to the right offset in the PCAP via `rawshark` filter.
- **Acceptance:** The demo report's network section is non-empty for a cheat run, empty for a cut-mode baseline.
- **Progress:** P4.17 adds outbound indicators and recorded alerts to the standalone report with links to the normalized timeline. P4.15 adds exact frame filters for alerts with packet numbers. P4.18 adds conversation filters for events with complete TCP or UDP tuples.
- **Flow volumes:** P4.19 shows the outbound bytes reported for each displayed destination and how many flows contributed to the total. P4.22 lists individual flows and links their endpoints and byte counts to the recorded evidence.

### [x] P4.6 Import recorded Zeek telemetry
- **Depends on:** P0.3, P2.10
- **Goal:** Convert previously recorded Zeek JSON logs into a standalone normalized timeline.
- **Deliverables:** `snare network import-zeek` for connection and DNS logs, a synthetic log fixture, and tests.
- **Acceptance:** The import preserves event ordering and time deltas, distinguishes direction only when guest addresses are supplied, and reports malformed rows without partial output.
- **Done:** 2026-11-30, commit dca8124. Verified synthetic Zeek JSON logs on Python 3.11 and 3.13.

### [x] P4.7 Summarize recorded network observations
- **Depends on:** P4.6
- **Goal:** Export the recorded outbound destinations and DNS questions from a normalized timeline.
- **Deliverables:** `snare network summarize`, with documented counts and tests.
- **Acceptance:** The summary deduplicates IP addresses and DNS names, counts observations, and distinguishes missing byte counts from measured zeros. Only recorded evidence is used.
- **Done:** 2026-11-30, commit 434a0a1. Verified the normalized network summary.

### [x] P4.8 Read recorded PCAPs with Zeek
- **Depends on:** P4.6
- **Goal:** Convert a saved packet capture into normalized connection and DNS events in one command.
- **Deliverables:** `snare network import-pcap`, isolated temporary log output, and tests.
- **Acceptance:** Zeek is invoked only in capture-file mode. Logs are temporary, and tool or parser errors produce no partial timeline.
- **Done:** 2026-11-30, commit 434a0a1. Verified capture-file invocation and temporary output cleanup with mocked Zeek.

### [x] P4.9 Compare recorded large outbound flows
- **Depends on:** P4.6, P2.12
- **Goal:** Suppress equivalent baseline large flows despite per-connection metadata changes.
- **Deliverables:** A comparison key for large outbound flows, regression tests, and finding guidance.
- **Acceptance:** A stable remote endpoint and protocol match despite different UIDs, originator ports, or byte totals above the threshold. Small flows do not suppress large ones.
- **Done:** 2026-11-30, commit 434a0a1. Verified stable endpoint matching and the threshold boundary.

---

### [x] P4.10 Import recorded Suricata alerts

- **Depends on:** P4.6, P2.20
- **Deliverables:** Normalize alerts from existing EVE logs and surface additional alerts in saved comparisons and reports. Provide offline PCAP replay through a configured Suricata executable.
- **Acceptance:** Synthetic mixed EVE logs produce sorted events with signature and packet metadata. Equivalent baseline alerts suppress matching occurrences. Malformed input fails before publishing a run.
- **Done:** 2026-12-03, commit `02623a4`. Verified EVE import and saved reports end to end, and offline replay with a simulated Suricata executable.

---

### [x] P4.11 Import recorded TLS metadata

- **Depends on:** P4.6, P4.8, P3.11
- **Deliverables:** Import Zeek TLS logs, preserve recorded fingerprints, and export outbound TLS observations with timeline evidence.
- **Acceptance:** Existing manifests stay usable. TLS log imports and capture replays preserve optional fields, classify direction, and reject malformed logs before publishing a timeline.
- **Done:** 2026-12-03, commit `69c4016`. Verified synthetic logs, manifest imports, and mocked Zeek replay.

---

### [x] P4.12 Correlate recorded network evidence

- **Depends on:** P4.10, P4.11, P7.9
- **Deliverables:** Preserve recorded Community IDs and let analysts navigate between network events related by Community ID or Zeek connection UID.
- **Acceptance:** Synthetic TLS, flow, and alert rows link across tools with a shared flow ID and comparable capture times. Rows with only an IP match stay out of the result.
- **Done:** 2026-12-03, commit `1556bf9`. Verified the HTML and API links, time bounds, and an ambiguous join fixture.

---

### [x] P4.13 Import recorded HTTP transaction metadata

- **Depends on:** P4.6, P4.8, P4.12
- **Deliverables:** Import Zeek HTTP host, method, status, and body length observations, with outbound host indicators and links to related flow evidence.
- **Acceptance:** Optional fields and zero-length observations survive conversion. Normalized events contain no credentials, request URIs, or bodies from the input.
- **Done:** 2026-12-03, commit `2aaea74`. Verified the synthetic HTTP logs, manifest import, and mocked Zeek replay.

---

### [x] P4.14 Replay Suricata from a recorded comparison

- **Depends on:** P2.28, P4.10, P4.12
- **Deliverables:** Use one Suricata configuration and rules file to inspect both packet captures from a comparison manifest.
- **Acceptance:** Preview and saved findings agree, Zeek can link matching alerts through Community ID, and a failed replay leaves no published run.
- **Done:** 2026-12-04, commit `6ae4843`. Verified with simulated Zeek and Suricata replays. P4.3 tracks validation with real tools and a packet capture.

---

### [x] P4.15 Locate packets referenced by saved alerts

- **Depends on:** P4.10, P4.12, P4.14
- **Deliverables:** Show a Wireshark display filter for the packet number recorded by an alert from the original capture.
- **Acceptance:** Saved HTML and dashboard views show the same filter. Events without a valid packet number show no filter.
- **Done:** 2026-12-04, commit `48548b1`. Verified the report and dashboard and checked the second frame of a generated capture with Suricata 8.0.8.

---

### [x] P4.16 Import recorded Zeek file observations

- **Depends on:** P4.8, P4.12, P4.13
- **Deliverables:** Import `files.log` from exports and packet capture replay. Preserve file metadata, reported digests and connection references without extracting file contents.
- **Acceptance:** Older and newer Zeek connection references link to their saved flow evidence. Malformed metadata prevents publication.
- **Done:** 2026-12-04, commit `7dabca6`. Verified synthetic file logs, simulated PCAP replay, manifest import and connection navigation.

### [x] P4.17 Summarize recorded network evidence in HTML

- **Depends on:** P4.11, P4.12, P4.14, P4.15
- **Deliverables:** Show outbound destinations, DNS, HTTP and TLS indicators and recorded Suricata alerts in standalone reports with timeline evidence.
- **Acceptance:** A report shows observations independently of findings, bounds the rendered evidence, and omits the section when there are no observations to display.
- **Done:** 2026-12-04, commit `6f69edd`. Verified with synthetic recorded sessions and independent report inputs on Python 3.11 and 3.13.

### [x] P4.18 Locate recorded TCP and UDP conversations

- **Depends on:** P4.15, P4.17
- **Deliverables:** Show Wireshark display filters alongside timeline evidence with both endpoints, ports, and the recorded TCP or UDP protocol.
- **Acceptance:** The filter matches the recorded tuple in both directions. Alerts with a frame number keep their exact frame filter. Incomplete tuples do not produce a conversation filter.
- **Done:** 2026-12-04, commit `1b781e1`. Verified with synthetic IPv4 UDP and IPv6 TCP captures in TShark 4.6.9 and with the report and dashboard tests.

### [x] P4.19 Report measured outbound flow volumes

- **Depends on:** P4.17, P4.18
- **Deliverables:** Include reported bytes sent per displayed destination, coverage of the recorded flows, and links to a representative flow and the first flow with a byte measurement.
- **Acceptance:** Zero-byte and unmeasured flows are distinguishable, and invalid counts do not contribute to totals. The totals agree with the existing network summary for displayed destinations.
- **Done:** 2026-12-04, commit `157b9ca`. Verified offline with synthetic timelines and on Python 3.11 and 3.13.

### [x] P4.20 Import passive TLS fingerprints from Suricata

- **Depends on:** P4.10, P4.11, P4.12
- **Deliverables:** Normalize TLS observations and their JA3, JA3S and JA4 fingerprints from recorded EVE logs and Suricata PCAP replay.
- **Acceptance:** Preserve TCP endpoints and Community ID, classify direction using the guest addresses, and include outbound fingerprint evidence in saved indicators and reports.
- **Done:** 2026-12-04, commit `95b6abd`. Suricata 8.0.8 computed JA3, JA3S and JA4 from a generated TLS 1.2 capture. Verified report and indicator links with a recorded EVE fixture.

### [~] P4.21 Exercise Zeek offline replay in Linux CI

- **Depends on:** P4.8, P4.12, P4.16
- **Deliverables:** Generate a benign PCAP at test time, replay it with an official Zeek build, and check the normalized logs through Snare's CLI.
- **Acceptance:** The Linux CI step runs Zeek without network access and checks the flow, DNS response, HTTP transaction, file metadata and connection identifiers.
- **Implemented:** 2026-12-04, commit `657126b`. Validated the generated capture and its Community IDs with Suricata 8.0.8, and checked the CI wrapper's Bash syntax.
- **Verification pending:** First Linux CI run with the pinned Zeek image. The local Windows host has no installed WSL distribution or Docker runtime.

### [x] P4.22 Show recorded flows in HTML reports

- **Depends on:** P4.17, P4.18, P4.19
- **Deliverables:** Add a bounded flow table with endpoints, direction, transport, recorded byte counts and links to evidence.
- **Acceptance:** Inbound and unknown-direction flows remain visible, zero and unavailable counts are distinct, and a complete TCP or UDP tuple links to a usable conversation filter.
- **Done:** 2026-12-04, commit `084601c`. Verified reports from synthetic recordings, IPv6 and incomplete tuples, measured zeros, truncation and evidence anchors, and report rendering at desktop and narrow widths.

### [x] P4.23 Review process starts near recorded outbound uploads

- **Depends on:** P4.9, P6.14, P7.25
- **Deliverables:** Add process start times and original snapshot references to the evidence review for an outbound upload finding.
- **Acceptance:** Use recorded time within a 60-second window, preserve a bounded list of candidates, and identify the result as timing context.
- **Done:** 2026-12-05, commit `45e0fc4`. Verified the inclusive window, repeated snapshots, known exits, PID reuse, bounded results and the dashboard and JSON review on a synthetic recording.

### [x] P4.24 Verify Suricata replay with the ET Open test signature

- **Depends on:** P4.10, P4.15
- **Deliverables:** Replay a generated TCP/HTTP capture with the original ET Open IDS test rule SID 2100498.
- **Acceptance:** Normalize the expected signature and packet reference on a matching response, and produce no alert for a control response.
- **Done:** 2026-12-05, commit `995598d`. Suricata 8.0.8 normalized SID 2100498 with the correct Community ID and reported frame 9. TShark confirmed that this frame and the HTTP response at frame 7 are in the same TCP stream.

---

## Phase 5 — Agentless introspection

### [ ] P5.1 Rust core `snare-core`
- **Depends on:** P0.3
- **Goal:** Performance-critical paths out of Python without losing the Python front.
- **Deliverables:** `core/` Cargo crate exposed via PyO3 + maturin; initial API: `pe::load`, `pe::diff_executable_sections`, `disasm::decode_at`, `pattern::scan`, `hash::blake3`. Wheels built in CI for Linux x86_64.
- **Acceptance:** `snare.core.pe_diff(a, b)` matches the Python reference on a fixture; benchmark shows ≥10× speed-up on a 4 MB module diff.
- **Progress:** P6.10 provides the Python reference for on-disk executable section comparison.

### [ ] P5.2 VMI backend decision (ADR 0003)
- **Depends on:** P1.4, P2.3
- **Goal:** Choose the live introspection backend.
- **Deliverables:** `docs/adr/0003-vmi-backend.md` comparing `memflow` (KVM, Rust, no guest kernel symbols required), `LibVMI/KVM-VMI` (KVM patch, mature) and `DRAKVUF on Xen` (requires Xen, richest events). Decision criterion: can run on the lab host described in `docs/lab-setup.md` without re-building a custom kernel; event richness; Rust bindings quality.
- **Acceptance:** ADR merged; the chosen backend has a one-page bring-up guide under `docs/vmi/`.

### [ ] P5.3 Live VMI backend v0
- **Depends on:** P5.2, P5.1
- **Goal:** Stream guest kernel events to the timeline, agentless.
- **Deliverables:** `src/snare/introspection/vmi.py` driving the chosen backend from the Rust core; events: process create/exit, module load, thread create (with start address), handle open with `PROCESS_VM_READ/WRITE`, driver load (`IoCreateDriver`/`MmLoadSystemImage`), file create, registry writes to `Run`/`Services`. Each event enters the timeline as `source=kernel`.
- **Acceptance:** A cheat loader launching the demo cheat produces, live, the same process/driver events that the post-hoc Volatility diff produces; latency budget: ≤ 50 ms per event in the median.

### [ ] P5.4 EPT memory watches
- **Depends on:** P5.3
- **Goal:** Catch accesses to game data without touching the guest.
- **Deliverables:** For each profile `data` region flagged `watch: hot`, set an EPT read/write trap on the containing page(s); on hit, record attacker RIP, process, thread, resolved module+symbol into a `memory.data_watch_hit` Event; coalesce bursts (same RIP within 1 s) into one Event with a counter.
- **Acceptance:** `external_reader.exe` reading `EntityList` fires watch hits attributed to its own RIP; the game's own writer does not fire because its RIP is inside the game module.

### [ ] P5.5 Kernel driver analysis
- **Depends on:** P5.3, P3.6
- **Goal:** Distinguish "signed and known" from "vulnerable BYOVD" from "manually mapped".
- **Deliverables:** `src/snare/detectors/drivers.py`: for every new driver observed in the cheat run, compute SHA-256 and WHQL / Authenticode state from its PE image dumped via VMI; cross-reference `loldrivers.io` snapshot vendored under `data/loldrivers/`; detect manual mapping (`DriverObject->DriverName == NULL` or absent from `PsLoadedModuleList` but present in executable kernel memory) → `driver.manual_map`. Known-bad driver → `driver.vulnerable`.
- **Acceptance:** A staged vulnerable driver load (test fixture signed by an expired cert, declared in `loldrivers`) yields `driver.vulnerable`; a hand-mapped stub yields `driver.manual_map`.

### [ ] P5.6 Live runs
- **Depends on:** P5.3, P5.4, P5.5
- **Goal:** `snare run` can replace most of the Volatility post-hoc diff.
- **Deliverables:** `--live` flag on `snare run`; live Events coexist with periodic dumps (dumps kept for forensic fidelity); detectors in `detectors/live/` consume the live event stream and emit Findings as they happen; the report distinguishes `live` vs `post` provenance on each finding.
- **Acceptance:** On the demo, `snare run --live` produces the same final findings set as the post-hoc path; live findings arrive within 2 s of the triggering guest action (documented measurement in the PR).

---

### [x] P5.7 Compare recorded kernel module inventories

- **Depends on:** P2.18, P2.20
- **Deliverables:** Import loaded Windows kernel modules from Volatility JSON and compare inventories from equivalent recorded sessions.
- **Acceptance:** Added modules have linked observations in the report. Changing load addresses, path slashes, or case alone does not create an addition.
- **Done:** 2026-12-03, commit `cb759ac`. Verified synthetic module inventories and simulated Volatility dump inspection.

---

## Phase 6 — Deep code understanding and AI access

### [ ] P6.1 Capstone-based quick disassembly
- **Depends on:** P5.1
- **Goal:** Short, inline disassembly for every finding's evidence block.
- **Deliverables:** `snare.core.disasm.window(addr, before, after)` returning instructions with resolved call/jump targets using the loaded symbols; HTML report shows a 10-line window at every hook site.
- **Acceptance:** Report windows match `objdump -d` on the fixture binaries.

### [ ] P6.2 Ghidra headless pipeline
- **Depends on:** P6.1
- **Goal:** Deep static analysis on dumped regions and modules, on demand.
- **Deliverables:** `src/snare/analysis/ghidra.py`: wrap `analyzeHeadless` in a container (`ghcr.io/snare/ghidra-headless`) invoked with the dumped region and the matching PDB; export decompiled C for every function touching the hook site; cache results keyed by SHA-256. CLI: `snare decompile <run_id> <finding_id>`.
- **Acceptance:** Decompiling the demo's `internal_hook.dll` region returns readable C for the trampoline; second call hits cache in ≤ 200 ms.

### [ ] P6.3 REST API v1
- **Depends on:** P3.7, P4.5
- **Goal:** Programmatic access to every run artifact.
- **Deliverables:** FastAPI app under `src/snare/web/api.py`; endpoints: `GET /runs`, `GET /runs/{id}`, `GET /runs/{id}/timeline`, `GET /runs/{id}/findings`, `GET /runs/{id}/pcap`, `GET /runs/{id}/dumps/{t_ms}`, `POST /runs/{id}/marker`, `POST /analyze`, `GET /schemas/finding/v1`. OpenAPI published at `/openapi.json`; token auth from `snare.toml`.
- **Acceptance:** `schemathesis run` against `/openapi.json` passes; curl examples in `docs/api.md` execute cleanly.
- **Progress:** P6.15 publishes OpenAPI and authenticates the saved-run JSON routes in a standalone loopback service. P6.16 adds the scoped marker action for recorded events. The live actions, raw artifact endpoints and main configuration integration remain open.

### [ ] P6.4 MCP server (read-only by default)
- **Depends on:** P6.3, P6.2
- **Goal:** Expose Snare to AI assistants over MCP.
- **Deliverables:** `src/snare/mcp/server.py` exposing tools: `list_runs`, `get_run`, `list_findings`, `read_timeline`, `read_memory(run, addr, size)`, `read_pcap(run, filter)`, `disassemble(run, addr, size)`, `decompile(run, finding_id)`, `search_strings(run, regex)`. Write tools (`add_marker`, `trigger_dump`, `start_run`) gated behind a `--allow-write` flag; every tool call logged to `mcp.jsonl` under the run directory.
- **Acceptance:** A canned Claude transcript in `tests/mcp/test_demo_session.py` resolves the demo's cheat behaviour using only MCP tools; `--allow-write` is required to add a marker.
- **Progress:** P6.13 provides local read-only access to saved runs, findings and timeline rows over MCP stdio, tested with the official Python client.

### [ ] P6.5 Explain engine
- **Depends on:** P6.4, P3.2
- **Goal:** Turn a finding into a paragraph a developer can act on.
- **Deliverables:** `src/snare/report/explain.py`: for a given finding, assemble a prompt pack (finding JSON, nearby timeline window, disassembly window, decompiled C if available, matched profile rule) and render it via a local model backend (`llama-cpp-python`) or the MCP client; output a Markdown block stored at `report/explain/<finding_id>.md`. No telemetry; model path configurable; works fully offline.
- **Acceptance:** On the demo, each expected finding produces an explanation that mentions the function/data name, the hook/access kind and the mapped behaviour.
- **Progress:** P6.14 exports the saved finding, its evidence and nearby timeline rows, plus optional matching profile rules. It supports review through the CLI and MCP.

### [x] P6.6 Compare recorded PE version metadata
- **Depends on:** P2.17
- **Goal:** Inspect PE version resources reported by the capture tooling.
- **Deliverables:** `snare memory import-verinfo`, and evidence-backed differences for version observations.
- **Acceptance:** Version metadata is imported without opening a binary. A new complete version for a module already covered by the reference produces one informational finding; missing or repeated versions do not.
- **Done:** 2026-11-30, commit 434a0a1. Verified synthetic PE version exports and comparison findings.

---

### [x] P6.7 Local API for saved analyses

- **Depends on:** P7.6, P2.15
- **Deliverables:** Read-only, versioned JSON routes for saved run metadata, findings, and paginated timeline evidence on the local dashboard.
- **Acceptance:** Requests can resolve a finding's timeline reference, missing or invalid artifacts return structured errors, and paths outside the saved runs directory cannot be read through the API.
- **Done:** 2026-12-03, commit `9897a96`. Verified the JSON routes, timeline paging, and rejection of an external run linked into the runs directory over local HTTP.

---

### [x] P6.8 Compare exported file fingerprint inventories

- **Depends on:** P2.20, P6.6
- **Deliverables:** Compare previously collected SHA-256 and file metadata for the same recorded guest path across two sessions.
- **Acceptance:** Equivalent path casing and separators match. A new digest for a path with reference coverage links to the observed inventory row. Import reads documented JSON metadata exclusively.
- **Done:** 2026-12-03, commit `c99adb1`. Verified standalone imports, matching Windows paths, and the saved synthetic comparison.

---

### [x] P6.9 Link network and static file observations by SHA-256

- **Depends on:** P4.16, P6.8, P7.16
- **Deliverables:** Browse file observations in the same run that report equal SHA-256 values across Zeek and the static inventory.
- **Acceptance:** Both views retain the original timeline references. Known incomplete transfers and contradictory file sizes are excluded.
- **Done:** 2026-12-04, commit `3719aa7`. Verified forward and reverse links, pagination and exclusion cases with synthetic observations.

### [x] P6.10 Inspect and compare executable sections in PE files

- **Depends on:** P6.6, P6.8
- **Deliverables:** Inspect a PE32 or PE32+ file and compare executable sections in two on-disk images using bounded reads. Export section metadata and hashes as JSON.
- **Acceptance:** A comparison distinguishes content, layout and permissions changes in executable sections. Non-executable-only changes are excluded from the section diff. Truncated or conflicting file ranges are rejected without partial output.
- **Done:** 2026-12-04, commit `e99990b`. Verified synthetic PE32 and PE32+ images on Python 3.11 and 3.13 and cross-checked a Windows executable's file hash with PowerShell.

### [x] P6.11 Import recorded PE inspections into saved runs

- **Depends on:** P6.9, P6.10
- **Deliverables:** Import PE inspection JSON into the timeline from the CLI or recording manifest. Include the exports in the input fingerprint and match their SHA-256 to recorded file and network observations.
- **Acceptance:** An inspection can be replayed with just its JSON export. Its timeline row links to matching evidence in both directions. Malformed exports prevent run publication.
- **Done:** 2026-12-04, commit `913a737`. Verified replay after removing the synthetic input binary, import fingerprints, bidirectional evidence and rejection of a malformed export.

### [x] P6.12 Compare recorded PE sections in saved findings

- **Depends on:** P6.10, P6.11
- **Deliverables:** Compare saved PE inspections for the same guest path, PE format and machine. Include section changes and both file hashes in a finding linked to the observed event.
- **Acceptance:** Report one finding per changed file revision with an unambiguous reference. Suppress findings for ambiguous references, repeat observations and changes confined to non-executable sections.
- **Done:** 2026-12-04, commit `6379cfe`. Verified manifest replay, the linked HTML report and synthetic reference coverage cases on Python 3.11 and 3.13.

### [x] P6.13 Expose saved run evidence over local MCP

- **Depends on:** P6.7
- **Deliverables:** Serve saved runs, findings and timeline pages through local MCP stdio using the validated saved-run readers.
- **Acceptance:** An MCP client can follow a finding's evidence reference to the matching timeline row. Reads are scoped to the configured run root, preserve indices, and require no server-side changes to archived files.
- **Done:** 2026-12-04, commit `485b599`. Official SDK client followed synthetic finding evidence over stdio and verified filtered pagination, input rejection and unchanged run files, including from an installed wheel.

### [x] P6.14 Export a finding's saved evidence and context

- **Depends on:** P6.13, P3.15
- **Deliverables:** Assemble a structured evidence bundle for a selected finding, with timeline references, nearby rows and optional local profile matches. Expose it through the CLI and read-only MCP.
- **Acceptance:** Preserve exact event indices, distinguish evidence from neighboring rows, report unresolved timeline references and export an offline Markdown review of the bundle.
- **Done:** 2026-12-05, commit `14d32f2`. Verified a synthetic saved run from CLI and MCP, exact and overlapping evidence windows, unresolved references, optional profile matches, and a lossless Markdown export.

### [x] P6.15 Serve the saved-run API with scoped local tokens

- **Depends on:** P6.7, P6.14
- **Deliverables:** Add a local API-only service that verifies bearer tokens against stored digests and scopes access to run metadata and evidence.
- **Acceptance:** Reject invalid tokens, deny missing scopes, protect every saved-run route, and publish the standalone service's JSON contract.
- **Done:** 2026-12-05, commit `3b7f1d5`. Checked authentication on every saved-run route and verified OpenAPI and bearer authentication over loopback with the standalone CLI.

### [x] P6.16 Annotate saved events through the scoped API

- **Depends on:** P3.8, P6.15
- **Deliverables:** Provide an opt-in write scope and a marker route for an existing event index. Store annotations using the same mechanism as the CLI.
- **Acceptance:** Prevent changes by read-only clients. Show a persisted note in the report without rewriting evidence. Repeating an identical request saves one note, and overlapping writers receive a conflict response.
- **Done:** 2026-12-05, commit `324217d`. Tested scoped access, replay of a duplicate request, conflict handling, unchanged evidence files and escaped report rendering on Python 3.11 and 3.13.

---

## Phase 7 — Web UI, multi-run and release

### [ ] P7.1 Web UI shell
- **Depends on:** P6.3, P4.1
- **Goal:** One place to run, watch and read analyses.
- **Deliverables:** FastAPI + Jinja2 pages: `/` (runs list with status, mode, duration, findings count), `/runs/{id}` (summary + findings + timeline + report), `/runs/{id}/desktop` (noVNC), `/profiles` (upload/validate), `/samples` (local sample registry with SHA-256, zip-with-password on disk). HTMX for live timeline updates during live runs.
- **Acceptance:** A full session — upload sample, launch cheat run, watch timeline live, open report — works end to end in Firefox and Chromium.

### [ ] P7.2 Run comparison
- **Depends on:** P7.1, P2.5
- **Goal:** Diff two cheat runs (e.g. v1.0 vs v1.1 of the same cheat).
- **Deliverables:** `/compare?left=<run>&right=<run>` showing findings added/removed/unchanged, timeline overlay, network IOC overlap; CLI `snare compare <a> <b>`.
- **Acceptance:** Comparing two runs of the same baseline shows zero differences in findings; comparing baseline vs cheat shows the full cheat finding set as `added`.

### [ ] P7.3 Multi-tenant workspaces (studio mode)
- **Depends on:** P7.1
- **Goal:** Multiple game profiles and sample libraries in one install.
- **Deliverables:** `workspaces/<name>/` holding profiles, samples, runs; workspace switcher in UI and CLI; per-workspace access tokens; no cross-workspace reads.
- **Acceptance:** Two workspaces are fully isolated on disk and in the API; a token scoped to workspace A cannot list workspace B's runs.

### [ ] P7.4 Packaging and release
- **Depends on:** P5.1, P6.3, P7.1
- **Goal:** `uv tool install snare` and `docker run snare` both work.
- **Deliverables:** `pyproject.toml` entry points; `Containerfile` building a rootless OCI image (Python side only; introspection backends run on the host); `snare doctor` prints host readiness (VT-x, IOMMU groups, libvirt reachable, tools on PATH, loldrivers snapshot date); versioning follows SemVer; `CHANGELOG.md` kept per release; GitHub Actions workflow builds wheels + OCI image on tag.
- **Acceptance:** `snare doctor` on a fresh VM lists each check with pass/fail; a tagged release produces a wheel, an sdist and an image, all signed with `cosign`.
- **Progress:** P7.22 stages checksummed Python packages in CI. P7.23 adds offline and KVM host diagnostics. P7.24 adds the OCI recipe and CI replay check, pending the first container run.

### [ ] P7.5 User documentation
- **Depends on:** P7.4
- **Goal:** A developer with no RE background can run the demo end to end.
- **Deliverables:** `docs/` (mkdocs-material): quickstart, lab setup, writing a profile, understanding a report, API/MCP tutorial, FAQ, safety checklist; a 5-minute screencast of the demo flow linked from the README.
- **Acceptance:** A dry run of the quickstart on a fresh machine, timed under 60 min from zero to first report.

### [x] P7.6 Local dashboard for saved runs
- **Depends on:** P2.14, P2.15
- **Goal:** Browse saved runs and open their reports on the local machine.
- **Deliverables:** `snare dashboard`, a read-only run list and report pages, and usage instructions.
- **Acceptance:** An empty or populated runs folder opens in the browser. A selected run displays its existing report with evidence. The dashboard binds to loopback and exposes only the supported pages.
- **Done:** 2026-11-30, commit 1e02f13. Verified local HTTP and the test suite on Python 3.11 and 3.13.

### [x] P7.7 Compare saved findings offline
- **Depends on:** P7.6, P2.12
- **Goal:** Compare findings from two existing run directories in the local dashboard and CLI.
- **Deliverables:** `snare compare`, a local comparison page, and tests for identical runs, changed findings, and duplicates.
- **Acceptance:** The comparison shows added, removed, and unchanged findings, links to both reports, and leaves the saved runs intact.
- **Done:** 2026-11-30, commit d0f720d. Verified JSON and dashboard comparisons on Python 3.11 and 3.13.

### [x] P7.8 Timeline and network context for saved comparisons
- **Depends on:** P7.7
- **Goal:** Compare the sequence of saved events and the observed outbound destinations.
- **Deliverables:** Timeline previews and destination overlap in the local comparison view, with tests.
- **Acceptance:** Both event previews use time relative to their own first event. Destination overlap uses the full recorded timelines. Missing or invalid timelines leave the findings comparison available.
- **Done:** 2026-11-30, commit 4ec61d0. Verified the local comparison on Python 3.11 and 3.13.

---

### [x] P7.9 Browse saved timeline evidence and network indicators

- **Depends on:** P6.7, P3.11, P7.6
- **Deliverables:** Paginated HTML timeline and indicator views from a saved run's dashboard report.
- **Acceptance:** Analysts can navigate beyond the first page and open the original row of a network indicator. Missing and invalid artifacts return the appropriate dashboard error.
- **Done:** 2026-12-03, commit `c50fe47`. Verified pagination, indicator evidence links, and API compatibility.

---

### [x] P7.10 Compare recorded DNS and TLS indicators

- **Depends on:** P4.11, P7.9
- **Deliverables:** Compare DNS and TLS indicators across two saved runs with direct links to recorded events.
- **Acceptance:** Shared and differing indicators are based on both full timelines. Evidence resolves to the original event index even outside the timeline preview.
- **Done:** 2026-12-03, commit `b76bd55`. Verified shared and added indicators and links to both saved timelines.

---

### [x] P7.11 Browse recorded process inventories

- **Depends on:** P2.17, P2.22, P7.9
- **Deliverables:** Provide searchable saved process observations with parent, module, and region links.
- **Acceptance:** Evidence stays scoped to each capture time and process identity. Reused or ambiguous PIDs cannot attach another process's observations.
- **Done:** 2026-12-03, commit `2bdcd50`. Verified searchable views, linked evidence, and reused or ambiguous PID fixtures.

### [x] P7.12 Verify packaged offline workflows across platforms

- **Depends on:** P7.6, P7.9, P7.11
- **Deliverables:** Run offline tests on Windows and Ubuntu in CI and smoke-test the installed wheel separately from the editable checkout.
- **Acceptance:** A locally built wheel starts its CLI and loads packaged report and dashboard templates in a fresh environment. CI is configured to run the same wheel smoke tests on both platforms.
- **Done:** 2026-12-03, commit `2a88c7a`. The installed wheel passed the smoke tests on Windows with Python 3.11 and 3.13. Hosted runs will start when the branch is pushed.

---

### [x] P7.13 Filter saved timeline evidence by event fields

- **Depends on:** P6.7, P7.9, P7.11
- **Deliverables:** Filter saved timeline pages by source, event kind, and process ID in the dashboard and local API.
- **Acceptance:** Pagination preserves original evidence indices, navigation keeps the filters, and a PID filter excludes nonnumeric or Boolean values.
- **Done:** 2026-12-03, commit `eb084b0`. Verified shared filters, original indices, and next and previous links.

### [x] P7.14 Download and check saved reports from the dashboard

- **Depends on:** P2.23, P7.9
- **Deliverables:** Provide standalone HTML downloads and show saved run verification results in the dashboard.
- **Acceptance:** HTML downloads contain their evidence without dashboard dependencies. The verification view lists unresolved references for a run without modifying files or disclosing external paths.
- **Done:** 2026-12-03, commit `52e7245`. Verified standalone report download and dashboard evidence diagnostics.

---

### [x] P7.15 Inspect recorded memory for an individual process observation

- **Depends on:** P7.11, P7.13
- **Deliverables:** Paginated module and region views for a selected saved process row, with original evidence indices in the dashboard and API.
- **Acceptance:** Results are scoped to the selected capture, PID, and process image. Ambiguous PIDs do not expose linked observations.
- **Done:** 2026-12-03, commit `5db3b49`. Verified module and region paging, reused and ambiguous PID handling, and HTML and API evidence links.

### [x] P7.16 Browse the recorded static file inventory

- **Depends on:** P6.8, P7.15
- **Deliverables:** Browse captured file fingerprints by path or digest. Follow module paths to matching static inventory rows in the same saved run.
- **Acceptance:** Paths match across Windows case and slash variations. A link opens only recorded metadata and keeps the original evidence index.
- **Done:** 2026-12-03, commit `2f38294`. Verified exact module path lookups, digest search, pagination, and original evidence links.

---

### [x] P7.17 Compare recorded file fingerprints between saved runs

- **Depends on:** P6.8, P7.16
- **Deliverables:** Display changed file fingerprint observations between two saved runs, with links to the source rows.
- **Acceptance:** Compare digests for common normalized paths. Preserve independent evidence indices for both runs.
- **Done:** 2026-12-03, commit `5cbe22b`. Verified changed and shared digests and independent timeline links.

---

### [x] P7.18 Navigate saved memory series by capture

- **Depends on:** P2.35, P7.13
- **Deliverables:** Filter timeline pages by the one-based memory capture number and link to that view from timeline entries and reports.
- **Acceptance:** The dashboard and JSON API keep original evidence indices and retain the capture filter across pagination.
- **Done:** 2026-12-04, commit `100f8e2`. Verified pagination, combined filters, and links from the dashboard and saved HTML report.

---

### [x] P7.19 Maintain a rebuildable index of saved runs

- **Depends on:** P2.20, P7.6
- **Deliverables:** Index published run metadata in the local SQLite catalog and rebuild it from existing run directories on demand.
- **Acceptance:** Run listing preserves disk metadata ordering and includes copied runs. Missing, modified or stale entries cannot hide runs. An interrupted save publishes no index entry.
- **Done:** 2026-12-04, commit `80d15ee`. Verified automatic indexing, copied and edited metadata, interrupted saves, and transactional rebuild.

### [x] P7.20 Browse recorded PE sections from the dashboard

- **Depends on:** P7.16, P6.11, P6.12
- **Deliverables:** Search and page through recorded PE inspections by guest path or digest, open them from the timeline and module view, and show section metadata and hashes by evidence index.
- **Acceptance:** The detail view reads saved metadata, preserves original timeline indices and handles missing or malformed inspections. Existing fingerprint searches continue to return inventory observations by default.
- **Done:** 2026-12-04, commit `c3105bf`. Verified API and dashboard navigation on Python 3.11 and 3.13 and confirmed the new template is included in the wheel.

### [x] P7.21 Relate recorded thread starts to PE sections

- **Depends on:** P7.15, P7.20
- **Deliverables:** Show the module-relative address of a recorded thread start and its candidate PE section when a saved inspection matches the module path and covers that relative address.
- **Acceptance:** Preserve the original evidence indices and mark conflicting images or overlapping sections as ambiguous. Attribution within a process snapshot remains required.
- **Done:** 2026-12-04, commit `e16bfe0`. Verified the API, dashboard links, and virtual section boundaries and ambiguity with synthetic observations.

### [x] P7.22 Prepare checksummed Python distribution artifacts

- **Depends on:** P7.12
- **Deliverables:** Build the Snare source archive and its wheel, check metadata and release tags, and produce SHA-256 checksums. Expose verified files as workflow artifacts for tagged and manually started CI runs.
- **Acceptance:** The wheel built from the source archive installs into a separate environment and passes the recorded workflow tests. Local reports, catalogues and run data are excluded from the source archive.
- **Done:** 2026-12-04, commit `fe9b8de`. Verified the source archive, checksums, tag mismatch, installed wheel on Windows with Python 3.11 and 3.13, and workflow syntax. Hosted execution remains pending.

### [x] P7.23 Diagnose offline and KVM host readiness

- **Depends on:** P7.12, P1.9
- **Deliverables:** Provide `snare doctor` with separate offline and lab checks, plain text and JSON, tool discovery and a bounded read-only local libvirt probe.
- **Acceptance:** An offline workstation can run the check without KVM or external analyzers. A failed required lab check produces a failure exit status and actionable detail without manipulating the guest.
- **Done:** 2026-12-04, commit `4c57381`. Verified Windows execution and Linux KVM/libvirt branches with controlled fixtures. A physical Linux lab run remains part of the full release verification.

### [~] P7.24 Package the offline CLI as a non-root OCI image

- **Depends on:** P7.22, P7.23
- **Deliverables:** Build a Python-only image from the verified wheel and locked runtime dependencies. Exercise recorded evidence import and report generation without network or privileged access, then stage the OCI archive in CI.
- **Acceptance:** The runtime uses a non-root UID. A container run imports synthetic evidence and renders an HTML report with a read-only root filesystem and no external network. The build context excludes local case data.
- **Progress:** The Containerfile, restricted build context and CI replay are implemented. Verified Bash syntax and all 25 locked Linux runtime dependency hashes on 2026-12-04. A Linux container engine or a hosted CI run is required to verify the image build and replay.

### [x] P7.25 Review one finding's evidence in the dashboard

- **Depends on:** P6.14
- **Deliverables:** Link report findings to a local evidence review with adjustable timeline context and a matching JSON API response.
- **Acceptance:** Preserve absolute timeline references, distinguish direct evidence from neighbors, show unresolved references, and keep downloaded reports portable.
- **Done:** 2026-12-05, commit `ef7e345`. Verified HTML and JSON evidence links, opaque finding IDs, context selection, unresolved references, and rendering at desktop and narrow widths.

---

## Phase 8 — Ongoing stealth, scale and hardening

### [ ] P8.1 Calibration CI
- **Depends on:** P1.3, P7.4
- **Goal:** Catch stealth regressions release by release.
- **Deliverables:** Nightly job on a self-hosted lab runner boots the current `clean+checker` snapshot and runs the P1.3 checker; results posted to `stealth/history/<date>.json`; `docs/stealth.md` renders the last 90 days as a pass/fail matrix; a drop below the previous release fails the job.
- **Acceptance:** A deliberately regressed template (vendor string back to `KVMKVMKVM`) turns the matrix red.

### [ ] P8.2 Stealth profile v1 — SMBIOS, ACPI, disk, NIC
- **Depends on:** P1.2, P8.1
- **Goal:** Close the easy detections.
- **Deliverables:** Real-hardware SMBIOS profiles (`stealth/profiles/dell-xps-8960.yaml`, `stealth/profiles/alienware-r16.yaml`), ACPI tables trimmed of QEMU-specific OEM IDs, disk serials drawn from vendor ranges, NIC OUIs from a curated list (`stealth/ouis.json`), virtio controllers replaced with IDE/AHCI where performance allows; `snare vm render-xml --profile <name>`.
- **Acceptance:** P8.1 matrix moves ≥ 10 checks from fail to pass; game still launches at target FPS (documented).

### [ ] P8.3 Aged user profile generator
- **Depends on:** P1.2
- **Goal:** The guest looks lived-in.
- **Deliverables:** `stealth/aging/age.py` (host-side, mounts the guest disk offline with `guestfs-python`): populate `Documents/`, recent files, browser history (Firefox profile with 30–90 days of plausible history from a seed corpus), installed common apps list, Windows Event Log entries spanning > 30 days of uptime, pagefile size matching RAM; idempotent; records a receipt JSON with every change.
- **Acceptance:** `msinfo32` and common anti-analysis tools (vmaware, Pafish subset) report ≥ 30 days uptime, non-empty user artifacts.

### [ ] P8.4 Performance and scale
- **Depends on:** P5.6, P7.4
- **Goal:** Analyze longer runs without drowning the host.
- **Deliverables:** `tests/bench/` with Locust-like harness driving 1 h synthetic runs; budget targets: dump cost ≤ 5 s per 16 GB, live event handling ≤ 50 ms p50, PCAP processing ≤ 1 min per GB; backpressure on the live event bus (drop with counter instead of OOM); run directories compressed on close (`zstd -T0`).
- **Acceptance:** A 1 h cheat run with an active loader completes without missed events (≥ 99.9 % processed) and lands under 30 GB on disk after compression.

### [ ] P8.5 Security review and hardening
- **Depends on:** P7.4
- **Goal:** The host surface is as small as the guest contains it.
- **Deliverables:** Threat model in `docs/threat-model.md` (STRIDE on each component); API auth via per-token scopes; signed run manifests (`metadata.sig` with `cosign`); `fuzz/` targets for the finding/event parsers and the profile loader (`atheris` / `cargo-fuzz`); `cargo audit` and `pip-audit` in CI; every external tool invocation uses explicit allow-lists for paths and argv.
- **Acceptance:** A one-day fuzzing run on each parser finds no new crashes; `cargo audit` and `pip-audit` clean on main.
- **Progress:** P6.15 adds scoped authentication to the standalone saved-run API. P8.13 verifies signed manifests after transfer. P8.14 documents [the current threat model](docs/threat-model.md) and restricts portable HTML. P8.15 audits locked Python dependencies against public advisories. P8.16 adds the three seeded parser fuzz targets and an Ubuntu CI step.

### [ ] P8.6 Engine integrations (Unity, Unreal, Godot)
- **Depends on:** P3.2, P3.1
- **Goal:** Game profiles write themselves for common engines.
- **Deliverables:** `src/snare/profiles/engines/`: `unity.py` reads IL2CPP metadata (`global-metadata.dat` + `GameAssembly.dll`) to export class/method/field offsets; `unreal.py` reads UE4/UE5 reflection data (`UObject`/`UFunction` tables) by pattern; `godot.py` reads GDScript/GDExtension exports. Each engine ships a `profile.template.yaml` covering common hot data (local player, entity list, weapon manager).
- **Acceptance:** Running the generator on a reference Unity demo (`demo/unity/`) produces a profile that resolves `LocalPlayer.health` in a dump.

### [ ] P8.7 Community detector plugin API
- **Depends on:** P5.6
- **Goal:** Third parties add detectors without forking.
- **Deliverables:** `src/snare/detectors/plugins.py`: load detectors from entry point `snare.detectors`, each exposing `name`, `version`, `inputs` (which Events/dumps it consumes), `run(ctx) -> Iterable[Finding]`; sandboxed execution (`multiprocessing` with a restricted `sys.path` and no network); `snare detectors list|enable|disable`.
- **Acceptance:** A sample out-of-tree detector plugin (`snare-detector-demo`, in `examples/plugin/`) installs via `uv add`, appears in `snare detectors list` and emits a finding on the demo.

### [ ] P8.8 Long-term signature store
- **Depends on:** P3.6, P7.3
- **Goal:** A studio's catalogue of what hit them, searchable across runs.
- **Deliverables:** `signatures/` table in the workspace SQLite index: YARA rules, byte patterns, network IOCs, each with a source run and a notes field; `/signatures` UI page with search and tag filters; `snare match <run_id>` re-runs the local signature set against a new run.
- **Acceptance:** A YARA rule emitted from run A matches the same region in a replay of run A and in a slightly mutated run A'; the UI lists both hits.
- **Progress:** P8.10 matches exported file and network indicators against another run's saved timeline. P8.11 adds a durable local catalogue for those exports. P8.12 exposes the catalogue and matching evidence in the dashboard.

### [ ] P8.9 Reproducible lab image
- **Depends on:** P1.1, P8.3, P8.2
- **Goal:** `make lab` rebuilds a fresh hardened guest from scratch.
- **Deliverables:** `stealth/image/` Packer + Ansible pipeline: unattended Windows install, driver set, aged profile, game install hook, final snapshot named `clean`; checksum of the resulting QCOW2 recorded in `stealth/image/MANIFEST`.
- **Acceptance:** Two independent builds from the same inputs produce QCOW2 files with the same MANIFEST (deterministic within documented non-determinism — timestamps allow-listed).

---

### [x] P8.10 Match exported indicators against a saved run

- **Depends on:** P3.13
- **Deliverables:** Compare the JSON indicator export of one run with the recorded file, DNS, HTTP and TLS observations of another run. Return matching values and evidence references from both sides.
- **Acceptance:** Matching values preserve their original timeline indices and deduplicate repeated indicators. Corrupt inputs prevent partial output. The match records the exact indicator export's SHA-256.
- **Done:** 2026-12-04, commit `4f80bca`. Verified replay across two synthetic runs, deduplication, typed schema export and corrupt input handling.

### [x] P8.11 Catalogue exported indicators locally

- **Depends on:** P8.10
- **Deliverables:** Register, search and reuse indicator exports by SHA-256 in a local SQLite catalogue with source run IDs and analyst notes.
- **Acceptance:** Repeated imports do not duplicate entries. The original export is recoverable byte for byte. Rebuilding the run index preserves the catalogue.
- **Done:** 2026-12-04, commit `1f2ffbd`. Verified exact byte recovery, note updates, matching from the catalogue, and independence from the rebuildable run index on Python 3.11 and 3.13.

### [x] P8.12 Browse the indicator catalogue and matches in the dashboard

- **Depends on:** P8.11, P7.6
- **Deliverables:** Search the saved indicator exports, select a recorded session, and display exact file and network matches with evidence links.
- **Acceptance:** The dashboard reads the same catalogue as the CLI and preserves the selected run across pagination. Observed references link to original events, and source references remain readable when the source run is unavailable.
- **Done:** 2026-12-04, commit `a478db9`. Verified search, pagination, and evidence links across saved sessions on Python 3.11 and 3.13 and checked both templates in the wheel.

### [x] P8.13 Sign normalized run fingerprints with a local key

- **Depends on:** P7.6 saved runs and transfer fingerprints
- **Deliverables:** Sign a saved fingerprint with Cosign and verify both the signature and the transferred run against an independently trusted public key.
- **Acceptance:** Verify offline, reject a wrong key or altered manifest, and identify changed run files separately from signature failures.
- **Done:** 2026-12-05, commit `0e5fdbd`. Verified with Cosign 3.1.6 on Windows, using synthetic transfer data and keys. Tested wrong-key rejection, manifest byte changes, modified run files and protection against bundle overwrite.

### [x] P8.14 Document trust boundaries and harden portable HTML

- **Depends on:** P8.13, P6.13, P7.25
- **Deliverables:** Record a STRIDE threat model for the current lab and offline workflow and give standalone reports a restrictive browser content policy.
- **Acceptance:** Identify controls and remaining exposure for each boundary. Preserve HTML evidence rendering and restrict browser resource loading when opened as a local file.
- **Done:** 2026-12-05, commit `a54565d`. Verified the STRIDE table and links, saved report tests, and a controlled script-blocking check in a file opened with Edge.

### [x] P8.15 Audit locked Python dependencies in CI

- **Depends on:** P7.22, P8.14
- **Deliverables:** Audit pinned runtime and development versions against PyPI advisories on Windows and Ubuntu, including the optional MCP runtime.
- **Acceptance:** Audit the existing lock without re-resolving project dependencies, and fail on reported vulnerabilities or collection errors.
- **Done:** 2026-12-05, commit `348f0ca`. Executed the CI step on Windows and checked the Ubuntu marker selection against the clean audit result. Positive and negative controls verified vulnerable-version and missing-hash failures. The first hosted Ubuntu execution is pending.

### [~] P8.16 Fuzz the saved evidence and profile parsers

- **Depends on:** P8.14, P3.14
- **Deliverables:** Exercise the production event, finding and YAML profile readers through seeded Atheris targets. Add a portable smoke check and a bounded Linux CI campaign.
- **Acceptance:** Seed each target with known-good synthetic inputs, treat only expected parser rejection as benign, and fail CI on unexpected exceptions.
- **Implemented:** 2026-12-05, commit `fa159f9`. All three positive and negative controls and 384 deterministic mutations passed on Windows with Python 3.11 and 3.13. Validated the CI YAML and Bash syntax.
- **Verification pending:** Execute the short Atheris campaign on Linux and the 24-hour campaign required by P8.5. The local Windows host has no installed WSL distribution.

---

## Appendix A — Cross-cutting checklists

**Every new detector must ship with:**
1. A `Finding.type` slug added to `docs/findings.md`.
2. An entry in the behaviour vocabulary (P3.2) if it maps to a new behaviour.
3. At least one demo cheat in `demo/cheats/` that triggers it, with an entry in `demo/expected/`.
4. A unit test on recorded fixtures and an integration test under `tests/e2e/` (marked `lab`).
5. A paragraph in the report template explaining what the slug means.

**Every change that touches the run directory layout must:**
1. Update section 2 of this file.
2. Bump the `metadata.json` `schema_version` and add a migration under `src/snare/orchestrator/migrations/`.
3. Keep `snare runs list` compatible with the previous version.

**Every change that could reduce stealth must:**
1. Run the P1.3 checker in the PR and attach the before/after JSON.
2. Not regress the P8.1 matrix without an ADR saying why.

---

## Appendix B — Out of scope (by design)

- Any component that must run inside the guest during an analysis run.
- Automated bypass of real game anti-cheats (EAC, BattlEye, Vanguard, Ricochet…).
- Support for console or mobile cheats (phase 9+ if ever).
- A cheat marketplace, sharing hub, or signature exchange across unrelated organisations. Signature sharing stays per-studio by default.

---

*End of roadmap. Next task to pick: the first `[ ]` with all `Depends on` satisfied. Start at P0.1.*

