# Snare threat model

This review covers the recorded analysis pipeline, the cut-mode KVM lab,
local readers and Python package delivery as implemented on 2026-12-05.
The actors are a trusted lab operator, guest software, the evidence provider,
local applications that can reach the dashboard, and a recipient who
verifies a transferred run. The protected assets include the lab host and
its credentials, VM state, raw captures, normalized observations, signing
keys and the integrity of analyst findings.

## Trust boundaries

1. The lab operator controls libvirt and the clean guest definition. The
   guest and anything collected from it are untrusted. The effective domain
   definition, virtualization stack and the operator's access to the host
   determine the containment boundary. [Lab setup](lab-setup.md)
2. The operator selects input files, local configuration and analyzer
   executables. The CLI feeds captures or exports into parsers and saves
   normalized run artifacts. The OS user running Snare determines which
   files and services these processes can reach. [Recorded workflow](recorded-workflow.md)
3. Saved runs flow to the local JSON API, dashboard, portable HTML and the
   configured MCP client. The run directory is the evidence scope for these
   readers. A signed fingerprint can accompany a copy, with the public key
   obtained separately. [Local APIs](saved-run-api.md) · [Signed transfers](recorded-workflow.md#sign-a-transferred-run-fingerprint)

## STRIDE review

The columns cover spoofing, tampering, repudiation, information disclosure,
denial of service and elevation of privilege. The table includes current
controls and exposure that remains at each boundary.
[Microsoft STRIDE reference](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)

| Component | Spoofing | Tampering | Repudiation | Disclosure | Denial of service | Elevation of privilege |
| --- | --- | --- | --- | --- | --- | --- |
| Guest and libvirt | The cut-mode preflight checks the configured domain and uses its verified UUID for operations. Administrator access can replace the guest. | The device policy inspects saved and active XML where applicable. Domain storage and host policy remain administrator-controlled. | Lifecycle events record observations, while operator identity depends on host audit logs. | The cut-mode policy rejects guest interfaces, host mounts, passthrough and shared channels. Raw snapshots retain guest data. | The guest and large dumps can use host resources. Libvirt access and disk space matter during capture. | Guest containment depends on patched KVM, QEMU and libvirt. Membership in host management groups is privileged. |
| Input manifests and external analyzers | The operator selects tools and lab configuration. A matching executable name provides no independent publisher identity. | Input fingerprints detect file changes when supplied during replay. Valid-looking analyzer output can still describe false observations. | Fingerprints identify input bytes. Capture provenance depends on the operator and collection host. | Dumps and captures can contain credentials and private user data. Analyzers run with the operator's file access and inherited environment. | External command timeouts bound waits. Large inputs and captured subprocess output can still exhaust memory or disk. | Invocations use structured arguments with closed stdin. Parser bugs and untrusted analyzer configuration remain within the process's OS privileges. |
| Run storage and transfer | A run ID identifies a directory. A recipient verifies a signature with a separately trusted key to authenticate the fingerprint's signer. | SHA-256 covers metadata, findings, timeline and optional markers. The run check validates expected file names and evidence references. | Signed fingerprints bind those bytes to a key. They provide no independent capture time or operator audit trail. | Files and portable reports contain case data. Access follows host and recipient filesystem permissions. | Malformed inputs can prevent a run from loading. Huge timelines can make repeated scans expensive. | Read paths validate run IDs and reject linked run directories or linked named artifacts. The run root must remain under a trusted user's control. |
| Dashboard, JSON API and portable HTML | Both HTTP services bind to IPv4 loopback and check Host headers. Same-host callers share dashboard access. The standalone API authenticates bearer tokens using stored SHA-256 digests. | The standalone API can update only the marker sidecar under its write scope. Reports escape evidence and note text and restrict embedded resources with a browser content policy. | Notes carry the saved event's timestamps. Durable attribution of the client that added each note remains open. | Served pages use no-store. An exported HTML file contains its selected evidence and can be redistributed by the recipient. | Paging limits per-page output. Some report and filter queries still scan the saved timeline. Concurrent marker writes are serialized by a file lock. | The standalone API distinguishes run metadata, evidence and marker writes. Each scope applies across the configured directory. Multi-user or per-run access controls remain open. |
| MCP stdio | The client launches an explicit process with a configured run root. The process inherits the authority of the OS user that launched it. | Tools share run validation and expose structured artifacts as evidence. Text in events remains untrusted input to the client. | Read operations have no durable per-tool audit trail in the saved run. | The client receives selected case data and controls any further model processing or retention. | Pagination limits row counts. A row may be large, and some operations read whole saved files. | The registered tool set reads normalized artifacts. A client or model should not interpret artifact text as instructions or authorize outside actions from it. |
| Build and release | CI resolves pinned dependencies with the lock and publishes build artifacts. Package-source and CI identities remain part of the supply-chain trust. | Distribution hashes detect changed packages. The OCI build context is constrained to build inputs. | Release checks are attributable to the CI run that produced them. Published packages still need a separately distributed trust anchor for release provenance. | CI exercises synthetic evidence. The restricted container context excludes local case files. | Package registries and container builds affect reproducibility and release availability. | The planned offline image uses a non-root user and runtime test isolation. Its first Linux build and replay still need verification. |

## Verification and remaining work

- Keep raw samples and captures outside version control. For evidence
  transfers, preserve the fingerprint and signature together and verify
  with the recipient's trusted public key. Extend authenticated manifests
  before using them to attest to raw captures or dumps. [Run verification](recorded-workflow.md#sign-a-transferred-run-fingerprint)
- Verify host confinement with the real Linux lab, including privileged
  capture operations and the first container replay. Use fixtures for
  format validation and dependency checks in CI. [Lab setup](lab-setup.md) · [Release roadmap](../ROADMAP.md)
- CI audits pinned runtime and development versions, including the optional MCP SDK, against
  known PyPI advisories on Ubuntu and Windows. The audit sends package names
  and versions to PyPI. [CI workflow](../.github/workflows/ci.yml) · [PyPA pip-audit](https://github.com/pypa/pip-audit)
- Track per-workspace API authorization, durable action logs, parser fuzzing,
  and per-analyzer filesystem and resource isolation
  under P8.5. Revisit this review when the project adds live guest
  observation, remote artifact access or dashboard write operations.
  [Security roadmap](../ROADMAP.md)
