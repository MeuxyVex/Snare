# Set up the Snare analysis lab

Use a dedicated Intel x86-64 host running Ubuntu 24.04 LTS or Debian 12. Snare's initial lab uses KVM, QEMU and libvirt. The steps below build an offline Windows 10 x64 compatibility guest with a single local qcow2 disk and a powered-off baseline snapshot. A spare GPU is optional for this verification. A separate adapter must remain available for the host if you assign a GPU.

The guest starts with no network adapter. Keep it disconnected until the roadmap's host-side network controls are installed and verified. Use official installation media and benign test files for setup. Keep guest images, snapshots and test artifacts outside the Git checkout.

## 1. Enable hardware virtualization

In the host firmware, enable **Intel Virtualization Technology (VT-x)** and **Intel VT-d**. Save and boot Linux.

**Verify on the host:**

```sh
grep -m1 -o -w vmx /proc/cpuinfo
```

Expected: `vmx`. If it is absent, confirm the host CPU supports VT-x and that virtualization is enabled in firmware. Verify VT-d after booting with the IOMMU settings below.

## 2. Enable the Intel IOMMU

For a GRUB host, edit `/etc/default/grub` as an administrator. Append `intel_iommu=on iommu=pt` inside the existing `GRUB_CMDLINE_LINUX_DEFAULT` quotes. Preserve the other boot arguments. These flags enable Intel IOMMU support and use passthrough domains by default for host devices where applicable. Rebuild the boot configuration and restart the host:

```sh
sudo update-grub
sudo reboot
```

For another bootloader, add the flags using that bootloader's documented procedure.

**Verify after restart:**

```sh
grep -oE 'intel_iommu=on|iommu=pt' /proc/cmdline
sudo dmesg | grep -Ei 'DMAR|IOMMU' | head -n 15
find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 -type d | head
```

Expected: both flags, Intel DMAR/IOMMU initialization messages, and numbered IOMMU groups. Address firmware or kernel errors before assigning any PCI device. See the [Linux kernel VFIO documentation](https://docs.kernel.org/driver-api/vfio.html) for the relationship between devices and groups.

## 3. Install KVM, QEMU and libvirt

```sh
sudo apt update
sudo apt install qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virt-manager pciutils
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt,kvm "$USER"
```

Sign out of the Linux session and sign back in so the group membership takes effect. Give libvirt access only to trusted lab accounts because they can manage the host's virtual machines.

**Verify:**

```sh
test -c /dev/kvm && echo '/dev/kvm available'
virt-host-validate qemu
virsh -c qemu:///system list --all
```

Expected: `/dev/kvm available`, successful hardware virtualization and KVM access checks, and a domain list without a connection or permission error. Optional capabilities can produce warnings on some hosts.

Once `snare.toml` is in place, check the lab as the user who will run Snare:

```sh
uv run --locked snare doctor --mode lab --config snare.toml
```

The command reports visible virtualization flags, access to `/dev/kvm`,
IOMMU group availability, and a read-only connection to local libvirt.
Missing external analysis tools and IOMMU groups appear as warnings.
Exit status 1 indicates a required check failed. Use `--format json` for
structured results. Use `snare vm preflight` separately to verify the
guest and snapshot. [KVM API](https://docs.kernel.org/virt/kvm/api.html) ·
[virsh reference](https://www.libvirt.org/manpages/virsh.html)

## 4. Install a Windows guest with no network adapter

Open Virtual Machine Manager (`virt-manager`) and select the local system QEMU/KVM connection. Create a VM from a legitimate Windows ISO. Before starting the installation, enable **Customize configuration before install**. Use these choices:

| Setting | Value |
| --- | --- |
| VM name | `snare-windows` |
| Guest for this snapshot procedure | Windows 10 x64 and legacy BIOS firmware |
| Memory and CPU | 8 GiB and 4 vCPUs for setup if the host has capacity |
| Storage | One local qcow2 disk, about 80 GiB virtual capacity, on a libvirt storage pool |
| Display | A local virtual display for setup |
| Network | Remove the network device from the configuration |

Complete the Windows installation using the local console, then eject the installer ISO. The legacy BIOS guest is for offline compatibility testing. Windows 10 22H2 reached the end of routine updates. If you need Windows 11, use its required UEFI and TPM settings and validate a snapshot strategy that includes firmware and TPM state separately. See [Windows servicing status](https://learn.microsoft.com/windows/release-health/supported-versions-windows-client) and [Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements).

**Verify on the host:**

```sh
virsh -c qemu:///system domstate snare-windows
virsh -c qemu:///system domblklist snare-windows --details
virsh -c qemu:///system domiflist snare-windows
```

Expected: `running`, a local system disk with a qcow2 path, and no interfaces below the `domiflist` header.

**Verify inside Windows using PowerShell:**

```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, OSArchitecture
Get-NetIPConfiguration
```

Expected: Windows 10 and 64-bit architecture, with no active Ethernet connection or default gateway configured for the guest.

### Generate the same offline definition with Snare

As an alternative to creating the VM in Virtual Machine Manager, use
`snare vm render-xml`. The command prints XML and can run from a Windows or
Linux development checkout. Pass absolute paths as they will appear on the
Linux lab host. Create the qcow2 disk separately and place the installer ISO
in storage readable by libvirt before defining the VM.

From a Linux checkout on the lab host, these commands render and validate a
definition using an existing qcow2 disk and installer ISO:

```sh
uv run --locked snare vm render-xml \
    --disk /var/lib/libvirt/images/snare-windows.qcow2 \
    --iso /var/lib/libvirt/images/windows.iso > snare-windows.xml
virt-xml-validate snare-windows.xml domain
uv run --locked snare vm check-xml snare-windows.xml
```

Expected: libvirt reports that the XML validates. For a fresh VM name, import
the definition after Snare also reports `Offline device checks passed.` Snare
checks the offline device policy in the file. The check does not inspect disk
backing files, effective QEMU state, or host firewall rules. To repeat it after
configuration changes, export the saved definition with
`virsh -c qemu:///system dumpxml snare-windows --inactive` and check that file.
The offline policy intentionally excludes PCI passthrough.

For import, use
`virsh -c qemu:///system define --validate snare-windows.xml`.
Start it from Virtual Machine Manager and open its local console. The ISO is
read-only and boots first. Omit `--iso` when rendering a definition for an
already installed system disk. After setup, eject the ISO and run the same
guest and network checks above. See the [libvirt domain XML reference](https://libvirt.org/formatdomain.html).

## 5. Optional: assign a spare GPU through VFIO

Identify the spare GPU and its companion functions:

```sh
lspci -Dnn | grep -Ei 'VGA|3D controller|Audio'
```

After confirming the PCI address, set `GPU` to the spare adapter's address. The value below is an example.

```sh
GPU=0000:03:00.0
test -L "/sys/bus/pci/devices/$GPU/iommu_group" &&
    ls -l "/sys/bus/pci/devices/$GPU/iommu_group/devices/"
lspci -Dnnk -s "$GPU"
```

Expected: the selected GPU and its IOMMU group members. Stop if the group contains the host display adapter, a storage controller, a host network device or any other device the host needs. Check all functions before attaching them.

Shut Windows down normally. In Virtual Machine Manager, use **Add Hardware → PCI Host Device** to add the spare GPU and any required companion functions, such as HDMI audio. Use libvirt's managed PCI assignment so it binds the device to `vfio-pci` while the guest uses it and reattaches it on shutdown. Keep the local virtual display during setup. See the [libvirt managed PCI device documentation](https://www.libvirt.org/manpages/virsh.html#nodedev-detach).

**Verify the saved assignment and then start the guest:**

```sh
virsh -c qemu:///system dumpxml snare-windows --inactive | grep -A6 '<hostdev'
virsh -c qemu:///system start snare-windows
lspci -Dnnk -s "$GPU"
```

Expected: the device XML contains a managed PCI host device, the guest starts, and the hardware listing shows `Kernel driver in use: vfio-pci` for the spare GPU. In Windows, `Get-PnpDevice -PresentOnly -Class Display` should list the assigned display adapter. Driver installation may be needed before Windows reports the vendor name. If the guest cannot start, inspect the domain log and confirm that every required function is available to VFIO. Remove the PCI assignment while the guest is off to fall back to the virtual display.

## 6. Create and test the clean snapshot

Finish installing any benign test software, remove installation media, and shut the guest down normally. This procedure requires the offline legacy BIOS VM and one local qcow2 disk. Confirm the state before creating the snapshot.

```sh
virsh -c qemu:///system domstate snare-windows
virsh -c qemu:///system dumpxml snare-windows --inactive
virsh -c qemu:///system domblklist snare-windows --details
```

Expected: `shut off`, a single writable disk with a `qcow2` driver in the XML, no mounted installer ISO, and no UEFI NVRAM or TPM state to include. Then create the internal snapshot and list it:

```sh
virsh -c qemu:///system snapshot-create-as snare-windows clean --description 'Clean offline Windows baseline'
virsh -c qemu:///system snapshot-list snare-windows --name --inactive
```

Expected: the create command reports that `clean` was created, and the inactive snapshot list contains `clean`. See the [virsh snapshot command reference](https://www.libvirt.org/manpages/virsh.html#snapshot-create-as).

Use `qemu:///system`, `snare-windows`, and `clean` for the matching settings in
`snare.toml`. Use [snare.example.toml](../snare.example.toml) as a starting point.

To verify restoration, boot the VM and create a disposable file in the guest:

```powershell
Set-Content -LiteralPath "$env:PUBLIC\snare-restore-check.txt" -Value "restore check"
Test-Path -LiteralPath "$env:PUBLIC\snare-restore-check.txt"
```

Expected: `True`. Shut down the guest normally. Reverting discards the VM disk changes since the snapshot. Use this only on the dedicated lab VM and keep any data you need outside the guest first.

```sh
uv run --locked snare vm status --config snare.toml --check-layout
# Continue after status reports "shut off" and the checks pass.
uv run --locked snare vm revert --config snare.toml --discard-changes
uv run --locked snare vm start --config snare.toml
```

Expected: the revert reports `clean` as the current snapshot and `shut off` as
the guest state. It checks that libvirt lists the snapshot as internal and
powered off. After the guest boots, run
`Test-Path -LiteralPath "$env:PUBLIC\snare-restore-check.txt"` inside it.
Expected: `False`. Shut the guest down again. Record the host OS,
`virsh --version`, guest edition, and the results of the checks in your local
lab notes. [libvirt snapshot restore](https://www.libvirt.org/manpages/virsh.html#snapshot-revert)

On the Linux lab host, check the registered VM and baseline snapshot:

```sh
uv run snare vm preflight --config snare.toml
```

Expected: JSON with `"passed": true` and empty issue lists for the saved guest
and the baseline. If the guest is active, its effective definition is checked
separately. The command uses local, read-only [virsh queries](https://www.libvirt.org/manpages/virsh.html)
and requires the snapshot to include the powered-off guest definition. It
checks the configuration without booting or reverting the guest. Verify
restoration with the disposable file procedure above.

For the documented single-disk internal snapshot, add `--check-layout` to
compare the saved and baseline disk paths, targets, and snapshot metadata.
The same check accepts exported XML on a Windows development machine:

```sh
virsh --readonly -c qemu:///system dumpxml snare-windows --inactive > domain.xml
virsh --readonly -c qemu:///system snapshot-dumpxml snare-windows clean > baseline.xml
uv run --locked snare vm check-baseline domain.xml baseline.xml
```

The XML check validates the layout only. It does not read the disk image or
verify that the guest can actually restore. The
[libvirt snapshot format](https://libvirt.org/formatsnapshot.html) documents
the fields used by the check.

## Capture guest memory on demand

On the Linux lab host, use Snare to start or stop the configured disconnected
guest after creating its clean snapshot:

```sh
uv run --locked snare vm status --config snare.toml --check-layout
uv run --locked snare vm start --config snare.toml
uv run --locked snare vm pause --config snare.toml
uv run --locked snare vm resume --config snare.toml
uv run --locked snare vm stop --config snare.toml --timeout 90
```

`start` checks the saved guest and baseline, starts the VM paused, then
checks the active definition before letting it run. If the active definition
fails validation, review the paused guest in libvirt. Review any managed save
image before attempting to start the guest. `pause` and `resume` check the
guest definition and confirm the new state. `stop` sends a graceful ACPI
shutdown request and waits for libvirt to report `shut off`. If the request
times out, check the guest state and its power-button settings before retrying.
[libvirt start](https://www.libvirt.org/manpages/virsh.html#start) ·
[libvirt shutdown](https://www.libvirt.org/manpages/virsh.html#shutdown)

On the Linux lab host, start the disposable offline guest and capture to an
existing local directory with space for the guest memory and permission to
write through libvirt. Use a fresh filename on a filesystem that supports
hard links.

```sh
uv run --locked snare vm capture-memory /path/to/lab/reference.elf --config snare.toml
```

Snare checks the saved and active guest definitions and baseline snapshot
against the offline policy, then captures by the verified domain UUID.
Libvirt can pause the guest during the memory-only dump. Snare checks for
the running state before publishing the ELF file. The JSON result includes
`requested_at`, which you can use as the capture timestamp in the recorded
comparison manifest, and `duration_seconds`, the total dump command time.
Measure guest downtime separately during lab validation. If the capture fails
or times out, check the running state and libvirt job before retrying.
[libvirt dump command](https://www.libvirt.org/manpages/virsh.html#dump)

Verify that Volatility can read the saved Windows kernel before extracting
inventories. The check uses already available local Windows symbols and
prints the Windows version and CPU architecture as JSON:

```sh
uv run --locked snare memory check-dump /path/to/lab/reference.elf --config snare.toml
```

A successful run confirms that the
[`windows.info` plugin](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.info.html)
can read the required kernel fields. Record the output alongside the capture.

To compare two dumps while the lab guest is disconnected, follow the
[memory-only comparison procedure](recorded-workflow.md#compare-two-snapshots-from-a-disconnected-guest).
It requires Volatility and local Windows symbols on the analysis host.

### Collect recurring memory snapshots

```sh
uv run --locked snare vm capture-series /path/to/lab/series --count 3 --interval 60 \
    --config snare.toml > /path/to/lab/series-events.jsonl
```

Choose a new output directory with capacity for all dumps. The first capture
starts immediately. Snare waits the requested interval after committing a
completed dump and receipt, then rechecks the guest and its UUID before
capturing again. This interval excludes the dump time.

The directory contains numbered `capture-0001.elf` and `capture-0001.json`
pairs. Pass two of these directories to
[`runs prepare-memory-recording`](recorded-workflow.md#compare-two-capture-series)
to compare the full series, or pass two JSON receipts for a single pair. The stream
on standard output contains `vm.capture_memory` events that can be included
as [lifecycle evidence](recorded-workflow.md#include-vm-lifecycle-events).
If a capture fails, the series stops and keeps the completed pairs. Check
the guest state and libvirt job before starting another series.

### Record a reference session with automatic shutdown

With the prepared guest shut off, run:

```sh
uv run --locked snare vm record-reference /path/to/lab/reference --config snare.toml \
    --count 2 --warmup 60 --interval 30
```

The session starts the verified offline guest from its current disk state,
waits the requested warm-up, captures the memory series, and requests ACPI
shutdown. Use the separate baseline restore procedure before starting if
you need a fresh snapshot state. Set the warm-up long enough for Windows and
your reference workload to be ready.

Use the resulting directory as the reference for
`runs prepare-memory-recording`. Pass its `events.jsonl` with
`--reference-events` and pass the observed event log with
`--observed-events` to include the start, capture, and shutdown evidence.
If collection stops early, completed artifacts remain available. Check the
guest state before another session if Snare reports a shutdown failure.

## Import existing network logs

Once you have recorded [Zeek JSON logs](https://docs.zeek.org/en/current/tutorial/logs.html),
import either `conn.log`, `dns.log`, or both. The example uses synthetic logs:

```sh
uv run snare network import-zeek --conn tests/fixtures/network/zeek/conn.log --dns tests/fixtures/network/zeek/dns.log --guest-ip 192.0.2.10 > network-timeline.jsonl
```

The example emits three events, ordered by timestamp. Pass each known guest
address using a separate `--guest-ip` option. Without that information, direction
is reported as unknown. For connection records, byte counts refer to the
connection originator and responder. Missing byte counts stay absent.

This import is a standalone timeline with time zero at the earliest supplied
record. Its `t_ns` values need alignment before they can be merged with host
monotonic timestamps. Zeek UIDs and ports remain available as evidence and can
differ between otherwise similar connections across runs. `timeline analyze`
matches large flows by destination and protocol. `timeline diff` still exposes
exact payload differences.

If Zeek is installed on the lab host, Snare can read a saved lab PCAP directly:

```sh
uv run snare network import-pcap /path/to/lab-capture.pcapng --guest-ip 192.0.2.10 > network-timeline.jsonl
```

Zeek reads the capture in file mode. Snare converts its temporary connection
and DNS logs and removes them when the command finishes. Pass
`--config snare.toml` to use the configured Zeek executable.

To summarize the observed traffic, run:

```sh
uv run snare network summarize network-timeline.jsonl
```

The summary groups outbound flows by destination IP and counts DNS questions
by normalized name. It includes recorded addresses in A and AAAA answers.
Byte totals include only flows with an originator byte count, and a missing
total appears as `null`. The summary uses recorded data and makes no DNS or
reputation lookups.

## Import existing process inventories

Import a saved [Volatility `windows.pslist`](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/pslist.html)
result in its [JSON array format](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/cli/text_renderer.html).
Use the actual capture time as `--observed-at`. This example uses a synthetic
inventory:

```sh
uv run snare memory import-pslist tests/fixtures/memory/pslist.json --observed-at 2026-11-30T12:00:00Z > processes.jsonl
```

All entries describe the same snapshot at `t_ns=0`. Where present, process
creation and exit times stay in the event data. A snapshot observation alone
does not establish the sequence of process activity. Snare only reads the
exported JSON in this workflow.

Use `memory import-dlllist` for a saved
[Volatility `windows.dlllist`](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/dlllist.html)
inventory. Supply the capture time from the same snapshot:

```sh
uv run snare memory import-dlllist tests/fixtures/memory/dlllist-observed.json --observed-at 2026-11-30T12:00:00Z > modules.jsonl
```

Compare equivalent snapshots with `timeline analyze` to detect additional
processes and modules. See [the finding definitions](findings.md) for matching
rules and evidence references.

Use `memory import-verinfo` on an existing
[Volatility `windows.verinfo` JSON export](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/windows/verinfo.html)
to record PE product versions. It uses the same `--observed-at` option. A version
comparison needs complete version data for the same named module in the
reference. Version resources are descriptive metadata and cannot verify a file
hash or a signature.

With Volatility and matching local symbols on the lab analysis host, Snare can
run one of those inventories directly on a saved memory capture:

```sh
uv run snare memory inspect-dump /path/to/lab-capture.elf --plugin pslist --observed-at 2026-11-30T12:00:00Z > processes.jsonl
```

Supported inventories are `pslist`, `dlllist`, and `verinfo`. The command uses
[Volatility's offline mode](https://github.com/volatilityfoundation/volatility3/blob/develop/doc/source/vol-cli.rst)
and expects the symbols to be available locally. Use `--config snare.toml` to
select the configured executable. Replace the example capture time with the
actual time recorded by the lab.

## Join recorded timelines

Use `timeline merge-recorded` with exports from the same lab session and a
shared wall clock. For example, after importing network and process data:

```sh
uv run snare timeline merge-recorded network-timeline.jsonl processes.jsonl > observed.jsonl
```

The output starts at the earliest UTC wall time and uses elapsed nanoseconds
at microsecond resolution. Events with equal timestamps retain their input
file and row order. The merge does not correct clock drift or retain original
host monotonic counters. Use it before creating findings so that their
evidence references point into the final event order.
