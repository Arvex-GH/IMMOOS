# Roadmap

Each milestone has an acceptance test. A milestone is done when the test passes on
QEMU, and (from M1) on the old laptop when that is available.

## M0 — core layer (done)

Namespace, image parsers, loader, object store, handles, scheduler skeleton, three
personality translators, host backend, `moosctl`.

Acceptance: `cargo test` (74 tests) and `moosctl selftest` green; `moosctl plan` produces a
W^X-clean plan for real `/bin/ls` and for synthetic PE32+ and Mach-O images; the same
file is readable through all three personalities.

## M1 — boot on QEMU

Kernel proper, first real hardware program.

* `moosboot` UEFI application: load kernel from ESP, exit boot services, jump.
* `arch` crate: GDT/IDT/TSS, syscall entry (`swapgs` + `syscall`), page tables (4-level),
  physical frame allocator, kernel heap over the core's allocator.
* Serial console output, `panic` handler with a register dump.
* Timer (TSC + HPET fallback), preemptive round-robin scheduling on multiple CPUs.

Acceptance: boots to a shell prompt on `qemu-system-x86_64 -bios OVMF`, prints the memory
map, runs two kernel threads that yield to each other, and reboots cleanly on `exit`.

## M2 — init, processes, real syscalls in ring 3

* ELF loader wired to the MMU: `loader::plan` → page table entries, user stacks.
* Trap path: `syscall` → personality → core, with user-memory access through the page
  tables (no host shim).
* `init` process, fork/exec/wait, an initramfs with a busybox-static Linux userland.
* Line-edited console: the terminal, with a real `bash` PTY once job control exists.

Acceptance: `bash` runs as a user process in ring 3, pipes and redirections work,
`Ctrl-C` kills the foreground job, and the machine survives a `panic` in a user process.

## M3 — Linux personality completeness

* Full `openat` family, `statx`, `getdents64`, `epoll`, `poll`, `signalfd`, `timerfd`.
* Threads: `clone` with `CLONE_VM|CLONE_THREAD`, futex with priority inheritance.
* mmap/brk/mremap/mprotect done properly, with demand paging and COW.
* `auxv`, `rseq`, `vDSO` (a small one, so `clock_gettime` never traps).

Acceptance: an unmodified Debian bookworm root filesystem boots to a login shell and
`apt-get install` works over the network; `python3` and `gcc` run.

## M4 — Windows personality, console

* PE loader on the MMU: sections, base relocations, imports resolved by our binder,
  TLS, SEH tables parsed.
* `ntdll` as the real thing: our own ntdll-compatible export surface, with indices
  derived from the shipped DLL.
* NT object manager namespaces (`\??\`, `\Device\`), `NtCreateFile` semantics, section
  objects, events, mutexes, semaphores, APC delivery.
* `cmd.exe` and console programs.

Acceptance: a stock `cmd.exe` from a Windows installation runs interactive commands, and
`robocopy`-class file operations work against the same tree a Linux `cp` uses.

## M5 — Windows personality, userland

* kernel32/user32/gdi32/advapi32 implementations over the NT surface.
* PE resource loading, message loop, COM apartment basics.
* A GUI: compositor in the kernel or a privileged userland server (decision at M5).

Acceptance: a plain Win32 application (notepad-class) opens a window, and a game’s
installer completes.

## M6 — drivers and code integrity

* WDM/KMDF-compatible driver model: `DRIVER_OBJECT`, `DEVICE_OBJECT`, IRPs, DPCs,
  IRQL discipline, `Ke*`/`Io*` subset.
* Code integrity: HVCI-equivalent (kernel code pages mapped read-only, W^X enforced by the
  MMU, not by convention), driver signature enforcement against our PKI.
* Anticheat engagement: contact vendors with the object-model fidelity report.

Acceptance: a signed sample driver loads, services a `DeviceIoControl`, and survives a
fault-injection battery; the platform passes a documented subset of the checks
anticheat vendors publish.

## M7 — Darwin personality

* Mach ports, tasks, threads, memory objects, bootstrap server.
* dyld: chained fixups, shared cache awareness, `LC_DYLD_CHAINED_FIXUPS` walking.
* BSD syscall completeness, `libSystem` surface.
* Frameworks: CoreFoundation first, then graphics.

Acceptance: macOS command-line tools from an Intel-era install run; a CoreFoundation
program opens a file and prints through the shared `stdout`.

## M8 — hardware, secure boot, speed

* Real hardware: the old laptop, native GPU driver, power management, suspend.
* Secure Boot with our own PKI: shim in db, signed loader/kernel/initramfs, TPM measured
  boot, signed updates.
* Performance work with numbers attached: syscall latency budget, scheduler tick cost,
  page-fault path, context-switch cost, all measured against Linux on the same machine.

Acceptance: the laptop cold-boots a signed image with Secure Boot on, and the syscall
latency table in `docs/PERFORMANCE.md` is within the stated budget.

---

## Not planned

* Cross-instruction-set execution (ARM binaries on x86 or the reverse). It needs
  translation; the whole point is not to.
* A second kernel for compatibility. There is one kernel.
* Container-style isolation as the mechanism for running foreign code. Isolation is a
  feature, not the compatibility strategy.
