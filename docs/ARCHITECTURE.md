# MOOS architecture

## 1. The claim, and why it is structural rather than aspirational

The requirement is that a Windows program, a Linux program and a Mac program run at
native speed on one machine with one kernel, and that all their files appear in one tree.

That rules out three approaches people usually reach for:

| Approach | Why it is not used here |
|---|---|
| Wine / Proton (PE loader + userland Windows API reimplementation over POSIX) | every Windows call becomes a POSIX call plus emulation work in userland; graphics additionally go through a translation layer. It is fast for what it is, but the program is not running on its own kernel contract. |
| Virtualisation | a second kernel and a second scheduler, memory ballooning, no shared namespace. Good for isolation, wrong for "one machine". |
| Binary translation / JIT / ptrace syscall interception | every syscall is a stop, a decode and a re-encode. This is where emulators lose their performance and their debuggability. |

MOOS uses the fourth option: **one kernel with a native syscall surface of its own, and
one translation layer per application ABI that runs inside that kernel as ordinary
function calls.**

A program's `syscall` instruction traps, the personality decodes the arguments, the core
performs the operation, and the result is encoded back into that personality's idiom.
Same instructions, same registers, same page tables, same scheduler — for all three
worlds. Nothing is re-compiled and no instruction is interpreted.

The cost of a syscall is therefore:

```
trap → dispatch table lookup → personality decode → core call → object / namespace
```

which is one indirect call deeper than Linux and materially shallower than any
userland-server or ptrace design.

## 2. Layers

```
   applications          Windows PE      Linux ELF        macOS Mach-O
                            |               |                 |
   personalities         nt::decode      linux::decode     darwin::decode     (kernel/personality)
   ───────────────  translation only: numbering, calling convention,
                    path spelling, argument layout, result spelling
                            \               |                /
   core ABI                        one surface, 36 calls                   (kernel/abi)
                            /               |                \
   loader                placement, relocation, W^X, TLS, start-up records (kernel/loader)
   image                 ELF64 · PE32+ · Mach-O                          (kernel/image)
   namespace             one tree, three dialects, mounts                (kernel/vfs)
   core                  objects, handles, processes, scheduler          (kernel/core)
                            |
   arch                  registers, page tables, traps, per-CPU          (kernel/arch, M1)
```

A personality owns *semantics*, never *mechanism*. It never schedules, never touches a
page table, never talks to a device. This is what keeps the design small: there is one
implementation of every operation, and three implementations of every convention.

`#![forbid(unsafe_code)]` holds for `abi`, `image`, `vfs`, `loader`, `core` and
`personality`. `unsafe` will appear exactly once, in `arch`, where it is unavoidable, and
it will be reviewed on its own terms.

## 3. Personalities

### Linux (Debian direction)

The easiest of the three because the fit is nearly perfect: ELF64, POSIX path semantics,
`-errno` returns, `argc/argv/envp/auxv` on the stack, file descriptors as small integers.

`kernel/personality/src/linux.rs` holds the x86-64 numbering and argument decoding.
`moos_loader::startup::linux` builds the exact stack glibc expects, including `AT_RANDOM`
and `AT_EXECFN`. The target is: an unmodified Debian root filesystem boots to a shell.

Known gaps, deliberate: `clone` families with `CLONE_VM` (threads) need the trap layer,
`io_uring` needs the async core, and `mmap` needs the MMU bring-up. Each is a roadmap
item, not a design question.

### Windows

Three surfaces, handled differently:

1. **NT syscalls** — `syscall` with a service index in `eax`. Indices are *not* a stable
   ABI. `moos_personality::nt::derive_indices` walks `ntdll.dll`'s exports at boot and
   reads the `mov r10, rcx; mov eax, imm32` stub of each `Nt*` function, so the kernel
   binds to the real indices of the ntdll on disk. The hard-coded table is a fallback for
   when no ntdll is present.
2. **Win32 (kernel32, user32, gdi32, …)** — on real Windows these are userland libraries
   over NT. MOOS provides them the same way: as libraries over this surface, so
   `CreateFileW` becomes `NtCreateFile` becomes one core call. No PE-to-ELF conversion.
3. **Kernel drivers (WDM/KMDF)** — a privileged surface behind the same object model.
   This is what anticheat drivers need, and it is M6 in the roadmap. See §9.

Path handling is the visible part: drive letters, `\\?\` escapes, UNC shares, trailing
dots and spaces, and the reserved device names (`NUL`, `CON`, `COM1`) all live in
`kernel/vfs/src/path.rs`, with tests for the cases that break naive ports.

### Darwin

XNU's syscall word splits into a class byte and a call number; class 1 is BSD. Mach traps
are a separate port-based layer and will be served separately, because they are IPC
rather than syscalls.

The Mach-O side is real: thin and universal binaries, `LC_SEGMENT_64` protections,
`LC_MAIN` and `LC_UNIXTHREAD` entry points, `LC_LOAD_DYLIB` closure, and the dyld rebase
opcode stream decoded into concrete relocations. Chained fixups are recognised and
reported as not-yet-decoded rather than silently mis-handled.

The long pole for macOS is not the kernel surface, it is the frameworks: a program that
draws needs CoreGraphics, and a program that has a window needs AppKit. Console tools
therefore come first (M7), GUI later.

### Instruction set honesty

"Native" means same instruction set. On an x86-64 laptop that means:

* Windows x86-64, Linux x86-64, macOS x86-64 — all native.
* Windows ARM64 or macOS arm64 binaries — not native; running them would require
  translation, which contradicts the goal. They will be refused with a clear error rather
  than run slowly and confusingly.

`Arch::is_native` exists so this decision is made in one place.

## 4. One namespace

There is exactly one file tree. A personality gets a *spelling*, not a filesystem.

```
Linux    /etc/hosts
Windows  C:\Windows\System32\drivers\etc\hosts   →  /win/c/Windows/System32/drivers/etc/hosts
Darwin   /private/etc/hosts                      →  /etc/hosts
                                                      ^ one tree
```

Translation happens in `vfs::path::parse` (dialect → system path) and resolution happens
in `vfs::Vfs` (system path → mount + relative components + node).

* Mounts match by longest prefix on component boundaries.
* Case folding is a property of the *volume*, not the personality: `/win/c` folds, `/`
  does not.
* Mount points exist as directories even when no backend stores them, which is why `/win`
  lists even though nothing wrote it.
* Symlinks are followed one component at a time with a 40-hop budget, so relative targets,
  absolute targets, and loops all behave.
* Devices are nodes in `/sys/devices`, which is where `C:\x\NUL` resolves to.

This is what makes "every app file, one file browser" true at the design level, not by
polling three APIs.

## 5. Load path

```
file bytes → image::parse → loader::plan → loader::materialize → (M1) arch::map
```

`image::parse` produces a format-neutral description: segments with permissions, entry
point, dependencies, imports, exports, relocations (with offsets normalised to be
image-relative), TLS image, and facts worth telling a human.

`loader::plan` chooses a base, applies the delta, merges segments into page runs with a
single protection each, and reports W+X violations. `loader::materialize` copies segment
contents and applies every self-relative relocation, counting — not guessing — the
symbolic ones that need the binder.

`moosctl plan /bin/ls` shows the result, and `moosctl plan` on a synthetic PE with a
rebased image proves the delta arithmetic on DIR64 and HIGHLOW entries.

## 6. Handles and objects

Objects live in a generation-tagged table. A handle to a freed object is detected, not
silently re-aliased — the failure mode that turns use-after-free into exploitation.

The visible numbering differs per personality, and that is the only difference:

| | POSIX | NT |
|---|---|---|
| first value | 3 (0–2 are stdio) | 4 |
| allocation | lowest free | monotonic, never reused |
| invalid | 3 with nothing installed | 0, or any non-multiple of 4 |

## 7. Errors

One core error set, three projections (`kernel/abi/src/code.rs`, exhaustively tested):

| core | Linux | NT | Darwin |
|---|---|---|---|
| `NotFound` | `-ENOENT` | `0xC0000034` | `errno = ENOENT` |
| `AccessDenied` | `-EACCES` | `0xC0000022` | `EACCES` |
| `IsDirectory` | `-EISDIR` | `0xC00000BA` | `EISDIR` |
| … | 31 more | | |

A personality that had to invent its own error handling would be a personality that had
failed to be a translation layer.

## 8. Boot chain (M1 and later)

```
UEFI firmware → moosboot (our loader, signed) → kernel image → init → personalities
```

* `moosboot` is our own UEFI application: it reads the kernel from the ESP, verifies the
  signature against our key, sets up the initial page tables, and hands over a boot info
  structure (memory map, framebuffer, entropy seed, ACPI pointers).
* Secure Boot: our own PKI. A shim signed by a key enrolled in the firmware's db, which
  verifies the loader, which verifies the kernel and the initramfs. Measured boot extends
  PCRs in the TPM so a remote party can verify what actually booted.
* Drivers, in order: ACPI, APIC/IOAPIC, HPET/TSC, PCIe enumeration, NVMe/AHCI, USB HID,
  and one GPU family. Each is a separate milestone because each is an independent risk.

## 9. The hard parts, stated plainly

These are engineering facts, not opinions:

1. **Kernel-mode anticheat.** Vanguard-class software loads a kernel driver, expects
   documented and undocumented NT object layouts, DPC/IRQL semantics, hypervisor
   detection resistance, and code-integrity guarantees. Making that work means an NT
   object model faithful enough for real drivers (M6) plus a code-integrity model as
   strong as HVCI. It also requires the vendor to *allow* the platform; that is a policy
   gate on their side, not something a compatibility layer can engineer around. The plan
   is to be compatible enough to be placed on the allowlist, and to be honest that this is
   the schedule risk.
2. **macOS userland.** The kernel surface is weeks; AppKit/CoreGraphics/CoreAnimation is
   years. Console tools and POSIX programs are the realistic near-term scope.
3. **GPU.** One vendor, one generation, one driver, with a compatibility layer for the
   rest. There is no shortcut.
4. **Drivers for exotic hardware.** An old laptop is a good target precisely because its
   hardware is well documented.

## 10. Decision log

| Decision | Alternative | Why |
|---|---|---|
| Personalities translate inside the kernel | userland personality servers | removes two context switches per syscall and the IPC serialisation |
| One namespace, dialect at the edge | three trees with a union view | makes "one file browser" true by construction instead of by merging |
| `no_std` core crates, zero dependencies | std + crates.io | the same source must compile for bare metal; dependencies are unauditable weight in ring 0 |
| Generation-tagged handles | raw index reuse | closes the use-after-free class rather than documenting it |
| W^X checked in the loader | rely on the MMU | policy violation should be visible before anything is mapped |
| Derive NT indices from ntdll | hard-code the SSDT | service numbers move between Windows builds; stubs do not lie |
| Refuse cross-ISA binaries | translate them | native means native; slow silent emulation is the thing being avoided |
