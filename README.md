# MOOS

A single operating system that runs Linux, Windows and macOS applications natively, on
one kernel, with no emulation and no binary translation.

Status: **core layer (M0)**. The kernel core, the namespace, the loader, and all three
personality translators exist, are unit-tested, and run today as a host process so the
design can be exercised before there is a boot loader. There is no MMU bring-up yet —
that is M1.

```
$ moosctl probe /bin/ls
/bin/ls
  format     ELF64 · x86-64 · executable
  entry      0x61d0
  base       0x0
  needs      /lib64/ld-linux-x86-64.so.2, libselinux.so.1, libc.so.6
  segments   r-- 0x0+13.7 KiB  r-x 0x4000+85.8 KiB  ...
  relocs     329
  notes      PIE

$ moosctl call linux open /etc/hostname
linux open /etc/hostname
  number     0x2
  core       open
  path       /etc/hostname
  result     3

$ moosctl call windows open 'C:\etc\hostname'
windows open C:\etc\hostname
  number     0x55
  core       open
  path       /win/c/etc/hostname
  result     STATUS_SUCCESS
  handle     0x4

$ moosctl call darwin stat /etc/hostname
darwin stat /etc/hostname
  number     0x1000152
  core       stat
  path       /etc/hostname
  size       9 B
```

Three worlds, one file, one kernel, each answering in its own idiom.

## What the core does

| Layer | Crate | Responsibility |
|---|---|---|
| ABI | `kernel/abi` | the one syscall surface, personalities, error projection |
| Image | `kernel/image` | ELF64, PE32+, Mach-O (thin and universal) parsing |
| Namespace | `kernel/vfs` | one tree, three path dialects, mounts, symlinks |
| Loader | `kernel/loader` | placement, relocation, W^X page runs, TLS, start-up records |
| Core | `kernel/core` | objects, handles, processes, scheduler, syscalls |
| Personalities | `kernel/personality` | Linux / Windows / Darwin translation |
| Host | `kernel/host` | the same core over real files, for tests and tools |
| Tools | `tools/moosctl` | inspection: `probe`, `plan`, `ns`, `resolve`, `call`, `selftest` |

Everything above the `arch` layer is `#![no_std]`, allocation-only, `#![forbid(unsafe_code)]`,
and has zero third-party dependencies. The same crate source compiles into the kernel
image and into the host tool.

## Build and use

```
cargo build --release
cargo test --release          # 74 tests
./target/release/moosctl selftest
```

`moosctl` needs no privileges and touches nothing outside the files it is pointed at.

## Design

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — why the personalities are translators and
not emulators, how the single namespace is built, how the load path works, and what the
boot chain looks like.

[docs/ROADMAP.md](docs/ROADMAP.md) — M0 through M8 with acceptance criteria.

## Licence

MIT OR Apache-2.0.
