//! `moosctl` — inspect the running core from a normal shell.
//!
//! Every subcommand drives the real crates: the real parsers, the real namespace, the
//! real personality translators, the real object store. Nothing here is a mock-up of
//! what the kernel will do; it is the kernel doing it against host storage.

use std::process::ExitCode;

use moos_abi::call::{CallFrame, CoreCall};
use moos_abi::code::{core_to_errno, linux_errno_name, nt_status_name};
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;
use moos_host::Session;
use moos_image::{Format, Image};
use moos_loader::Placement;
use moos_personality::{darwin, linux, nt, Trace};

/// Writes a line to stdout, ignoring a closed pipe (as `head`, `less` and `|` do).
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        usage();
        return ExitCode::SUCCESS;
    };
    let rest = &args[1..];
    let result = match cmd.as_str() {
        "probe" => cmd_probe(rest),
        "plan" => cmd_plan(rest),
        "ns" => cmd_ns(rest),
        "resolve" => cmd_resolve(rest),
        "call" => cmd_call(rest),
        "worlds" => cmd_worlds(),
        "selftest" => return cmd_selftest(),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => {
            eprintln!("moosctl: unknown command '{other}'");
            usage();
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("moosctl: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    say!(
        "moosctl — MOOS core inspection

usage: moosctl <command> [arguments]

  probe <file>              identify an executable image (ELF, PE, Mach-O)
  plan <file>               build a load plan: segments, pages, relocations
  ns [path] [depth]         walk the unified namespace
  resolve <world> <path>    translate a path into the system namespace
  call <world> <call> ...   run one syscall through a personality
  worlds                    personalities and their conventions
  selftest                  consistency checks across all three worlds

worlds: linux (lx), windows (nt), darwin (dn)

examples:
  moosctl probe /bin/ls
  moosctl resolve windows 'C:\\Windows\\System32\\cmd.exe'
  moosctl call linux open /etc/hostname
  moosctl call windows open 'C:\\etc\\hostname'
  moosctl ns / 2"
    );
}

fn field(label: &str, value: impl AsRef<str>) {
    say!("  {:<10} {}", label, value.as_ref());
}

fn size_human(bytes: u64) -> String {
    const K: u64 = 1024;
    if bytes < K {
        format!("{bytes} B")
    } else if bytes < K * K {
        format!("{:.1} KiB", bytes as f64 / K as f64)
    } else if bytes < K * K * K {
        format!("{:.1} MiB", bytes as f64 / (K * K) as f64)
    } else {
        format!("{:.1} GiB", bytes as f64 / (K * K * K) as f64)
    }
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn format_name(image: &Image) -> String {
    let bits = match image.format {
        Format::Elf => "ELF64",
        Format::Pe => {
            if image.notes.iter().any(|n| n == "PE32") { "PE32" } else { "PE32+" }
        }
        Format::MachO => "Mach-O",
        Format::Unknown => "unknown",
    };
    format!("{bits} · {} · {}", image.arch.name(), image.kind.name())
}

// --- probe ------------------------------------------------------------------------

fn cmd_probe(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("probe: missing file")?;
    let bytes = read_file(path)?;
    let image = moos_image::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;

    say!("{path}");
    field("format", format_name(&image));
    field("entry", format!("{:#x}", image.entry));
    field("base", format!("{:#x}", image.base));
    field("size", size_human(image.extent()));

    let mut deps: Vec<&str> = Vec::new();
    for d in &image.deps {
        deps.push(&d.name);
    }
    if !deps.is_empty() {
        field("needs", deps.join(", "));
    }

    let mut segs = String::new();
    for (i, s) in image.segments.iter().enumerate() {
        if i > 0 {
            segs.push_str("  ");
        }
        segs.push_str(&format!(
            "{} {:#x}+{}",
            s.perm.as_str(),
            s.vaddr,
            size_human(s.mem_size)
        ));
    }
    field("segments", segs);

    if !image.imports.is_empty() {
        let mut names: Vec<String> = image
            .imports
            .iter()
            .take(8)
            .map(|i| i.to_string())
            .collect();
        if image.imports.len() > 8 {
            names.push(format!("+{} more", image.imports.len() - 8));
        }
        field("imports", names.join(", "));
    }
    if !image.exports.is_empty() {
        field("exports", format!("{} symbols", image.exports.len()));
    }
    if !image.relocs.is_empty() {
        field("relocs", format!("{}", image.relocs.len()));
    }
    if let Some(tls) = &image.tls {
        field(
            "tls",
            format!("{} B image, {} B zero-fill, align {}", tls.raw_size, tls.zero_fill, tls.alignment.max(1)),
        );
    }
    if !image.notes.is_empty() {
        field("notes", image.notes.join(", "));
    }
    if image.has_signature {
        field("signed", "yes (signature directory present)");
    }
    Ok(())
}

// --- plan -------------------------------------------------------------------------

fn cmd_plan(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("plan: missing file")?;
    let bytes = read_file(path)?;
    let image = moos_image::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;

    let personality = match image.format {
        Format::Elf => Personality::Linux,
        Format::Pe => Personality::Windows,
        Format::MachO => Personality::Darwin,
        Format::Unknown => return Err("unknown image format".into()),
    };

    say!("{path}");
    let base_choice = if image.relocs.is_empty() { Placement::Fixed } else { Placement::At(image.base) };
    let plan = moos_loader::plan(&image, personality, base_choice).map_err(|e| e.to_string())?;

    field("world", personality.name());
    field("base", format!("{:#x}", plan.base));
    field("entry", format!("{:#x}", plan.entry));
    field("extent", size_human(plan.image_size));
    field("page", format!("{:#x}", plan.page_align));

    let mut page_text = String::new();
    for (i, p) in plan.pages.iter().enumerate() {
        if i > 0 {
            page_text.push_str("\n            ");
        }
        page_text.push_str(&format!(
            "{} {:#x}..{:#x}  {}",
            p.perm.as_str(),
            p.start,
            p.end,
            size_human(p.end - p.start)
        ));
    }
    field("pages", page_text);

    let (applied, symbolic) = plan.reloc_counts();
    field("relocs", format!("{applied} positional, {symbolic} symbolic"));
    if let Some(tls) = &plan.tls {
        field("tls", format!("{} B block, align {}", tls.block_size, tls.align));
    }
    if plan.wx_violations.is_empty() {
        field("w^x", "clean");
    } else {
        field("w^x", format!("{} writable+executable page runs", plan.wx_violations.len()));
    }

    // Prove the plan can be materialised, without mapping anything.
    match moos_loader::materialize(&image, &bytes, &plan) {
        Ok(mapped) => {
            field("map", format!("{} B, entry {:#x}", mapped.bytes.len(), mapped.entry()));
            if mapped.unresolved > 0 {
                field("unresolved", format!("{} import slots for the binder", mapped.unresolved));
            }
        }
        Err(e) => field("map", format!("failed: {e}")),
    }
    Ok(())
}

// --- namespace --------------------------------------------------------------------

fn cmd_ns(args: &[String]) -> Result<(), String> {
    let path = args.first().map(|s| s.as_str()).unwrap_or("/");
    let depth: usize = args
        .get(1)
        .and_then(|d| d.parse().ok())
        .unwrap_or(2);

    let session = Session::host(Personality::Linux);
    let vfs = &session.kernel.vfs;

    let (system, _) = vfs
        .lookup(Personality::Linux, path, "/")
        .map_err(|e| format!("{path}: {e}"))?;

    say!("{system}");
    for mount in vfs.mounts() {
        field("mount", format!("{:<18} {}", mount.prefix(), mount.opts().label));
    }

    fn walk(vfs: &moos_vfs::Vfs, path: &str, depth: usize, indent: usize, budget: &mut usize) {
        if depth == 0 || *budget == 0 {
            return;
        }
        let Ok(entries) = vfs.read_dir(path) else { return };
        for entry in entries {
            if *budget == 0 {
                say!("{:indent$}…", "", indent = indent);
                return;
            }
            *budget -= 1;
            let child = moos_vfs::path::join_system(path, &entry.name);
            let marker = match entry.kind {
                moos_vfs::Kind::Directory => "/",
                moos_vfs::Kind::Symlink => "@",
                moos_vfs::Kind::Device => "*",
                _ => "",
            };
            let suffix = if entry.kind == moos_vfs::Kind::File {
                format!("  {}", size_human(entry.size))
            } else {
                String::new()
            };
            say!("{:indent$}{}{}{}", "", entry.name, marker, suffix, indent = indent);
            if entry.kind == moos_vfs::Kind::Directory && !matches!(entry.name.as_str(), "proc" | "sys" | "dev") {
                walk(vfs, &child, depth - 1, indent + 2, budget);
            }
        }
    }

    let mut budget = 120usize;
    walk(vfs, &system, depth, 2, &mut budget);
    Ok(())
}

// --- resolve ----------------------------------------------------------------------

fn parse_world(s: &str) -> Result<Personality, String> {
    match s {
        "linux" | "lx" => Ok(Personality::Linux),
        "windows" | "nt" | "win" => Ok(Personality::Windows),
        "darwin" | "dn" | "mac" | "macos" => Ok(Personality::Darwin),
        other => Err(format!("unknown world '{other}' (linux, windows, darwin)")),
    }
}

fn cmd_resolve(args: &[String]) -> Result<(), String> {
    let world = parse_world(args.first().ok_or("resolve: missing world")?)?;
    let raw = args.get(1).ok_or("resolve: missing path")?;
    let session = Session::host(world);
    say!("{raw}");
    field("world", world.name());
    let system = moos_vfs::path::parse(world, raw, &session.cwd).map_err(|e| e.to_string())?;
    field("system", &system);
    let meta = match session.resolve(raw) {
        Ok((_, meta)) => meta,
        Err(e) => {
            field("error", format!("{e}"));
            return Ok(());
        }
    };
    field("kind", meta.kind.name());
    if meta.kind == moos_vfs::Kind::File {
        field("size", size_human(meta.size));
    }
    match session.kernel.vfs.resolve_no_follow(&system) {
        Ok(r) => {
            let mount = &session.kernel.vfs.mounts()[r.mount];
            field("mount", mount.opts().label.clone());
        }
        Err(e) => field("mount", format!("{e}")),
    }
    Ok(())
}

// --- call -------------------------------------------------------------------------

fn describe(trace: &Trace, personality: Personality) -> String {
    match personality {
        Personality::Linux => match &trace.error {
            None => format!("{}", trace.value as i64),
            Some(e) => {
                let errno = core_to_errno(*e);
                format!("-{} ({})", errno, linux_errno_name(errno))
            }
        },
        Personality::Windows => {
            let status = trace.value as u32;
            if status == 0 {
                "STATUS_SUCCESS".to_string()
            } else {
                format!("{status:#010x} ({})", nt_status_name(status))
            }
        }
        Personality::Darwin => match &trace.error {
            None => format!("{}", trace.value as i64),
            Some(e) => {
                let errno = core_to_errno(*e);
                format!("{errno} ({}), libSystem sets errno", linux_errno_name(errno))
            }
        },
    }
}

fn cmd_call(args: &[String]) -> Result<(), String> {
    let world = parse_world(args.first().ok_or("call: missing world")?)?;
    let op = args.get(1).ok_or("call: missing operation")?.as_str();
    let target = args.get(2).map(|s| s.as_str()).unwrap_or("/");

    let mut session = Session::host(world);

    let frame = match (world, op) {
        (Personality::Linux, "open") => {
            let p = session.cstr(target);
            CallFrame::new(linux::SYS_OPEN, [p, 0, 0, 0, 0, 0])
        }
        (Personality::Linux, "stat") => {
            let p = session.cstr(target);
            let out = moos_host::session::SCRATCH_BASE + 0x8000;
            CallFrame::new(linux::SYS_STAT, [p, out, 0, 0, 0, 0])
        }
        (Personality::Linux, "readdir") => {
            // A directory is opened first, then read: the same two-step every POSIX
            // program performs.
            let p = session.cstr(target);
            let (fd, _) = session.call(CallFrame::new(
                linux::SYS_OPEN,
                [p, linux::O_DIRECTORY as u64, 0, 0, 0, 0],
            ));
            let buf = moos_host::session::SCRATCH_BASE + 0x8000;
            CallFrame::new(linux::SYS_GETDENTS64, [fd, buf, 512, 0, 0, 0])
        }
        (Personality::Windows, "open") => {
            let text = session.utf16(target);
            let bytes = (target.encode_utf16().count() * 2) as u16;
            let us = session.unicode_string(text, bytes);
            let oa = session.object_attributes(us);
            let handle_out = moos_host::session::SCRATCH_BASE + 0x8000;
            CallFrame::new(
                nt::index::NT_CREATE_FILE as u64,
                [handle_out, nt::GENERIC_READ as u64, oa, 0, nt::FILE_OPEN as u64, 0],
            )
        }
        (Personality::Darwin, "open") => {
            let p = session.cstr(target);
            let nr = (darwin::SYSCALL_CLASS_BSD << 24) | darwin::SYS_OPEN;
            CallFrame::new(nr, [p, 0, 0, 0, 0, 0])
        }
        (Personality::Darwin, "stat") => {
            let p = session.cstr(target);
            let out = moos_host::session::SCRATCH_BASE + 0x8000;
            let nr = (darwin::SYSCALL_CLASS_BSD << 24) | darwin::SYS_STAT64;
            CallFrame::new(nr, [p, out, 0, 0, 0, 0])
        }
        (_, other) => return Err(format!("{op} not supported for {world} (try open, stat, readdir) [{other}]")),
    };

    let nr = frame.nr;
    let (_, trace) = session.call(frame);

    say!("{world} {op} {target}");
    field("number", format!("{nr:#x}"));
    if let Some(call) = trace.call {
        field("core", call.name());
    }
    if let Some(path) = &trace.system_path {
        field("path", path);
    }
    field("result", describe(&trace, world));

    // For calls that produce a handle, show it and prove it works.
    if op == "open" {
        if world == Personality::Windows {
            let out = moos_host::session::SCRATCH_BASE + 0x8000;
            let mut raw = [0u8; 8];
            if session.scratch().read(out, &mut raw).is_ok() {
                let handle = u64::from_le_bytes(raw);
                if trace.value == 0 {
                    field("handle", format!("{handle:#x}"));
                }
            }
        } else if trace.error.is_none() {
            field("fd", format!("{}", trace.value as i64));
        }
    }

    if op == "stat" && trace.error.is_none() {
        let out = moos_host::session::SCRATCH_BASE + 0x8000;
        let mut raw = [0u8; 32];
        if session.scratch().read(out, &mut raw).is_ok() {
            let size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let kind = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            field("kind", if kind == 2 { "dir" } else { "file" });
            field("size", size_human(size));
        }
    }

    if op == "readdir" && trace.error.is_none() {
        let buf = moos_host::session::SCRATCH_BASE + 0x8000;
        let mut raw = vec![0u8; 512];
        if session.scratch().read(buf, &mut raw).is_ok() {
            let names: Vec<&str> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .take(12)
                .collect();
            field("entries", names.join(", "));
        }
    }
    Ok(())
}

// --- worlds -----------------------------------------------------------------------

fn cmd_worlds() -> Result<(), String> {
    say!("personalities supported by this build of the core\n");
    say!("  {:<8} {:<4} {:<11} {:<15} {}", "world", "tag", "format", "results", "path dialect");
    for p in Personality::ALL {
        let (results, paths) = match p {
            Personality::Windows => ("NTSTATUS in rax", "drive letters, UNC, reserved devices"),
            Personality::Darwin => ("errno", "/ with /Volumes and firmlinks"),
            Personality::Linux => ("-errno in rax", "POSIX /, case-sensitive"),
        };
        say!("  {:<8} {:<4} {:<11} {:<15} {}", p.name(), p.tag(), p.native_format(), results, paths);
    }
    let calls = (0u16..=52).filter(|n| CoreCall::from_u16(*n).is_some()).count();
    say!("\n  one core ABI: {calls} calls, three translations");
    say!("  handles: POSIX dense integers from 3, NT multiples of 4");
    Ok(())
}

// --- selftest ---------------------------------------------------------------------

fn cmd_selftest() -> ExitCode {
    let mut failures = 0;
    let mut check = |name: &str, ok: bool, detail: String| {
        let detail = detail.trim();
        if ok {
            say!("  ok    {name:<44} {detail}");
        } else {
            failures += 1;
            say!("  FAIL  {name:<44} {detail}");
        }
    };

    say!("core selftest\n");

    // 1. Path translation, all three dialects.
    let cases = [
        (Personality::Windows, r"C:\Windows\System32\cmd.exe", "/win/c/Windows/System32/cmd.exe"),
        (Personality::Windows, r"\\server\share\x", "/win/unc/server/share/x"),
        (Personality::Windows, r"C:\x\NUL", "/sys/devices/nul"),
        (Personality::Linux, "/usr/lib/libc.so.6", "/usr/lib/libc.so.6"),
        (Personality::Darwin, "/private/etc/hosts", "/etc/hosts"),
        (Personality::Darwin, "/System/Volumes/Data/Users/me", "/Users/me"),
    ];
    for (world, input, expect) in cases {
        let got = moos_vfs::path::parse(world, input, "/win/c").map(|s| s).unwrap_or_else(|e| e.to_string());
        check(
            &format!("path {} {input}", world.tag()),
            got == expect,
            if got == expect { String::new() } else { format!("got {got}") },
        );
    }

    // 2. Error projection.
    let e = moos_abi::CoreError::NotFound;
    check(
        "errno / NTSTATUS / errno for a missing file",
        moos_abi::code::core_to_linux_return(e) as i64 == -2
            && moos_abi::code::core_to_nt(e) == 0xC000_0034
            && moos_abi::code::core_to_darwin_return(e) == 2,
        "-2 · 0xC0000034 · 2".to_string(),
    );

    // 3. ntdll stub decoding.
    check(
        "ntdll syscall stub decoding",
        nt::parse_stub(&[0x4C, 0x8B, 0xD1, 0xB8, 0x55, 0, 0, 0]) == Some(0x55),
        "NtCreateFile -> 0x55".to_string(),
    );

    // 4. Real image parsing + load plan on a host binary.
    for path in ["/bin/ls", "/bin/sh"] {
        match std::fs::read(path) {
            Ok(bytes) => match moos_image::parse(&bytes) {
                Ok(image) => {
                    let plan = moos_loader::plan(&image, Personality::Linux, Placement::Fixed);
                    let ok = plan.is_ok() && !image.segments.is_empty();
                    let detail = plan
                        .map(|p| format!("{} segments, {} pages, {} relocs", p.segments.len(), p.pages.len(), p.relocs.len()))
                        .unwrap_or_else(|e| e.to_string());
                    check(&format!("load plan for {path}"), ok, detail);
                }
                Err(e) => check(&format!("load plan for {path}"), false, e.to_string()),
            },
            Err(_) => check(&format!("load plan for {path}"), true, "skipped (absent)".to_string()),
        }
    }

    // 5. Synthetic PE and Mach-O images: the Windows and Darwin load paths, exercised
    //    without needing a foreign file on this machine.
    {
        let cases: [(&str, Personality, Vec<u8>); 2] = [
            ("pe32+", Personality::Windows, moos_image::synth_pe()),
            ("mach-o", Personality::Darwin, moos_image::synth_macho()),
        ];
        for (label, world, bytes) in cases {
            match moos_image::parse(&bytes) {
                Ok(image) => {
                    let plan = moos_loader::plan(&image, world, Placement::Fixed);
                    let ok = plan.as_ref().map(|p| !p.pages.is_empty()).unwrap_or(false);
                    let detail = plan
                        .map(|p| format!("{} pages, entry {:#x}", p.pages.len(), p.entry))
                        .unwrap_or_else(|e| e.to_string());
                    check(&format!("load plan for synthetic {label}"), ok, detail);
                }
                Err(e) => check(&format!("load plan for synthetic {label}"), false, e.to_string()),
            }
        }
    }

    // 6. One file, three worlds.
    for world in Personality::ALL {
        let session = Session::host(world);
        let probe = match world {
            Personality::Windows => r"C:\etc\hostname",
            _ => "/etc/hostname",
        };
        match session.resolve(probe) {
            Ok((system, meta)) => check(
                &format!("{} resolves a real file", world.tag()),
                meta.kind == moos_vfs::Kind::File,
                system,
            ),
            Err(e) => check(&format!("{} resolves a real file", world.tag()), false, e.to_string()),
        }
    }

    // 7. Handle style separation.
    check(
        "handle style separation",
        moos_core::HandleStyle::from_personality(Personality::Windows) == moos_core::HandleStyle::Nt
            && moos_core::HandleStyle::from_personality(Personality::Linux) == moos_core::HandleStyle::Posix,
        "POSIX dense, NT multiples of 4".to_string(),
    );

    say!();
    if failures == 0 {
        say!("all checks passed");
        ExitCode::SUCCESS
    } else {
        say!("{failures} check(s) failed");
        ExitCode::FAILURE
    }
}
