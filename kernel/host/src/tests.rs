//! The cross-personality proof: one file, three worlds, native answers.

use std::path::PathBuf;

use moos_abi::call::CallFrame;
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;
use moos_personality::{darwin, linux, nt};

use crate::session::{Session, SCRATCH_BASE};

struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moos-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(dir.join("docs/notes.txt"), b"hello from three worlds\n").unwrap();
        Sandbox { dir }
    }

    fn session(&self, p: Personality) -> Session {
        Session::new(&self.dir, p)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Reads through the session's *own* personality, so each world uses its own number.
fn read_into(session: &mut Session, fd: u64, len: u64) -> Vec<u8> {
    let buf_ptr = SCRATCH_BASE + 0x4000;
    let nr = match session.personality {
        Personality::Linux => linux::SYS_READ,
        Personality::Darwin => (darwin::SYSCALL_CLASS_BSD << 24) | darwin::SYS_READ,
        Personality::Windows => nt::index::NT_READ_FILE as u64,
    };
    let (value, trace) = session.call(CallFrame::new(nr, [fd, buf_ptr, len, 0, 0, 0]));
    assert_eq!(trace.error, None, "read failed in {}", session.personality);
    let mut out = vec![0u8; value as usize];
    session.scratch().read(buf_ptr, &mut out).unwrap();
    out
}

#[test]
fn linux_reads_the_file() {
    let sb = Sandbox::new("lx");
    let mut s = sb.session(Personality::Linux);
    let path = s.cstr("/docs/notes.txt");
    let (fd, trace) = s.call(CallFrame::new(linux::SYS_OPEN, [path, linux::O_WRONLY as u64 & 0, 0, 0, 0, 0]));
    assert_eq!(trace.error, None);
    assert_eq!(fd, 3, "POSIX descriptors start at 3");
    assert_eq!(read_into(&mut s, fd, 64), b"hello from three worlds\n");
}

#[test]
fn windows_reads_the_same_file_through_nt() {
    let sb = Sandbox::new("nt");
    let mut s = sb.session(Personality::Windows);

    // Build OBJECT_ATTRIBUTES -> UNICODE_STRING -> text, exactly as ntdll would.
    let text = r"C:\docs\NOTES.TXT"; // wrong case on purpose: NTFS folds it
    let bytes = (text.encode_utf16().count() * 2) as u16;
    let text_addr = s.utf16(text);
    let us = s.unicode_string(text_addr, bytes);
    let oa = s.object_attributes(us);
    let handle_out = SCRATCH_BASE + 0x8000;

    let (status, trace) = s.call(CallFrame::new(
        nt::index::NT_CREATE_FILE as u64,
        [handle_out, nt::GENERIC_READ as u64, oa, 0, nt::FILE_OPEN as u64, 0],
    ));
    assert_eq!(status, 0, "STATUS_SUCCESS, got {status:#x} ({})", trace.system_path.unwrap_or_default());
    assert_eq!(
        trace.system_path.as_deref(),
        Some("/win/c/docs/NOTES.TXT"),
        "the personality translated the Win32 spelling before the core saw it"
    );

    let mut scratch = vec![0u8; 8];
    s.scratch().read(handle_out, &mut scratch).unwrap();
    let handle = u64::from_le_bytes(scratch.try_into().unwrap());
    assert_eq!(handle % 4, 0, "NT handles are multiples of 4");

    let buf = SCRATCH_BASE + 0x9000;
    let (status, _) = s.call(CallFrame::new(nt::index::NT_READ_FILE as u64, [handle, buf, 64, 0, 0, 0]));
    assert_eq!(status, 0);
    let mut got = vec![0u8; 24];
    s.scratch().read(buf, &mut got).unwrap();
    assert_eq!(&got, b"hello from three worlds\n");
}

#[test]
fn darwin_reads_the_same_file_and_reports_errno() {
    let sb = Sandbox::new("dn");
    let mut s = sb.session(Personality::Darwin);
    let path = s.cstr("/docs/notes.txt");
    let nr = (darwin::SYSCALL_CLASS_BSD << 24) | darwin::SYS_OPEN;
    let (fd, _) = s.call(CallFrame::new(nr, [path, 0, 0, 0, 0, 0]));
    assert_eq!(fd, 3);
    assert_eq!(read_into(&mut s, fd, 64), b"hello from three worlds\n");

    let missing = s.cstr("/docs/missing.txt");
    let (value, trace) = s.call(CallFrame::new(nr, [missing, 0, 0, 0, 0, 0]));
    assert_eq!(value, 2, "errno = ENOENT");
    assert_eq!(trace.error.unwrap(), moos_abi::CoreError::NotFound);
}

#[test]
fn the_same_missing_file_looks_native_everywhere() {
    let sb = Sandbox::new("err");

    let mut lx = sb.session(Personality::Linux);
    let p = lx.cstr("/nope");
    let (value, _) = lx.call(CallFrame::new(linux::SYS_OPEN, [p, 0, 0, 0, 0, 0]));
    assert_eq!(value as i64, -2);

    let mut nt_s = sb.session(Personality::Windows);
    let text_addr = nt_s.utf16(r"C:\nope");
    let us = nt_s.unicode_string(text_addr, (r"C:\nope".len() * 2) as u16);
    let oa = nt_s.object_attributes(us);
    let out = SCRATCH_BASE + 0x8000;
    let (status, _) = nt_s.call(CallFrame::new(
        nt::index::NT_OPEN_FILE as u64,
        [out, nt::GENERIC_READ as u64, oa, 0, 0, 0],
    ));
    assert_eq!(status, 0xC000_0034);

    let mut dn = sb.session(Personality::Darwin);
    let p = dn.cstr("/nope");
    let nr = (darwin::SYSCALL_CLASS_BSD << 24) | darwin::SYS_OPEN;
    let (value, _) = dn.call(CallFrame::new(nr, [p, 0, 0, 0, 0, 0]));
    assert_eq!(value, 2);
}

#[test]
fn device_names_leave_the_file_namespace() {
    let sb = Sandbox::new("dev");
    let mut s = sb.session(Personality::Windows);
    let (system, meta) = s.resolve(r"C:\docs\NUL").unwrap();
    assert_eq!(system, "/sys/devices/nul");
    assert_eq!(meta.kind, moos_vfs::Kind::Device);
}

#[test]
fn directories_are_shared_between_worlds() {
    let sb = Sandbox::new("dirs");
    let mut lx = sb.session(Personality::Linux);
    let (system_lx, _) = lx.resolve("/docs").unwrap();
    assert_eq!(system_lx, "/docs");
    let mut nt_s = sb.session(Personality::Windows);
    let (system_nt, _) = nt_s.resolve(r"C:\DOCS").unwrap();
    assert_eq!(system_nt, "/win/c/DOCS");
    // Both refer to the same underlying directory contents.
    let a = lx.kernel.vfs.read_dir("/docs").unwrap();
    let b = nt_s.kernel.vfs.read_dir("/win/c/DOCS").unwrap();
    assert_eq!(a.len(), b.len());
    assert!(b.iter().any(|e| e.name == "notes.txt"));
}
