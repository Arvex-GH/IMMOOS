//! Path translation: personality spelling -> system path.
//!
//! All the ugly, per-world rules live here so that no other part of the kernel has to
//! know about drive letters, UNC shares, `\\?\` escapes, reserved device names,
//! trailing dots, or firmlinks.
//!
//! The output is always a *system* path: absolute, `/`-separated, no `.`/`..`, no
//! duplicate separators, rooted at the single system namespace.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};
use moos_abi::personality::{Dialect, Personality};

/// Translate `input`, as spelled by `personality`, into a system path.
///
/// `cwd` is the caller's system-space working directory, used for relative paths.
pub fn parse(personality: Personality, input: &str, cwd: &str) -> CoreResult<String> {
    match personality.dialect() {
        Dialect::Posix => parse_posix(input, cwd),
        Dialect::Win32 => parse_win32(input, cwd),
        Dialect::Darwin => parse_darwin(input, cwd),
    }
}

fn parse_posix(input: &str, cwd: &str) -> CoreResult<String> {
    if input.contains('\0') {
        return Err(CoreError::NameInvalid);
    }
    if input.len() >= Dialect::Posix.max_path() {
        return Err(CoreError::NameTooLong);
    }
    let base = if input.starts_with('/') { String::new() } else { cwd.to_string() };
    normalize(base, input.split('/'))
}

fn parse_darwin(input: &str, cwd: &str) -> CoreResult<String> {
    if input.contains('\0') || input.contains(':') {
        return Err(CoreError::NameInvalid);
    }
    if input.len() >= Dialect::Darwin.max_path() {
        return Err(CoreError::NameTooLong);
    }
    let base = if input.starts_with('/') { String::new() } else { cwd.to_string() };
    let mut out = normalize(base, input.split('/'))?;
    // Firmlinks: the read-only system volume and the data volume are one tree in
    // the user's view. Fold the canonical Darwin spellings onto the system ones.
    for (from, to) in [
        ("/private/var", "/var"),
        ("/private/etc", "/etc"),
        ("/private/tmp", "/tmp"),
        ("/System/Volumes/Data", ""),
        ("/System/Volumes/Preboot", "/preboot"),
    ] {
        if out == from {
            out = to.to_string();
        } else if let Some(rest) = out.strip_prefix(from) {
            if rest.starts_with('/') {
                out = alloc::format!("{to}{rest}");
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

fn parse_win32(input: &str, cwd: &str) -> CoreResult<String> {
    if input.contains('\0') {
        return Err(CoreError::NameInvalid);
    }
    let (text, extended) = if let Some(rest) = input.strip_prefix("\\\\?\\") {
        (rest, true)
    } else {
        (input, false)
    };
    if !extended && text.len() >= Dialect::Win32.max_path() {
        return Err(CoreError::NameTooLong);
    }
    if text.len() >= Dialect::Win32.max_path_extended() {
        return Err(CoreError::NameTooLong);
    }

    // Device namespace: \\.\C: , \\.\CON , \Device\...
    if let Some(rest) = text.strip_prefix("\\\\.\\") {
        return Ok(alloc::format!("/sys/devices/{}", rest.trim_matches('\\').to_ascii_lowercase()));
    }

    // UNC: \\server\share\path
    if let Some(rest) = text.strip_prefix("\\\\") {
        let mut it = rest.split('\\').filter(|c| !c.is_empty());
        let server = it.next().ok_or(CoreError::NameInvalid)?;
        let share = it.next().ok_or(CoreError::NameInvalid)?;
        let mut comps: Vec<&str> = alloc::vec![server, share];
        comps.extend(it);
        let mut out = String::from("/win/unc");
        for c in comps {
            out.push('/');
            out.push_str(c);
        }
        return Ok(out);
    }

    // Drive: "C:\x", "C:x" (drive relative), or a relative path.
    let bytes = text.as_bytes();
    let (base, rest) = if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        (alloc::format!("/win/{drive}"), &text[2..])
    } else if text.starts_with('\\') {
        // Rooted on the current drive.
        let letter = cwd.strip_prefix("/win/").and_then(|r| r.chars().next()).unwrap_or('c');
        (alloc::format!("/win/{letter}"), text)
    } else {
        (cwd.to_string(), text)
    };

    // `..` may not climb above the root of the drive it started on: that is the
    // Win32 rule, and it is why `C:\..\..\x` is `C:\x` rather than an error.
    let floor = if base.starts_with("/win/") { 2 } else { base.split('/').filter(|c| !c.is_empty()).count() };
    let mut comps: Vec<String> = base
        .split('/')
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .collect();

    for raw in rest.split(['\\', '/']) {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            if comps.len() > floor {
                comps.pop();
            }
            continue;
        }
        // Win32 strips trailing dots and spaces from every component unless the
        // caller used the extended prefix. This is the classic "file. " == "file"
        // behaviour that breaks naive ports.
        let mut c = raw.to_string();
        if !extended {
            while c.ends_with('.') || c.ends_with(' ') {
                c.pop();
            }
        }
        if c.is_empty() {
            continue;
        }
        // Reserved devices are not files: they live in the device namespace.
        if Dialect::Win32.is_reserved_name(&c) {
            let stem = c.split('.').next().unwrap_or(&c).to_ascii_lowercase();
            return Ok(alloc::format!("/sys/devices/{stem}"));
        }
        comps.push(c);
    }

    let mut out = String::new();
    for c in comps {
        out.push('/');
        out.push_str(&c);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Applies `.`/`..` resolution over `base` (already absolute) plus the given parts.
fn normalize<'a, I: Iterator<Item = &'a str>>(base: String, parts: I) -> CoreResult<String> {
    let mut comps: Vec<String> = base
        .split('/')
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .collect();
    for p in parts {
        match p {
            "" | "." => {}
            ".." => {
                if comps.pop().is_none() {
                    return Err(CoreError::AccessDenied);
                }
            }
            other => comps.push(other.to_string()),
        }
    }
    let mut out = String::new();
    for c in comps {
        out.push('/');
        out.push_str(&c);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Join a system directory and a child name.
pub fn join_system(dir: &str, name: &str) -> String {
    if dir == "/" {
        alloc::format!("/{name}")
    } else {
        alloc::format!("{dir}/{name}")
    }
}

/// Parent of a system path; `/` is its own parent.
pub fn parent_system(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Last component of a system path.
pub fn basename_system(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use moos_abi::personality::Personality;

    fn win(p: &str) -> String {
        parse(Personality::Windows, p, "/win/c/Users/me").unwrap()
    }

    #[test]
    fn windows_drives_and_separators() {
        assert_eq!(win(r"C:\Windows\System32\cmd.exe"), "/win/c/Windows/System32/cmd.exe");
        assert_eq!(win(r"c:/windows/notepad.exe"), "/win/c/windows/notepad.exe");
        assert_eq!(win(r"D:\Games"), "/win/d/Games");
        assert_eq!(win(r"\Windows"), "/win/c/Windows");
        assert_eq!(win("cmd.exe"), "/win/c/Users/me/cmd.exe");
    }

    #[test]
    fn windows_relative_and_parent() {
        assert_eq!(win(r"..\..\..\..\x"), "/win/c/x");
        assert_eq!(win(r"C:\a\..\b\.\c"), "/win/c/b/c");
        // Dot-dot above the root of a drive is clamped by Win32, not an error.
        assert_eq!(win(r"C:\..\..\x"), "/win/c/x");
    }

    #[test]
    fn windows_trailing_dots_and_spaces() {
        assert_eq!(win(r"C:\temp\file.txt. "), "/win/c/temp/file.txt");
        assert_eq!(win(r"\\?\C:\temp\file.txt."), "/win/c/temp/file.txt.");
    }

    #[test]
    fn windows_unc_and_devices() {
        assert_eq!(win(r"\\server\share\dir\f.txt"), "/win/unc/server/share/dir/f.txt");
        assert_eq!(win(r"\\.\PhysicalDrive0"), "/sys/devices/physicaldrive0");
        assert_eq!(win(r"C:\x\NUL"), "/sys/devices/nul");
        assert_eq!(win(r"C:\x\com1.txt"), "/sys/devices/com1");
    }

    #[test]
    fn windows_path_limit() {
        let long = alloc::format!(r"C:\{}", "a".repeat(300));
        assert_eq!(parse(Personality::Windows, &long, "/win/c"), Err(CoreError::NameTooLong));
        let escaped = alloc::format!(r"\\?\C:\{}", "a".repeat(300));
        assert!(parse(Personality::Windows, &escaped, "/win/c").is_ok());
    }

    #[test]
    fn posix_paths() {
        let p = |s: &str| parse(Personality::Linux, s, "/home/me").unwrap();
        assert_eq!(p("/etc/hosts"), "/etc/hosts");
        assert_eq!(p("src/main.rs"), "/home/me/src/main.rs");
        assert_eq!(parse(Personality::Linux, "../../../../x", "/home/me"), Err(CoreError::AccessDenied));
        assert_eq!(p("/a//b/./c/../d"), "/a/b/d");
        assert_eq!(p("/"), "/");
    }

    #[test]
    fn darwin_firmlinks_and_volumes() {
        let d = |s: &str| parse(Personality::Darwin, s, "/Users/me").unwrap();
        assert_eq!(d("/private/etc/hosts"), "/etc/hosts");
        assert_eq!(d("/private/var/db/x"), "/var/db/x");
        assert_eq!(d("/Volumes/Backup/x"), "/Volumes/Backup/x");
        assert_eq!(d("/System/Volumes/Data/Users/me"), "/Users/me");
        assert_eq!(d("/Applications/Safari.app"), "/Applications/Safari.app");
    }

    #[test]
    fn cwd_join() {
        assert_eq!(join_system("/", "etc"), "/etc");
        assert_eq!(join_system("/usr", "lib"), "/usr/lib");
        assert_eq!(parent_system("/usr/lib/x"), "/usr/lib");
        assert_eq!(parent_system("/usr"), "/");
        assert_eq!(basename_system("/usr/lib"), "lib");
    }
}
