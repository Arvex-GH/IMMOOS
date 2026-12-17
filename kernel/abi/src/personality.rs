//! Personalities and the userland dialects they speak.

use core::fmt;

/// An application ABI supported by the core.
///
/// A personality owns the *semantics* of its world — path syntax, handle numbering,
/// error codes, argument layout, ancillary data — and delegates *mechanism* to the
/// core. Adding a fourth personality later (e.g. Android's bionic ABI on top of the
/// Linux one) means adding a translation layer, not a kernel.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Personality {
    /// Debian-style Linux: ELF64, glibc, `/`, file descriptor integers.
    Linux,
    /// Windows: PE32+, ntdll/NT syscalls, drive letters, HANDLE values.
    Windows,
    /// macOS: Mach-O, XNU BSD + Mach traps, `/Volumes`, errno.
    Darwin,
}

impl Personality {
    pub const ALL: [Personality; 3] = [
        Personality::Linux,
        Personality::Windows,
        Personality::Darwin,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Personality::Linux => "linux",
            Personality::Windows => "windows",
            Personality::Darwin => "darwin",
        }
    }

    /// Two-letter tag used in logs and process listings.
    pub const fn tag(self) -> &'static str {
        match self {
            Personality::Linux => "lx",
            Personality::Windows => "nt",
            Personality::Darwin => "dn",
        }
    }

    pub const fn dialect(self) -> Dialect {
        match self {
            Personality::Linux => Dialect::Posix,
            Personality::Windows => Dialect::Win32,
            Personality::Darwin => Dialect::Darwin,
        }
    }

    /// Root of this personality's namespace view inside the system namespace.
    ///
    /// The system namespace is one tree. `C:\` is a view over `/win/c`, and Darwin's
    /// `/Volumes` is a view over `/media`, which is why one file browser can walk
    /// every world's files.
    pub const fn view_root(self) -> &'static str {
        match self {
            Personality::Linux => "/",
            Personality::Windows => "/win/c",
            Personality::Darwin => "/",
        }
    }

    /// Does a bare name without this extension name an executable?
    pub const fn executable_suffix(self) -> &'static [&'static str] {
        match self {
            Personality::Linux => &[""],
            Personality::Windows => &[".exe", ".com"],
            Personality::Darwin => &[""],
        }
    }

    /// Apple- and Windows-style search paths are ordered; Linux uses `PATH`.
    pub const fn path_variable(self) -> &'static str {
        match self {
            Personality::Linux => "PATH",
            Personality::Windows => "Path",
            Personality::Darwin => "PATH",
        }
    }

    pub const fn native_format(self) -> &'static str {
        match self {
            Personality::Linux => "ELF64",
            Personality::Windows => "PE32+",
            Personality::Darwin => "Mach-O 64",
        }
    }
}

impl fmt::Display for Personality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The spelling rules of a personality's userland.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialect {
    /// POSIX: `/`, case sensitive, no reserved names.
    Posix,
    /// Win32/NT: `\`, case insensitive, drive letters, reserved device names.
    Win32,
    /// Darwin: `/`, case insensitive by default (APFS), `/Volumes`, firmlinks.
    Darwin,
}

impl Dialect {
    pub const fn separator(self) -> char {
        match self {
            Dialect::Win32 => '\\',
            _ => '/',
        }
    }

    pub const fn is_case_insensitive(self) -> bool {
        matches!(self, Dialect::Win32 | Dialect::Darwin)
    }

    /// Maximum path length accepted by the personality's own API before it has to
    /// use a long-path escape hatch.
    pub const fn max_path(self) -> usize {
        match self {
            Dialect::Posix => 4096,
            Dialect::Win32 => 260,
            Dialect::Darwin => 1024,
        }
    }

    /// Maximum path length once the escape hatch has been used.
    pub const fn max_path_extended(self) -> usize {
        match self {
            Dialect::Posix => 4096,
            Dialect::Win32 => 32767,
            Dialect::Darwin => 1024,
        }
    }

    pub const fn line_terminator(self) -> &'static [u8] {
        match self {
            Dialect::Win32 => b"\r\n",
            _ => b"\n",
        }
    }

    /// Characters that cannot appear in a Win32 file name. POSIX forbids only `/`
    /// and NUL, Darwin only `/` and `:`.
    pub const fn forbidden_chars(self) -> &'static [char] {
        match self {
            Dialect::Posix => &['/', '\0'],
            Dialect::Win32 => &['<', '>', ':', '"', '/', '\\', '|', '?', '*', '\0'],
            Dialect::Darwin => &['/', ':', '\0'],
        }
    }

    /// Win32 device names are reserved in every directory and with every extension.
    pub fn is_reserved_name(self, name: &str) -> bool {
        if self != Dialect::Win32 {
            return false;
        }
        let stem = name.split('.').next().unwrap_or(name);
        if stem.eq_ignore_ascii_case("CON") || stem.eq_ignore_ascii_case("PRN")
            || stem.eq_ignore_ascii_case("AUX") || stem.eq_ignore_ascii_case("NUL")
            || stem.eq_ignore_ascii_case("CONIN$") || stem.eq_ignore_ascii_case("CONOUT$")
        {
            return true;
        }
        let bytes = stem.as_bytes();
        if bytes.len() == 4 {
            let dev = bytes[0].to_ascii_uppercase();
            let n = bytes[3];
            if (dev == b'C' || dev == b'L')
                && (bytes[1].eq_ignore_ascii_case(&b'O') || bytes[1].eq_ignore_ascii_case(&b'P'))
                && (bytes[2].eq_ignore_ascii_case(&b'M') || bytes[2].eq_ignore_ascii_case(&b'T'))
                && (b'1'..=b'9').contains(&n)
            {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_device_names() {
        let d = Dialect::Win32;
        assert!(d.is_reserved_name("CON"));
        assert!(d.is_reserved_name("nul.txt"));
        assert!(d.is_reserved_name("COM1"));
        assert!(d.is_reserved_name("LPT9.log"));
        assert!(!d.is_reserved_name("COM0"));
        assert!(!d.is_reserved_name("console"));
        assert!(!Dialect::Posix.is_reserved_name("CON"));
    }

    #[test]
    fn view_roots_are_distinct_per_world() {
        assert_eq!(Personality::Windows.view_root(), "/win/c");
        assert_eq!(Personality::Linux.view_root(), "/");
        assert_eq!(Personality::Darwin.view_root(), "/");
    }
}
