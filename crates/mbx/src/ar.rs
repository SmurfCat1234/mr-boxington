//! Native archive timestamp determinism.
//!
//! Apple's `ar` and `ranlib` stamp the current time into an archive's symbol
//! table and member headers. Re-running them over unchanged objects therefore
//! produces different bytes for the same content, and a build script that
//! hands Cargo such an archive hands mbx a changed input: the archive's digest
//! moves, so every action downstream of it misses even though nothing was
//! recompiled. CMake-based native dependencies hit this routinely because they
//! invoke `/usr/bin/ar` directly rather than going through the `cc` crate,
//! which already sets `ZERO_AR_DATE` for the implementations it knows about.
//!
//! `ZERO_AR_DATE=1` makes those tools write zeros instead, which is the
//! toolchain's own supported way to ask for a reproducible archive. mbx sets it
//! for the build scripts it runs, subject to [`ArDeterminism`].
//!
//! This only normalizes the timestamp fields. An archive whose *member
//! payloads* differ between builds is a different problem with a different
//! cause, and nothing here addresses it -- see the `archive-stability`
//! benchmark for telling the two apart.

use std::ffi::OsStr;

/// The environment variable Apple's archive tools read.
pub(crate) const ZERO_AR_DATE: &str = "ZERO_AR_DATE";

/// Cargo sets this for every build script it runs.
pub(crate) const PROFILE: &str = "PROFILE";

/// When mbx normalizes native archive timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ArDeterminism {
    /// Normalize for every profile except `release`.
    ///
    /// The cache misses this prevents are worst in the edit-build loop, where
    /// fresh targets are common and a moved archive digest costs a wave of
    /// downstream recompilation. A release build is also the one whose exact
    /// output bytes someone may be signing, publishing, or comparing against a
    /// previous artifact, so the default leaves those exactly as the host
    /// toolchain produced them rather than quietly changing them.
    #[default]
    Auto,
    /// Normalize for every profile, including `release`.
    Always,
    /// Never normalize; leave the toolchain's own behavior alone.
    Off,
}

impl ArDeterminism {
    /// Parse a configured value, falling back to the default when unrecognized.
    ///
    /// Configuration already constrains this to the documented choices; an
    /// unknown value here means some other caller, and the default is the safe
    /// reading of one.
    pub(crate) fn parse(value: &str) -> Self {
        match value {
            "always" => Self::Always,
            "off" => Self::Off,
            _ => Self::Auto,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Off => "off",
        }
    }
}

/// The signature that opens a common-format archive.
pub(crate) const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";

/// The date `lib.exe /Brepro` writes in every archive member header.
pub(crate) const REPRODUCIBLE_DATE: &[u8; 12] = b"-1          ";

/// Rewrite the member-header dates of a common-format (`!<arch>`) archive the
/// way `lib.exe /Brepro` does, returning whether anything changed.
///
/// MSVC's `lib.exe` stamps the wall clock into each header and reads no
/// environment variable that would stop it. The `cc` crate passes it no
/// `/Brepro`, and passing one through `ARFLAGS` makes `cc` hand it absolute
/// member names instead, which is worse. A date of `0` is already
/// deterministic and is left alone, and so is a blank one, which GNU `ar`
/// writes on its `//` name table. Anything that does not parse as an archive,
/// including one whose last member runs past the end, leaves the bytes
/// untouched.
#[cfg(test)]
pub(crate) fn normalize_member_dates(bytes: &mut [u8]) -> bool {
    let length = bytes.len() as u64;
    let dates = member_dates_to_rewrite(&mut std::io::Cursor::new(&*bytes), length)
        .ok()
        .flatten()
        .unwrap_or_default();
    for date in &dates {
        let date = usize::try_from(*date).expect("offset within the slice");
        bytes[date..date + 12].copy_from_slice(REPRODUCIBLE_DATE);
    }
    !dates.is_empty()
}

/// The offsets of the member-header dates [`normalize_member_dates`] would
/// rewrite in an archive of `length` bytes, reading only its headers.
/// `None` when the bytes do not parse as a common-format archive; an error
/// only when reading fails.
pub(crate) fn member_dates_to_rewrite(
    archive: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> std::io::Result<Option<Vec<u64>>> {
    Ok(member_dates(archive, length)?.map(|members| {
        members
            .into_iter()
            .filter_map(|(offset, rewrite)| rewrite.then_some(offset))
            .collect()
    }))
}

/// Whether some member of an archive of `length` bytes carries the date
/// [`REPRODUCIBLE_DATE`] that the rewrite writes. Deterministic archivers
/// write `0` or leave the date blank, so those do not count.
pub(crate) fn has_reproducible_member_date(
    archive: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> std::io::Result<bool> {
    use std::io::SeekFrom;
    let Some(members) = member_dates(archive, length)? else {
        return Ok(false);
    };
    let mut date = [0_u8; REPRODUCIBLE_DATE.len()];
    for (offset, _) in members {
        archive.seek(SeekFrom::Start(offset))?;
        archive.read_exact(&mut date)?;
        if &date == REPRODUCIBLE_DATE {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The offset of each member-header date of an archive of `length` bytes,
/// and whether the rewrite would change it.
fn member_dates(
    archive: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> std::io::Result<Option<Vec<(u64, bool)>>> {
    use std::io::SeekFrom;
    const HEADER: u64 = 60;
    let mut magic = [0_u8; ARCHIVE_MAGIC.len()];
    archive.seek(SeekFrom::Start(0))?;
    if length < magic.len() as u64 {
        return Ok(None);
    }
    archive.read_exact(&mut magic)?;
    if magic != ARCHIVE_MAGIC {
        return Ok(None);
    }
    let mut dates = Vec::new();
    let mut offset = magic.len() as u64;
    let mut header = [0_u8; HEADER as usize];
    while offset < length {
        if length - offset < HEADER {
            return Ok(None);
        }
        archive.seek(SeekFrom::Start(offset))?;
        archive.read_exact(&mut header)?;
        if &header[58..60] != b"`\n" {
            return Ok(None);
        }
        let Some(size) = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|text| text.trim_end().parse::<u64>().ok())
        else {
            return Ok(None);
        };
        let date = &header[16..28];
        let digits = date.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || date[digits..].iter().any(|byte| *byte != b' ') {
            if date != REPRODUCIBLE_DATE && date.iter().any(|byte| *byte != b' ') {
                return Ok(None);
            }
            dates.push((offset + 16, false));
        } else {
            dates.push((offset + 16, date[..digits].iter().any(|byte| *byte != b'0')));
        }
        // A member ends on an even offset; a file cut off before that
        // padding byte is not an archive to rewrite.
        let Some(next) = (offset + HEADER)
            .checked_add(size)
            .map(|end| end + end % 2)
            .filter(|next| *next <= length)
        else {
            return Ok(None);
        };
        offset = next;
    }
    Ok(Some(dates))
}

/// Whether mbx should set `ZERO_AR_DATE` for a build script.
///
/// `profile` is Cargo's `PROFILE` for the build script, and `already_set` is
/// whether the environment already carries `ZERO_AR_DATE`. An explicit setting
/// from the user wins outright: they have said what they want the archive tools
/// to do, and mbx overriding that would make their own configuration
/// unpredictable.
pub(crate) fn normalizes(mode: ArDeterminism, profile: Option<&str>, already_set: bool) -> bool {
    if already_set {
        return false;
    }
    match mode {
        ArDeterminism::Off => false,
        ArDeterminism::Always => true,
        ArDeterminism::Auto => profile != Some("release"),
    }
}

/// The `ZERO_AR_DATE` a build script will actually see.
///
/// This is what belongs in a build script's cache key, not whether mbx chose
/// to set it. A cached result carries whatever archives the run that produced
/// it happened to make, so a key that ignores the policy hands back timestamped
/// archives after the policy is turned on -- and normalized ones after it is
/// turned off -- until the store is cleared. Keying on the value the script
/// sees makes each policy its own entry, so changing the setting takes effect
/// on the next build rather than whenever the cache next misses for some other
/// reason. An inherited value is reported as-is because that is what the script
/// will read, whether or not mbx was the one to put it there.
pub(crate) fn effective_zero_ar_date(
    mode: ArDeterminism,
    profile: Option<&str>,
    inherited: Option<&OsStr>,
) -> Option<String> {
    match inherited {
        Some(value) => Some(key_for(value)),
        None => normalizes(mode, profile, false).then(|| key_for(OsStr::new("1"))),
    }
}

/// Spell one `ZERO_AR_DATE` value for a cache key.
///
/// Taken as an `OsStr` and tagged rather than passed through as a `String`,
/// because the decision to leave an inherited value alone is made with
/// `var_os`: a value that is not UTF-8 still reaches the build script, so
/// reading it back with `var` and dropping it would key that build as though
/// mbx had supplied its own "1", and the two would share an entry while their
/// archives disagree. The tags keep a byte spelling from colliding with the
/// text that happens to look like it.
fn key_for(value: &OsStr) -> String {
    use std::fmt::Write as _;

    match value.to_str() {
        Some(text) => format!("text:{text}"),
        None => {
            let mut key = String::from("bytes:");
            for byte in value.as_encoded_bytes() {
                let _ = write!(key, "{byte:02x}");
            }
            key
        }
    }
}

/// Whether this host's archive tools stamp a timestamp mbx would normalize.
///
/// Answered by running the tools rather than by assuming from the platform:
/// which `ar` and `ranlib` are on `PATH` is a property of the installation, and
/// a toolchain that is already deterministic needs no help. Both archives are
/// built from the same bytes in the same directory and differ only in whether
/// `ZERO_AR_DATE` is set, so a difference between them is the timestamp and
/// nothing else. No delay is needed: the comparison is zeroed-versus-stamped,
/// not one clock reading against a later one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// The tools stamp a timestamp, and `ZERO_AR_DATE` suppresses it.
    Stamps,
    /// The tools already produce identical bytes for identical input.
    Deterministic,
    /// The probe could not run; the reason is for a human, not for a decision.
    Unavailable(String),
}

pub(crate) fn probe() -> Probe {
    match probe_inner() {
        Ok(true) => Probe::Stamps,
        Ok(false) => Probe::Deterministic,
        Err(error) => Probe::Unavailable(error.to_string()),
    }
}

fn run_archive_tool(
    programs: [&OsStr; 2],
    arguments: &[&OsStr],
    directory: &std::path::Path,
    zero: bool,
) -> std::io::Result<()> {
    use std::io;
    use std::process::{Command, Stdio};

    for program in programs {
        let mut command = Command::new(program);
        command
            .args(arguments)
            .current_dir(directory)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if zero {
            command.env(ZERO_AR_DATE, "1");
        } else {
            command.env_remove(ZERO_AR_DATE);
        }
        let status = match command.status() {
            Ok(status) => status,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("could not run {}: {error}", program.to_string_lossy()),
                ));
            }
        };
        if status.success() {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "{} exited with {status}",
            program.to_string_lossy()
        )));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "neither {} nor {} was found",
            programs[0].to_string_lossy(),
            programs[1].to_string_lossy()
        ),
    ))
}

fn probe_inner() -> std::io::Result<bool> {
    let directory = tempfile::Builder::new().prefix("mbx-ar-probe-").tempdir()?;
    let member = directory.path().join("member");
    // Any file serves. `ranlib` warns that it is not an object and still
    // rewrites the header this probe is reading, so the archive stays valid
    // for the comparison without needing a compiler on the host.
    std::fs::write(&member, b"mbx archive probe")?;

    let mut digests = Vec::new();
    for (name, zero) in [("zeroed.a", true), ("stamped.a", false)] {
        let archive = directory.path().join(name);
        run_archive_tool(
            ["ar".as_ref(), "llvm-ar".as_ref()],
            &["rc".as_ref(), archive.as_os_str(), member.as_os_str()],
            directory.path(),
            zero,
        )?;
        run_archive_tool(
            ["ranlib".as_ref(), "llvm-ranlib".as_ref()],
            &[archive.as_os_str()],
            directory.path(),
            zero,
        )?;
        digests.push(std::fs::read(&archive)?);
    }
    Ok(digests[0] != digests[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_dates_are_rewritten_as_lib_brepro_writes_them() {
        fn header(name: &str, date: &str, size: usize) -> Vec<u8> {
            format!(
                "{name:<16}{date:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                "", "", "100666"
            )
            .into_bytes()
        }
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(header("/", "1797651636", 4));
        archive.extend(b"abcd");
        archive.extend(header("det.o/", "1797651584", 3));
        archive.extend(b"xyz\n");
        let mut expected = archive.clone();
        assert!(normalize_member_dates(&mut archive));
        for date in [8 + 16, 8 + 60 + 4 + 16] {
            expected[date..date + 12].copy_from_slice(REPRODUCIBLE_DATE);
        }
        assert_eq!(archive, expected);
        // Already reproducible: nothing to do, and the bytes are kept.
        assert!(!normalize_member_dates(&mut archive));
        assert_eq!(archive, expected);
    }

    #[test]
    fn a_blank_dated_name_table_does_not_stop_the_rewrite() {
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "//", "", "", "", "", 4
            )
            .into_bytes(),
        );
        archive.extend(b"a.o/");
        archive.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "/0", "1797651636", "0", "0", "644", 2
            )
            .into_bytes(),
        );
        archive.extend(b"ok");
        let mut expected = archive.clone();
        let stamped = 8 + 60 + 4 + 16;
        expected[stamped..stamped + 12].copy_from_slice(REPRODUCIBLE_DATE);
        assert!(normalize_member_dates(&mut archive));
        assert_eq!(archive, expected);
    }

    #[test]
    fn a_member_that_runs_past_the_end_leaves_the_archive_alone() {
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "a.o/", "1797651636", "0", "0", "644", 4
            )
            .into_bytes(),
        );
        let before = archive.clone();
        assert!(!normalize_member_dates(&mut archive));
        assert_eq!(archive, before);
    }

    #[test]
    fn zero_dates_and_non_archives_are_left_alone() {
        let mut zero = b"!<arch>\n".to_vec();
        zero.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "a.o/", "0", "0", "0", "644", 0
            )
            .into_bytes(),
        );
        let before = zero.clone();
        assert!(!normalize_member_dates(&mut zero));
        assert_eq!(zero, before);
        let mut truncated = b"!<arch>\n/               1797651636".to_vec();
        let before = truncated.clone();
        assert!(!normalize_member_dates(&mut truncated));
        assert_eq!(truncated, before);
        let mut object = b"\x64\x86 not an archive".to_vec();
        assert!(!normalize_member_dates(&mut object));
    }

    /// A member of odd size is followed by a padding byte. A file that ends
    /// without it is cut short, and is left as it is; with it, it is an
    /// archive like any other.
    #[test]
    fn a_member_missing_its_padding_byte_is_not_rewritten() {
        let mut cut = b"!<arch>\n".to_vec();
        cut.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "a.o/", "1797651636", "0", "0", "644", 1
            )
            .into_bytes(),
        );
        cut.push(b'x');
        assert_eq!(cut.len(), 69);
        let before = cut.clone();
        assert!(!normalize_member_dates(&mut cut));
        assert_eq!(cut, before);
        let mut padded = before;
        padded.push(b'\n');
        assert!(normalize_member_dates(&mut padded));
    }

    #[test]
    fn missing_archive_tool_uses_the_fallback() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing-ar");
        let executable = std::env::current_exe().unwrap();
        run_archive_tool(
            [missing.as_os_str(), executable.as_os_str()],
            &["--list".as_ref()],
            directory.path(),
            false,
        )
        .expect("a missing primary executable should use the working fallback");
    }

    #[test]
    fn failing_archive_tool_is_not_hidden_by_a_fallback() {
        let directory = tempfile::tempdir().unwrap();
        let executable = std::env::current_exe().unwrap();
        let missing = directory.path().join("missing-llvm-ar");
        let error = run_archive_tool(
            [executable.as_os_str(), missing.as_os_str()],
            &["--mbx-invalid-probe-option".as_ref()],
            directory.path(),
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("exited with"));
        assert!(
            error
                .to_string()
                .contains(executable.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn an_explicit_setting_from_the_user_is_never_overridden() {
        for mode in [
            ArDeterminism::Auto,
            ArDeterminism::Always,
            ArDeterminism::Off,
        ] {
            assert!(!normalizes(mode, Some("debug"), true));
            assert!(!normalizes(mode, Some("release"), true));
        }
    }

    #[test]
    fn auto_leaves_release_archives_as_the_toolchain_made_them() {
        assert!(!normalizes(ArDeterminism::Auto, Some("release"), false));
        assert!(normalizes(ArDeterminism::Auto, Some("debug"), false));
        assert!(normalizes(ArDeterminism::Auto, Some("bench"), false));
    }

    #[test]
    fn a_missing_profile_is_treated_as_a_non_release_build() {
        // Cargo always sets PROFILE, so this is a build script reached some
        // other way. Normalizing is the behavior that keeps the cache honest.
        assert!(normalizes(ArDeterminism::Auto, None, false));
    }

    #[test]
    fn always_and_off_ignore_the_profile() {
        assert!(normalizes(ArDeterminism::Always, Some("release"), false));
        assert!(normalizes(ArDeterminism::Always, Some("debug"), false));
        assert!(!normalizes(ArDeterminism::Off, Some("release"), false));
        assert!(!normalizes(ArDeterminism::Off, Some("debug"), false));
    }

    #[test]
    fn unrecognized_settings_parse_to_the_default() {
        assert_eq!(ArDeterminism::parse("always"), ArDeterminism::Always);
        assert_eq!(ArDeterminism::parse("off"), ArDeterminism::Off);
        assert_eq!(ArDeterminism::parse("auto"), ArDeterminism::Auto);
        assert_eq!(ArDeterminism::parse("nonsense"), ArDeterminism::Auto);
        assert_eq!(ArDeterminism::default(), ArDeterminism::Auto);
    }

    #[test]
    fn the_key_reflects_what_the_script_will_read() {
        // mbx supplies the value.
        assert_eq!(
            effective_zero_ar_date(ArDeterminism::Auto, Some("debug"), None).as_deref(),
            Some("text:1")
        );
        // Policy declines, so the script sees nothing.
        assert_eq!(
            effective_zero_ar_date(ArDeterminism::Auto, Some("release"), None),
            None
        );
        assert_eq!(
            effective_zero_ar_date(ArDeterminism::Off, Some("debug"), None),
            None
        );
        assert_eq!(
            effective_zero_ar_date(ArDeterminism::Always, Some("release"), None).as_deref(),
            Some("text:1")
        );
    }

    #[test]
    fn an_inherited_value_is_keyed_as_the_script_reads_it() {
        // Including the value, not merely the fact that one was set: two
        // developers with different settings must not share an entry.
        for mode in [
            ArDeterminism::Auto,
            ArDeterminism::Always,
            ArDeterminism::Off,
        ] {
            assert_eq!(
                effective_zero_ar_date(mode, Some("debug"), Some(OsStr::new("0"))).as_deref(),
                Some("text:0")
            );
            assert_eq!(
                effective_zero_ar_date(mode, Some("debug"), Some(OsStr::new("1"))).as_deref(),
                Some("text:1")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_utf8_is_keyed_rather_than_dropped() {
        use std::os::unix::ffi::OsStrExt as _;

        // `apply_ar_determinism` leaves this value alone, so the key has to
        // say so too. Keying it as absent would give this build the same entry
        // as one where mbx supplied its own "1", and restore the wrong
        // archives into it.
        let inherited = OsStr::from_bytes(&[0x31, 0xff]);
        let keyed = effective_zero_ar_date(ArDeterminism::Auto, Some("debug"), Some(inherited));
        assert!(keyed.is_some());
        assert_ne!(
            keyed,
            effective_zero_ar_date(ArDeterminism::Auto, Some("debug"), None)
        );
        assert_ne!(
            keyed,
            effective_zero_ar_date(ArDeterminism::Auto, Some("debug"), Some(OsStr::new("1")))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_text_value_cannot_spell_a_byte_value() {
        use std::os::unix::ffi::OsStrExt as _;

        let bytes = effective_zero_ar_date(
            ArDeterminism::Off,
            Some("debug"),
            Some(OsStr::from_bytes(&[0xc3, 0x28])),
        );
        let text =
            effective_zero_ar_date(ArDeterminism::Off, Some("debug"), Some(OsStr::new("c328")));
        assert!(bytes.is_some() && text.is_some());
        assert_ne!(bytes, text);
    }

    #[test]
    fn turning_the_policy_on_or_off_changes_the_key() {
        let on = effective_zero_ar_date(ArDeterminism::Auto, Some("debug"), None);
        let off = effective_zero_ar_date(ArDeterminism::Off, Some("debug"), None);
        assert_ne!(on, off);
    }

    #[test]
    fn every_mode_round_trips_through_its_configured_spelling() {
        for mode in [
            ArDeterminism::Auto,
            ArDeterminism::Always,
            ArDeterminism::Off,
        ] {
            assert_eq!(ArDeterminism::parse(mode.as_str()), mode);
        }
    }
}
