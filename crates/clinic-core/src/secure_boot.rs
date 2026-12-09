//! Secure Boot: does the firmware check the boot chain
//! before it runs it?
//!
//! On a machine that boots with UEFI firmware, Secure Boot
//! makes the firmware verify a signature chain before any
//! boot code runs: the firmware checks the first boot
//! loader (on Linux usually the small signed shim), the
//! shim checks the boot manager, and the boot manager
//! checks the kernel. A boot loader replaced by malware
//! with disk access fails that check and does not run.
//! With Secure Boot switched off, the firmware runs
//! whatever boot code it finds, signed or not, and nothing
//! on the machine says so.
//!
//! The state lives in two firmware variables the kernel
//! exposes under /sys/firmware/efi/efivars: SecureBoot
//! (1 means the firmware is set to enforce signatures)
//! and SetupMode (1 means no keys are enrolled yet, so
//! nothing is actually being enforced even when SecureBoot
//! reads 1; this is the state a firmware reset or a key
//! clearing leaves behind). Each variable file starts
//! with a 4-byte attribute header, then the value.
//!
//! Only provable states are claimed. A machine without
//! UEFI firmware has no Secure Boot to judge and says so.
//! A variable store that cannot be read, or a value that
//! is not the 0 or 1 the specification allows, proves
//! nothing and reads as unknown. In a container the host
//! owns the firmware, so the state is unknown there too.
//! The secure-boot check scores the off and setup-mode
//! states; `clinic hardware` carries the same summary
//! next to the firmware identity it already reports.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// hardware report treats this exact text as
/// "not collected".
pub const NOT_COLLECTED: &str = "Secure Boot state was not collected for this report.";

/// The UEFI global variable namespace. The SecureBoot
/// and SetupMode variables live in it.
const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Bytes of attribute header before a variable's value.
const EFIVAR_HEADER: usize = 4;

/// A variable file larger than this is not the one-byte
/// switch the specification describes.
const EFIVAR_CAP: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecureBootState {
    /// Secure Boot is on and keys are enrolled: the
    /// firmware verifies the boot chain.
    Enforcing,
    /// Secure Boot is switched off: the firmware runs
    /// boot code without checking signatures.
    Off,
    /// The firmware is in setup mode: no keys are
    /// enrolled, so signatures are not enforced whatever
    /// the SecureBoot switch says.
    SetupMode,
    /// The machine does not boot with UEFI firmware, so
    /// Secure Boot does not apply to it.
    NotUefi,
    /// The state could not be proven: the variable store
    /// is unreadable or unmounted, a value is malformed,
    /// or a container runtime owns the firmware.
    Unknown,
}

impl SecureBootState {
    pub fn label(&self) -> &'static str {
        match self {
            SecureBootState::Enforcing => "on",
            SecureBootState::Off => "off",
            SecureBootState::SetupMode => "setup mode (not enforcing)",
            SecureBootState::NotUefi => "not a UEFI machine",
            SecureBootState::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootSummary {
    pub state: SecureBootState,
    /// The SecureBoot variable as read: true for 1,
    /// false for 0. Null when it was not read or did
    /// not parse.
    pub secure_boot_enabled: Option<bool>,
    /// The SetupMode variable as read. Null when the
    /// variable is absent or did not parse.
    pub setup_mode: Option<bool>,
    pub container: bool,
    pub detail: String,
}

impl Default for SecureBootSummary {
    fn default() -> Self {
        SecureBootSummary {
            state: SecureBootState::Unknown,
            secure_boot_enabled: None,
            setup_mode: None,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// One firmware variable, as read. Kept separate so the
/// classification is a pure function tests can drive
/// with fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EfivarRead {
    /// The variable file is not there.
    #[default]
    Missing,
    /// The file exists but could not be read, or its
    /// value is not the 0 or 1 the specification allows.
    Unreadable,
    /// The variable holds this value.
    Value(bool),
}

/// Evidence gathered from the system, before
/// classification.
#[derive(Debug, Default)]
pub struct SecureBootEvidence {
    pub container: bool,
    /// /sys/firmware/efi exists: the machine booted
    /// with UEFI firmware.
    pub uefi: bool,
    /// The efivars store is present under the EFI
    /// directory.
    pub efivars_present: bool,
    pub secure_boot: EfivarRead,
    pub setup_mode: EfivarRead,
}

/// Collect the Secure Boot summary from the real system.
pub fn collect_secure_boot() -> SecureBootSummary {
    classify(&collect_evidence(Path::new("/"), in_container()))
}

pub fn collect_evidence(root: &Path, container: bool) -> SecureBootEvidence {
    let efi = root.join("sys/firmware/efi");
    let efivars = efi.join("efivars");
    SecureBootEvidence {
        container,
        uefi: efi.is_dir(),
        efivars_present: efivars.is_dir(),
        secure_boot: read_efivar(&efivars.join(format!("SecureBoot-{}", GLOBAL_GUID))),
        setup_mode: read_efivar(&efivars.join(format!("SetupMode-{}", GLOBAL_GUID))),
    }
}

/// Read one one-byte firmware variable. The file is a
/// 4-byte attribute header followed by the value; the
/// specification allows exactly 0 or 1, and anything
/// else proves nothing.
fn read_efivar(path: &Path) -> EfivarRead {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return EfivarRead::Missing,
        Err(_) => return EfivarRead::Unreadable,
    };
    let mut buf = Vec::new();
    if file.take(EFIVAR_CAP).read_to_end(&mut buf).is_err() {
        return EfivarRead::Unreadable;
    }
    parse_efivar(&buf)
}

/// Parse the bytes of a one-byte firmware variable.
pub fn parse_efivar(bytes: &[u8]) -> EfivarRead {
    if bytes.len() <= EFIVAR_HEADER {
        return EfivarRead::Unreadable;
    }
    match bytes[EFIVAR_HEADER] {
        0 => EfivarRead::Value(false),
        1 => EfivarRead::Value(true),
        _ => EfivarRead::Unreadable,
    }
}

/// Judge the evidence. Only a state the variables prove
/// is claimed; everything else is unknown with the
/// reason named.
pub fn classify(ev: &SecureBootEvidence) -> SecureBootSummary {
    let mut summary = SecureBootSummary {
        state: SecureBootState::Unknown,
        secure_boot_enabled: match ev.secure_boot {
            EfivarRead::Value(v) => Some(v),
            _ => None,
        },
        setup_mode: match ev.setup_mode {
            EfivarRead::Value(v) => Some(v),
            _ => None,
        },
        container: ev.container,
        detail: String::new(),
    };

    if ev.container {
        summary.detail =
            "running in a container; the host owns the firmware and its Secure Boot state"
                .to_string();
        return summary;
    }
    if !ev.uefi {
        summary.state = SecureBootState::NotUefi;
        summary.detail =
            "this machine does not boot with UEFI firmware, so Secure Boot does not apply to it"
                .to_string();
        return summary;
    }
    if !ev.efivars_present {
        summary.detail = "the firmware variable store (efivarfs) is not mounted, so the Secure Boot state cannot be read".to_string();
        return summary;
    }
    // Setup mode is judged first: with no keys enrolled,
    // the firmware enforces nothing whatever the
    // SecureBoot switch says, so a setup-mode 1 is the
    // provable state even when the switch itself cannot
    // be read.
    if ev.setup_mode == EfivarRead::Value(true) {
        summary.state = SecureBootState::SetupMode;
        summary.detail = "the firmware is in setup mode: no Secure Boot keys are enrolled, so boot signatures are not enforced".to_string();
        return summary;
    }
    match ev.secure_boot {
        EfivarRead::Value(true) => {
            if ev.setup_mode == EfivarRead::Unreadable {
                summary.detail = "the SecureBoot variable reads on, but the SetupMode variable could not be read, so enforcement cannot be proven".to_string();
                return summary;
            }
            summary.state = SecureBootState::Enforcing;
            summary.detail =
                "Secure Boot is on: the firmware verifies the boot chain before it runs"
                    .to_string();
        }
        EfivarRead::Value(false) => {
            summary.state = SecureBootState::Off;
            summary.detail = "Secure Boot is switched off: the firmware runs boot code without checking its signature".to_string();
        }
        EfivarRead::Missing => {
            summary.detail =
                "the SecureBoot firmware variable is not present, so the state cannot be proven"
                    .to_string();
        }
        EfivarRead::Unreadable => {
            summary.detail = "the SecureBoot firmware variable could not be read (it may need administrator access), so the state cannot be proven".to_string();
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> SecureBootEvidence {
        SecureBootEvidence {
            container: false,
            uefi: true,
            efivars_present: true,
            secure_boot: EfivarRead::Value(true),
            setup_mode: EfivarRead::Value(false),
        }
    }

    #[test]
    fn parse_efivar_reads_the_byte_after_the_header() {
        assert_eq!(parse_efivar(&[0x07, 0, 0, 0, 1]), EfivarRead::Value(true));
        assert_eq!(parse_efivar(&[0x07, 0, 0, 0, 0]), EfivarRead::Value(false));
        // Short files and values outside 0/1 prove nothing.
        assert_eq!(parse_efivar(&[0x07, 0, 0]), EfivarRead::Unreadable);
        assert_eq!(parse_efivar(&[0x07, 0, 0, 0]), EfivarRead::Unreadable);
        assert_eq!(parse_efivar(&[0x07, 0, 0, 0, 2]), EfivarRead::Unreadable);
        assert_eq!(parse_efivar(&[]), EfivarRead::Unreadable);
    }

    #[test]
    fn enforcing_when_on_and_keys_enrolled() {
        let s = classify(&ev());
        assert_eq!(s.state, SecureBootState::Enforcing);
        assert_eq!(s.secure_boot_enabled, Some(true));
        assert_eq!(s.setup_mode, Some(false));
    }

    #[test]
    fn enforcing_when_setup_mode_variable_is_absent() {
        // Older firmware may not expose SetupMode; the
        // SecureBoot switch alone then carries the state.
        let mut e = ev();
        e.setup_mode = EfivarRead::Missing;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Enforcing);
        assert_eq!(s.setup_mode, None);
    }

    #[test]
    fn off_when_the_switch_is_zero() {
        let mut e = ev();
        e.secure_boot = EfivarRead::Value(false);
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Off);
        assert_eq!(s.secure_boot_enabled, Some(false));
    }

    #[test]
    fn setup_mode_wins_over_the_switch() {
        let mut e = ev();
        e.setup_mode = EfivarRead::Value(true);
        assert_eq!(classify(&e).state, SecureBootState::SetupMode);
        // Setup mode is provable even when the switch
        // itself cannot be read.
        e.secure_boot = EfivarRead::Unreadable;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::SetupMode);
        assert_eq!(s.secure_boot_enabled, None);
    }

    #[test]
    fn on_with_unreadable_setup_mode_is_unknown() {
        let mut e = ev();
        e.setup_mode = EfivarRead::Unreadable;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Unknown);
        assert!(s.detail.contains("cannot be proven"));
    }

    #[test]
    fn missing_or_unreadable_switch_is_unknown() {
        let mut e = ev();
        e.secure_boot = EfivarRead::Missing;
        assert_eq!(classify(&e).state, SecureBootState::Unknown);
        e.secure_boot = EfivarRead::Unreadable;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Unknown);
        assert!(s.detail.contains("administrator access"));
    }

    #[test]
    fn unmounted_store_and_non_uefi_and_container() {
        let mut e = ev();
        e.efivars_present = false;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Unknown);
        assert!(s.detail.contains("not mounted"));

        e = ev();
        e.uefi = false;
        e.efivars_present = false;
        e.secure_boot = EfivarRead::Missing;
        e.setup_mode = EfivarRead::Missing;
        assert_eq!(classify(&e).state, SecureBootState::NotUefi);

        e = ev();
        e.container = true;
        let s = classify(&e);
        assert_eq!(s.state, SecureBootState::Unknown);
        assert!(s.container);
    }

    #[test]
    fn evidence_reads_a_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let efivars = dir.path().join("sys/firmware/efi/efivars");
        std::fs::create_dir_all(&efivars).unwrap();
        std::fs::write(
            efivars.join(format!("SecureBoot-{}", GLOBAL_GUID)),
            [0x07, 0, 0, 0, 1],
        )
        .unwrap();
        std::fs::write(
            efivars.join(format!("SetupMode-{}", GLOBAL_GUID)),
            [0x07, 0, 0, 0, 0],
        )
        .unwrap();
        let s = classify(&collect_evidence(dir.path(), false));
        assert_eq!(s.state, SecureBootState::Enforcing);

        // No EFI directory at all: not a UEFI machine.
        let bare = tempfile::tempdir().unwrap();
        let s = classify(&collect_evidence(bare.path(), false));
        assert_eq!(s.state, SecureBootState::NotUefi);
    }

    #[test]
    fn default_summary_is_not_collected() {
        let s = SecureBootSummary::default();
        assert_eq!(s.state, SecureBootState::Unknown);
        assert_eq!(s.detail, NOT_COLLECTED);
    }
}
