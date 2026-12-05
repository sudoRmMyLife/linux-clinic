//! Distro detection from /etc/os-release.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistroFamily {
    Arch,
    Debian,
    Fedora,
    Suse,
    Alpine,
    Unknown,
}

impl DistroFamily {
    pub fn label(&self) -> &'static str {
        match self {
            DistroFamily::Arch => "Arch family",
            DistroFamily::Debian => "Debian family",
            DistroFamily::Fedora => "Fedora family",
            DistroFamily::Suse => "SUSE family",
            DistroFamily::Alpine => "Alpine family",
            DistroFamily::Unknown => "Unknown distro",
        }
    }

    pub fn package_manager(&self) -> PackageManager {
        match self {
            DistroFamily::Arch => PackageManager::Pacman,
            DistroFamily::Debian => PackageManager::Apt,
            DistroFamily::Fedora => PackageManager::Dnf,
            DistroFamily::Suse => PackageManager::Zypper,
            DistroFamily::Alpine => PackageManager::Apk,
            DistroFamily::Unknown => PackageManager::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageManager {
    Pacman,
    Apt,
    Dnf,
    Zypper,
    Apk,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroInfo {
    pub id: String,
    pub name: String,
    pub version_id: String,
    pub family: DistroFamily,
    /// The `SUPPORT_END` date from os-release (YYYY-MM-DD) when the
    /// distro ships one. This is the distro's own statement of when
    /// support ends, so checks prefer it over built-in tables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_end: Option<String>,
}

impl DistroInfo {
    pub fn unknown() -> Self {
        DistroInfo {
            id: "unknown".into(),
            name: "Unknown Linux".into(),
            version_id: String::new(),
            family: DistroFamily::Unknown,
            support_end: None,
        }
    }

    /// Read /etc/os-release from the running system.
    pub fn detect() -> Self {
        match std::fs::read_to_string("/etc/os-release") {
            Ok(content) => Self::parse(&content),
            Err(_) => Self::unknown(),
        }
    }

    /// Parse os-release content (pure, testable).
    pub fn parse(content: &str) -> Self {
        let mut id = String::new();
        let mut id_like = String::new();
        let mut name = String::new();
        let mut version_id = String::new();
        let mut support_end: Option<String> = None;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                match k.trim() {
                    "ID" => id = v.to_lowercase(),
                    "ID_LIKE" => id_like = v.to_lowercase(),
                    "NAME" => name = v.to_string(),
                    "VERSION_ID" => version_id = v.to_string(),
                    "SUPPORT_END" if !v.is_empty() => {
                        support_end = Some(v.to_string());
                    }
                    _ => {}
                }
            }
        }

        let family = family_for(&id, &id_like);
        if name.is_empty() {
            name = if id.is_empty() {
                "Unknown Linux".into()
            } else {
                id.clone()
            };
        }
        if id.is_empty() {
            id = "unknown".into();
        }
        DistroInfo {
            id,
            name,
            version_id,
            family,
            support_end,
        }
    }
}

fn family_for(id: &str, id_like: &str) -> DistroFamily {
    let tokens: Vec<&str> = std::iter::once(id)
        .chain(id_like.split_whitespace())
        .collect();
    for t in &tokens {
        match *t {
            "arch" | "manjaro" | "endeavouros" | "artix" | "garuda" | "cachyos" | "steamos" => {
                return DistroFamily::Arch
            }
            "debian" | "ubuntu" | "linuxmint" | "pop" | "elementary" | "zorin" | "kali"
            | "raspbian" | "mx" => return DistroFamily::Debian,
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" | "ultramarine"
            | "bazzite" | "aurora" | "bluefin" => return DistroFamily::Fedora,
            "opensuse-leap" | "opensuse-tumbleweed" | "opensuse" | "sles" | "sled" | "suse" => {
                return DistroFamily::Suse
            }
            "alpine" => return DistroFamily::Alpine,
            _ => {}
        }
    }
    DistroFamily::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arch() {
        let d = DistroInfo::parse("NAME=\"Arch Linux\"\nID=arch\n");
        assert_eq!(d.family, DistroFamily::Arch);
        assert_eq!(d.family.package_manager(), PackageManager::Pacman);
    }

    #[test]
    fn parses_ubuntu_via_id_like() {
        let d =
            DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        assert_eq!(d.family, DistroFamily::Debian);
        assert_eq!(d.version_id, "24.04");
    }

    #[test]
    fn parses_fedora() {
        let d = DistroInfo::parse("NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=41\n");
        assert_eq!(d.family, DistroFamily::Fedora);
    }

    #[test]
    fn mint_maps_to_debian() {
        let d = DistroInfo::parse("NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\n");
        assert_eq!(d.family, DistroFamily::Debian);
    }

    #[test]
    fn parses_tumbleweed() {
        let d = DistroInfo::parse(
            "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20261201\"\n",
        );
        assert_eq!(d.family, DistroFamily::Suse);
        assert_eq!(d.family.package_manager(), PackageManager::Zypper);
    }

    #[test]
    fn parses_leap_and_sles() {
        let d = DistroInfo::parse(
            "NAME=\"openSUSE Leap\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"16.0\"\n",
        );
        assert_eq!(d.family, DistroFamily::Suse);
        let d = DistroInfo::parse("NAME=\"SLES\"\nID=\"sles\"\nVERSION_ID=\"15.6\"\n");
        assert_eq!(d.family, DistroFamily::Suse);
    }

    #[test]
    fn parses_alpine() {
        let d = DistroInfo::parse(
            "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.22.1\nPRETTY_NAME=\"Alpine Linux v3.22\"\n",
        );
        assert_eq!(d.family, DistroFamily::Alpine);
        assert_eq!(d.family.package_manager(), PackageManager::Apk);
        assert_eq!(d.version_id, "3.22.1");
    }

    #[test]
    fn unknown_stays_unknown() {
        let d = DistroInfo::parse("NAME=\"Exotic\"\nID=exotic\n");
        assert_eq!(d.family, DistroFamily::Unknown);
        assert_eq!(d.support_end, None);
    }

    #[test]
    fn parses_support_end() {
        let d = DistroInfo::parse(
            "NAME=\"openSUSE Leap\"\nID=opensuse-leap\nVERSION_ID=\"15.6\"\nSUPPORT_END=\"2026-04-30\"\n",
        );
        assert_eq!(d.support_end.as_deref(), Some("2026-04-30"));
    }

    #[test]
    fn empty_support_end_is_none() {
        let d = DistroInfo::parse("NAME=\"X\"\nID=x\nSUPPORT_END=\"\"\n");
        assert_eq!(d.support_end, None);
    }

    #[test]
    fn old_json_without_support_end_still_loads() {
        let json = r#"{"id":"arch","name":"Arch Linux","version_id":"","family":"arch"}"#;
        let d: DistroInfo = serde_json::from_str(json).unwrap();
        assert_eq!(d.support_end, None);
    }
}
