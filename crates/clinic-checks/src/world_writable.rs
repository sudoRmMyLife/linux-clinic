//! World-writable files under $HOME: anyone on the machine can modify them.

use std::os::unix::fs::PermissionsExt;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

const MAX_DEPTH: usize = 4;
const MAX_LISTED: usize = 20;

pub struct WorldWritableCheck;

impl Check for WorldWritableCheck {
    fn id(&self) -> &'static str {
        "world-writable"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let trash = ctx.config.trash_dir();
        let mut offenders: Vec<String> = Vec::new();
        let mut total = 0usize;
        sys::walk_bounded(&ctx.home, MAX_DEPTH, true, &mut |path, meta, _depth| {
            if path.starts_with(&trash) {
                return;
            }
            // Sockets, fifos and devices are not files anyone chmods.
            if !meta.is_file() && !meta.is_dir() {
                return;
            }
            let mode = meta.permissions().mode();
            // Sticky directories (1777) let others create files but not
            // delete yours; that is the /tmp model, not a hole.
            if meta.is_dir() && mode & 0o1000 != 0 {
                return;
            }
            if mode & 0o002 != 0 {
                total += 1;
                if offenders.len() < MAX_LISTED {
                    offenders.push(path.display().to_string());
                }
            }
        });

        if total == 0 {
            return CheckOutcome::clean();
        }
        let listed: Vec<&String> = offenders.iter().collect();
        let points = (1.0 + total as f32 * 0.2).clamp(1.0, 4.0);
        let finding = Finding::new(
            "world-writable",
            self.id(),
            Family::Hygiene,
            format!(
                "{} world-writable path{} in your home",
                total,
                if total == 1 { "" } else { "s" }
            ),
            format!(
                "These files or directories can be modified by any user or process on \
                 this machine. On a single-user laptop the risk is small; on a shared \
                 machine it is a real hole. Fix with `chmod o-w <path>` after checking \
                 nothing depends on the loose mode:\n{}",
                listed
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            points,
            format!(
                "{} world-writable path{} under $HOME",
                total,
                if total == 1 { "" } else { "s" }
            ),
        ));
        CheckOutcome::findings(vec![finding])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    #[test]
    fn flags_world_writable_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let f = home.join("loose.txt");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let ctx = CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: sys::now_unix(),
        };
        let outcome = WorldWritableCheck.run(&ctx);
        assert_eq!(outcome.findings.len(), 1);
    }
}
