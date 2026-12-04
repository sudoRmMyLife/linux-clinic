//! Docker reclaimable space check.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

pub struct DockerCheck;

impl Check for DockerCheck {
    fn id(&self) -> &'static str {
        "docker-space"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if !sys::which("docker") {
            return CheckOutcome::skipped("docker not installed");
        }
        let out = match sys::run_capture("docker", &["system", "df"]) {
            Some(o) if o.success => o,
            _ => return CheckOutcome::skipped("Docker daemon not reachable"),
        };
        let df = parse_system_df(&out.stdout);
        let mut findings = Vec::new();

        let prunable = df.images_reclaimable + df.build_cache_reclaimable;
        if prunable > 100 * 1024 * 1024 {
            let gb = prunable as f64 / (1024.0 * 1024.0 * 1024.0);
            let points = (gb * 0.5).clamp(1.0, 5.0) as f32;
            let mut steps = Vec::new();
            if df.images_reclaimable > 0 {
                steps.push(FixStep::Command {
                    program: "docker".into(),
                    args: vec!["image".into(), "prune".into(), "-f".into()],
                    sudo: false,
                    description: "Remove dangling (untagged) images".into(),
                    undo: None,
                });
            }
            if df.build_cache_reclaimable > 0 {
                steps.push(FixStep::Command {
                    program: "docker".into(),
                    args: vec!["builder".into(), "prune".into(), "-f".into()],
                    sudo: false,
                    description: "Clear the build cache (next build will be slower)".into(),
                    undo: None,
                });
            }
            findings.push(
                Finding::new(
                    "docker-prunable",
                    self.id(),
                    Family::Disk,
                    format!(
                        "Docker holds {} of prunable space",
                        sys::human_bytes(prunable)
                    ),
                    format!(
                        "Dangling images account for {} and the build cache for {}. \
                         Pruning removes untagged images and cached build layers; \
                         your tagged images, containers and volumes are untouched.",
                        sys::human_bytes(df.images_reclaimable),
                        sys::human_bytes(df.build_cache_reclaimable)
                    ),
                    Severity::Low,
                )
                .with_impact(Impact::bytes(prunable))
                .with_deduction(Deduction::new(
                    ScoreCategory::ReclaimableJunk,
                    points,
                    format!("Docker prunable space {}", sys::human_bytes(prunable)),
                ))
                .with_fix(FixPlan::new(
                    "Prune Docker images and build cache",
                    Safety::Confirm,
                    steps,
                )),
            );
        }

        if df.volumes_reclaimable > 100 * 1024 * 1024 {
            findings.push(
                Finding::new(
                    "docker-volumes",
                    self.id(),
                    Family::Disk,
                    format!(
                        "Docker volumes hold {} not used by any container",
                        sys::human_bytes(df.volumes_reclaimable)
                    ),
                    "Volumes can contain real data (databases, uploads), so the clinic \
                     never prunes them for you. Review with `docker volume ls` and remove \
                     the ones you recognize as dead with `docker volume rm <name>`."
                        .to_string(),
                    Severity::Info,
                )
                .with_impact(Impact::bytes(df.volumes_reclaimable)),
            );
        }

        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

#[derive(Debug, Default, PartialEq)]
struct DockerDf {
    images_reclaimable: u64,
    volumes_reclaimable: u64,
    build_cache_reclaimable: u64,
}

/// Parse `docker system df` table. RECLAIMABLE looks like "1.2GB (45%)".
fn parse_system_df(stdout: &str) -> DockerDf {
    let mut df = DockerDf::default();
    for line in stdout.lines() {
        // The RECLAIMABLE column is the last size token on the line.
        let size = match extract_reclaimable(line) {
            Some(s) => s,
            None => continue,
        };
        if line.starts_with("Images") {
            df.images_reclaimable = size;
        } else if line.starts_with("Local Volumes") {
            df.volumes_reclaimable = size;
        } else if line.starts_with("Build Cache") {
            df.build_cache_reclaimable = size;
        }
    }
    df
}

/// The RECLAIMABLE column value, e.g. "12.34GB" from "12.34GB (56%)".
/// The RECLAIMABLE column value, e.g. "12.34GB" from "12.34GB (56%)".
/// Docker prints decimal SI units (1 GB = 10^9 bytes), unlike the
/// binary units used elsewhere, so parse them decimally.
fn extract_reclaimable(line: &str) -> Option<u64> {
    let mut found: Option<u64> = None;
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c| c == '(' || c == ')');
        if clean.ends_with('%') {
            continue;
        }
        if let Some(s) = parse_docker_size(clean) {
            found = Some(s);
        }
    }
    found
}

fn parse_docker_size(s: &str) -> Option<u64> {
    let mut num_end = 0;
    for (i, c) in s.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            num_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return None;
    }
    let num: f64 = s[..num_end].parse().ok()?;
    let mult: f64 = match s[num_end..].trim().to_uppercase().as_str() {
        "" | "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    Some((num * mult) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE\n\
Images          24        10        18.42GB   6.13GB (33%)\n\
Containers      8         2         1.24GB    900MB (72%)\n\
Local Volumes   15        6         9.87GB    4.20GB (42%)\n\
Build Cache     120       0         5.10GB    5.10GB (100%)\n";

    #[test]
    fn parses_system_df() {
        let df = parse_system_df(SAMPLE);
        // Docker units are decimal: 6.13GB is 6.13e9, not 6.13 GiB.
        assert_eq!(df.images_reclaimable, 6_130_000_000);
        assert_eq!(df.volumes_reclaimable, 4_200_000_000);
        assert_eq!(df.build_cache_reclaimable, 5_100_000_000);
    }
}
