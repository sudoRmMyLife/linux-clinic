//! Text rendering of a checkup report for `clinic check`.

use clinic_core::sys;
use clinic_core::{Family, Report, Safety};

pub fn render_text(report: &Report) -> String {
    render_text_with_trash(report, &sys::trash_dir())
}

/// Like `render_text`, with fix previews naming the given trash
/// directory. The demo report passes its fabricated trash so sample
/// output never shows the real machine's home path.
pub fn render_text_with_trash(report: &Report, trash_dir: &std::path::Path) -> String {
    let mut out = String::new();
    let score = &report.score;

    out.push_str("Linux Clinic: take your penguin to the vet.\n");
    out.push_str(&format!(
        "{} · {} · {} {}\n\n",
        report.distro.name,
        report.generated_at,
        report.findings.len(),
        if report.findings.len() == 1 {
            "finding"
        } else {
            "findings"
        }
    ));

    out.push_str(&format!(
        "Health score: {}/100, {}\n{}\n\n",
        score.total,
        score.mood.label(),
        score.mood.blurb()
    ));
    if !report.skipped.is_empty() {
        out.push_str(&format!(
            "Coverage note: {} check(s) could not run on this system (listed at the end), so this score covers the checks that did run.\n\n",
            report.skipped.len()
        ));
    }

    // Category breakdown: every deduction with its reason.
    out.push_str("Score breakdown (every point deducted names its reason):\n");
    for cat in &score.categories {
        out.push_str(&format!(
            "  {:<20} {:>4.0}/{:<3.0}",
            cat.category.label(),
            cat.remaining(),
            cat.weight
        ));
        if cat.deducted > 0.0 {
            out.push_str(&format!("  (-{:.1})", cat.deducted));
        }
        out.push('\n');
        for r in &cat.reasons {
            out.push_str(&format!(
                "      -{:.1}  {}\n",
                r.points,
                sys::sanitize_display(&r.reason)
            ));
        }
    }
    out.push('\n');

    if report.reclaimable_bytes() > 0 || report.flagged_seconds() > 0.0 {
        out.push_str(&format!(
            "Reclaimable: {} · Boot time flagged: {}\n\n",
            sys::human_bytes(report.reclaimable_bytes()),
            sys::human_seconds(report.flagged_seconds())
        ));
    }

    if !report.changes.is_empty() {
        out.push_str("Since your last checkup:\n");
        for c in &report.changes {
            out.push_str(&format!("  · {}\n", c));
        }
        out.push('\n');
    }

    if report.findings.is_empty() {
        if report.skipped.is_empty() {
            out.push_str("No findings. Your penguin is in perfect health.\n");
        } else {
            out.push_str("No findings in the checks that ran. Some checks were skipped (listed below), so this is not a full clean bill of health.\n");
        }
    }

    for family in Family::all() {
        let findings = report.findings_in_family(family);
        if findings.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "== {} ({}) ==\n\n",
            family.label(),
            findings.len()
        ));
        for f in findings {
            // Titles and explanations carry system text (file names, log
            // lines). Strip control characters before they reach a
            // terminal.
            out.push_str(&format!(
                "[{}] {}\n",
                f.severity.label(),
                sys::sanitize_display(&f.title)
            ));
            out.push_str(&format!("  id: {}\n", f.id));
            for line in f.explanation.lines() {
                out.push_str(&format!("  {}\n", sys::sanitize_display(line)));
            }
            if let Some(d) = &f.deduction {
                out.push_str(&format!(
                    "  score: -{:.1} pts ({}): {}\n",
                    d.points,
                    d.category.label(),
                    sys::sanitize_display(&d.reason)
                ));
            }
            match &f.fix {
                Some(fix) => {
                    out.push_str(&format!(
                        "  fix: {} [{}], run: clinic fix {}\n",
                        fix.title,
                        match fix.safety {
                            Safety::Safe => "safe",
                            Safety::Confirm => "asks first",
                        },
                        f.id
                    ));
                    for cmd in fix.preview_with_trash(trash_dir) {
                        out.push_str(&format!("    $ {}\n", cmd));
                    }
                }
                None => {
                    out.push_str("  fix: none automatic (see diagnosis above)\n");
                }
            }
            out.push('\n');
        }
    }

    if !report.skipped.is_empty() {
        out.push_str("Skipped checks:\n");
        for s in &report.skipped {
            out.push_str(&format!("  · {}: {}\n", s.check_id, s.reason));
        }
        out.push('\n');
    }

    out.push_str("Fixes are dry-run first and undoable: `clinic fix <id>`, `clinic undo`.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_tui::demo::demo_report;

    #[test]
    fn text_report_shows_score_and_reasons() {
        let report = demo_report();
        let text = render_text(&report);
        assert!(text.contains("Health score:"));
        assert!(text.contains("Journal is 4.2 GB (cap 500 MB)"));
        assert!(text.contains("clinic fix journal-size"));
        assert!(text.contains("Since your last checkup"));
    }

    #[test]
    fn demo_text_report_names_only_the_demo_trash() {
        let report = demo_report();
        let text = render_text_with_trash(&report, &clinic_tui::demo::demo_trash_dir());
        assert!(text.contains("/home/me/.local/share/Trash/files"));
        let real = sys::trash_dir().join("files").display().to_string();
        assert!(
            !text.contains(&real),
            "demo report leaked the real trash path {real}"
        );
    }
}
