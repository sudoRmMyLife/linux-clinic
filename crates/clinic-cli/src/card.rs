//! Shareable score cards: SVG image, terminal block, one-line flex.
//!
//! Three ways to share a checkup, all rendered locally from the report:
//! - `render_svg`: a 1200x630 SVG for posts and READMEs.
//! - `render_term`: a compact text block for terminals and chat.
//! - `render_flex`: a one-line summary for social posts.
//!
//! PNG export is out of scope on purpose. Rasterizing SVG in Rust needs a
//! renderer plus font handling (resvg, tiny-skia, fontdb), which would
//! multiply the binary size for a feature most users never touch. SVG opens
//! in every browser and on GitHub, and anyone who needs pixels can convert
//! with one command (the CLI prints it). The terminal block covers text
//! sharing with zero extra weight.

use clinic_core::history::HistoryReport;
use clinic_core::scoring::CategoryScore;
use clinic_core::{sys, Finding, Mood, Report, ScoreCategory};

const SVG_W: u32 = 1200;
const SVG_H: u32 = 630;
const TERM_WIDTH: usize = 72;
const TERM_INNER: usize = TERM_WIDTH - 4;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Make arbitrary report text safe to print on one line: dashes normalized,
/// control characters dropped, whitespace collapsed.
fn sanitize(s: &str) -> String {
    let mapped: String = s
        .chars()
        .map(|c| match c {
            '\u{2014}' | '\u{2013}' => '-',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    mapped.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Escape text for XML content. Input is sanitized first, so the result is
/// always well-formed character data.
fn escape_xml(s: &str) -> String {
    let clean = sanitize(s);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Truncate to at most `max` characters, ending with "..." when cut.
/// Counts characters, never bytes, so UTF-8 boundaries are safe.
fn truncate(s: &str, max: usize) -> String {
    let clean = sanitize(s);
    if clean.chars().count() <= max {
        return clean;
    }
    if max <= 3 {
        return clean.chars().take(max).collect();
    }
    let mut out: String = clean.chars().take(max - 3).collect();
    out.push_str("...");
    out
}

/// Greedy word wrap into at most `max_lines` lines of `width` characters.
/// Overflow on the last line is truncated with "...".
fn wrap_lines(s: &str, width: usize, max_lines: usize) -> Vec<String> {
    let clean = sanitize(s);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in clean.split_whitespace() {
        if current.is_empty() {
            current = word.to_string();
        } else if current.chars().count() + 1 + word.chars().count() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.len() > max_lines {
        let rest = lines.split_off(max_lines - 1).join(" ");
        lines.push(truncate(&rest, width));
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn clamp_score(total: u8) -> u8 {
    total.min(100)
}

fn finite_or_zero(x: f32) -> f32 {
    if x.is_finite() {
        x
    } else {
        0.0
    }
}

/// Fraction of a category still standing, clamped to 0.0..=1.0.
/// A zero-weight category cannot lose points, so it reads as full.
fn category_pct(cat: &CategoryScore) -> f32 {
    let weight = finite_or_zero(cat.weight);
    if weight <= 0.0 {
        return 1.0;
    }
    (finite_or_zero(cat.remaining()) / weight).clamp(0.0, 1.0)
}

/// Deducted points as shown to the user: finite, never negative, never
/// above the category weight.
fn category_deducted(cat: &CategoryScore) -> f32 {
    let weight = finite_or_zero(cat.weight).max(0.0);
    let deducted = finite_or_zero(cat.deducted).max(0.0);
    if weight > 0.0 {
        deducted.min(weight)
    } else {
        deducted
    }
}

/// Format a score number without a trailing ".0" when it is whole.
fn fmt_num(x: f32) -> String {
    let x = finite_or_zero(x);
    if (x - x.round()).abs() < 0.05 {
        format!("{:.0}", x.round())
    } else {
        format!("{:.1}", x)
    }
}

fn points_of(f: &Finding) -> f32 {
    f.deduction
        .as_ref()
        .map(|d| finite_or_zero(d.points).max(0.0))
        .unwrap_or(0.0)
}

/// Findings ranked for sharing: most points first, severity breaks ties.
fn top_findings(report: &Report, n: usize) -> Vec<&Finding> {
    let mut ranked: Vec<&Finding> = report.findings.iter().collect();
    ranked.sort_by(|a, b| {
        points_of(b)
            .partial_cmp(&points_of(a))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.severity.cmp(&a.severity))
    });
    ranked.truncate(n);
    ranked
}

fn distro_display(report: &Report) -> String {
    let name = sanitize(&report.distro.name);
    let version = sanitize(&report.distro.version_id);
    if version.is_empty() || name.contains(&version) {
        name
    } else {
        format!("{} {}", name, version)
    }
}

fn mood_accent(mood: Mood) -> &'static str {
    match mood {
        Mood::Thriving => "#34d399",
        Mood::Healthy => "#2dd4bf",
        Mood::Sluggish => "#fbbf24",
        Mood::Critical => "#fb7185",
    }
}

fn bar_color(pct: f32) -> &'static str {
    if pct >= 0.8 {
        "#2dd4bf"
    } else if pct >= 0.5 {
        "#fbbf24"
    } else {
        "#fb7185"
    }
}

// ---------------------------------------------------------------------------
// SVG card
// ---------------------------------------------------------------------------

pub fn render_svg(report: &Report) -> String {
    let score = clamp_score(report.score.total);
    let mood = report.score.mood;
    let accent = mood_accent(mood);
    let date = sys::format_date(report.generated_at_unix);
    let reclaimable = report.reclaimable_bytes();
    let boot_seconds = report.flagged_seconds();

    let mut svg = String::with_capacity(16_384);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\" role=\"img\">\n",
        SVG_W, SVG_H, SVG_W, SVG_H
    ));
    svg.push_str(&format!(
        "<title>Linux Clinic health score {} out of 100, {}</title>\n",
        score,
        escape_xml(mood.label())
    ));
    svg.push_str(&format!(
        "<desc>Health score {} of 100 ({}) on {}, {}. {}</desc>\n",
        score,
        escape_xml(mood.label()),
        escape_xml(&distro_display(report)),
        date,
        escape_xml(mood.blurb())
    ));
    svg.push_str(
        "<defs>\n\
         <linearGradient id=\"bg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">\n\
         <stop offset=\"0\" stop-color=\"#071018\"/>\n\
         <stop offset=\"1\" stop-color=\"#0b2530\"/>\n\
         </linearGradient>\n\
         <pattern id=\"dots\" width=\"26\" height=\"26\" patternUnits=\"userSpaceOnUse\">\n\
         <circle cx=\"2\" cy=\"2\" r=\"1.6\" fill=\"#2dd4bf\" fill-opacity=\"0.07\"/>\n\
         </pattern>\n\
         <style>\n\
         .brand { font: 800 42px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #e6fffa; }\n\
         .tagline { font: 400 20px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #8fb8b0; }\n\
         .score { font: 800 124px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; }\n\
         .of100 { font: 700 34px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #8fb8b0; }\n\
         .mood { font: 800 30px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; }\n\
         .blurb { font: 400 19px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #a7c9c2; }\n\
         .head { font: 700 16px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #2dd4bf; letter-spacing: 2px; }\n\
         .note { font: 400 13px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #6b8f88; }\n\
         .cat { font: 600 17px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #d7e6e2; }\n\
         .val { font: 600 16px 'Cascadia Code', 'DejaVu Sans Mono', Consolas, monospace; fill: #e6fffa; }\n\
         .ded { font: 600 16px 'Cascadia Code', 'DejaVu Sans Mono', Consolas, monospace; fill: #fbbf24; }\n\
         .finding { font: 400 19px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #d7e6e2; }\n\
         .rank { font: 700 19px 'Cascadia Code', 'DejaVu Sans Mono', Consolas, monospace; fill: #2dd4bf; }\n\
         .badge { font: 700 15px 'Cascadia Code', 'DejaVu Sans Mono', Consolas, monospace; fill: #fbbf24; }\n\
         .metalabel { font: 700 15px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #6b8f88; letter-spacing: 1px; }\n\
         .metaval { font: 600 18px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #e6fffa; }\n\
         .pill { font: 800 20px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #06231f; }\n\
         .foot { font: 400 15px 'Segoe UI', 'Noto Sans', 'DejaVu Sans', Helvetica, Arial, sans-serif; fill: #6b8f88; }\n\
         </style>\n\
         </defs>\n",
    );
    svg.push_str(&format!(
        "<rect width=\"{}\" height=\"{}\" fill=\"url(#bg)\"/>\n\
         <rect width=\"{}\" height=\"{}\" fill=\"url(#dots)\"/>\n\
         <circle cx=\"1120\" cy=\"40\" r=\"190\" fill=\"{}\" fill-opacity=\"0.06\"/>\n\
         <rect x=\"16\" y=\"16\" width=\"1168\" height=\"598\" rx=\"28\" fill=\"none\" stroke=\"{}\" stroke-opacity=\"0.35\" stroke-width=\"2\"/>\n",
        SVG_W, SVG_H, SVG_W, SVG_H, accent, accent
    ));

    // Left panel: penguin, mood pill, patient meta.
    svg.push_str(
        "<rect x=\"40\" y=\"36\" width=\"330\" height=\"558\" rx=\"20\" fill=\"#0a1f2a\" fill-opacity=\"0.72\" stroke=\"#2dd4bf\" stroke-opacity=\"0.18\"/>\n",
    );
    svg.push_str(&penguin_svg(mood));
    svg.push_str(&format!(
        "<rect x=\"105\" y=\"402\" width=\"200\" height=\"40\" rx=\"20\" fill=\"{}\"/>\n\
         <text x=\"205\" y=\"429\" text-anchor=\"middle\" class=\"pill\">{}</text>\n",
        accent,
        escape_xml(mood.label())
    ));
    let findings_value = if report.findings.len() == 1 {
        "1 finding".to_string()
    } else {
        format!("{} findings", report.findings.len())
    };
    let reclaim_value = if reclaimable == 0 {
        "nothing to reclaim".to_string()
    } else {
        format!("{} reclaimable", sys::human_bytes(reclaimable))
    };
    let boot_value = if boot_seconds <= 0.0 {
        "none flagged".to_string()
    } else {
        format!("{} flagged", sys::human_seconds(boot_seconds))
    };
    let meta_rows: [(&str, String); 5] = [
        ("DISTRO", truncate(&distro_display(report), 23)),
        ("DATE", date.clone()),
        ("FINDINGS", findings_value),
        ("RECLAIM", reclaim_value),
        ("BOOT", boot_value),
    ];
    let mut meta_y = 478;
    for (label, value) in &meta_rows {
        svg.push_str(&format!(
            "<text x=\"64\" y=\"{}\" class=\"metalabel\">{}</text>\n\
             <text x=\"152\" y=\"{}\" class=\"metaval\">{}</text>\n",
            meta_y,
            label,
            meta_y,
            escape_xml(value)
        ));
        meta_y += 27;
    }

    // Right side: brand, score, gauge.
    svg.push_str(
        "<text x=\"410\" y=\"80\" class=\"brand\">Linux Clinic</text>\n\
         <text x=\"410\" y=\"108\" class=\"tagline\">Take your penguin to the vet.</text>\n",
    );
    let digits = score.to_string().len() as u32;
    let slash_x = 410 + digits * 70 + 8;
    let mood_x = slash_x + 105;
    svg.push_str(&format!(
        "<text x=\"410\" y=\"218\" class=\"score\" fill=\"{}\">{}</text>\n\
         <text x=\"{}\" y=\"218\" class=\"of100\">/100</text>\n\
         <text x=\"{}\" y=\"168\" class=\"mood\" fill=\"{}\">{}</text>\n",
        accent,
        score,
        slash_x,
        mood_x,
        accent,
        escape_xml(mood.label())
    ));
    let blurb_lines = wrap_lines(mood.blurb(), 40, 2);
    let mut blurb_y = 198;
    for line in &blurb_lines {
        svg.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" class=\"blurb\">{}</text>\n",
            mood_x,
            blurb_y,
            escape_xml(line)
        ));
        blurb_y += 26;
    }
    let gauge_w = (score as f32 / 100.0 * 730.0).round() as u32;
    svg.push_str(&format!(
        "<rect x=\"410\" y=\"246\" width=\"730\" height=\"14\" rx=\"7\" fill=\"#12303a\"/>\n\
         <rect x=\"410\" y=\"246\" width=\"{}\" height=\"14\" rx=\"7\" fill=\"{}\"/>\n",
        gauge_w, accent
    ));
    for tick in [45u32, 70, 90] {
        let tick_x = 410 + (tick as f32 / 100.0 * 730.0).round() as u32;
        svg.push_str(&format!(
            "<rect x=\"{}\" y=\"242\" width=\"2\" height=\"22\" fill=\"#6b8f88\" fill-opacity=\"0.55\"/>\n\
             <text x=\"{}\" y=\"278\" text-anchor=\"middle\" class=\"note\">{}</text>\n",
            tick_x, tick_x, tick
        ));
    }

    // Category bars.
    svg.push_str(
        "<text x=\"410\" y=\"304\" class=\"head\">SCORE BY CATEGORY</text>\n\
         <text x=\"1140\" y=\"304\" text-anchor=\"end\" class=\"note\">remaining / weight</text>\n",
    );
    let mut row_y = 326;
    for cat in &report.score.categories {
        let pct = category_pct(cat);
        let bar_w = if pct <= 0.0 {
            0
        } else {
            ((pct * 350.0).round() as u32).max(4)
        };
        let deducted = category_deducted(cat);
        let ded_text = if deducted > 0.05 {
            format!("(-{})", fmt_num(deducted))
        } else {
            String::new()
        };
        let value_text = format!(
            "{}/{}",
            fmt_num(finite_or_zero(cat.remaining())),
            fmt_num(finite_or_zero(cat.weight))
        );
        svg.push_str(&format!(
            "<text x=\"410\" y=\"{}\" class=\"cat\">{}</text>\n\
             <rect x=\"600\" y=\"{}\" width=\"350\" height=\"14\" rx=\"7\" fill=\"#12303a\"/>\n\
             <rect x=\"600\" y=\"{}\" width=\"{}\" height=\"14\" rx=\"7\" fill=\"{}\"/>\n\
             <text x=\"965\" y=\"{}\" class=\"val\">{}<tspan class=\"ded\" dx=\"6\">{}</tspan></text>\n",
            row_y,
            escape_xml(cat.category.label()),
            row_y - 12,
            row_y - 12,
            bar_w,
            bar_color(pct),
            row_y,
            value_text,
            escape_xml(&ded_text)
        ));
        row_y += 25;
    }

    // Top findings.
    svg.push_str("<text x=\"410\" y=\"480\" class=\"head\">TOP FINDINGS</text>\n");
    let top = top_findings(report, 4);
    if top.is_empty() {
        svg.push_str(
            "<text x=\"448\" y=\"504\" class=\"finding\">No findings. Perfect health.</text>\n",
        );
    } else {
        let mut find_y = 504;
        for (i, f) in top.iter().enumerate() {
            let pts = points_of(f);
            let badge = if pts > 0.05 {
                format!("-{}", fmt_num(pts))
            } else {
                f.severity.label().to_uppercase()
            };
            svg.push_str(&format!(
                "<text x=\"410\" y=\"{}\" class=\"rank\">{}.</text>\n\
                 <text x=\"448\" y=\"{}\" class=\"finding\">{}</text>\n\
                 <rect x=\"1032\" y=\"{}\" width=\"108\" height=\"22\" rx=\"11\" fill=\"#2a2008\" stroke=\"#fbbf24\" stroke-opacity=\"0.35\"/>\n\
                 <text x=\"1086\" y=\"{}\" text-anchor=\"middle\" class=\"badge\">{}</text>\n",
                find_y,
                i + 1,
                find_y,
                escape_xml(&truncate(&f.title, 52)),
                find_y - 17,
                find_y - 2,
                escape_xml(&badge)
            ));
            find_y += 24;
        }
    }

    svg.push_str(
        "<text x=\"410\" y=\"598\" class=\"foot\">Install: linux-clinic.vercel.app/install.sh</text>\n\
         <text x=\"1140\" y=\"598\" text-anchor=\"end\" class=\"foot\">github.com/sudoRmMyLife/linux-clinic</text>\n\
         </svg>\n",
    );
    svg
}

/// Penguin mascot with a face per mood. Local canvas is 300x340, placed in
/// the left panel. Pure SVG shapes, no external assets.
fn penguin_svg(mood: Mood) -> String {
    let accent = mood_accent(mood);
    let mood_id = match mood {
        Mood::Thriving => "thriving",
        Mood::Healthy => "healthy",
        Mood::Sluggish => "sluggish",
        Mood::Critical => "critical",
    };
    let face = match mood {
        Mood::Thriving => {
            "<path d=\"M104 132 Q118 116 132 132\" fill=\"none\" stroke=\"#f8fafc\" stroke-width=\"7\" stroke-linecap=\"round\"/>\n\
             <path d=\"M168 132 Q182 116 196 132\" fill=\"none\" stroke=\"#f8fafc\" stroke-width=\"7\" stroke-linecap=\"round\"/>\n\
             <circle cx=\"96\" cy=\"152\" r=\"10\" fill=\"#fda4af\" fill-opacity=\"0.55\"/>\n\
             <circle cx=\"204\" cy=\"152\" r=\"10\" fill=\"#fda4af\" fill-opacity=\"0.55\"/>\n\
             <path d=\"M136 174 Q150 184 164 174\" fill=\"none\" stroke=\"#0f172a\" stroke-width=\"4\" stroke-linecap=\"round\"/>\n\
             <path d=\"M38 84 L44 98 L58 104 L44 110 L38 124 L32 110 L18 104 L32 98 Z\" fill=\"#fde68a\"/>\n\
             <path d=\"M262 58 L266 68 L276 72 L266 76 L262 86 L258 76 L248 72 L258 68 Z\" fill=\"#fde68a\"/>\n"
        }
        Mood::Healthy => {
            "<circle cx=\"118\" cy=\"130\" r=\"15\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"182\" cy=\"130\" r=\"15\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"118\" cy=\"133\" r=\"7\" fill=\"#0f172a\"/>\n\
             <circle cx=\"182\" cy=\"133\" r=\"7\" fill=\"#0f172a\"/>\n\
             <circle cx=\"121\" cy=\"130\" r=\"2.5\" fill=\"#ffffff\"/>\n\
             <circle cx=\"185\" cy=\"130\" r=\"2.5\" fill=\"#ffffff\"/>\n\
             <path d=\"M198 192 Q232 226 214 262\" fill=\"none\" stroke=\"#2dd4bf\" stroke-width=\"7\" stroke-linecap=\"round\"/>\n\
             <circle cx=\"212\" cy=\"272\" r=\"12\" fill=\"none\" stroke=\"#2dd4bf\" stroke-width=\"7\"/>\n\
             <circle cx=\"212\" cy=\"272\" r=\"4\" fill=\"#2dd4bf\"/>\n"
        }
        Mood::Sluggish => {
            "<circle cx=\"118\" cy=\"132\" r=\"14\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"182\" cy=\"132\" r=\"14\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"118\" cy=\"137\" r=\"6\" fill=\"#0f172a\"/>\n\
             <circle cx=\"182\" cy=\"137\" r=\"6\" fill=\"#0f172a\"/>\n\
             <path d=\"M104 132 A14 14 0 0 1 132 132 Z\" fill=\"#0f172a\"/>\n\
             <path d=\"M168 132 A14 14 0 0 1 196 132 Z\" fill=\"#0f172a\"/>\n\
             <path d=\"M104 108 Q118 102 132 108\" fill=\"none\" stroke=\"#94a3b8\" stroke-width=\"5\" stroke-linecap=\"round\"/>\n\
             <path d=\"M168 108 Q182 102 196 108\" fill=\"none\" stroke=\"#94a3b8\" stroke-width=\"5\" stroke-linecap=\"round\"/>\n\
             <path d=\"M232 96 Q244 114 244 124 A12 12 0 1 1 220 124 Q220 114 232 96 Z\" fill=\"#38bdf8\"/>\n"
        }
        Mood::Critical => {
            "<path d=\"M104 116 L132 106\" stroke=\"#f8fafc\" stroke-width=\"6\" stroke-linecap=\"round\"/>\n\
             <path d=\"M196 116 L168 106\" stroke=\"#f8fafc\" stroke-width=\"6\" stroke-linecap=\"round\"/>\n\
             <circle cx=\"118\" cy=\"134\" r=\"12\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"182\" cy=\"134\" r=\"12\" fill=\"#f8fafc\"/>\n\
             <circle cx=\"118\" cy=\"138\" r=\"5\" fill=\"#0f172a\"/>\n\
             <circle cx=\"182\" cy=\"138\" r=\"5\" fill=\"#0f172a\"/>\n\
             <g transform=\"rotate(24 150 162)\">\n\
             <rect x=\"142\" y=\"150\" width=\"16\" height=\"52\" rx=\"8\" fill=\"#f8fafc\" stroke=\"#94a3b8\"/>\n\
             <rect x=\"147\" y=\"172\" width=\"6\" height=\"24\" fill=\"#f43f5e\"/>\n\
             <circle cx=\"150\" cy=\"198\" r=\"8\" fill=\"#f43f5e\"/>\n\
             </g>\n\
             <g transform=\"rotate(-18 150 240)\">\n\
             <rect x=\"118\" y=\"230\" width=\"64\" height=\"20\" rx=\"9\" fill=\"#fde68a\"/>\n\
             <rect x=\"140\" y=\"230\" width=\"20\" height=\"20\" fill=\"#fcd34d\"/>\n\
             <circle cx=\"150\" cy=\"240\" r=\"2.5\" fill=\"#b45309\"/>\n\
             </g>\n\
             <circle cx=\"248\" cy=\"62\" r=\"20\" fill=\"#f8fafc\"/>\n\
             <path d=\"M248 50 V74 M236 62 H260\" stroke=\"#e11d48\" stroke-width=\"7\" stroke-linecap=\"round\"/>\n"
        }
    };
    format!(
        "<g id=\"penguin-{}\" transform=\"translate(55,48)\">\n\
         <ellipse cx=\"150\" cy=\"302\" rx=\"95\" ry=\"16\" fill=\"#000000\" fill-opacity=\"0.25\"/>\n\
         <ellipse cx=\"56\" cy=\"215\" rx=\"16\" ry=\"52\" fill=\"#0f172a\" transform=\"rotate(12 56 215)\"/>\n\
         <ellipse cx=\"244\" cy=\"215\" rx=\"16\" ry=\"52\" fill=\"#0f172a\" transform=\"rotate(-12 244 215)\"/>\n\
         <ellipse cx=\"150\" cy=\"190\" rx=\"96\" ry=\"122\" fill=\"#0f172a\" stroke=\"{}\" stroke-opacity=\"0.35\" stroke-width=\"2\"/>\n\
         <ellipse cx=\"150\" cy=\"238\" rx=\"56\" ry=\"74\" fill=\"#f8fafc\"/>\n\
         <ellipse cx=\"112\" cy=\"318\" rx=\"30\" ry=\"10\" fill=\"#f59e0b\"/>\n\
         <ellipse cx=\"188\" cy=\"318\" rx=\"30\" ry=\"10\" fill=\"#f59e0b\"/>\n\
         <polygon points=\"134,148 166,148 150,166\" fill=\"#f59e0b\"/>\n\
         {}\
         </g>\n",
        mood_id, accent, face
    )
}

// ---------------------------------------------------------------------------
// Terminal card
// ---------------------------------------------------------------------------

const ANSI_RESET: &str = "\u{1b}[0m";
const ANSI_BOLD: &str = "\u{1b}[1m";
const ANSI_DIM: &str = "\u{1b}[2m";
const ANSI_TEAL: &str = "\u{1b}[36m";
const ANSI_GREEN: &str = "\u{1b}[32m";
const ANSI_YELLOW: &str = "\u{1b}[33m";
const ANSI_RED: &str = "\u{1b}[31m";

fn mood_ansi(mood: Mood) -> &'static str {
    match mood {
        Mood::Thriving => ANSI_GREEN,
        Mood::Healthy => ANSI_TEAL,
        Mood::Sluggish => ANSI_YELLOW,
        Mood::Critical => ANSI_RED,
    }
}

fn bar_ansi(pct: f32) -> &'static str {
    if pct >= 0.8 {
        ANSI_TEAL
    } else if pct >= 0.5 {
        ANSI_YELLOW
    } else {
        ANSI_RED
    }
}

/// One boxed line from colored segments. Width is measured on visible
/// characters only, so ANSI codes never break the box alignment. If the
/// segments overflow the inner width, the line falls back to plain
/// truncated text (still exactly one box wide).
fn term_line(segments: &[(&str, Option<&str>)], use_color: bool) -> String {
    let visible: usize = segments.iter().map(|(t, _)| t.chars().count()).sum();
    if visible > TERM_INNER {
        let plain: String = segments.iter().map(|(t, _)| *t).collect();
        let cut = truncate(&plain, TERM_INNER);
        let pad = TERM_INNER - cut.chars().count();
        return format!("| {}{} |", cut, " ".repeat(pad));
    }
    let mut body = String::new();
    for (text, color) in segments {
        match (use_color, color) {
            (true, Some(code)) => {
                body.push_str(code);
                body.push_str(text);
                body.push_str(ANSI_RESET);
            }
            _ => body.push_str(text),
        }
    }
    let pad = TERM_INNER - visible;
    format!("| {}{} |", body, " ".repeat(pad))
}

fn term_bar(pct: f32, cells: usize) -> (String, String) {
    let filled = ((pct.clamp(0.0, 1.0) * cells as f32).round() as usize).min(cells);
    ("\u{2588}".repeat(filled), "\u{2591}".repeat(cells - filled))
}

fn term_face(mood: Mood) -> (&'static str, &'static str) {
    match mood {
        Mood::Thriving => (" (^ ^) ", "  > <  "),
        Mood::Healthy => (" (o o) ", "  > <  "),
        Mood::Sluggish => (" (- -) ", "  > <  "),
        Mood::Critical => (" (> <) ", "  > <  "),
    }
}

/// Compact text card for terminals and chat. With `use_color`, ANSI colors
/// are added; without it the output is plain text that pastes cleanly
/// anywhere. Every line is exactly `TERM_WIDTH` visible characters.
pub fn render_term(report: &Report, use_color: bool) -> String {
    let score = clamp_score(report.score.total);
    let mood = report.score.mood;
    let date = sys::format_date(report.generated_at_unix);
    let border = format!("+{}+", "-".repeat(TERM_WIDTH - 2));
    let (face_top, face_beak) = term_face(mood);
    let score_text = format!("{}/100", score);
    let blurb = truncate(mood.blurb(), TERM_INNER - 9);

    let mut lines: Vec<String> = vec![
        border.clone(),
        term_line(
            &[(
                "Linux Clinic - take your penguin to the vet.",
                Some(ANSI_BOLD),
            )],
            use_color,
        ),
        term_line(&[], use_color),
        term_line(
            &[
                (face_top, Some(ANSI_TEAL)),
                ("  ", None),
                (&score_text, Some(mood_ansi(mood))),
                ("  ", None),
                (mood.label(), Some(mood_ansi(mood))),
            ],
            use_color,
        ),
        term_line(
            &[(face_beak, Some(ANSI_TEAL)), ("  ", None), (&blurb, None)],
            use_color,
        ),
        term_line(&[], use_color),
        term_line(&[("Score by category:", Some(ANSI_BOLD))], use_color),
    ];
    for cat in &report.score.categories {
        let pct = category_pct(cat);
        let (filled, empty) = term_bar(pct, 20);
        let label = format!("{:<18}", truncate(cat.category.label(), 18));
        let value = format!(
            "{}/{}",
            fmt_num(finite_or_zero(cat.remaining())),
            fmt_num(finite_or_zero(cat.weight))
        );
        let deducted = category_deducted(cat);
        let ded_text = if deducted > 0.05 {
            format!(" (-{})", fmt_num(deducted))
        } else {
            String::new()
        };
        lines.push(term_line(
            &[
                (&label, None),
                (" [", None),
                (&filled, Some(bar_ansi(pct))),
                (&empty, Some(ANSI_DIM)),
                ("] ", None),
                (&value, None),
                (&ded_text, Some(ANSI_YELLOW)),
            ],
            use_color,
        ));
    }
    lines.push(term_line(&[], use_color));
    lines.push(term_line(&[("Top findings:", Some(ANSI_BOLD))], use_color));
    let top = top_findings(report, 3);
    if top.is_empty() {
        lines.push(term_line(
            &[(" No findings. Perfect health.", None)],
            use_color,
        ));
    } else {
        for (i, f) in top.iter().enumerate() {
            let pts = points_of(f);
            let suffix = if pts > 0.05 {
                format!(" (-{})", fmt_num(pts))
            } else {
                String::new()
            };
            let title_max = TERM_INNER - 4 - suffix.chars().count();
            let line = format!(" {}. {}{}", i + 1, truncate(&f.title, title_max), suffix);
            lines.push(term_line(&[(&line, None)], use_color));
        }
    }
    lines.push(term_line(&[], use_color));
    let reclaimable = report.reclaimable_bytes();
    let reclaim_text = if reclaimable == 0 {
        "nothing to reclaim".to_string()
    } else {
        format!("{} reclaimable", sys::human_bytes(reclaimable))
    };
    let meta = truncate(
        &format!("{} - {} - {}", distro_display(report), date, reclaim_text),
        TERM_INNER,
    );
    lines.push(term_line(&[(&meta, None)], use_color));
    lines.push(term_line(
        &[(
            "linux-clinic.vercel.app - github.com/sudoRmMyLife/linux-clinic",
            None,
        )],
        use_color,
    ));
    lines.push(border);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// One-line flex
// ---------------------------------------------------------------------------

fn short_category_label(cat: ScoreCategory) -> &'static str {
    match cat {
        ScoreCategory::DiskPressure => "Disk",
        ScoreCategory::Boot => "Boot",
        ScoreCategory::FailedServices => "Svc",
        ScoreCategory::ReclaimableJunk => "Junk",
        ScoreCategory::Hygiene => "Hyg",
        ScoreCategory::PackageFreshness => "Fresh",
    }
}

/// One-line share text for social posts. Guaranteed to contain no newline.
pub fn render_flex(report: &Report) -> String {
    let score = clamp_score(report.score.total);
    let mood = report.score.mood;
    let date = sys::format_date(report.generated_at_unix);
    let distro = truncate(&distro_display(report), 24);

    let mut cats: Vec<String> = Vec::new();
    for cat_id in ScoreCategory::all() {
        let (rem, weight) = match report.score.category(cat_id) {
            Some(cat) => (
                fmt_num(finite_or_zero(cat.remaining())),
                fmt_num(finite_or_zero(cat.weight)),
            ),
            None => (fmt_num(cat_id.weight()), fmt_num(cat_id.weight())),
        };
        cats.push(format!(
            "{} {}/{}",
            short_category_label(cat_id),
            rem,
            weight
        ));
    }

    let reclaimable = report.reclaimable_bytes();
    let reclaim_text = if reclaimable == 0 {
        "nothing to reclaim".to_string()
    } else {
        format!("{} reclaimable", sys::human_bytes(reclaimable))
    };

    let top_text = match top_findings(report, 1).first() {
        Some(f) => {
            let pts = points_of(f);
            if pts > 0.05 {
                format!("Top: {} (-{})", truncate(&f.title, 42), fmt_num(pts))
            } else {
                format!("Top: {}", truncate(&f.title, 48))
            }
        }
        None => "Top: all clear".to_string(),
    };

    format!(
        "\u{1f427} Linux Clinic {}/100 {} on {} ({}) | {} | {} | {} | linux-clinic.vercel.app",
        score,
        mood.label(),
        distro,
        date,
        cats.join(" "),
        reclaim_text,
        top_text
    )
}

// ---------------------------------------------------------------------------
// README badge
// ---------------------------------------------------------------------------

/// Score movement against the last recorded checkup, shown on the
/// badge when it is not zero. The badge run records no snapshot, so
/// the comparison is against the newest checkup recorded earlier.
pub struct BadgeTrend {
    pub delta: i32,
    pub previous_unix: u64,
}

const BADGE_H: u32 = 28;
const BADGE_FONT: &str = "Verdana, 'DejaVu Sans', Geneva, Tahoma, sans-serif";

/// Estimated rendered width of `text` in the badge font at 11px,
/// summed per character. The estimate only sizes the segments; the
/// SVG also carries a `textLength` so the glyphs land on the same
/// width in whatever font the viewer substitutes.
fn badge_text_width(text: &str) -> f32 {
    text.chars()
        .map(|c| match c {
            ' ' | 'i' | 'l' | 'j' | '.' | ',' | ':' | ';' | '|' | '\'' => 3.4,
            '/' | '(' | ')' | '-' | 'f' | 'r' | 't' => 4.2,
            'm' | 'w' => 10.2,
            'M' | 'W' => 11.0,
            '0'..='9' => 6.7,
            'A'..='Z' => 7.6,
            _ => 6.4,
        })
        .sum()
}

fn badge_segment(text: &str, extra: f32) -> (u32, f32) {
    let text_w = badge_text_width(text);
    (((text_w + extra + 14.0).ceil()) as u32, text_w)
}

/// Small two-segment SVG badge for READMEs and dotfiles: the brand
/// on the left, the score and mood on the right, colored by mood.
/// It is a snapshot of this checkup, rendered locally like every
/// other card; rerunning the command refreshes it. The accessible
/// title carries the distro, the date, and the trend comparison so
/// the claim stays checkable at badge size.
pub fn render_badge(report: &Report, trend: Option<&BadgeTrend>) -> String {
    let score = clamp_score(report.score.total);
    let mood = report.score.mood;
    let accent = mood_accent(mood);
    let date = sys::format_date(report.generated_at_unix);
    let distro = distro_display(report);

    let mut right_text = format!("{}/100 {}", score, mood.label());
    let mut trend_note = String::new();
    if let Some(trend) = trend {
        if trend.delta != 0 {
            right_text.push_str(&format!(" ({:+})", trend.delta));
            let direction = if trend.delta > 0 { "Up" } else { "Down" };
            trend_note = format!(
                " {} {} since the last recorded checkup on {}.",
                direction,
                trend.delta.abs(),
                sys::format_date(trend.previous_unix)
            );
        }
    }
    let left_text = "linux clinic";
    // The left segment also carries the penguin mark.
    let (left_w, left_text_w) = badge_segment(left_text, 22.0);
    let (right_w, right_text_w) = badge_segment(&right_text, 0.0);
    let total_w = left_w + right_w;
    let left_text_x = 22.0 + (left_w as f32 - 22.0) / 2.0;
    let right_text_x = left_w as f32 + right_w as f32 / 2.0;

    let title = format!(
        "Linux Clinic health score {} out of 100, {}, on {}, {}.{}",
        score,
        escape_xml(mood.label()),
        escape_xml(&distro),
        date,
        escape_xml(&trend_note)
    );
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total_w}\" height=\"{BADGE_H}\" viewBox=\"0 0 {total_w} {BADGE_H}\" role=\"img\" aria-label=\"{title}\">\n\
         <title>{title}</title>\n\
         <desc>A Linux Clinic health score badge: {score} of 100 ({mood}) on {distro}, {date}.{trend} Generated locally by Linux Clinic; rerun clinic card --badge to refresh it.</desc>\n\
         <defs>\n\
         <linearGradient id=\"sheen\" x1=\"0\" y1=\"0\" x2=\"0\" y2=\"1\">\n\
         <stop offset=\"0\" stop-color=\"#ffffff\" stop-opacity=\"0.14\"/>\n\
         <stop offset=\"0.5\" stop-color=\"#ffffff\" stop-opacity=\"0.02\"/>\n\
         <stop offset=\"1\" stop-color=\"#000000\" stop-opacity=\"0.10\"/>\n\
         </linearGradient>\n\
         <clipPath id=\"round\"><rect width=\"{total_w}\" height=\"{BADGE_H}\" rx=\"4\"/></clipPath>\n\
         </defs>\n\
         <g clip-path=\"url(#round)\">\n\
         <rect width=\"{left_w}\" height=\"{BADGE_H}\" fill=\"#0b2530\"/>\n\
         <rect x=\"{left_w}\" width=\"{right_w}\" height=\"{BADGE_H}\" fill=\"{accent}\"/>\n\
         <rect width=\"{total_w}\" height=\"{BADGE_H}\" fill=\"url(#sheen)\"/>\n\
         </g>\n\
         <g transform=\"translate(5,4)\">\n\
         <ellipse cx=\"8\" cy=\"11\" rx=\"6.5\" ry=\"9\" fill=\"#0f172a\" stroke=\"#2dd4bf\" stroke-opacity=\"0.5\"/>\n\
         <ellipse cx=\"8\" cy=\"14.5\" rx=\"3.6\" ry=\"5\" fill=\"#f8fafc\"/>\n\
         <polygon points=\"6.4,7.6 9.6,7.6 8,9.6\" fill=\"#f59e0b\"/>\n\
         <circle cx=\"5.8\" cy=\"6.4\" r=\"1.1\" fill=\"#f8fafc\"/>\n\
         <circle cx=\"10.2\" cy=\"6.4\" r=\"1.1\" fill=\"#f8fafc\"/>\n\
         </g>\n\
         <text x=\"{left_text_x:.1}\" y=\"18\" text-anchor=\"middle\" textLength=\"{left_text_w:.1}\" lengthAdjust=\"spacingAndGlyphs\" font-family=\"{BADGE_FONT}\" font-size=\"11\" font-weight=\"700\" fill=\"#e6fffa\">{left_text}</text>\n\
         <text x=\"{right_text_x:.1}\" y=\"18\" text-anchor=\"middle\" textLength=\"{right_text_w:.1}\" lengthAdjust=\"spacingAndGlyphs\" font-family=\"{BADGE_FONT}\" font-size=\"11\" font-weight=\"700\" fill=\"#10202a\">{right}</text>\n\
         </svg>\n",
        mood = escape_xml(mood.label()),
        distro = escape_xml(&distro),
        trend = escape_xml(&trend_note),
        right = escape_xml(&right_text),
    )
}

/// One-line trend summary for social posts: the score
/// movement across recorded checkups, with the sparkline
/// on its fixed 0 to 100 scale.
pub fn render_history_flex(report: &HistoryReport) -> String {
    match (&report.summary, report.checkups.first()) {
        (Some(summary), Some(first)) => format!(
            "\u{1f427} Linux Clinic history: {} -> {} ({:+}) over {} checkups since {} | best {} | {} | linux-clinic.vercel.app",
            summary.first_score,
            summary.latest_score,
            summary.score_change,
            report.checkups_count,
            sys::format_date(first.taken_at_unix),
            summary.best_score,
            report.sparkline
        ),
        (None, Some(only)) => format!(
            "\u{1f427} Linux Clinic history: 1 checkup, {}/100 {} ({}) | linux-clinic.vercel.app",
            only.score_total,
            only.mood.label(),
            sys::format_date(only.taken_at_unix)
        ),
        _ => "\u{1f427} Linux Clinic history: no checkups recorded yet. Run clinic check to start the trend. | linux-clinic.vercel.app".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_tui::demo::demo_report;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn assert_plain_dashes(s: &str) {
        assert!(!s.contains('\u{2014}'), "output contains a long dash");
        assert!(!s.contains('\u{2013}'), "output contains an en dash");
    }

    #[test]
    fn escape_xml_escapes_specials_and_strips_controls() {
        assert_eq!(
            escape_xml("a<b>&\"c\"'d'"),
            "a&lt;b&gt;&amp;&quot;c&quot;&apos;d&apos;"
        );
        assert_eq!(escape_xml("a\u{0007}b\u{0000}c"), "a b c");
        assert_eq!(escape_xml("one\ntwo"), "one two");
    }

    #[test]
    fn sanitize_normalizes_dashes() {
        assert_eq!(sanitize("a\u{2014}b\u{2013}c"), "a-b-c");
        assert_eq!(sanitize("  spaced   out  "), "spaced out");
    }

    #[test]
    fn truncate_counts_chars_not_bytes() {
        let s = "caf\u{00e9} \u{00fc}ber long title here";
        let cut = truncate(s, 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with("..."));
        assert_eq!(truncate("short", 10), "short");
    }

    #[test]
    fn svg_contains_score_categories_and_findings() {
        let report = demo_report();
        let svg = render_svg(&report);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("width=\"1200\""));
        assert!(svg.contains("height=\"630\""));
        assert!(svg.contains(&format!(">{}</text>", report.score.total)));
        assert!(svg.contains("SCORE BY CATEGORY"));
        assert!(svg.contains("TOP FINDINGS"));
        for cat in &report.score.categories {
            assert!(
                svg.contains(cat.category.label()),
                "missing category {}",
                cat.category.label()
            );
        }
        assert!(svg.contains("15/25"), "disk category value missing");
        assert!(svg.contains("Arch Linux"));
        assert!(svg.contains("2026-12-04"));
        assert!(svg.contains("journal") || svg.contains("Journal"));
    }

    #[test]
    fn svg_escapes_malicious_titles() {
        let mut report = demo_report();
        report.findings[0].title = "<script>alert(\"x\")</script> & \"quoted\"".to_string();
        report.distro.name = "Evil <Linux> & Co".to_string();
        let svg = render_svg(&report);
        assert!(!svg.contains("<script>"));
        assert!(svg.contains("&lt;script&gt;"));
        assert!(svg.contains("&amp;"));
        assert!(svg.contains("Evil &lt;Linux&gt; &amp; Co"));
        // Every ampersand must start a known entity.
        let mut rest = svg.as_str();
        while let Some(pos) = rest.find('&') {
            let tail = &rest[pos..];
            assert!(
                tail.starts_with("&amp;")
                    || tail.starts_with("&lt;")
                    || tail.starts_with("&gt;")
                    || tail.starts_with("&quot;")
                    || tail.starts_with("&apos;"),
                "bare ampersand in svg"
            );
            rest = &tail[1..];
        }
    }

    #[test]
    fn svg_score_is_clamped_and_gauge_bounded() {
        let mut report = demo_report();
        report.score.total = 200;
        let svg = render_svg(&report);
        assert!(svg.contains(">100</text>"), "score must clamp to 100");
        assert!(
            svg.contains("width=\"730\""),
            "gauge must cap at track width"
        );
        assert!(!svg.contains("width=\"1460\""));

        report.score.total = 0;
        report.score.mood = Mood::Critical;
        let svg = render_svg(&report);
        assert!(svg.contains(">0</text>"));
        assert!(svg.contains("width=\"0\""), "empty gauge at score 0");
    }

    #[test]
    fn category_pct_is_bounded() {
        let mut report = demo_report();
        let cat = &mut report.score.categories[0];
        cat.deducted = 999.0;
        assert_eq!(category_pct(cat), 0.0);
        assert_eq!(category_deducted(cat), cat.weight);

        cat.deducted = f32::NAN;
        assert_eq!(category_pct(cat), 0.0);
        assert_eq!(category_deducted(cat), 0.0);

        cat.weight = 0.0;
        cat.deducted = 5.0;
        assert_eq!(category_pct(cat), 1.0);
    }

    #[test]
    fn svg_penguin_changes_with_mood() {
        for mood in [
            Mood::Thriving,
            Mood::Healthy,
            Mood::Sluggish,
            Mood::Critical,
        ] {
            let mut report = demo_report();
            report.score.mood = mood;
            let svg = render_svg(&report);
            let marker = format!("id=\"penguin-{}\"", mood.label().to_lowercase());
            assert!(svg.contains(&marker), "missing {}", marker);
            assert!(svg.contains(mood.label()));
        }
        let mut thriving = demo_report();
        thriving.score.mood = Mood::Thriving;
        let mut critical = demo_report();
        critical.score.mood = Mood::Critical;
        assert_ne!(render_svg(&thriving), render_svg(&critical));
    }

    #[test]
    fn svg_has_no_external_references() {
        let svg = render_svg(&demo_report());
        assert!(!svg.contains("<image"));
        assert!(!svg.contains("href"));
        assert!(!svg.contains("url(http"));
        assert!(!svg.contains("@import"));
    }

    #[test]
    fn svg_handles_no_findings() {
        let mut report = demo_report();
        report.findings.clear();
        report.score = clinic_core::ScoreReport::compute(&report.findings);
        let svg = render_svg(&report);
        assert!(svg.contains("No findings. Perfect health."));
        assert!(svg.contains(">100</text>"));
    }

    #[test]
    fn term_plain_is_boxed_and_ansi_free() {
        let report = demo_report();
        let text = render_term(&report, false);
        assert!(!text.contains('\u{1b}'), "plain output must have no ANSI");
        for line in text.lines() {
            assert_eq!(
                line.chars().count(),
                TERM_WIDTH,
                "line width drift: {:?}",
                line
            );
        }
        assert!(text.contains("54/100"));
        assert!(text.contains("Sluggish"));
        assert!(text.contains("Disk pressure"));
        assert!(text.contains("15/25"));
        assert!(text.contains("Root filesystem is 87% full"));
        assert!(text.contains("Arch Linux"));
        assert!(text.contains("2026-12-04"));
        assert!(text.contains("linux-clinic.vercel.app"));
    }

    #[test]
    fn term_color_keeps_visible_width() {
        let report = demo_report();
        let text = render_term(&report, true);
        assert!(text.contains('\u{1b}'), "color output must use ANSI");
        let plain = strip_ansi(&text);
        for line in plain.lines() {
            assert_eq!(line.chars().count(), TERM_WIDTH);
        }
        assert!(plain.contains("54/100"));
    }

    #[test]
    fn term_truncates_long_titles() {
        let mut report = demo_report();
        report.findings[0].title = "x".repeat(300);
        let text = render_term(&report, false);
        for line in text.lines() {
            assert_eq!(line.chars().count(), TERM_WIDTH);
        }
        assert!(text.contains("..."));
    }

    #[test]
    fn flex_is_one_line_and_complete() {
        let report = demo_report();
        let flex = render_flex(&report);
        assert!(!flex.contains('\n'));
        assert!(!flex.contains('\r'));
        assert!(flex.contains("54/100"));
        assert!(flex.contains("Sluggish"));
        assert!(flex.contains("Arch Linux"));
        assert!(flex.contains("2026-12-04"));
        assert!(flex.contains("Disk 15/25"));
        assert!(flex.contains("Top: Root filesystem is 87% full (-10)"));
        assert!(flex.contains("linux-clinic.vercel.app"));
        assert!(
            flex.chars().count() <= 280,
            "flex too long: {} chars",
            flex.chars().count()
        );
    }

    #[test]
    fn flex_all_clear_without_findings() {
        let mut report = demo_report();
        report.findings.clear();
        report.score = clinic_core::ScoreReport::compute(&report.findings);
        let flex = render_flex(&report);
        assert!(flex.contains("100/100"));
        assert!(flex.contains("Top: all clear"));
        assert!(flex.contains("nothing to reclaim"));
    }

    #[test]
    fn history_flex_is_one_line_and_honest() {
        use clinic_core::history::{collect_from, HistoryOptions};
        use clinic_core::snapshot::Snapshot;

        let snap = |at: u64, score: u8, findings: usize| Snapshot {
            taken_at_unix: at,
            score_total: score,
            findings_count: findings,
            home_subdir_bytes: vec![],
            enabled_services: vec![],
            listening_ports: vec![],
            categories: vec![],
        };
        let report = collect_from(
            vec![snap(1_795_305_600, 62, 9), snap(1_796_515_200, 91, 2)],
            1_796_601_600,
            &HistoryOptions::default(),
            vec![],
        );
        let flex = render_history_flex(&report);
        assert!(!flex.contains('\n'));
        assert!(flex.contains("62 -> 91 (+29)"), "{}", flex);
        assert!(flex.contains("over 2 checkups"), "{}", flex);
        assert!(flex.contains("best 91"), "{}", flex);
        assert!(flex.contains("linux-clinic.vercel.app"), "{}", flex);
        assert!(flex.chars().count() <= 280, "flex too long: {}", flex);

        let single = collect_from(
            vec![snap(1_796_515_200, 84, 3)],
            1_796_601_600,
            &HistoryOptions::default(),
            vec![],
        );
        let flex = render_history_flex(&single);
        assert!(flex.contains("1 checkup, 84/100 Healthy"), "{}", flex);

        let empty = collect_from(vec![], 1_796_601_600, &HistoryOptions::default(), vec![]);
        let flex = render_history_flex(&empty);
        assert!(flex.contains("no checkups recorded yet"), "{}", flex);
        assert_plain_dashes(&flex);
    }

    #[test]
    fn badge_shows_score_mood_and_brand() {
        let report = demo_report();
        let badge = render_badge(&report, None);
        assert!(badge.starts_with("<svg"));
        assert!(badge.contains("height=\"28\""));
        assert!(badge.contains("linux clinic"));
        assert!(badge.contains("54/100 Sluggish"));
        assert!(badge.contains("Arch Linux"));
        assert!(badge.contains("2026-12-04"));
        assert!(badge.contains("clinic card --badge"));
        // Sluggish accent from the card palette.
        assert!(badge.contains("#fbbf24"));
        assert!(!badge.contains("href"));
        assert!(!badge.contains("<image"));
        assert_plain_dashes(&badge);
    }

    #[test]
    fn badge_width_fits_its_text() {
        for (score, mood) in [
            (100, Mood::Thriving),
            (94, Mood::Healthy),
            (54, Mood::Sluggish),
            (7, Mood::Critical),
            (0, Mood::Critical),
        ] {
            let mut report = demo_report();
            report.score.total = score;
            report.score.mood = mood;
            let badge = render_badge(&report, None);
            let width: u32 = badge
                .split("width=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .and_then(|w| w.parse().ok())
                .expect("badge width");
            // Every textLength must sit inside the total width, and
            // the widest mood label still makes a compact badge.
            for part in badge.split("textLength=\"").skip(1) {
                let len: f32 = part
                    .split('"')
                    .next()
                    .and_then(|w| w.parse().ok())
                    .expect("text length");
                assert!(len < width as f32, "text {len} wider than badge {width}");
            }
            assert!((120..=260).contains(&width), "badge width {width}");
            assert!(badge.contains(&format!("{}/100 {}", score, mood.label())));
            assert!(badge.contains(mood_accent(mood)));
        }
    }

    #[test]
    fn badge_trend_names_its_comparison() {
        let report = demo_report();
        let trend = BadgeTrend {
            delta: 6,
            previous_unix: 1_795_305_600,
        };
        let badge = render_badge(&report, Some(&trend));
        assert!(badge.contains("54/100 Sluggish (+6)"));
        assert!(badge.contains("Up 6 since the last recorded checkup on 2026-11-22"));

        let trend = BadgeTrend {
            delta: -4,
            previous_unix: 1_795_305_600,
        };
        let badge = render_badge(&report, Some(&trend));
        assert!(badge.contains("54/100 Sluggish (-4)"));
        assert!(badge.contains("Down 4 since the last recorded checkup"));

        // No movement, no claim: the badge stays plain.
        let trend = BadgeTrend {
            delta: 0,
            previous_unix: 1_795_305_600,
        };
        let badge = render_badge(&report, Some(&trend));
        assert!(badge.contains("54/100 Sluggish<"));
        assert!(!badge.contains("since the last recorded checkup"));
    }

    #[test]
    fn badge_escapes_report_text() {
        let mut report = demo_report();
        report.distro.name = "Evil <Linux> & Co".to_string();
        let badge = render_badge(&report, None);
        assert!(!badge.contains("<Linux>"));
        assert!(badge.contains("Evil &lt;Linux&gt; &amp; Co"));
    }

    #[test]
    fn outputs_normalize_dashes_in_input() {
        let mut report = demo_report();
        report.findings[0].title = "Broken\u{2014}thing \u{2013} really".to_string();
        assert_plain_dashes(&render_svg(&report));
        assert_plain_dashes(&render_term(&report, false));
        assert_plain_dashes(&render_term(&report, true));
        assert_plain_dashes(&render_flex(&report));
    }
}
