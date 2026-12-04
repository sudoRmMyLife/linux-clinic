//! Shareable SVG report card (`clinic card`): 1200×630, dark, teal accent,
//! penguin mascot, score, top findings. Designed to be posted.

use clinic_core::sys;
use clinic_core::Report;

pub fn render_svg(report: &Report) -> String {
    let score = report.score.total;
    let mood = report.score.mood.label();
    let blurb = report.score.mood.blurb();
    let date = sys::format_date(report.generated_at_unix);
    let distro = escape(&report.distro.name);
    let reclaimable = sys::human_bytes(report.reclaimable_bytes());

    // Top findings by deduction points.
    let mut ranked: Vec<&clinic_core::Finding> = report.findings.iter().collect();
    ranked.sort_by(|a, b| {
        let pa = a.deduction.as_ref().map(|d| d.points).unwrap_or(0.0);
        let pb = b.deduction.as_ref().map(|d| d.points).unwrap_or(0.0);
        pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut findings_svg = String::new();
    let mut y = 372;
    for f in ranked.iter().take(5) {
        let pts = f
            .deduction
            .as_ref()
            .map(|d| format!("-{:.0}", d.points))
            .unwrap_or_default();
        findings_svg.push_str(&format!(
            "<text x=\"470\" y=\"{}\" class=\"finding\">{} {}</text>\n",
            y,
            escape(&truncate(&f.title, 52)),
            if pts.is_empty() {
                String::new()
            } else {
                format!("<tspan class=\"pts\">{}</tspan>", pts)
            }
        ));
        y += 38;
    }
    if ranked.is_empty() {
        findings_svg.push_str(
            "<text x=\"470\" y=\"372\" class=\"finding\">No findings. Perfect health.</text>\n",
        );
    }

    let gauge_width = (score as f64 / 100.0 * 560.0) as u32;

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#071018"/>
    <stop offset="1" stop-color="#0b2530"/>
  </linearGradient>
  <style>
    .brand {{ font: 700 44px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #e6fffa; }}
    .tagline {{ font: 400 24px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #8fb8b0; }}
    .score {{ font: 800 150px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #2dd4bf; }}
    .mood {{ font: 700 34px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #e6fffa; }}
    .blurb {{ font: 400 21px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #8fb8b0; }}
    .finding {{ font: 400 24px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #d7e6e2; }}
    .pts {{ font: 700 24px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #fbbf24; }}
    .meta {{ font: 400 20px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #6b8f88; }}
    .head {{ font: 700 22px 'Segoe UI', Helvetica, Arial, sans-serif; fill: #2dd4bf; letter-spacing: 2px; }}
  </style>
</defs>
<rect width="1200" height="630" fill="url(#bg)"/>
<rect x="24" y="24" width="1152" height="582" rx="24" fill="none" stroke="#2dd4bf" stroke-opacity="0.35" stroke-width="2"/>

<!-- Penguin mascot -->
<g transform="translate(90,120)">
  <ellipse cx="150" cy="270" rx="105" ry="145" fill="#0f172a" stroke="#2dd4bf" stroke-opacity="0.25"/>
  <ellipse cx="150" cy="300" rx="66" ry="100" fill="#f8fafc"/>
  <circle cx="118" cy="205" r="17" fill="#f8fafc"/>
  <circle cx="182" cy="205" r="17" fill="#f8fafc"/>
  <circle cx="118" cy="208" r="8" fill="#0f172a"/>
  <circle cx="182" cy="208" r="8" fill="#0f172a"/>
  <polygon points="132,232 168,232 150,252" fill="#f59e0b"/>
  <ellipse cx="105" cy="422" rx="34" ry="12" fill="#f59e0b"/>
  <ellipse cx="195" cy="422" rx="34" ry="12" fill="#f59e0b"/>
  <path d="M 196 268 q 44 40 20 88" stroke="#2dd4bf" stroke-width="7" fill="none" stroke-linecap="round"/>
  <circle cx="214" cy="362" r="13" fill="none" stroke="#2dd4bf" stroke-width="7"/>
</g>

<text x="470" y="110" class="brand">Linux Clinic</text>
<text x="470" y="146" class="tagline">Take your penguin to the vet.</text>

<text x="470" y="255" class="score">{score}</text>
<text x="730" y="215" class="mood">/ 100 · {mood}</text>
<text x="730" y="252" class="blurb">{blurb}</text>

<rect x="470" y="272" width="560" height="12" rx="6" fill="#12303a"/>
<rect x="470" y="272" width="{gauge_width}" height="12" rx="6" fill="#2dd4bf"/>

<text x="470" y="330" class="head">TOP FINDINGS</text>
{findings}

<text x="470" y="562" class="meta">{distro} · {date} · {reclaimable} reclaimable</text>
<text x="470" y="592" class="meta">linux-clinic.vercel.app · github.com/sudoRmMyLife/linux-clinic</text>
</svg>
"##,
        score = score,
        mood = escape(mood),
        blurb = escape(&truncate(blurb, 44)),
        gauge_width = gauge_width,
        findings = findings_svg,
        distro = distro,
        date = date,
        reclaimable = reclaimable,
    )
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_tui::demo::demo_report;

    #[test]
    fn svg_contains_score_and_findings() {
        let report = demo_report();
        let svg = render_svg(&report);
        assert!(svg.contains("Linux Clinic"));
        assert!(svg.contains(&format!(">{}</text>", report.score.total)));
        assert!(svg.contains("TOP FINDINGS"));
        assert!(svg.contains("journal") || svg.contains("Journal"));
        assert!(svg.starts_with("<svg"));
    }

    #[test]
    fn escape_works() {
        assert_eq!(escape("a<b>&\"c\""), "a&lt;b&gt;&amp;&quot;c&quot;");
    }
}
