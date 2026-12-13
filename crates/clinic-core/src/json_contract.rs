//! Contract tests for the public JSON documents.
//!
//! The fifteen `--json` outputs are a promise to scripts and CI, written
//! down in docs/JSON.md. These tests pin the shape of that promise:
//! the exact key set of every object, which optional fields are
//! omitted and which are null, the spelling of every enum value, and
//! the timestamp format. When one of these tests fails, the change
//! is either a deliberate schema change (update docs/JSON.md and
//! this file in the same commit, and bump `schema_version` when the
//! change breaks consumers) or an accident to undo.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde::Serialize;
    use serde_json::Value;

    use crate::boot::{self, BootOptions, BootReport};
    use crate::bundle::{self, BundleOptions, BundleReport};
    use crate::check::{run_checks, Check, CheckContext, CheckOutcome, Report};
    use crate::config::Config;
    use crate::distro::{DistroFamily, DistroInfo};
    use crate::env::{self, DirProbe, EnvInput, EnvOptions, EnvProbes, EnvReport, ALLOWED_VARS};
    use crate::finding::{Deduction, Family, Finding, Impact, ScoreCategory, Severity};
    use crate::fix::{FixPlan, FixStep, Safety};
    use crate::hardware::{
        self, DiskInput, DiskKind, DmiInput, HardwareInput, HardwareReport, PciInput,
    };
    use crate::history::{self, HistoryOptions, HistoryReport};
    use crate::jobs::{
        self, AtInput, CronDirInput, JobsInput, JobsProbes, JobsReport, RunPartsFile,
        RunPartsInput, RunPeriod, SourceText, TimerListInput, TimerScopeInput, UserCrontabInput,
    };
    use crate::logdigest::{build_digest, LogDigest, LogEntry, LogSource};
    use crate::net::{self, NetOptions, NetReport, Proto, Scope};
    use crate::packages::{self, PackagesInput, PackagesOptions, PackagesReport};
    use crate::scoring::Mood;
    use crate::services::{self, ScopeInput, ServicesOptions, ServicesReport};
    use crate::snapshot::{Snapshot, SnapshotCategory};
    use crate::space::{self, SpaceOptions, SpaceReport};
    use crate::startup::{self, StartupInput, StartupOptions, StartupProbes, StartupReport};
    use crate::sys;
    use crate::users::{self, PasswordStatus, UserProbes, UsersInput, UsersReport};
    use crate::vitals::{self, NoteLevel, VitalsOptions, VitalsReport};

    fn value<T: Serialize>(v: &T) -> Value {
        serde_json::to_value(v).expect("report must serialize")
    }

    /// Sorted key set of a JSON object, so assertions read as the
    /// exact contract and field order stays irrelevant.
    fn keys(v: &Value) -> Vec<String> {
        let mut ks: Vec<String> = v
            .as_object()
            .expect("expected a JSON object")
            .keys()
            .cloned()
            .collect();
        ks.sort();
        ks
    }

    fn expect_keys(v: &Value, expected: &[&str]) {
        let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(keys(v), expected, "key set drifted for {}", v);
    }

    fn assert_timestamp(v: &Value) {
        let unix = v["generated_at_unix"].as_u64().expect("unix timestamp");
        let text = v["generated_at"].as_str().expect("timestamp text");
        assert_eq!(text, sys::format_datetime_z(unix));
        assert!(text.ends_with('Z'), "timestamp must carry the Z: {}", text);
    }

    fn assert_round_trip<T>(v: &Value)
    where
        T: serde::de::DeserializeOwned + Serialize,
    {
        let back: T = serde_json::from_value(v.clone()).expect("own JSON must load");
        assert_eq!(&value(&back), v, "serialize, load, serialize changed shape");
    }

    // ---- check report -------------------------------------------------

    struct StubCheck;

    impl Check for StubCheck {
        fn id(&self) -> &'static str {
            "stub-check"
        }

        fn family(&self) -> Family {
            Family::Disk
        }

        fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            let bare = Finding::new(
                "bare-finding",
                "stub-check",
                Family::Hygiene,
                "A bare finding",
                "Nothing measurable, no deduction, no fix.",
                Severity::Low,
            );
            let full = Finding::new(
                "full-finding",
                "stub-check",
                Family::Disk,
                "A full finding",
                "Carries impact, a deduction, and a fix.",
                Severity::High,
            )
            .with_impact(Impact::bytes(1024))
            .with_deduction(Deduction::new(
                ScoreCategory::DiskPressure,
                2.5,
                "stub reason",
            ))
            .with_fix(
                FixPlan::new(
                    "Stub fix",
                    Safety::Confirm,
                    vec![
                        FixStep::Command {
                            program: "systemctl".into(),
                            args: vec!["start".into(), "stub.timer".into()],
                            sudo: true,
                            description: "Start the timer".into(),
                            undo: Some(Box::new(FixStep::Command {
                                program: "systemctl".into(),
                                args: vec!["stop".into(), "stub.timer".into()],
                                sudo: true,
                                description: "Stop the timer again".into(),
                                undo: None,
                            })),
                        },
                        FixStep::Trash {
                            paths: vec![PathBuf::from("/home/test/.cache/stub")],
                            sudo: false,
                            description: "Trash the stub cache".into(),
                        },
                        FixStep::Chmod {
                            path: PathBuf::from("/home/test/.ssh"),
                            mode: 0o700,
                            sudo: false,
                            description: "Tighten permissions".into(),
                        },
                        FixStep::EmptyTrashOld {
                            older_than_days: 30,
                            description: "Empty old trash".into(),
                        },
                    ],
                )
                .with_warning("Stub warning"),
            );
            CheckOutcome::findings(vec![bare, full])
        }
    }

    struct SkippedStub;

    impl Check for SkippedStub {
        fn id(&self) -> &'static str {
            "skipped-stub"
        }

        fn family(&self) -> Family {
            Family::Packages
        }

        fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            CheckOutcome::skipped("stub tool is not installed")
        }
    }

    fn stub_report() -> Report {
        let ctx = CheckContext {
            home: PathBuf::from("/home/test"),
            config: Config::default(),
            distro: DistroInfo::parse(
                "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
            ),
            now_unix: 1_700_000_000,
        };
        let checks: Vec<Box<dyn Check>> = vec![Box::new(StubCheck), Box::new(SkippedStub)];
        run_checks(&checks, &ctx)
    }

    #[test]
    fn check_report_shape() {
        let report = stub_report();
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "distro",
                "score",
                "findings",
                "skipped",
                "changes",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["changes"], Value::Array(vec![]));

        // Distro without SUPPORT_END omits the key entirely.
        expect_keys(&v["distro"], &["id", "name", "version_id", "family"]);
        assert_eq!(v["distro"]["family"], "debian");

        // Score: integer total, fixed category order, reasons sum
        // to the category deduction.
        expect_keys(&v["score"], &["total", "mood", "categories"]);
        assert!(v["score"]["total"].is_u64());
        let cats = v["score"]["categories"].as_array().unwrap();
        let order: Vec<&str> = cats
            .iter()
            .map(|c| c["category"].as_str().unwrap())
            .collect();
        assert_eq!(
            order,
            [
                "disk-pressure",
                "boot",
                "failed-services",
                "reclaimable-junk",
                "hygiene",
                "package-freshness"
            ]
        );
        for cat in cats {
            expect_keys(cat, &["category", "weight", "deducted", "reasons"]);
            let listed: f64 = cat["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["points"].as_f64().unwrap())
                .sum();
            let deducted = cat["deducted"].as_f64().unwrap();
            assert!(
                (listed - deducted).abs() < 0.01,
                "reasons must sum to the deduction"
            );
            for reason in cat["reasons"].as_array().unwrap() {
                expect_keys(reason, &["finding_id", "points", "reason"]);
            }
        }

        // Findings sort severity first: the High finding leads.
        let findings = v["findings"].as_array().unwrap();
        assert_eq!(findings[0]["id"], "full-finding");
        assert_eq!(findings[1]["id"], "bare-finding");

        // A bare finding omits deduction and fix, and its impact is
        // an empty object: absence, not null, is the check-report
        // rule for optional fields.
        let bare = &findings[1];
        expect_keys(
            bare,
            &[
                "id",
                "check_id",
                "family",
                "title",
                "explanation",
                "severity",
                "impact",
            ],
        );
        assert_eq!(bare["impact"], serde_json::json!({}));
        assert_eq!(bare["severity"], "low");
        assert_eq!(bare["family"], "hygiene");

        // The full finding pins the fix plan shape and step kinds.
        let full = &findings[0];
        expect_keys(
            full,
            &[
                "id",
                "check_id",
                "family",
                "title",
                "explanation",
                "severity",
                "impact",
                "deduction",
                "fix",
            ],
        );
        assert_eq!(full["impact"], serde_json::json!({"bytes": 1024}));
        expect_keys(&full["deduction"], &["category", "points", "reason"]);
        assert_eq!(full["deduction"]["category"], "disk-pressure");
        let fix = &full["fix"];
        expect_keys(fix, &["title", "safety", "steps", "warning"]);
        assert_eq!(fix["safety"], "confirm");
        let steps = fix["steps"].as_array().unwrap();
        let kinds: Vec<&str> = steps.iter().map(|s| s["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["command", "trash", "chmod", "empty-trash-old"]);
        expect_keys(
            &steps[0],
            &["kind", "program", "args", "sudo", "description", "undo"],
        );
        // The nested undo step has no undo of its own: key omitted.
        expect_keys(
            &steps[0]["undo"],
            &["kind", "program", "args", "sudo", "description"],
        );
        expect_keys(&steps[1], &["kind", "paths", "sudo", "description"]);
        expect_keys(&steps[2], &["kind", "path", "mode", "sudo", "description"]);
        assert_eq!(steps[2]["sudo"], false);
        assert_eq!(steps[2]["mode"], 0o700);
        expect_keys(&steps[3], &["kind", "older_than_days", "description"]);

        // Skipped checks name the check and the reason.
        let skipped = v["skipped"].as_array().unwrap();
        assert_eq!(skipped.len(), 1);
        expect_keys(&skipped[0], &["check_id", "reason"]);
        assert_eq!(skipped[0]["check_id"], "skipped-stub");

        assert_round_trip::<Report>(&v);
    }

    #[test]
    fn check_report_distro_support_end_appears_when_known() {
        let d = DistroInfo::parse(
            "NAME=\"openSUSE Leap\"\nID=opensuse-leap\nVERSION_ID=\"15.6\"\nSUPPORT_END=\"2026-04-30\"\n",
        );
        let v = value(&d);
        expect_keys(&v, &["id", "name", "version_id", "family", "support_end"]);
        assert_eq!(v["support_end"], "2026-04-30");
        assert_eq!(v["family"], "suse");
    }

    #[test]
    fn check_report_old_json_still_loads() {
        // JSON written before schema_version, changes, and
        // support_end existed must still load, with defaults.
        let mut v = value(&stub_report());
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.remove("changes");
        obj.insert("future_field".into(), serde_json::json!(123));
        let back: Report = serde_json::from_value(v).expect("old report JSON must load");
        assert_eq!(back.schema_version, 1);
        assert!(back.changes.is_empty());
    }

    #[test]
    fn check_report_enum_spellings() {
        let spell = |v: Value| v.as_str().unwrap().to_string();
        assert_eq!(
            Family::all()
                .iter()
                .map(|f| spell(value(f)))
                .collect::<Vec<_>>(),
            ["disk", "boot", "services", "hygiene", "packages"]
        );
        assert_eq!(
            [
                Severity::Info,
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical
            ]
            .iter()
            .map(|s| spell(value(s)))
            .collect::<Vec<_>>(),
            ["info", "low", "medium", "high", "critical"]
        );
        assert_eq!(
            ScoreCategory::all()
                .iter()
                .map(|c| spell(value(c)))
                .collect::<Vec<_>>(),
            [
                "disk-pressure",
                "boot",
                "failed-services",
                "reclaimable-junk",
                "hygiene",
                "package-freshness"
            ]
        );
        assert_eq!(
            [
                Mood::Thriving,
                Mood::Healthy,
                Mood::Sluggish,
                Mood::Critical
            ]
            .iter()
            .map(|m| spell(value(m)))
            .collect::<Vec<_>>(),
            ["thriving", "healthy", "sluggish", "critical"]
        );
        assert_eq!(
            [
                DistroFamily::Arch,
                DistroFamily::Debian,
                DistroFamily::Fedora,
                DistroFamily::Suse,
                DistroFamily::Alpine,
                DistroFamily::Unknown
            ]
            .iter()
            .map(|f| spell(value(f)))
            .collect::<Vec<_>>(),
            ["arch", "debian", "fedora", "suse", "alpine", "unknown"]
        );
        assert_eq!(spell(value(&Safety::Safe)), "safe");
        assert_eq!(spell(value(&Safety::Confirm)), "confirm");
    }

    #[test]
    fn check_report_numbers_stay_finite() {
        // Non-finite inputs are sanitized at construction, so a
        // number field never serializes as null.
        let f = Finding::new("x", "x", Family::Disk, "t", "e", Severity::Low)
            .with_impact(Impact::seconds(f64::NAN))
            .with_deduction(Deduction::new(ScoreCategory::Boot, f32::INFINITY, "r"));
        let v = value(&f);
        assert_eq!(v["impact"]["seconds"], 0.0);
        assert_eq!(v["deduction"]["points"], 0.0);
    }

    // ---- vitals ---------------------------------------------------------

    #[test]
    fn vitals_shape() {
        let dir = tempfile::tempdir().unwrap();
        let report = vitals::collect_from(
            &dir.path().join("no-proc"),
            &dir.path().join("no-sys"),
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "cpu",
                "memory",
                "load",
                "uptime_seconds",
                "pressure",
                "temperatures",
                "top_cpu",
                "top_memory",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        // The tools rule for optional fields is null, never absent.
        assert!(v["cpu"].is_null());
        assert!(v["memory"].is_null());
        assert!(v["load"].is_null());
        assert!(v["uptime_seconds"].is_null());
        assert!(v["pressure"].is_null());
        assert_eq!(v["temperatures"], Value::Array(vec![]));
        assert!(!v["unavailable"].as_array().unwrap().is_empty());
        for note in v["notes"].as_array().unwrap() {
            expect_keys(note, &["level", "text"]);
        }
        assert_round_trip::<VitalsReport>(&v);
    }

    #[test]
    fn vitals_nested_shapes() {
        let cpu = vitals::CpuInfo {
            model: None,
            cores: 4,
            busy_percent: 12.5,
            user_percent: 8.0,
            system_percent: 3.0,
            iowait_percent: 1.5,
            sample_ms: 250,
        };
        let v = value(&cpu);
        expect_keys(
            &v,
            &[
                "model",
                "cores",
                "busy_percent",
                "user_percent",
                "system_percent",
                "iowait_percent",
                "sample_ms",
            ],
        );
        assert!(v["model"].is_null());

        let mem = vitals::MemoryInfo {
            total_bytes: 16_000_000_000,
            available_bytes: 8_000_000_000,
            used_bytes: 8_000_000_000,
            cached_bytes: 1_000_000_000,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
        };
        expect_keys(
            &value(&mem),
            &[
                "total_bytes",
                "available_bytes",
                "used_bytes",
                "cached_bytes",
                "swap_total_bytes",
                "swap_used_bytes",
            ],
        );

        let load = vitals::LoadInfo {
            one: 0.5,
            five: 0.4,
            fifteen: 0.3,
            running: 1,
            total_tasks: 100,
        };
        expect_keys(
            &value(&load),
            &["one", "five", "fifteen", "running", "total_tasks"],
        );

        let pressure = vitals::Pressure {
            cpu_some_avg10: Some(1.25),
            memory_some_avg10: None,
            io_some_avg10: None,
        };
        let v = value(&pressure);
        expect_keys(
            &v,
            &["cpu_some_avg10", "memory_some_avg10", "io_some_avg10"],
        );
        assert!(v["memory_some_avg10"].is_null());

        let proc = vitals::ProcessInfo {
            pid: 42,
            name: "fixture".into(),
            command: "fixture --serve".into(),
            cpu_percent: 150.0,
            cpu_share_percent: 37.5,
            rss_bytes: 1024,
            threads: 2,
            state: "R".into(),
        };
        expect_keys(
            &value(&proc),
            &[
                "pid",
                "name",
                "command",
                "cpu_percent",
                "cpu_share_percent",
                "rss_bytes",
                "threads",
                "state",
            ],
        );

        let temp = vitals::TempReading {
            label: "cpu".into(),
            celsius: 55.0,
        };
        expect_keys(&value(&temp), &["label", "celsius"]);

        let spell = |v: Value| v.as_str().unwrap().to_string();
        assert_eq!(
            [NoteLevel::Good, NoteLevel::Watch, NoteLevel::Look]
                .iter()
                .map(|l| spell(value(l)))
                .collect::<Vec<_>>(),
            ["good", "watch", "look"]
        );
    }

    #[test]
    fn vitals_old_json_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let report = vitals::collect_from(
            &dir.path().join("no-proc"),
            &dir.path().join("no-sys"),
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(true));
        let back: VitalsReport = serde_json::from_value(v).expect("old vitals JSON must load");
        assert_eq!(back.schema_version, 1);
    }

    #[test]
    fn vitals_parsers_reject_non_finite_numbers() {
        // JSON cannot carry NaN or infinity; a parser that accepted
        // one would emit null in a number field.
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("pressure")).unwrap();
        std::fs::write(proc_root.join("loadavg"), "NaN 0.40 0.30 1/100 999\n").unwrap();
        std::fs::write(
            proc_root.join("pressure").join("cpu"),
            "some avg10=inf avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        let report = vitals::collect_from(
            &proc_root,
            &dir.path().join("no-sys"),
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        assert!(report.load.is_none(), "NaN load must not parse");
        assert!(
            report.pressure.is_none(),
            "infinite pressure must not parse"
        );
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("NaN") && !text.contains("Infinity"));
    }

    // ---- logs -----------------------------------------------------------

    fn log_entry(unit: &str, message: &str, priority: u8, ts: u64) -> LogEntry {
        LogEntry {
            timestamp_unix: Some(ts),
            timestamp_text: sys::format_datetime_z(ts),
            unit: unit.to_string(),
            priority,
            message: message.to_string(),
        }
    }

    #[test]
    fn logs_shape() {
        let mut digest = build_digest(
            vec![
                log_entry(
                    "sshd.service",
                    "Failed password for root from 10.0.0.1 port 22",
                    3,
                    100,
                ),
                log_entry("kernel", "ACPI Error: AE_NOT_FOUND", 3, 200),
            ],
            LogSource::Journal,
            "test".into(),
            "since test".into(),
            12,
        );
        // The log rotation summary rides beside the
        // errors, from the same judge the check scores.
        digest.logrotate = crate::logrotate::LogrotateSummary {
            state: crate::logrotate::LogrotateState::Broken,
            faults: vec![crate::logrotate::LogrotateFault {
                kind: crate::logrotate::LogrotateFaultKind::MissingLogPath,
                file: "/etc/logrotate.d/app".to_string(),
                line: Some(1),
                subject: Some("/var/log/gone.log".to_string()),
                detail: "missing".to_string(),
            }],
            files_total: 2,
            blocks_total: 1,
            paths_total: 1,
            paths_checked: 1,
            detail: "broken".to_string(),
            ..crate::logrotate::LogrotateSummary::default()
        };
        let v = value(&digest);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "source",
                "source_detail",
                "window",
                "scanned",
                "total_errors",
                "groups",
                "hidden_groups",
                "busiest_unit",
                "logrotate",
                "notes",
                "unavailable",
            ],
        );
        expect_keys(
            &v["logrotate"],
            &[
                "state",
                "faults",
                "hidden_faults",
                "files_total",
                "blocks_total",
                "paths_total",
                "paths_checked",
                "paths_may_be_absent",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(v["logrotate"]["state"], "broken");
        assert_eq!(v["logrotate"]["paths_total"], 1);
        let rotation_faults = v["logrotate"]["faults"].as_array().unwrap();
        assert_eq!(rotation_faults.len(), 1);
        expect_keys(
            &rotation_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(rotation_faults[0]["kind"], "missing-log-path");
        assert_eq!(rotation_faults[0]["line"], 1);
        assert_eq!(rotation_faults[0]["subject"], "/var/log/gone.log");
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["source"], "journal");
        assert_eq!(v["scanned"], 2);
        assert_eq!(v["total_errors"], 2);

        let groups = v["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        for g in groups {
            expect_keys(
                g,
                &[
                    "unit",
                    "signature",
                    "count",
                    "worst_priority",
                    "first_seen",
                    "last_seen",
                    "first_seen_unix",
                    "last_seen_unix",
                    "sample",
                    "hint",
                    "suggested_command",
                ],
            );
        }
        let ssh = groups.iter().find(|g| g["unit"] == "sshd.service").unwrap();
        assert_eq!(ssh["first_seen_unix"], 100);
        assert_eq!(ssh["last_seen_unix"], 100);
        assert_eq!(ssh["first_seen"], "1970-01-01T00:01:40Z");
        assert!(ssh["suggested_command"].is_string());
        // The ACPI hint suggests no command: null, not absent.
        let acpi = groups.iter().find(|g| g["unit"] == "kernel").unwrap();
        assert!(acpi["suggested_command"].is_null());

        expect_keys(&v["busiest_unit"], &["unit", "count"]);
        assert_round_trip::<LogDigest>(&v);

        // An empty digest has no busiest unit: null.
        let empty = build_digest(Vec::new(), LogSource::None, "x".into(), "w".into(), 12);
        let v = value(&empty);
        assert!(v["busiest_unit"].is_null());
        assert_eq!(v["source"], "none");
    }

    #[test]
    fn logs_source_spellings_and_old_json() {
        let spell = |v: Value| v.as_str().unwrap().to_string();
        assert_eq!(
            [
                LogSource::Journal,
                LogSource::LogFiles,
                LogSource::KernelLog,
                LogSource::None
            ]
            .iter()
            .map(|s| spell(value(s)))
            .collect::<Vec<_>>(),
            ["journal", "log-files", "kernel-log", "none"]
        );

        // JSON written before schema_version and the unix group
        // timestamps must still load.
        let digest = build_digest(
            vec![log_entry("app", "disk error on /dev/sda", 3, 50)],
            LogSource::Journal,
            "test".into(),
            "w".into(),
            12,
        );
        let mut v = value(&digest);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        // Same for the log rotation summary.
        obj.remove("logrotate");
        obj.insert("future_field".into(), serde_json::json!([]));
        for g in obj["groups"].as_array_mut().unwrap() {
            let g = g.as_object_mut().unwrap();
            g.remove("first_seen_unix");
            g.remove("last_seen_unix");
        }
        let back: LogDigest = serde_json::from_value(v).expect("old logs JSON must load");
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.groups[0].first_seen_unix, None);
        assert_eq!(
            back.logrotate.state,
            crate::logrotate::LogrotateState::Unknown
        );
        assert_eq!(back.logrotate.detail, crate::logrotate::NOT_COLLECTED);
    }

    // ---- net --------------------------------------------------------------

    #[test]
    fn net_shape() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        // One loopback listener with no named owner, one established
        // connection, one TIME_WAIT, one interface.
        std::fs::write(
            proc_root.join("net").join("tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0\n   1: 0101A8C0:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 20 4 30 10 -1\n   2: 0101A8C0:C351 08080808:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0000000000000000 20 4 30 10 -1\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("net").join("dev"),
            "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1000000 100 0 0 0 0 0 0 2000000 200 0 0 0 0 0 0\n",
        )
        .unwrap();

        let report = net::collect_from(&proc_root, &NetOptions::default());
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "listeners",
                "firewall",
                "name_lookups",
                "ssh_server",
                "connections",
                "hidden_connections",
                "other_states",
                "interfaces",
                "notes",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);

        // Fixture reports carry the not-collected firewall default.
        let fw = &v["firewall"];
        expect_keys(
            fw,
            &[
                "state",
                "tool",
                "default_input_policy",
                "open_ports",
                "open_services",
                "rules_known",
                "detail",
            ],
        );
        assert_eq!(fw["state"], "unknown");
        assert!(fw["tool"].is_null());
        assert!(fw["default_input_policy"].is_null());
        assert_eq!(fw["open_ports"].as_array().unwrap().len(), 0);
        assert_eq!(fw["open_services"].as_array().unwrap().len(), 0);
        assert_eq!(fw["rules_known"], false);

        // Fixture reports carry the not-collected name lookup default.
        let nl = &v["name_lookups"];
        expect_keys(
            nl,
            &[
                "state",
                "resolv_conf",
                "resolv_conf_target",
                "nameservers",
                "invalid_nameservers",
                "search_domains",
                "stub_resolver",
                "stub_listening",
                "resolved_active",
                "resolved_startable",
                "upstream_dns",
                "upstream_known",
                "local_resolver_listening",
                "nss_files",
                "nss_network_source",
                "nss_resolve",
                "localhost",
                "container",
                "detail",
            ],
        );
        assert_eq!(nl["state"], "unknown");
        assert_eq!(nl["resolv_conf"], "unreadable");
        assert!(nl["resolv_conf_target"].is_null());
        assert_eq!(nl["nameservers"].as_array().unwrap().len(), 0);
        assert!(nl["resolved_active"].is_null());
        assert!(nl["nss_files"].is_null());
        assert_eq!(nl["localhost"], "unknown");
        assert_eq!(nl["container"], false);

        // Fixture reports carry the not-collected SSH server default.
        let ssh = &v["ssh_server"];
        expect_keys(
            ssh,
            &[
                "state",
                "config_present",
                "listening",
                "ports",
                "permit_root_login",
                "password_authentication",
                "kbd_interactive_authentication",
                "pubkey_authentication",
                "permit_empty_passwords",
                "password_path_sufficient",
                "auth_methods_require_pubkey",
                "max_auth_tries",
                "restrictions_present",
                "match_blocks_present",
                "loose_host_keys",
                "host_keys_checked",
                "container",
                "detail",
            ],
        );
        assert_eq!(ssh["state"], "unknown");
        assert_eq!(ssh["config_present"], false);
        assert_eq!(ssh["permit_root_login"], "prohibit-password");
        assert_eq!(ssh["ports"].as_array().unwrap().len(), 0);
        assert_eq!(ssh["loose_host_keys"].as_array().unwrap().len(), 0);

        let listeners = v["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        let l = &listeners[0];
        expect_keys(
            l,
            &[
                "proto",
                "address",
                "port",
                "scope",
                "process",
                "service",
                "verdict",
                "explanation",
            ],
        );
        assert_eq!(l["proto"], "tcp");
        assert_eq!(l["scope"], "loopback");
        assert_eq!(l["port"], 631);
        // No /proc/<pid>/fd in the fixture: the owner is null.
        assert!(l["process"].is_null());
        assert_eq!(l["service"], "printing (CUPS)");
        assert!(["expected", "worth a look"].contains(&l["verdict"].as_str().unwrap()));

        let conns = v["connections"].as_array().unwrap();
        assert_eq!(conns.len(), 1);
        expect_keys(
            &conns[0],
            &[
                "proto",
                "local",
                "remote",
                "state",
                "remote_kind",
                "process",
            ],
        );
        assert_eq!(conns[0]["state"], "ESTABLISHED");
        assert_eq!(conns[0]["remote_kind"], "internet");
        assert_eq!(v["hidden_connections"], 0);

        let states = v["other_states"].as_array().unwrap();
        assert_eq!(states.len(), 1);
        expect_keys(&states[0], &["state", "count", "explanation"]);
        assert_eq!(states[0]["state"], "TIME_WAIT");

        let ifaces = v["interfaces"].as_array().unwrap();
        expect_keys(&ifaces[0], &["name", "received_bytes", "sent_bytes"]);

        assert_round_trip::<NetReport>(&v);

        // Enum spellings for the remaining variants.
        assert_eq!(value(&Proto::Udp), "udp");
        assert_eq!(value(&Scope::AllInterfaces), "all-interfaces");
        assert_eq!(value(&Scope::Specific), "specific");
        assert_eq!(value(&crate::firewall::FirewallState::Active), "active");
        assert_eq!(value(&crate::firewall::FirewallState::Inactive), "inactive");
        assert_eq!(
            value(&crate::firewall::FirewallState::NotInstalled),
            "not-installed"
        );
        assert_eq!(value(&crate::firewall::FirewallState::Unknown), "unknown");
        assert_eq!(
            value(&crate::name_lookups::LookupState::Configured),
            "configured"
        );
        assert_eq!(
            value(&crate::name_lookups::LookupState::Degraded),
            "degraded"
        );
        assert_eq!(value(&crate::name_lookups::LookupState::Broken), "broken");
        assert_eq!(value(&crate::name_lookups::LookupState::Unknown), "unknown");
        assert_eq!(
            value(&crate::name_lookups::ResolvConfState::DanglingSymlink),
            "dangling-symlink"
        );
        assert_eq!(
            value(&crate::name_lookups::LocalhostState::WrongAddress),
            "wrong-address"
        );
        assert_eq!(
            value(&crate::name_lookups::LocalhostState::HostsMissing),
            "hosts-missing"
        );
        assert_eq!(
            value(&crate::ssh_server::SshServerState::NotInstalled),
            "not-installed"
        );
        assert_eq!(
            value(&crate::ssh_server::SshServerState::Dormant),
            "dormant"
        );
        assert_eq!(
            value(&crate::ssh_server::SshServerState::Guarded),
            "guarded"
        );
        assert_eq!(value(&crate::ssh_server::SshServerState::Risky), "risky");
        assert_eq!(
            value(&crate::ssh_server::SshServerState::Unknown),
            "unknown"
        );
        assert_eq!(value(&crate::ssh_server::RootLogin::Yes), "yes");
        assert_eq!(
            value(&crate::ssh_server::RootLogin::ForcedCommandsOnly),
            "forced-commands-only"
        );
        assert_eq!(value(&crate::ssh_server::RootLogin::No), "no");
    }

    #[test]
    fn net_name_lookups_broken_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = net::collect_from(&dir.path().join("nope"), &NetOptions::default());
        report.name_lookups = crate::name_lookups::NameLookupSummary {
            state: crate::name_lookups::LookupState::Broken,
            resolv_conf: crate::name_lookups::ResolvConfState::Present,
            resolv_conf_target: None,
            nameservers: vec!["127.0.0.53".to_string()],
            invalid_nameservers: Vec::new(),
            search_domains: vec!["home.lan".to_string()],
            stub_resolver: true,
            stub_listening: false,
            resolved_active: Some(false),
            resolved_startable: Some(true),
            upstream_dns: Vec::new(),
            upstream_known: false,
            local_resolver_listening: false,
            nss_files: Some(true),
            nss_network_source: Some(true),
            nss_resolve: false,
            localhost: crate::name_lookups::LocalhostState::Loopback,
            container: false,
            detail: "stub is dead".to_string(),
        };
        let v = value(&report);
        let nl = &v["name_lookups"];
        assert_eq!(nl["state"], "broken");
        assert_eq!(nl["nameservers"][0], "127.0.0.53");
        assert_eq!(nl["stub_resolver"], true);
        assert_eq!(nl["resolved_active"], false);
        assert_eq!(nl["resolved_startable"], true);
        assert_eq!(nl["nss_files"], true);
        assert_eq!(nl["localhost"], "loopback");
        assert_round_trip::<NetReport>(&v);
    }

    #[test]
    fn net_ssh_server_risky_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = net::collect_from(&dir.path().join("nope"), &NetOptions::default());
        report.ssh_server = crate::ssh_server::SshServerSummary {
            state: crate::ssh_server::SshServerState::Risky,
            config_present: true,
            listening: true,
            ports: vec![22, 2222],
            permit_root_login: crate::ssh_server::RootLogin::Yes,
            loose_host_keys: vec![crate::ssh_server::LooseHostKey {
                path: "/etc/ssh/ssh_host_rsa_key".to_string(),
                mode: 0o644,
            }],
            host_keys_checked: 3,
            detail: "root password sign-in".to_string(),
            ..crate::ssh_server::SshServerSummary::default()
        };
        let v = value(&report);
        let ssh = &v["ssh_server"];
        assert_eq!(ssh["state"], "risky");
        assert_eq!(ssh["ports"][1], 2222);
        assert_eq!(ssh["permit_root_login"], "yes");
        expect_keys(&ssh["loose_host_keys"][0], &["path", "mode"]);
        assert_eq!(ssh["loose_host_keys"][0]["mode"], 0o644);
        assert_eq!(ssh["host_keys_checked"], 3);
        assert_round_trip::<NetReport>(&v);
    }

    #[test]
    fn net_firewall_active_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = net::collect_from(&dir.path().join("nope"), &NetOptions::default());
        report.firewall = crate::firewall::FirewallSummary {
            state: crate::firewall::FirewallState::Active,
            tool: Some("ufw".to_string()),
            default_input_policy: Some("drop".to_string()),
            open_ports: vec!["22/tcp".to_string()],
            open_services: vec!["OpenSSH".to_string()],
            rules_known: true,
            detail: "ufw is active.".to_string(),
        };
        let v = value(&report);
        let fw = &v["firewall"];
        assert_eq!(fw["state"], "active");
        assert_eq!(fw["tool"], "ufw");
        assert_eq!(fw["default_input_policy"], "drop");
        assert_eq!(fw["open_ports"][0], "22/tcp");
        assert_eq!(fw["open_services"][0], "OpenSSH");
        assert_eq!(fw["rules_known"], true);
        assert_round_trip::<NetReport>(&v);
    }

    #[test]
    fn net_old_json_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let report = net::collect_from(&dir.path().join("nope"), &NetOptions::default());
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        // JSON written before the firewall object existed.
        obj.remove("firewall");
        // JSON written before the name lookup object existed.
        obj.remove("name_lookups");
        // JSON written before the SSH server object existed.
        obj.remove("ssh_server");
        obj.insert("future_field".into(), serde_json::json!(null));
        let back: NetReport = serde_json::from_value(v).expect("old net JSON must load");
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.firewall.state, crate::firewall::FirewallState::Unknown);
        assert_eq!(
            back.name_lookups.state,
            crate::name_lookups::LookupState::Unknown
        );
        assert_eq!(
            back.ssh_server.state,
            crate::ssh_server::SshServerState::Unknown
        );
    }

    // ---- space ------------------------------------------------------------

    #[test]
    fn space_shape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".cache")).unwrap();
        std::fs::write(root.join(".cache/blob.bin"), vec![1u8; 3000]).unwrap();
        std::fs::write(root.join("movie.mp4"), vec![1u8; 2000]).unwrap();
        let filesystem = space::FilesystemInfo {
            source: "/dev/test".into(),
            mount_point: "/".into(),
            total_bytes: 100_000,
            used_bytes: 50_000,
            available_bytes: 50_000,
            use_percent: 50.0,
        };
        let report = space::collect_from(root, &SpaceOptions::default(), Some(filesystem));
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "root",
                "verdict",
                "notes",
                "filesystem",
                "scanned_bytes",
                "files",
                "directories",
                "symlinks",
                "unreadable",
                "duplicate_hardlinks",
                "skipped_other_filesystems",
                "truncated",
                "breakdown",
                "hidden_breakdown_entries",
                "largest_files",
                "categories",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["scanned_bytes"], 5000);
        assert_eq!(v["truncated"], false);
        expect_keys(
            &v["filesystem"],
            &[
                "source",
                "mount_point",
                "total_bytes",
                "used_bytes",
                "available_bytes",
                "use_percent",
            ],
        );

        // Breakdown sorts largest first; the cache folder leads.
        let breakdown = v["breakdown"].as_array().unwrap();
        assert_eq!(breakdown.len(), 2);
        expect_keys(
            &breakdown[0],
            &[
                "name",
                "path",
                "kind",
                "bytes",
                "percent_of_scanned",
                "files",
                "explanation",
            ],
        );
        assert_eq!(breakdown[0]["name"], ".cache");
        assert_eq!(breakdown[0]["kind"], "directory");
        assert_eq!(breakdown[1]["kind"], "file");

        let largest = v["largest_files"].as_array().unwrap();
        expect_keys(
            &largest[0],
            &[
                "path",
                "bytes",
                "percent_of_scanned",
                "modified_unix",
                "note",
            ],
        );
        assert!(largest[0]["modified_unix"].is_u64());

        // Categories add up to the scanned total.
        let categories = v["categories"].as_array().unwrap();
        let sum: u64 = categories
            .iter()
            .map(|c| c["bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(sum, 5000);
        for c in categories {
            expect_keys(
                c,
                &["category", "bytes", "percent_of_scanned", "explanation"],
            );
        }
        assert_eq!(categories[0]["category"], "cache");

        assert_round_trip::<SpaceReport>(&v);

        // Without filesystem totals the field is null, never absent
        // (the tools rule for optional fields).
        let bare = space::collect_from(root, &SpaceOptions::default(), None);
        let v = value(&bare);
        assert!(v["filesystem"].is_null());

        // Enum spellings.
        assert_eq!(value(&space::EntryKind::Symlink), "symlink");
        assert_eq!(value(&space::SpaceCategory::DevArtifacts), "dev-artifacts");
    }

    #[test]
    fn space_old_json_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.bin"), vec![1u8; 10]).unwrap();
        let report = space::collect_from(dir.path(), &SpaceOptions::default(), None);
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: SpaceReport = serde_json::from_value(v).expect("old space JSON must load");
        assert_eq!(back.schema_version, 1);
    }
    // ---- boot -------------------------------------------------------------

    #[test]
    fn boot_shape() {
        // The sysctl summary comes from a fixture root:
        // one setting this kernel has, one it does not.
        let sysctl_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(sysctl_root.path().join("proc/sys/kernel")).unwrap();
        std::fs::write(sysctl_root.path().join("proc/sys/kernel/hostname"), "0\n").unwrap();
        std::fs::create_dir_all(sysctl_root.path().join("etc/sysctl.d")).unwrap();
        std::fs::write(
            sysctl_root.path().join("etc/sysctl.d/10-tuning.conf"),
            "kernel.hostname = clinic\nkernel.hostnme = clinic\n",
        )
        .unwrap();
        // The modules-load summary comes from the same
        // fixture root: one module this kernel has, one
        // it does not.
        let module_folder = sysctl_root.path().join("lib/modules/6.12.1-test");
        std::fs::create_dir_all(&module_folder).unwrap();
        std::fs::write(
            module_folder.join("modules.dep"),
            "kernel/drivers/wireguard.ko.zst:\n",
        )
        .unwrap();
        std::fs::write(module_folder.join("modules.builtin"), "").unwrap();
        std::fs::write(module_folder.join("modules.alias"), "").unwrap();
        std::fs::create_dir_all(sysctl_root.path().join("etc/modules-load.d")).unwrap();
        std::fs::write(
            sysctl_root.path().join("etc/modules-load.d/10-net.conf"),
            "wireguard\nwiregaurd\n",
        )
        .unwrap();
        // The crypttab summary comes from the same
        // fixture root: one drive that exists, one
        // that does not.
        std::fs::create_dir_all(sysctl_root.path().join("dev/disk/by-uuid")).unwrap();
        std::fs::write(sysctl_root.path().join("dev/disk/by-uuid/1111-aaaa"), "").unwrap();
        std::fs::write(
            sysctl_root.path().join("etc/crypttab"),
            "root UUID=1111-aaaa none luks\ndata UUID=9999-zzzz /etc/luks/data.key luks\n",
        )
        .unwrap();
        // The tmpfiles summary comes from the same
        // fixture root: one entry naming an account
        // that exists, one naming a user that does
        // not.
        std::fs::write(
            sysctl_root.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(sysctl_root.path().join("etc/group"), "root:x:0:\n").unwrap();
        std::fs::create_dir_all(sysctl_root.path().join("etc/tmpfiles.d")).unwrap();
        std::fs::write(
            sysctl_root.path().join("etc/tmpfiles.d/10-app.conf"),
            "d /run/app 0755 root root -\nd /run/gone 0755 goneuser root -\n",
        )
        .unwrap();
        let report = boot::collect_from(
            Some("Startup finished in 3.112s (firmware) + 2.001s (loader) + 4.5s (kernel) + 14.9s (userspace) = 24.513s\ngraphical.target reached after 14.213s in userspace.\n"),
            Some("  6.123s cups.service\n  12.0s NetworkManager-wait-online.service\n  500ms dbus.service\n"),
            Some("graphical.target @14.213s\n\u{2514}\u{2500}NetworkManager-wait-online.service @12.000s +11.900s\n"),
            Some("running"),
            Some(""),
            crate::mount_table::classify(&crate::mount_table::MountTableEvidence {
                container: false,
                fstab: crate::mount_table::FstabEvidence::Present(
                    "UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n".to_string(),
                ),
                by_uuid: Default::default(),
                by_partuuid: Default::default(),
                by_label: Default::default(),
                by_partlabel: Default::default(),
                existing_paths: ["/mnt/data".to_string()].into_iter().collect(),
                mounted_points: Default::default(),
            }),
            crate::boot_entries::classify(&crate::boot_entries::BootEntriesEvidence {
                container: false,
                uefi: true,
                efivars_present: true,
                boot_order: Some(vec![0, 1]),
                entries: vec![
                    crate::boot_entries::RawBootEntry {
                        number: 0,
                        active: true,
                        description: "ubuntu".to_string(),
                        loader_path: Some("\\EFI\\ubuntu\\shimx64.efi".to_string()),
                        loader_present: Some(true),
                        partition_guid: Some(
                            "4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d".to_string(),
                        ),
                    },
                    crate::boot_entries::RawBootEntry {
                        number: 1,
                        active: true,
                        description: "old distro".to_string(),
                        loader_path: Some("\\EFI\\old\\grubx64.efi".to_string()),
                        loader_present: Some(false),
                        partition_guid: Some(
                            "4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d".to_string(),
                        ),
                    },
                ],
                esp_mounted: true,
            }),
            crate::initramfs::evaluate(&crate::initramfs::InitramfsInput {
                boot_readable: true,
                entries: &[
                    ("vmlinuz-6.8.0-45-generic".to_string(), Some(12_000_000)),
                    ("vmlinuz-6.8.0-41-generic".to_string(), Some(12_000_000)),
                    (
                        "initrd.img-6.8.0-41-generic".to_string(),
                        Some(90_000_000),
                    ),
                ],
                builder_configured: true,
                unified_images: false,
                running_release: Some("6.8.0-41-generic"),
                container: false,
            }),
            crate::sysctl_config::evaluate(sysctl_root.path(), false),
            crate::modules_load::evaluate(sysctl_root.path(), false, "6.12.1-test"),
            crate::crypttab::evaluate(sysctl_root.path(), false),
            crate::tmpfiles::evaluate(sysctl_root.path(), false, &|_, _| Some(false)),
            &BootOptions { top: 2 },
        );
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "total_seconds",
                "phases",
                "target",
                "target_reached_seconds",
                "system_state",
                "slowest",
                "hidden_units",
                "units_measured",
                "critical_chain",
                "failed_units",
                "mount_table",
                "boot_entries",
                "initramfs",
                "sysctl_config",
                "modules_load",
                "crypttab",
                "tmpfiles",
                "unavailable",
            ],
        );
        expect_keys(
            &v["boot_entries"],
            &[
                "state",
                "entries_total",
                "entries_in_order",
                "entries_checked",
                "entries_unverifiable",
                "entries",
                "entries_hidden",
                "container",
                "detail",
            ],
        );
        assert_eq!(v["boot_entries"]["state"], "degraded");
        assert_eq!(v["boot_entries"]["entries_checked"], 2);
        let entries = v["boot_entries"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        expect_keys(
            &entries[0],
            &[
                "number",
                "description",
                "active",
                "order_position",
                "loader_path",
                "status",
                "detail",
            ],
        );
        assert_eq!(entries[0]["status"], "ok");
        assert_eq!(entries[1]["status"], "missing");
        assert_eq!(entries[1]["order_position"], 2);
        expect_keys(
            &v["mount_table"],
            &[
                "state",
                "entries_total",
                "entries_checked",
                "entries_may_be_absent",
                "problems",
                "problems_hidden",
                "container",
                "detail",
            ],
        );
        assert_eq!(v["mount_table"]["state"], "broken");
        let problems = v["mount_table"]["problems"].as_array().unwrap();
        assert_eq!(problems.len(), 1);
        expect_keys(
            &problems[0],
            &["kind", "line", "device", "mount_point", "fs_type", "detail"],
        );
        expect_keys(
            &v["initramfs"],
            &[
                "state",
                "kernels_total",
                "kernels_paired",
                "faults",
                "hidden_faults",
                "container",
                "detail",
            ],
        );
        assert_eq!(v["initramfs"]["state"], "broken");
        assert_eq!(v["initramfs"]["kernels_total"], 2);
        assert_eq!(v["initramfs"]["kernels_paired"], 1);
        let faults = v["initramfs"]["faults"].as_array().unwrap();
        assert_eq!(faults.len(), 1);
        expect_keys(
            &faults[0],
            &[
                "kind",
                "kernel_file",
                "kernel",
                "image_file",
                "running",
                "newest",
                "detail",
            ],
        );
        assert_eq!(faults[0]["kind"], "missing-image");
        assert_eq!(faults[0]["kernel"], "6.8.0-45-generic");
        assert_eq!(faults[0]["image_file"], "initrd.img-6.8.0-45-generic");
        assert_eq!(faults[0]["running"], false);
        assert_eq!(faults[0]["newest"], true);
        expect_keys(
            &v["sysctl_config"],
            &[
                "state",
                "faults",
                "hidden_faults",
                "settings_checked",
                "files_checked",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(v["sysctl_config"]["state"], "broken");
        assert_eq!(v["sysctl_config"]["settings_checked"], 2);
        assert_eq!(v["sysctl_config"]["files_checked"], 1);
        assert_eq!(v["sysctl_config"]["unjudgeable"], 0);
        let sysctl_faults = v["sysctl_config"]["faults"].as_array().unwrap();
        assert_eq!(sysctl_faults.len(), 1);
        expect_keys(
            &sysctl_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(sysctl_faults[0]["kind"], "unknown-key");
        assert_eq!(sysctl_faults[0]["file"], "/etc/sysctl.d/10-tuning.conf");
        assert_eq!(sysctl_faults[0]["line"], 2);
        assert_eq!(sysctl_faults[0]["subject"], "kernel.hostnme");
        expect_keys(
            &v["modules_load"],
            &[
                "state",
                "faults",
                "hidden_faults",
                "modules_checked",
                "files_checked",
                "unjudgeable",
                "kernel_release",
                "detail",
            ],
        );
        assert_eq!(v["modules_load"]["state"], "broken");
        assert_eq!(v["modules_load"]["modules_checked"], 2);
        assert_eq!(v["modules_load"]["files_checked"], 1);
        assert_eq!(v["modules_load"]["unjudgeable"], 0);
        assert_eq!(v["modules_load"]["kernel_release"], "6.12.1-test");
        let module_faults = v["modules_load"]["faults"].as_array().unwrap();
        assert_eq!(module_faults.len(), 1);
        expect_keys(
            &module_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(module_faults[0]["kind"], "unknown-module");
        assert_eq!(module_faults[0]["file"], "/etc/modules-load.d/10-net.conf");
        assert_eq!(module_faults[0]["line"], 2);
        assert_eq!(module_faults[0]["subject"], "wiregaurd");
        expect_keys(
            &v["crypttab"],
            &[
                "state",
                "faults",
                "hidden_faults",
                "entries_total",
                "entries_checked",
                "entries_may_be_absent",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(v["crypttab"]["state"], "broken");
        assert_eq!(v["crypttab"]["entries_total"], 2);
        assert_eq!(v["crypttab"]["entries_checked"], 2);
        assert_eq!(v["crypttab"]["entries_may_be_absent"], 0);
        assert_eq!(v["crypttab"]["unjudgeable"], 0);
        let crypttab_faults = v["crypttab"]["faults"].as_array().unwrap();
        assert_eq!(crypttab_faults.len(), 2);
        expect_keys(
            &crypttab_faults[0],
            &["kind", "line", "target", "subject", "detail"],
        );
        assert_eq!(crypttab_faults[0]["kind"], "missing-device");
        assert_eq!(crypttab_faults[0]["line"], 2);
        assert_eq!(crypttab_faults[0]["target"], "data");
        assert_eq!(crypttab_faults[0]["subject"], "UUID=9999-zzzz");
        assert_eq!(crypttab_faults[1]["kind"], "missing-key-file");
        expect_keys(
            &v["tmpfiles"],
            &[
                "state",
                "faults",
                "hidden_faults",
                "entries_checked",
                "files_checked",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(v["tmpfiles"]["state"], "broken");
        assert_eq!(v["tmpfiles"]["entries_checked"], 2);
        assert_eq!(v["tmpfiles"]["files_checked"], 1);
        assert_eq!(v["tmpfiles"]["unjudgeable"], 0);
        let tmpfiles_faults = v["tmpfiles"]["faults"].as_array().unwrap();
        assert_eq!(tmpfiles_faults.len(), 1);
        expect_keys(
            &tmpfiles_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(tmpfiles_faults[0]["kind"], "missing-user");
        assert_eq!(tmpfiles_faults[0]["file"], "/etc/tmpfiles.d/10-app.conf");
        assert_eq!(tmpfiles_faults[0]["line"], 2);
        assert_eq!(tmpfiles_faults[0]["subject"], "goneuser");
        assert_eq!(problems[0]["kind"], "missing-device");
        assert_eq!(problems[0]["line"], 1);
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert!((v["total_seconds"].as_f64().unwrap() - 24.513).abs() < 0.001);
        assert_eq!(v["target"], "graphical.target");
        assert_eq!(v["system_state"], "running");
        assert_eq!(v["units_measured"], 3);
        assert_eq!(v["hidden_units"], 1);

        let phases = v["phases"].as_array().unwrap();
        assert_eq!(phases.len(), 4);
        expect_keys(
            &phases[0],
            &["phase", "seconds", "percent_of_total", "explanation"],
        );
        assert_eq!(phases[0]["phase"], "firmware");
        assert_eq!(phases[3]["phase"], "userspace");
        // Phase shares of the reported total add up to about 100.
        let share_sum: f64 = phases
            .iter()
            .map(|p| p["percent_of_total"].as_f64().unwrap())
            .sum();
        assert!((share_sum - 100.0).abs() < 1.0, "shares sum to {share_sum}");

        // Slowest sorts slowest first; the note is null for units
        // the clinic does not recognize, never absent.
        let slowest = v["slowest"].as_array().unwrap();
        assert_eq!(slowest.len(), 2);
        expect_keys(
            &slowest[0],
            &["unit", "seconds", "percent_of_userspace", "note"],
        );
        assert_eq!(slowest[0]["unit"], "NetworkManager-wait-online.service");
        assert_eq!(
            slowest[0]["note"],
            "waiting for the network before finishing boot"
        );

        let chain = v["critical_chain"].as_array().unwrap();
        assert_eq!(chain.len(), 2);
        expect_keys(&chain[0], &["unit", "active_at_seconds", "start_seconds"]);
        assert!(chain[0]["start_seconds"].is_null());
        assert!((chain[1]["start_seconds"].as_f64().unwrap() - 11.9).abs() < 0.001);

        assert_round_trip::<BootReport>(&v);

        // Without timing data the optional fields are null, never
        // absent (the tools rule for optional fields).
        let bare = boot::collect_from(
            None,
            None,
            None,
            None,
            None,
            crate::mount_table::MountTableSummary::default(),
            crate::boot_entries::BootEntriesSummary::default(),
            crate::initramfs::InitramfsSummary::default(),
            crate::sysctl_config::SysctlConfigSummary::default(),
            crate::modules_load::ModulesLoadSummary::default(),
            crate::crypttab::CrypttabSummary::default(),
            crate::tmpfiles::TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        let v = value(&bare);
        assert!(v["total_seconds"].is_null());
        assert!(v["target"].is_null());
        assert!(v["target_reached_seconds"].is_null());
        assert!(v["system_state"].is_null());
        assert_eq!(v["verdict"], "No boot timing data");

        // Enum spellings.
        assert_eq!(value(&boot::BootPhaseKind::Initrd), "initrd");
        assert_eq!(value(&boot::BootPhaseKind::Userspace), "userspace");
        assert_eq!(value(&crate::mount_table::MountTableState::Sound), "sound");
        assert_eq!(
            value(&crate::mount_table::MountProblemKind::MissingMountPoint),
            "missing-mount-point"
        );
        assert_eq!(
            value(&crate::boot_entries::BootEntriesState::NotUefi),
            "not-uefi"
        );
        assert_eq!(
            value(&crate::boot_entries::BootEntryStatus::Dangling),
            "dangling"
        );
        assert_eq!(
            value(&crate::initramfs::InitramfsState::Degraded),
            "degraded"
        );
        assert_eq!(
            value(&crate::initramfs::InitramfsFaultKind::TruncatedImage),
            "truncated-image"
        );
        assert_eq!(
            value(&crate::initramfs::InitramfsFaultKind::EmptyKernel),
            "empty-kernel"
        );
        assert_eq!(
            value(&crate::sysctl_config::SysctlConfigState::Healthy),
            "healthy"
        );
        assert_eq!(
            value(&crate::sysctl_config::SysctlFaultKind::MalformedLine),
            "malformed-line"
        );
        assert_eq!(
            value(&crate::sysctl_config::SysctlFaultKind::IgnoredFile),
            "ignored-file"
        );
        assert_eq!(
            value(&crate::modules_load::ModulesLoadState::Healthy),
            "healthy"
        );
        assert_eq!(
            value(&crate::modules_load::ModulesLoadFaultKind::UnknownModule),
            "unknown-module"
        );
        assert_eq!(
            value(&crate::modules_load::ModulesLoadFaultKind::IgnoredFile),
            "ignored-file"
        );
        assert_eq!(value(&crate::crypttab::CrypttabState::Degraded), "degraded");
        assert_eq!(
            value(&crate::crypttab::CrypttabFaultKind::MissingKeyFile),
            "missing-key-file"
        );
        assert_eq!(
            value(&crate::crypttab::CrypttabFaultKind::LooseKeyFile),
            "loose-key-file"
        );
        assert_eq!(
            value(&crate::crypttab::CrypttabKeyExposure::Everyone),
            "everyone"
        );
        assert_eq!(value(&crate::crypttab::CrypttabKeyExposure::Group), "group");
        assert_eq!(
            value(&crate::crypttab::CrypttabKeyExposure::NotExposed),
            "not-exposed"
        );
        // A fault written before the mode and exposure
        // fields existed loads with both unset, and a
        // loose key fault carries them.
        let old: crate::crypttab::CrypttabFault = serde_json::from_value(serde_json::json!({
            "kind": "missing-key-file",
            "line": 1,
            "target": "data",
            "subject": "/etc/luks/data.key",
            "detail": "gone"
        }))
        .unwrap();
        assert_eq!(old.mode, None);
        assert_eq!(old.exposure, None);
        let loose = serde_json::to_value(crate::crypttab::CrypttabFault {
            kind: crate::crypttab::CrypttabFaultKind::LooseKeyFile,
            line: 1,
            target: Some("data".to_string()),
            subject: Some("/etc/luks/data.key".to_string()),
            mode: Some(0o644),
            exposure: Some(crate::crypttab::CrypttabKeyExposure::Everyone),
            detail: "loose".to_string(),
        })
        .unwrap();
        assert_eq!(loose["kind"], "loose-key-file");
        assert_eq!(loose["mode"], 0o644);
        assert_eq!(loose["exposure"], "everyone");
        assert_eq!(
            value(&crate::crypttab::CrypttabFaultKind::DuplicateTarget),
            "duplicate-target"
        );
        assert_eq!(value(&crate::tmpfiles::TmpfilesState::Healthy), "healthy");
        assert_eq!(
            value(&crate::tmpfiles::TmpfilesFaultKind::MissingUser),
            "missing-user"
        );
        assert_eq!(
            value(&crate::tmpfiles::TmpfilesFaultKind::MissingCopySource),
            "missing-copy-source"
        );
        assert_eq!(
            value(&crate::tmpfiles::TmpfilesFaultKind::IgnoredFile),
            "ignored-file"
        );
    }

    #[test]
    fn boot_old_json_still_loads() {
        let report = boot::collect_from(
            None,
            None,
            None,
            None,
            None,
            crate::mount_table::MountTableSummary::default(),
            crate::boot_entries::BootEntriesSummary::default(),
            crate::initramfs::InitramfsSummary::default(),
            crate::sysctl_config::SysctlConfigSummary::default(),
            crate::modules_load::ModulesLoadSummary::default(),
            crate::crypttab::CrypttabSummary::default(),
            crate::tmpfiles::TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.remove("mount_table");
        obj.remove("boot_entries");
        obj.remove("initramfs");
        obj.remove("sysctl_config");
        obj.remove("modules_load");
        obj.remove("crypttab");
        obj.remove("tmpfiles");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: BootReport = serde_json::from_value(v).expect("old boot JSON must load");
        assert_eq!(back.schema_version, 1);
        assert_eq!(
            back.mount_table.state,
            crate::mount_table::MountTableState::Unknown
        );
        assert_eq!(
            back.boot_entries.state,
            crate::boot_entries::BootEntriesState::Unknown
        );
        assert_eq!(
            back.initramfs.state,
            crate::initramfs::InitramfsState::Unknown
        );
        assert_eq!(
            back.sysctl_config.state,
            crate::sysctl_config::SysctlConfigState::Unknown
        );
        assert_eq!(
            back.sysctl_config.detail,
            crate::sysctl_config::NOT_COLLECTED
        );
        assert_eq!(
            back.modules_load.state,
            crate::modules_load::ModulesLoadState::Unknown
        );
        assert_eq!(back.modules_load.detail, crate::modules_load::NOT_COLLECTED);
        assert!(back.modules_load.kernel_release.is_none());
        assert_eq!(back.crypttab.state, crate::crypttab::CrypttabState::Unknown);
        assert_eq!(back.crypttab.detail, crate::crypttab::NOT_COLLECTED);
        assert_eq!(back.tmpfiles.state, crate::tmpfiles::TmpfilesState::Unknown);
        assert_eq!(back.tmpfiles.detail, crate::tmpfiles::NOT_COLLECTED);
    }
    // ---- services ---------------------------------------------------------

    #[test]
    fn services_shape() {
        let mut report = services::collect_from(
            ScopeInput {
                unit_files: Some("docker.service enabled enabled\ncups.service enabled enabled\nsshd.service enabled enabled\nsystemd-journald.service static -\n"),
                units: Some("docker.service loaded active running Docker Application Container Engine\ncups.service loaded inactive dead CUPS Scheduler\nsshd.service loaded failed failed OpenSSH server daemon\nsystemd-journald.service loaded active running Journal Service\n"),
                show: Some("Id=docker.service\nDescription=Docker Application Container Engine\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=812\nMemoryCurrent=1288490188\nCPUUsageNSec=754000000000\n\nId=systemd-journald.service\nDescription=Journal Service\nActiveState=active\nSubState=running\nUnitFileState=static\nMainPID=17\nMemoryCurrent=[not set]\nCPUUsageNSec=417325000\n"),
            },
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions { top: 1 },
        );
        report.unit_programs = crate::unit_programs::UnitProgramsSummary {
            state: crate::unit_programs::UnitProgramsState::Broken,
            faults: vec![crate::unit_programs::UnitProgramFault {
                unit: "backup.service".to_string(),
                scope: crate::unit_programs::UnitProgramScope::System,
                kind: crate::unit_programs::UnitProgramFaultKind::ProgramMissing,
                program: Some("/opt/backup/run".to_string()),
                unit_file: Some("/etc/systemd/system/backup.service".to_string()),
                detail: "the program it runs, /opt/backup/run, does not exist.".to_string(),
            }],
            hidden_faults: 0,
            container: false,
            detail: "1 enabled service cannot start as it stands.".to_string(),
        };
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "summary",
                "running",
                "hidden_running",
                "enabled_not_running",
                "hidden_enabled_not_running",
                "failed",
                "hidden_failed",
                "unit_programs",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");
        assert_eq!(v["hidden_running"], 1);

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "installed",
                "running",
                "running_system",
                "running_user",
                "finished",
                "enabled_at_boot",
                "enabled_not_running",
                "failed",
                "masked",
                "memory_known",
                "memory_total_bytes",
                "total_memory_bytes",
            ],
        );
        assert_eq!(summary["installed"], 4);
        assert_eq!(summary["running"], 2);
        assert_eq!(summary["failed"], 1);
        assert_eq!(summary["memory_known"], 1);
        assert_eq!(summary["memory_total_bytes"], 1288490188u64);
        assert_eq!(summary["total_memory_bytes"], 16u64 * 1024 * 1024 * 1024);

        // Running sorts heaviest first; memory is null, never
        // absent, where accounting is off.
        let running = v["running"].as_array().unwrap();
        assert_eq!(running.len(), 1);
        expect_keys(
            &running[0],
            &[
                "unit",
                "scope",
                "state",
                "description",
                "note",
                "starts_at_boot",
                "main_pid",
                "memory_bytes",
                "cpu_seconds",
            ],
        );
        assert_eq!(running[0]["unit"], "docker.service");
        assert_eq!(running[0]["scope"], "system");
        assert_eq!(running[0]["state"], "running");
        assert_eq!(running[0]["note"], "containers");
        assert_eq!(running[0]["starts_at_boot"], true);
        assert_eq!(running[0]["main_pid"], 812);
        assert!((running[0]["cpu_seconds"].as_f64().unwrap() - 754.0).abs() < 0.001);

        let stopped = v["enabled_not_running"].as_array().unwrap();
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0]["unit"], "cups.service");
        assert_eq!(stopped[0]["state"], "stopped");
        assert!(stopped[0]["memory_bytes"].is_null());
        assert!(stopped[0]["main_pid"].is_null());

        let failed = v["failed"].as_array().unwrap();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0]["unit"], "sshd.service");
        assert_eq!(failed[0]["state"], "failed");

        let programs = &v["unit_programs"];
        expect_keys(
            programs,
            &["state", "faults", "hidden_faults", "container", "detail"],
        );
        assert_eq!(programs["state"], "broken");
        assert_eq!(programs["container"], false);
        let program_faults = programs["faults"].as_array().unwrap();
        assert_eq!(program_faults.len(), 1);
        expect_keys(
            &program_faults[0],
            &["unit", "scope", "kind", "program", "unit_file", "detail"],
        );
        assert_eq!(program_faults[0]["unit"], "backup.service");
        assert_eq!(program_faults[0]["scope"], "system");
        assert_eq!(program_faults[0]["kind"], "program-missing");
        assert_eq!(program_faults[0]["program"], "/opt/backup/run");

        assert_round_trip::<ServicesReport>(&v);

        // Without systemd the totals are null, never absent.
        let bare = services::collect_from(
            ScopeInput::default(),
            ScopeInput::default(),
            None,
            &ServicesOptions::default(),
        );
        let v = value(&bare);
        assert_eq!(v["verdict"], "No service data");
        assert!(v["summary"]["memory_total_bytes"].is_null());
        assert!(v["summary"]["total_memory_bytes"].is_null());

        // Enum spellings.
        assert_eq!(value(&services::ServiceScope::System), "system");
        assert_eq!(value(&services::ServiceScope::User), "user");
        assert_eq!(value(&services::ServiceState::Running), "running");
        assert_eq!(value(&services::ServiceState::Stopped), "stopped");
        assert_eq!(value(&services::ServiceState::Failed), "failed");
        use crate::unit_programs::{UnitProgramFaultKind, UnitProgramScope, UnitProgramsState};
        assert_eq!(value(&UnitProgramsState::Healthy), "healthy");
        assert_eq!(value(&UnitProgramsState::Broken), "broken");
        assert_eq!(value(&UnitProgramsState::Unknown), "unknown");
        assert_eq!(value(&UnitProgramScope::System), "system");
        assert_eq!(value(&UnitProgramScope::User), "user");
        assert_eq!(
            value(&UnitProgramFaultKind::ProgramMissing),
            "program-missing"
        );
        assert_eq!(
            value(&UnitProgramFaultKind::ProgramNotExecutable),
            "program-not-executable"
        );
        assert_eq!(
            value(&UnitProgramFaultKind::UnitFileMissing),
            "unit-file-missing"
        );
    }

    #[test]
    fn services_old_json_still_loads() {
        let report = services::collect_from(
            ScopeInput::default(),
            ScopeInput::default(),
            None,
            &ServicesOptions::default(),
        );
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        // Reports written before the unit_programs field
        // existed load with the unknown default.
        obj.remove("unit_programs");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: ServicesReport = serde_json::from_value(v).expect("old services JSON must load");
        assert_eq!(back.schema_version, 1);
        assert_eq!(
            back.unit_programs.state,
            crate::unit_programs::UnitProgramsState::Unknown
        );
        assert!(back.unit_programs.faults.is_empty());
    }

    // ---- packages ---------------------------------------------------------

    #[test]
    fn packages_shape() {
        let distro =
            DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        let report = packages::collect_from(
            &distro,
            PackagesInput {
                inventory: Some("ii \ttexlive-full\t900000\t2023.1\tall\nii \tlibssl3t64\t6000\t3.0.13-1\tamd64\nii \tbash\t3000\t5.2-1\tamd64\n"),
                manual: Some("texlive-full\nbash\n"),
                held: Some("bash\n"),
                orphans: Some("Remv libssl3t64 [3.0]\n"),
                updates: Some("Listing...\nopenssl/noble-security 3.0 amd64 [upgradable from: 2.9]\nvim/noble-updates 9.1 amd64 [upgradable from: 9.0]\n"),
                cache_bytes: Some(1024),
                trust: Some(crate::package_trust::PackageTrustSummary {
                    state: crate::package_trust::TrustState::UnsignedAccepted,
                    offenses: vec![crate::package_trust::TrustOffense {
                        source: "the apt source for https://example.com/repo".to_string(),
                        file: "/etc/apt/sources.list.d/example.list".to_string(),
                        setting: "trusted=yes".to_string(),
                        repair: "remove `trusted=yes` and reference the signing key".to_string(),
                        global: false,
                    }],
                    hidden_offenses: 0,
                    global_offense: false,
                    detail: "the apt source for https://example.com/repo accepts unsigned packages"
                        .to_string(),
                }),
                state: Some(crate::package_state::PackageStateSummary {
                    state: crate::package_state::PackageStateKind::Broken,
                    issues: vec![crate::package_state::PackageStateIssue {
                        kind: crate::package_state::PackageIssueKind::DpkgBadState,
                        subject: "foo:amd64".to_string(),
                        detail: "dpkg lists this package as only half configured.".to_string(),
                        repair: "Run `sudo dpkg --configure -a`.".to_string(),
                    }],
                    hidden_issues: 0,
                    detail: "dpkg --audit lists 1 package in a bad state.".to_string(),
                }),
                ..Default::default()
            },
            &PackagesOptions { top: 2 },
        );
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "distro_name",
                "distro_id",
                "package_manager",
                "summary",
                "trust",
                "state",
                "biggest",
                "hidden_biggest",
                "orphans",
                "hidden_orphans",
                "updates",
                "hidden_updates",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");
        assert_eq!(v["distro_id"], "ubuntu");
        assert_eq!(v["package_manager"], "apt");
        assert_eq!(v["hidden_biggest"], 1);
        assert_eq!(v["hidden_orphans"], 0);
        assert_eq!(v["hidden_updates"], 0);

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "installed",
                "size_known",
                "total_size_bytes",
                "manual_count",
                "dependency_count",
                "foreign_count",
                "held_count",
                "orphan_count",
                "orphan_size_bytes",
                "pending_updates",
                "security_updates",
                "cache_bytes",
                "snap_packages",
                "flatpak_apps",
                "flatpak_runtimes",
            ],
        );
        assert_eq!(summary["installed"], 3);
        assert_eq!(summary["size_known"], 3);
        assert_eq!(summary["total_size_bytes"], 909_000u64 * 1024);
        assert_eq!(summary["manual_count"], 2);
        assert_eq!(summary["dependency_count"], 1);
        // Foreign packages are an Arch distinction: null on apt.
        assert!(summary["foreign_count"].is_null());
        assert_eq!(summary["held_count"], 1);
        assert_eq!(summary["orphan_count"], 1);
        assert_eq!(summary["orphan_size_bytes"], 6000u64 * 1024);
        assert_eq!(summary["pending_updates"], 2);
        assert_eq!(summary["security_updates"], 1);
        assert_eq!(summary["cache_bytes"], 1024);
        // No snap or flatpak input: null, never absent.
        assert!(summary["snap_packages"].is_null());
        assert!(summary["flatpak_apps"].is_null());
        assert!(summary["flatpak_runtimes"].is_null());

        // Biggest sorts by size; optional fields are null,
        // never absent.
        let biggest = v["biggest"].as_array().unwrap();
        assert_eq!(biggest.len(), 2);
        expect_keys(
            &biggest[0],
            &["name", "version", "arch", "size_bytes", "manual", "note"],
        );
        assert_eq!(biggest[0]["name"], "texlive-full");
        assert_eq!(biggest[0]["version"], "2023.1");
        assert_eq!(biggest[0]["arch"], "all");
        assert_eq!(biggest[0]["size_bytes"], 900_000u64 * 1024);
        assert_eq!(biggest[0]["manual"], true);
        assert!(biggest[0]["note"].is_null());
        assert_eq!(biggest[1]["name"], "libssl3t64");
        assert_eq!(biggest[1]["manual"], false);
        assert!(biggest[1]["note"].as_str().unwrap().contains("library"));

        let orphans = v["orphans"].as_array().unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0]["name"], "libssl3t64");
        assert_eq!(orphans[0]["size_bytes"], 6000u64 * 1024);

        // Update names sort by name.
        assert_eq!(v["updates"], serde_json::json!(["openssl", "vim"]));

        // The trust summary rides the report with the exact
        // offense shape the package-trust check scores.
        let trust = &v["trust"];
        expect_keys(
            trust,
            &[
                "state",
                "offenses",
                "hidden_offenses",
                "global_offense",
                "detail",
            ],
        );
        assert_eq!(trust["state"], "unsigned-accepted");
        assert_eq!(trust["hidden_offenses"], 0);
        assert_eq!(trust["global_offense"], false);
        let offenses = trust["offenses"].as_array().unwrap();
        assert_eq!(offenses.len(), 1);
        expect_keys(
            &offenses[0],
            &["source", "file", "setting", "repair", "global"],
        );
        assert_eq!(offenses[0]["setting"], "trusted=yes");
        assert_eq!(offenses[0]["global"], false);
        // The unsigned source leads the read at Look level.
        assert!(v["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["level"] == "look"
                && n["text"].as_str().unwrap().contains("unsigned packages")));

        // The state summary rides the report with the
        // exact issue shape the package-state check scores.
        let state = &v["state"];
        expect_keys(state, &["state", "issues", "hidden_issues", "detail"]);
        assert_eq!(state["state"], "broken");
        assert_eq!(state["hidden_issues"], 0);
        let issues = state["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        expect_keys(&issues[0], &["kind", "subject", "detail", "repair"]);
        assert_eq!(issues[0]["kind"], "dpkg-bad-state");
        assert_eq!(issues[0]["subject"], "foo:amd64");
        // The broken state leads the read at Look level.
        assert!(v["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["level"] == "look"
                && n["text"]
                    .as_str()
                    .unwrap()
                    .contains("package manager reports")));

        assert_round_trip::<PackagesReport>(&v);

        // Without package records the totals are null, never
        // absent, and the verdict says so.
        let bare = packages::collect_from(
            &distro,
            PackagesInput::default(),
            &PackagesOptions::default(),
        );
        let v = value(&bare);
        assert_eq!(v["verdict"], "No package data");
        assert!(v["summary"]["total_size_bytes"].is_null());
        assert!(v["summary"]["manual_count"].is_null());
        assert!(v["summary"]["pending_updates"].is_null());
        // No trust input: the not-collected default, never
        // absent, and no unavailable line for it.
        assert_eq!(v["trust"]["state"], "unknown");
        assert_eq!(v["trust"]["detail"], crate::package_trust::NOT_COLLECTED);
        assert!(v["unavailable"]
            .as_array()
            .unwrap()
            .iter()
            .all(|u| !u.as_str().unwrap().contains("Package trust")));

        // Enum spellings.
        assert_eq!(value(&crate::distro::PackageManager::Pacman), "pacman");
        assert_eq!(value(&crate::distro::PackageManager::Apt), "apt");
        assert_eq!(value(&crate::distro::PackageManager::Dnf), "dnf");
        assert_eq!(value(&crate::distro::PackageManager::Zypper), "zypper");
        assert_eq!(value(&crate::distro::PackageManager::Apk), "apk");
        assert_eq!(value(&crate::distro::PackageManager::Unknown), "unknown");
        assert_eq!(
            value(&crate::package_trust::TrustState::Verified),
            "verified"
        );
        assert_eq!(
            value(&crate::package_trust::TrustState::UnsignedAccepted),
            "unsigned-accepted"
        );
        assert_eq!(value(&crate::package_trust::TrustState::Unknown), "unknown");
        assert_eq!(
            value(&crate::package_state::PackageStateKind::Healthy),
            "healthy"
        );
        assert_eq!(
            value(&crate::package_state::PackageStateKind::Broken),
            "broken"
        );
        assert_eq!(
            value(&crate::package_state::PackageStateKind::Unknown),
            "unknown"
        );
        assert_eq!(
            value(&crate::package_state::PackageIssueKind::StaleLock),
            "stale-lock"
        );
        assert_eq!(
            value(&crate::package_state::PackageIssueKind::DependencyProblem),
            "dependency-problem"
        );
    }

    #[test]
    fn packages_old_json_still_loads() {
        let distro = DistroInfo::parse("NAME=\"Arch Linux\"\nID=arch\n");
        let report = packages::collect_from(
            &distro,
            PackagesInput::default(),
            &PackagesOptions::default(),
        );
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        // JSON written before the trust object existed
        // loads with the unknown default.
        obj.remove("trust");
        // Same for the state object.
        obj.remove("state");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: PackagesReport = serde_json::from_value(v).expect("old packages JSON must load");
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.trust.state, crate::package_trust::TrustState::Unknown);
        assert_eq!(
            back.state.state,
            crate::package_state::PackageStateKind::Unknown
        );
    }

    // ---- users ------------------------------------------------------------

    fn users_shell_exists(shell: &str) -> bool {
        matches!(shell, "/bin/bash" | "/usr/sbin/nologin")
    }

    fn users_home_state(home: &str, _uid: u32) -> (bool, Option<bool>) {
        if home == "/home/bob" {
            (false, None)
        } else {
            (true, Some(true))
        }
    }

    fn users_probes() -> UserProbes<'static> {
        UserProbes {
            shell_exists: &users_shell_exists,
            home_state: &users_home_state,
        }
    }

    #[test]
    fn users_shape() {
        let mut report = users::collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nsvc:x:150:150:Service:/var/lib/svc:/bin/bash\nalice:x:1000:1000:Alice Liddell,,,:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
                ),
                group: Some("root:x:0:\nsudo:x:27:alice\ndocker:x:999:bob\nalice:x:1000:\nbob:x:1001:\n"),
                shadow: Some(
                    "root:*::0:99999:7:::\nsvc:$6$h:20700:0:99999:7:::\nalice:$6$h:20700:0:99999:7:::\nbob::20600:0:99999:7:::\n",
                ),
                sudoers: Some("%sudo ALL=(ALL:ALL) ALL\n"),
                sudoers_present: true,
                lastlog: Some(
                    "Username Port From Latest\nalice pts/0 laptop Sun Dec  6 01:23:45 +0000 2026\nbob **Never logged in**\n",
                ),
                who: Some("alice pts/0 2026-12-07 01:30 (laptop)\n"),
                lastb: Some(
                    "root ssh:notty 203.0.113.9 Mon Dec  7 00:10 - 00:10 (00:00)\n\nbtmp begins Sun Dec  6 22:12:12 2026\n",
                ),
                now_unix: 1_796_601_600,
                ..Default::default()
            },
            &users_probes(),
        );
        // collect_users attaches visudo's live verdict;
        // the fixture carries a broken one so the shape
        // pins the error objects too.
        report.sudo_config = crate::sudo_config::SudoConfigSummary {
            state: crate::sudo_config::SudoConfigState::Broken,
            errors: vec![crate::sudo_config::SudoConfigError {
                kind: crate::sudo_config::SudoErrorKind::Syntax,
                file: "/etc/sudoers".to_string(),
                line: Some(7),
                detail: "visudo reports a syntax error at line 7: syntax error.".to_string(),
            }],
            hidden_errors: 0,
            detail: "visudo reports 1 syntax error in the sudo rules.".to_string(),
        };
        report.pam_config = crate::pam_config::PamConfigSummary {
            state: crate::pam_config::PamConfigState::Broken,
            faults: vec![crate::pam_config::PamFault {
                kind: crate::pam_config::PamFaultKind::MissingModule,
                file: "/etc/pam.d/sshd".to_string(),
                line: Some(3),
                subject: "pam_missing.so".to_string(),
                detail: "the auth step names pam_missing.so as required, but the module file does not exist.".to_string(),
            }],
            hidden_faults: 0,
            detail: "the sign-in stacks name 1 piece that does not exist.".to_string(),
        };
        report.sysusers = crate::sysusers::SysusersSummary {
            state: crate::sysusers::SysusersState::Broken,
            faults: vec![crate::sysusers::SysusersFault {
                kind: crate::sysusers::SysusersFaultKind::MissingUser,
                file: "/etc/sysusers.d/app.conf".to_string(),
                line: Some(2),
                subject: Some("goneuser".to_string()),
                detail: "adds the user goneuser to the group adm, but no such user exists on this machine.".to_string(),
            }],
            hidden_faults: 0,
            entries_checked: 4,
            files_checked: 2,
            unjudgeable: 1,
            detail: "the sysusers configuration has 1 fault.".to_string(),
        };
        report.login_config = crate::login_config::LoginConfigSummary {
            state: crate::login_config::LoginConfigState::Broken,
            faults: vec![crate::login_config::LoginConfigFault {
                kind: crate::login_config::LoginConfigFaultKind::MissingModule,
                file: "/etc/nsswitch.conf".to_string(),
                line: Some(1),
                subject: Some("sss".to_string()),
                detail: "the passwd line names the sss source, but its module file is gone."
                    .to_string(),
            }],
            hidden_faults: 0,
            entries_checked: 6,
            files_checked: 2,
            unjudgeable: 1,
            detail: "the account settings have 1 fault.".to_string(),
        };
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "uid_min",
                "uid_max",
                "accounts_total",
                "human_accounts",
                "system_accounts",
                "root_accounts",
                "users",
                "hidden_users",
                "system_login_shells",
                "hidden_system_login_shells",
                "extra_root_accounts",
                "empty_password_accounts",
                "faults",
                "root_equivalent_group_members",
                "failed_logins",
                "shadow_readable",
                "sudoers_readable",
                "sudo_config",
                "pam_config",
                "sysusers",
                "login_config",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");
        assert_eq!(v["uid_min"], 1000);
        assert_eq!(v["uid_max"], 60000);
        assert_eq!(v["accounts_total"], 4);
        assert_eq!(v["human_accounts"], 2);
        assert_eq!(v["system_accounts"], 1);
        assert_eq!(v["root_accounts"], 1);
        assert_eq!(v["hidden_users"], 0);
        assert_eq!(v["empty_password_accounts"], serde_json::json!(["bob"]));
        assert_eq!(v["extra_root_accounts"], serde_json::json!([]));
        assert_eq!(v["shadow_readable"], true);
        assert_eq!(v["sudoers_readable"], true);

        // The sudo configuration summary rides along: state,
        // the proven faults with file and line, and the
        // detail line. An error with no line is null there,
        // never absent.
        let sudo = &v["sudo_config"];
        expect_keys(sudo, &["state", "errors", "hidden_errors", "detail"]);
        assert_eq!(sudo["state"], "broken");
        assert_eq!(sudo["hidden_errors"], 0);
        let errors = sudo["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        expect_keys(&errors[0], &["kind", "file", "line", "detail"]);
        assert_eq!(errors[0]["kind"], "syntax");
        assert_eq!(errors[0]["file"], "/etc/sudoers");
        assert_eq!(errors[0]["line"], 7);

        // The PAM configuration summary rides along the
        // same way: state, the proven faults with file,
        // line, and subject, and the detail line.
        let pam = &v["pam_config"];
        expect_keys(pam, &["state", "faults", "hidden_faults", "detail"]);
        assert_eq!(pam["state"], "broken");
        assert_eq!(pam["hidden_faults"], 0);
        let pam_faults = pam["faults"].as_array().unwrap();
        assert_eq!(pam_faults.len(), 1);
        expect_keys(
            &pam_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(pam_faults[0]["kind"], "missing-module");
        assert_eq!(pam_faults[0]["file"], "/etc/pam.d/sshd");
        assert_eq!(pam_faults[0]["line"], 3);
        assert_eq!(pam_faults[0]["subject"], "pam_missing.so");

        // The sysusers summary rides along the same
        // way: state, the proven faults with file,
        // line, and subject, the counts, and the
        // detail line.
        let sysusers = &v["sysusers"];
        expect_keys(
            sysusers,
            &[
                "state",
                "faults",
                "hidden_faults",
                "entries_checked",
                "files_checked",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(sysusers["state"], "broken");
        assert_eq!(sysusers["hidden_faults"], 0);
        assert_eq!(sysusers["entries_checked"], 4);
        assert_eq!(sysusers["files_checked"], 2);
        assert_eq!(sysusers["unjudgeable"], 1);
        let sysusers_faults = sysusers["faults"].as_array().unwrap();
        assert_eq!(sysusers_faults.len(), 1);
        expect_keys(
            &sysusers_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(sysusers_faults[0]["kind"], "missing-user");
        assert_eq!(sysusers_faults[0]["file"], "/etc/sysusers.d/app.conf");
        assert_eq!(sysusers_faults[0]["line"], 2);
        assert_eq!(sysusers_faults[0]["subject"], "goneuser");

        // The login-config summary rides along the
        // same way: state, the proven faults with
        // file, line, and subject, the counts, and
        // the detail line.
        let login_config = &v["login_config"];
        expect_keys(
            login_config,
            &[
                "state",
                "faults",
                "hidden_faults",
                "entries_checked",
                "files_checked",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(login_config["state"], "broken");
        assert_eq!(login_config["hidden_faults"], 0);
        assert_eq!(login_config["entries_checked"], 6);
        assert_eq!(login_config["files_checked"], 2);
        assert_eq!(login_config["unjudgeable"], 1);
        let login_faults = login_config["faults"].as_array().unwrap();
        assert_eq!(login_faults.len(), 1);
        expect_keys(
            &login_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(login_faults[0]["kind"], "missing-module");
        assert_eq!(login_faults[0]["file"], "/etc/nsswitch.conf");
        assert_eq!(login_faults[0]["line"], 1);
        assert_eq!(login_faults[0]["subject"], "sss");

        // Users sort by user id, then name; optional fields
        // are null, never absent.
        let users = v["users"].as_array().unwrap();
        assert_eq!(users.len(), 3);
        expect_keys(
            &users[1],
            &[
                "name",
                "uid",
                "primary_group",
                "full_name",
                "shell",
                "can_log_in",
                "password_status",
                "password_last_change_unix",
                "password_expired",
                "account_expires_unix",
                "is_administrator",
                "admin_via",
                "passwordless_sudo",
                "passwordless_root",
                "limited_sudo",
                "last_login_unix",
                "last_login_from",
                "logged_in_now",
                "sessions_now",
                "home",
                "home_exists",
                "home_owned_by_user",
            ],
        );
        assert_eq!(users[0]["name"], "root");
        // A sudo password does not apply to root: null.
        assert!(users[0]["passwordless_sudo"].is_null());
        assert!(users[0]["passwordless_root"].is_null());
        let alice = &users[1];
        assert_eq!(alice["name"], "alice");
        assert_eq!(alice["uid"], 1000);
        assert_eq!(alice["primary_group"], "alice");
        assert_eq!(alice["full_name"], "Alice Liddell");
        assert_eq!(alice["can_log_in"], true);
        assert_eq!(alice["password_status"], "set");
        assert_eq!(alice["password_last_change_unix"], 20_700u64 * 86_400);
        assert_eq!(alice["password_expired"], false);
        assert!(alice["account_expires_unix"].is_null());
        assert_eq!(alice["is_administrator"], true);
        assert_eq!(
            alice["admin_via"],
            serde_json::json!(["sudoers group rule"])
        );
        assert_eq!(alice["passwordless_sudo"], false);
        assert_eq!(alice["passwordless_root"], false);
        assert_eq!(alice["limited_sudo"], false);
        assert_eq!(alice["last_login_unix"], 1_796_520_225);
        assert_eq!(alice["last_login_from"], "laptop");
        assert_eq!(alice["logged_in_now"], true);
        assert_eq!(alice["sessions_now"], 1);
        assert_eq!(alice["home_exists"], true);
        assert_eq!(alice["home_owned_by_user"], true);
        let bob = &users[2];
        assert_eq!(bob["password_status"], "empty");
        assert!(bob["last_login_unix"].is_null());
        assert!(bob["last_login_from"].is_null());
        assert_eq!(bob["home_exists"], false);
        assert!(bob["home_owned_by_user"].is_null());

        let shells = v["system_login_shells"].as_array().unwrap();
        assert_eq!(shells.len(), 1);
        expect_keys(&shells[0], &["name", "uid", "shell", "password_status"]);
        assert_eq!(shells[0]["name"], "svc");
        assert_eq!(shells[0]["password_status"], "set");

        let members = v["root_equivalent_group_members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        expect_keys(&members[0], &["user", "group"]);
        assert_eq!(members[0]["user"], "bob");
        assert_eq!(members[0]["group"], "docker");

        let failed = &v["failed_logins"];
        expect_keys(
            failed,
            &["sampled", "sample_limit", "top_user", "top_user_count"],
        );
        assert_eq!(failed["sampled"], 1);
        assert_eq!(failed["sample_limit"], 200);
        assert_eq!(failed["top_user"], "root");
        assert_eq!(failed["top_user_count"], 1);

        // Faults group the provable account-file faults in
        // a fixed kind order: bob's empty password and
        // missing home, the service account that can sign
        // in like a person.
        let faults = v["faults"].as_array().unwrap();
        assert_eq!(faults.len(), 3);
        expect_keys(&faults[0], &["kind", "accounts", "detail"]);
        assert_eq!(faults[0]["kind"], "empty-password-login");
        assert_eq!(faults[0]["accounts"], serde_json::json!(["bob"]));
        assert_eq!(faults[1]["kind"], "system-login-password");
        assert_eq!(faults[1]["accounts"], serde_json::json!(["svc"]));
        assert_eq!(faults[2]["kind"], "missing-home");
        assert_eq!(faults[2]["accounts"], serde_json::json!(["bob"]));

        assert_round_trip::<UsersReport>(&v);

        // Reports written before the faults field existed
        // still load, with an empty fault list.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("faults");
        let back: UsersReport = serde_json::from_value(old).unwrap();
        assert!(back.faults.is_empty());

        // Reports written before the sudo_config field
        // existed load with the unknown default.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("sudo_config");
        let back: UsersReport = serde_json::from_value(old).unwrap();
        assert_eq!(
            back.sudo_config.state,
            crate::sudo_config::SudoConfigState::Unknown
        );
        assert!(back.sudo_config.errors.is_empty());

        // Reports written before the pam_config field
        // existed load with the unknown default.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("pam_config");
        let back: UsersReport = serde_json::from_value(old).unwrap();
        assert_eq!(
            back.pam_config.state,
            crate::pam_config::PamConfigState::Unknown
        );
        assert!(back.pam_config.faults.is_empty());

        // Reports written before the sysusers field
        // existed load with the unknown default.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("sysusers");
        let back: UsersReport = serde_json::from_value(old).unwrap();
        assert_eq!(back.sysusers.state, crate::sysusers::SysusersState::Unknown);
        assert!(back.sysusers.faults.is_empty());
        assert_eq!(back.sysusers.detail, crate::sysusers::NOT_COLLECTED);

        // Reports written before the login_config
        // field existed load with the unknown
        // default.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("login_config");
        let back: UsersReport = serde_json::from_value(old).unwrap();
        assert_eq!(
            back.login_config.state,
            crate::login_config::LoginConfigState::Unknown
        );
        assert!(back.login_config.faults.is_empty());
        assert_eq!(back.login_config.detail, crate::login_config::NOT_COLLECTED);

        // Without readable sudo rules the passwordless
        // fields are null, never absent, and rights come
        // from the administrator groups.
        let fallback = users::collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
                ),
                group: Some("root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n"),
                sudoers_present: true,
                now_unix: 1_796_601_600,
                ..Default::default()
            },
            &users_probes(),
        );
        let v = value(&fallback);
        assert_eq!(
            v["users"][1]["admin_via"],
            serde_json::json!(["sudo group"])
        );
        assert!(v["users"][1]["passwordless_sudo"].is_null());
        assert!(v["users"][1]["passwordless_root"].is_null());
        assert_eq!(v["users"][1]["password_status"], "unknown");
        assert!(v["failed_logins"].is_null());

        // Without account records the verdict says so.
        let bare = users::collect_from(
            UsersInput {
                now_unix: 1_796_601_600,
                ..Default::default()
            },
            &users_probes(),
        );
        let v = value(&bare);
        assert_eq!(v["verdict"], "No account data");
        assert_eq!(v["accounts_total"], 0);
        assert!(v["failed_logins"].is_null());

        // Enum spellings.
        assert_eq!(value(&PasswordStatus::Set), "set");
        assert_eq!(value(&PasswordStatus::Locked), "locked");
        assert_eq!(value(&PasswordStatus::Empty), "empty");
        assert_eq!(value(&PasswordStatus::Unknown), "unknown");
        use crate::users::AccountFaultKind;
        assert_eq!(
            value(&AccountFaultKind::EmptyPasswordLogin),
            "empty-password-login"
        );
        assert_eq!(
            value(&AccountFaultKind::EmptyPasswordNoLogin),
            "empty-password-no-login"
        );
        assert_eq!(value(&AccountFaultKind::ExtraRoot), "extra-root");
        assert_eq!(value(&AccountFaultKind::DuplicateUid), "duplicate-uid");
        assert_eq!(value(&AccountFaultKind::DuplicateName), "duplicate-name");
        assert_eq!(value(&AccountFaultKind::MissingShell), "missing-shell");
        assert_eq!(
            value(&AccountFaultKind::SystemLoginPassword),
            "system-login-password"
        );
        assert_eq!(value(&AccountFaultKind::MissingHome), "missing-home");
        assert_eq!(value(&AccountFaultKind::HomeWrongOwner), "home-wrong-owner");
        assert_eq!(
            value(&AccountFaultKind::NoAdministrator),
            "no-administrator"
        );
        use crate::sudo_config::{SudoConfigState, SudoErrorKind};
        assert_eq!(value(&SudoConfigState::Healthy), "healthy");
        assert_eq!(value(&SudoConfigState::Broken), "broken");
        assert_eq!(value(&SudoConfigState::Unknown), "unknown");
        assert_eq!(value(&SudoErrorKind::Syntax), "syntax");
        assert_eq!(value(&SudoErrorKind::MissingFile), "missing-file");
        assert_eq!(value(&SudoErrorKind::BadPermissions), "bad-permissions");
        use crate::pam_config::{PamConfigState, PamFaultKind};
        assert_eq!(value(&PamConfigState::Healthy), "healthy");
        assert_eq!(value(&PamConfigState::Broken), "broken");
        assert_eq!(value(&PamConfigState::Unknown), "unknown");
        assert_eq!(value(&PamFaultKind::MissingModule), "missing-module");
        assert_eq!(value(&PamFaultKind::MissingInclude), "missing-include");
        assert_eq!(value(&PamFaultKind::EmptyStack), "empty-stack");
        use crate::sysusers::{SysusersFaultKind, SysusersState};
        assert_eq!(value(&SysusersState::Healthy), "healthy");
        assert_eq!(value(&SysusersState::Broken), "broken");
        assert_eq!(value(&SysusersState::Unknown), "unknown");
        assert_eq!(value(&SysusersFaultKind::UnknownType), "unknown-type");
        assert_eq!(value(&SysusersFaultKind::MalformedLine), "malformed-line");
        assert_eq!(value(&SysusersFaultKind::InvalidName), "invalid-name");
        assert_eq!(value(&SysusersFaultKind::BadId), "bad-id");
        assert_eq!(value(&SysusersFaultKind::MissingIdFile), "missing-id-file");
        assert_eq!(value(&SysusersFaultKind::BadRange), "bad-range");
        assert_eq!(value(&SysusersFaultKind::MissingUser), "missing-user");
        assert_eq!(value(&SysusersFaultKind::MissingGroup), "missing-group");
        assert_eq!(value(&SysusersFaultKind::IdConflict), "id-conflict");
        assert_eq!(value(&SysusersFaultKind::MissingShell), "missing-shell");
        assert_eq!(value(&SysusersFaultKind::IgnoredFile), "ignored-file");
        use crate::login_config::{LoginConfigFaultKind, LoginConfigState};
        assert_eq!(value(&LoginConfigState::Healthy), "healthy");
        assert_eq!(value(&LoginConfigState::Broken), "broken");
        assert_eq!(value(&LoginConfigState::Unknown), "unknown");
        assert_eq!(
            value(&LoginConfigFaultKind::MalformedLine),
            "malformed-line"
        );
        assert_eq!(
            value(&LoginConfigFaultKind::DuplicateDatabase),
            "duplicate-database"
        );
        assert_eq!(value(&LoginConfigFaultKind::EmptySources), "empty-sources");
        assert_eq!(
            value(&LoginConfigFaultKind::MissingModule),
            "missing-module"
        );
        assert_eq!(value(&LoginConfigFaultKind::BadAction), "bad-action");
        assert_eq!(value(&LoginConfigFaultKind::BadValue), "bad-value");
        assert_eq!(
            value(&LoginConfigFaultKind::InvertedRange),
            "inverted-range"
        );
    }

    // ---- hardware ---------------------------------------------------------

    fn fixture_health() -> crate::hwhealth::HardwareHealth {
        use crate::hwhealth::{
            BatteryHealth, DriveHealthReport, GpuHealth, HealthVerdict, MemoryHealth, SensorKind,
            TempSensor, TempState, ThermalHealth,
        };
        crate::hwhealth::HardwareHealth {
            drives: vec![DriveHealthReport {
                name: "nvme0n1".to_string(),
                model: Some("Fixture NVMe".to_string()),
                verdict: HealthVerdict::Watch,
                reasons: vec!["the drive has used 85% of its rated write life".to_string()],
                percentage_used: Some(85),
                tbw_written: Some("120 TB".to_string()),
                power_on_hours: Some(9000),
                temperature_c: Some(44),
                reallocated: None,
                pending: None,
                wear_remaining_percent: None,
                media_errors: Some(0),
                available_spare: Some(100),
                power_cycles: Some(300),
                unsafe_shutdowns: Some(2),
            }],
            batteries: vec![BatteryHealth {
                name: "BAT0".to_string(),
                model: Some("FixtureCell".to_string()),
                health_percent: Some(75.0),
                full_display: Some("42.0 Wh".to_string()),
                design_display: Some("56.0 Wh".to_string()),
                cycles: Some(812),
                charge_percent: Some(64),
                status: Some("Discharging".to_string()),
                failure: None,
                verdict: HealthVerdict::Watch,
                reasons: vec!["holds 75.0% of its design capacity".to_string()],
            }],
            thermals: ThermalHealth {
                sensors: vec![TempSensor {
                    label: "coretemp Core 0".to_string(),
                    celsius: 62.0,
                    crit_celsius: Some(100.0),
                    kind: SensorKind::Cpu,
                    state: TempState::Normal,
                }],
                fans: vec![],
                verdict: TempState::Normal,
                reasons: vec![],
            },
            memory: Some(MemoryHealth {
                total_bytes: 16_000_000_000,
                available_bytes: 8_000_000_000,
                swap_total_bytes: 4_000_000_000,
                swap_used_bytes: 0,
                ecc_corrected: Some(3),
                ecc_uncorrected: Some(0),
                verdict: HealthVerdict::Watch,
                reasons: vec!["the memory controller has corrected 3 memory errors".to_string()],
            }),
            gpus: vec![GpuHealth {
                name: "card0".to_string(),
                driver: Some("amdgpu".to_string()),
                temperature_c: Some(55.0),
                busy_percent: Some(12),
                verdict: HealthVerdict::Healthy,
                reasons: vec!["the graphics processor is at 55°C".to_string()],
            }],
            unavailable: vec![],
        }
    }

    #[test]
    fn hardware_shape() {
        let report = hardware::collect_from(HardwareInput {
            cpuinfo: Some(
                "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 0\ncpu cores\t: 2\nflags\t\t: fpu avx2\n\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 1\ncpu cores\t: 2\nflags\t\t: fpu avx2\n".to_string(),
            ),
            meminfo: Some("MemTotal: 33554432 kB\nSwapTotal: 8388608 kB\n".to_string()),
            mounts: Some("/dev/nvme0n1p2 / ext4 rw 0 0\n".to_string()),
            osrelease: Some("6.8.0-45-generic".to_string()),
            architecture: Some("x86_64".to_string()),
            max_freq_khz: Some(5_000_000),
            dmi: DmiInput {
                sys_vendor: Some("LENOVO".to_string()),
                product_name: Some("ThinkPad X1 Carbon Gen 11".to_string()),
                board_vendor: Some("LENOVO".to_string()),
                board_name: Some("21HM".to_string()),
                bios_version: Some("N32ET76W".to_string()),
                bios_date: Some("03/15/2024".to_string()),
                chassis_type: Some("10".to_string()),
                ..Default::default()
            },
            disks: vec![
                DiskInput {
                    name: "sda".to_string(),
                    size_sectors: Some(1_953_525_168),
                    rotational: Some(true),
                    removable: false,
                    model: Some("WDC WD10EZEX".to_string()),
                    vendor: None,
                },
                DiskInput {
                    name: "nvme0n1".to_string(),
                    size_sectors: Some(3_906_250_000),
                    rotational: Some(false),
                    removable: false,
                    model: None,
                    vendor: None,
                },
            ],
            pci_display: vec![PciInput {
                slot: "0000:01:00.0".to_string(),
                vendor_id: "0x10de".to_string(),
                device_id: "0x2206".to_string(),
                driver: Some("nvidia".to_string()),
            }],
            lspci: Some(
                "01:00.0 \"VGA compatible controller\" \"NVIDIA Corporation\" \"GA104 [GeForce RTX 3070]\"\n".to_string(),
            ),
            now_unix: 1_796_601_600,
            health: fixture_health(),
            secure_boot: crate::secure_boot::SecureBootSummary {
                state: crate::secure_boot::SecureBootState::Enforcing,
                secure_boot_enabled: Some(true),
                setup_mode: Some(false),
                container: false,
                detail: "Secure Boot is on: the firmware verifies the boot chain before it runs"
                    .to_string(),
            },
            disk_encryption: crate::disk_encryption::DiskEncryptionSummary {
                state: crate::disk_encryption::EncryptionVerdict::Encrypted,
                system: crate::disk_encryption::EncryptionVerdict::Encrypted,
                home: None,
                swap: crate::disk_encryption::SwapEncryption::Encrypted,
                virtual_machine: false,
                container: false,
                detail: "the system filesystem is encrypted (storage chain: dm-0 over sda2)"
                    .to_string(),
            },
            udev_rules: crate::udev_rules::UdevRulesSummary {
                state: crate::udev_rules::UdevRulesState::Broken,
                faults: vec![
                    crate::udev_rules::UdevRulesFault {
                        kind: crate::udev_rules::UdevRulesFaultKind::ProgramMissing,
                        file: "/etc/udev/rules.d/99-device.rules".to_string(),
                        line: Some(2),
                        subject: Some("/usr/local/bin/gone-helper".to_string()),
                        detail: "runs a helper program that does not exist.".to_string(),
                    },
                    crate::udev_rules::UdevRulesFault {
                        kind: crate::udev_rules::UdevRulesFaultKind::ProgramNotExecutable,
                        file: "/etc/udev/rules.d/99-device.rules".to_string(),
                        line: Some(3),
                        subject: Some("my-helper".to_string()),
                        detail: "the helper exists but is not executable.".to_string(),
                    },
                    crate::udev_rules::UdevRulesFault {
                        kind: crate::udev_rules::UdevRulesFaultKind::IgnoredFile,
                        file: "/etc/udev/rules.d/98-device".to_string(),
                        line: Some(1),
                        subject: Some("SUBSYSTEM".to_string()),
                        detail: "the loader never reads this file.".to_string(),
                    },
                ],
                hidden_faults: 0,
                helpers_checked: 3,
                files_checked: 2,
                unjudgeable: 1,
                detail: "broken".to_string(),
            },
            ..Default::default()
        });
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "system",
                "cpu",
                "memory",
                "kernel",
                "disks",
                "hidden_disks",
                "graphics",
                "hidden_graphics",
                "unavailable",
                "health",
                "secure_boot",
                "disk_encryption",
                "udev_rules",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        // The broken device rules raise a look note,
        // so the verdict is worth a look.
        assert_eq!(v["verdict"], "Worth a look");
        assert_eq!(v["hidden_disks"], 0);
        assert_eq!(v["hidden_graphics"], 0);

        let system = &v["system"];
        expect_keys(
            system,
            &[
                "vendor",
                "product",
                "board",
                "chassis",
                "firmware_version",
                "firmware_date",
                "virtual_machine",
            ],
        );
        assert_eq!(system["vendor"], "LENOVO");
        assert_eq!(system["product"], "ThinkPad X1 Carbon Gen 11");
        assert_eq!(system["board"], "LENOVO 21HM");
        assert_eq!(system["chassis"], "Notebook");
        assert_eq!(system["firmware_version"], "N32ET76W");
        assert_eq!(system["firmware_date"], "2024-03-15");
        assert!(system["virtual_machine"].is_null());

        let cpu = &v["cpu"];
        expect_keys(cpu, &["model", "physical_cores", "threads", "max_mhz"]);
        assert_eq!(cpu["model"], "Intel Core i7-12700K");
        assert_eq!(cpu["physical_cores"], 2);
        assert_eq!(cpu["threads"], 2);
        assert_eq!(cpu["max_mhz"], 5000);

        let memory = &v["memory"];
        expect_keys(memory, &["total_bytes", "swap_total_bytes"]);
        assert_eq!(memory["total_bytes"], 33_554_432u64 * 1024);
        assert_eq!(memory["swap_total_bytes"], 8_388_608u64 * 1024);

        let kernel = &v["kernel"];
        expect_keys(kernel, &["version", "architecture"]);
        assert_eq!(kernel["version"], "6.8.0-45-generic");
        assert_eq!(kernel["architecture"], "x86_64");

        // The system disk sorts first; kinds are enum
        // values, and a missing model is null, never absent.
        let disks = v["disks"].as_array().unwrap();
        assert_eq!(disks.len(), 2);
        expect_keys(
            &disks[0],
            &[
                "name",
                "model",
                "size_bytes",
                "kind",
                "removable",
                "holds_system",
            ],
        );
        assert_eq!(disks[0]["name"], "nvme0n1");
        assert!(disks[0]["model"].is_null());
        assert_eq!(disks[0]["size_bytes"], 3_906_250_000u64 * 512);
        assert_eq!(disks[0]["kind"], "nvme");
        assert_eq!(disks[0]["holds_system"], true);
        assert_eq!(disks[1]["name"], "sda");
        assert_eq!(disks[1]["kind"], "hdd");
        assert_eq!(disks[1]["holds_system"], false);

        let graphics = v["graphics"].as_array().unwrap();
        assert_eq!(graphics.len(), 1);
        expect_keys(
            &graphics[0],
            &["name", "vendor", "vendor_id", "device_id", "driver", "note"],
        );
        assert_eq!(graphics[0]["name"], "NVIDIA GeForce RTX 3070");
        assert_eq!(graphics[0]["vendor"], "NVIDIA");
        assert_eq!(graphics[0]["vendor_id"], "0x10de");
        assert_eq!(graphics[0]["device_id"], "0x2206");
        assert_eq!(graphics[0]["driver"], "nvidia");

        // The health section: verdicts are enum spellings,
        // missing readings are null, never absent.
        let health = &v["health"];
        expect_keys(
            health,
            &[
                "drives",
                "batteries",
                "thermals",
                "memory",
                "gpus",
                "unavailable",
            ],
        );
        let drive = &health["drives"][0];
        expect_keys(
            drive,
            &[
                "name",
                "model",
                "verdict",
                "reasons",
                "percentage_used",
                "tbw_written",
                "power_on_hours",
                "temperature_c",
                "reallocated",
                "pending",
                "wear_remaining_percent",
                "media_errors",
                "available_spare",
                "power_cycles",
                "unsafe_shutdowns",
            ],
        );
        assert_eq!(drive["name"], "nvme0n1");
        assert_eq!(drive["verdict"], "watch");
        assert_eq!(drive["percentage_used"], 85);
        assert_eq!(drive["tbw_written"], "120 TB");
        assert!(drive["reallocated"].is_null());
        assert!(drive["wear_remaining_percent"].is_null());

        let battery = &health["batteries"][0];
        expect_keys(
            battery,
            &[
                "name",
                "model",
                "health_percent",
                "full_display",
                "design_display",
                "cycles",
                "charge_percent",
                "status",
                "failure",
                "verdict",
                "reasons",
            ],
        );
        assert_eq!(battery["name"], "BAT0");
        assert_eq!(battery["health_percent"], 75.0);
        assert_eq!(battery["cycles"], 812);
        assert!(battery["failure"].is_null());
        assert_eq!(battery["verdict"], "watch");

        let thermals = &health["thermals"];
        expect_keys(thermals, &["sensors", "fans", "verdict", "reasons"]);
        expect_keys(
            &thermals["sensors"][0],
            &["label", "celsius", "crit_celsius", "kind", "state"],
        );
        assert_eq!(thermals["sensors"][0]["kind"], "cpu");
        assert_eq!(thermals["sensors"][0]["state"], "normal");
        assert_eq!(thermals["verdict"], "normal");

        let memory_health = &health["memory"];
        expect_keys(
            memory_health,
            &[
                "total_bytes",
                "available_bytes",
                "swap_total_bytes",
                "swap_used_bytes",
                "ecc_corrected",
                "ecc_uncorrected",
                "verdict",
                "reasons",
            ],
        );
        assert_eq!(memory_health["ecc_corrected"], 3);
        assert_eq!(memory_health["ecc_uncorrected"], 0);
        assert_eq!(memory_health["verdict"], "watch");

        let gpu = &health["gpus"][0];
        expect_keys(
            gpu,
            &[
                "name",
                "driver",
                "temperature_c",
                "busy_percent",
                "verdict",
                "reasons",
            ],
        );
        assert_eq!(gpu["name"], "card0");
        assert_eq!(gpu["verdict"], "healthy");

        // The Secure Boot section: state is an enum
        // spelling, unread variables are null.
        let secure_boot = &v["secure_boot"];
        expect_keys(
            secure_boot,
            &[
                "state",
                "secure_boot_enabled",
                "setup_mode",
                "container",
                "detail",
            ],
        );
        assert_eq!(secure_boot["state"], "enforcing");
        assert_eq!(secure_boot["secure_boot_enabled"], true);
        assert_eq!(secure_boot["setup_mode"], false);
        assert_eq!(secure_boot["container"], false);

        // The disk encryption section: verdicts are enum
        // spellings, home is null when it shares the
        // system filesystem.
        let disk_encryption = &v["disk_encryption"];
        expect_keys(
            disk_encryption,
            &[
                "state",
                "system",
                "home",
                "swap",
                "virtual_machine",
                "container",
                "detail",
            ],
        );
        assert_eq!(disk_encryption["state"], "encrypted");
        assert_eq!(disk_encryption["system"], "encrypted");
        assert!(disk_encryption["home"].is_null());
        assert_eq!(disk_encryption["swap"], "encrypted");
        assert_eq!(disk_encryption["virtual_machine"], false);
        assert_eq!(disk_encryption["container"], false);

        // The device rules section: state and fault
        // kinds are enum spellings, counts are
        // integers, a fault line is an integer.
        let udev_rules = &v["udev_rules"];
        expect_keys(
            udev_rules,
            &[
                "state",
                "faults",
                "hidden_faults",
                "helpers_checked",
                "files_checked",
                "unjudgeable",
                "detail",
            ],
        );
        assert_eq!(udev_rules["state"], "broken");
        assert_eq!(udev_rules["hidden_faults"], 0);
        assert_eq!(udev_rules["helpers_checked"], 3);
        assert_eq!(udev_rules["files_checked"], 2);
        assert_eq!(udev_rules["unjudgeable"], 1);
        let rule_faults = udev_rules["faults"].as_array().unwrap();
        assert_eq!(rule_faults.len(), 3);
        expect_keys(
            &rule_faults[0],
            &["kind", "file", "line", "subject", "detail"],
        );
        assert_eq!(rule_faults[0]["kind"], "program-missing");
        assert_eq!(rule_faults[0]["line"], 2);
        assert_eq!(rule_faults[0]["subject"], "/usr/local/bin/gone-helper");
        assert_eq!(rule_faults[1]["kind"], "program-not-executable");
        assert_eq!(rule_faults[2]["kind"], "ignored-file");

        assert_round_trip::<HardwareReport>(&v);

        // Without records the objects are null, never
        // absent, and the verdict says so.
        let bare = hardware::collect_from(HardwareInput {
            now_unix: 1_796_601_600,
            ..Default::default()
        });
        let v = value(&bare);
        assert_eq!(v["verdict"], "No hardware data");
        assert!(v["system"].is_null());
        assert!(v["cpu"].is_null());
        assert!(v["memory"].is_null());
        assert!(v["kernel"].is_null());
        assert_eq!(v["disks"].as_array().unwrap().len(), 0);

        // Enum spellings.
        assert_eq!(value(&DiskKind::Nvme), "nvme");
        assert_eq!(value(&DiskKind::Ssd), "ssd");
        assert_eq!(value(&DiskKind::Hdd), "hdd");
        assert_eq!(value(&DiskKind::Flash), "flash");
        assert_eq!(value(&DiskKind::Virtual), "virtual");
        assert_eq!(value(&DiskKind::Unknown), "unknown");
        assert_eq!(value(&crate::hwhealth::HealthVerdict::Healthy), "healthy");
        assert_eq!(value(&crate::hwhealth::HealthVerdict::Watch), "watch");
        assert_eq!(
            value(&crate::hwhealth::HealthVerdict::ReplaceSoon),
            "replace-soon"
        );
        assert_eq!(value(&crate::hwhealth::TempState::Normal), "normal");
        assert_eq!(value(&crate::hwhealth::TempState::Warm), "warm");
        assert_eq!(value(&crate::hwhealth::TempState::Hot), "hot");
        assert_eq!(value(&crate::hwhealth::SensorKind::Cpu), "cpu");
        assert_eq!(value(&crate::hwhealth::SensorKind::Drive), "drive");
        assert_eq!(value(&crate::hwhealth::SensorKind::Gpu), "gpu");
        assert_eq!(value(&crate::hwhealth::SensorKind::Other), "other");
        assert_eq!(
            value(&crate::secure_boot::SecureBootState::Enforcing),
            "enforcing"
        );
        assert_eq!(value(&crate::secure_boot::SecureBootState::Off), "off");
        assert_eq!(
            value(&crate::secure_boot::SecureBootState::SetupMode),
            "setup-mode"
        );
        assert_eq!(
            value(&crate::secure_boot::SecureBootState::NotUefi),
            "not-uefi"
        );
        assert_eq!(
            value(&crate::secure_boot::SecureBootState::Unknown),
            "unknown"
        );
        assert_eq!(
            value(&crate::disk_encryption::EncryptionVerdict::Encrypted),
            "encrypted"
        );
        assert_eq!(
            value(&crate::disk_encryption::EncryptionVerdict::NotEncrypted),
            "not-encrypted"
        );
        assert_eq!(
            value(&crate::disk_encryption::EncryptionVerdict::PartiallyEncrypted),
            "partially-encrypted"
        );
        assert_eq!(
            value(&crate::disk_encryption::EncryptionVerdict::Unknown),
            "unknown"
        );
        assert_eq!(
            value(&crate::disk_encryption::SwapEncryption::Encrypted),
            "encrypted"
        );
        assert_eq!(
            value(&crate::disk_encryption::SwapEncryption::NotEncrypted),
            "not-encrypted"
        );
        assert_eq!(
            value(&crate::disk_encryption::SwapEncryption::NoSwap),
            "no-swap"
        );
        assert_eq!(
            value(&crate::disk_encryption::SwapEncryption::Unknown),
            "unknown"
        );
        assert_eq!(
            value(&crate::udev_rules::UdevRulesState::Healthy),
            "healthy"
        );
        assert_eq!(value(&crate::udev_rules::UdevRulesState::Broken), "broken");
        assert_eq!(
            value(&crate::udev_rules::UdevRulesState::Unknown),
            "unknown"
        );
        assert_eq!(
            value(&crate::udev_rules::UdevRulesFaultKind::ProgramMissing),
            "program-missing"
        );
        assert_eq!(
            value(&crate::udev_rules::UdevRulesFaultKind::ProgramNotExecutable),
            "program-not-executable"
        );
        assert_eq!(
            value(&crate::udev_rules::UdevRulesFaultKind::IgnoredFile),
            "ignored-file"
        );
    }

    #[test]
    fn hardware_old_json_still_loads() {
        let report = hardware::collect_from(HardwareInput {
            now_unix: 1_796_601_600,
            ..Default::default()
        });
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.remove("health");
        obj.remove("secure_boot");
        obj.remove("disk_encryption");
        obj.remove("udev_rules");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: HardwareReport = serde_json::from_value(v).expect("old hardware JSON must load");
        assert_eq!(back.schema_version, 1);
        assert!(back.health.is_empty());
        assert_eq!(
            back.secure_boot.state,
            crate::secure_boot::SecureBootState::Unknown
        );
        assert_eq!(back.secure_boot.detail, crate::secure_boot::NOT_COLLECTED);
        assert_eq!(
            back.disk_encryption.state,
            crate::disk_encryption::EncryptionVerdict::Unknown
        );
        assert_eq!(
            back.disk_encryption.detail,
            crate::disk_encryption::NOT_COLLECTED
        );
        assert_eq!(
            back.udev_rules.state,
            crate::udev_rules::UdevRulesState::Unknown
        );
        assert_eq!(back.udev_rules.detail, crate::udev_rules::NOT_COLLECTED);
        assert_eq!(back.udev_rules.fault_count(), 0);
    }

    // ---- history ----------------------------------------------------------

    fn history_snapshot(at: u64, score: u8, findings: usize) -> Snapshot {
        Snapshot {
            taken_at_unix: at,
            score_total: score,
            findings_count: findings,
            home_subdir_bytes: vec![(".cache".into(), 200 * 1024 * 1024)],
            enabled_services: vec!["a.service".into()],
            listening_ports: vec![22],
            categories: vec![SnapshotCategory {
                category: ScoreCategory::Hygiene,
                deducted: 6.0,
            }],
        }
    }

    #[test]
    fn history_shape() {
        let mut latest = history_snapshot(1_796_515_200, 91, 2);
        latest.home_subdir_bytes = vec![(".cache".into(), 500 * 1024 * 1024)];
        latest.enabled_services.push("b.service".into());
        latest.listening_ports.push(8080);
        latest.categories = vec![SnapshotCategory {
            category: ScoreCategory::Hygiene,
            deducted: 1.0,
        }];
        let report = history::collect_from(
            vec![history_snapshot(1_795_305_600, 62, 9), latest],
            1_796_601_600,
            &HistoryOptions::default(),
            vec![],
        );
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "checkups",
                "checkups_count",
                "summary",
                "sparkline",
                "categories",
                "category_trend_available",
                "home_movers",
                "hidden_movers",
                "home_entered",
                "home_left",
                "services_added",
                "services_removed",
                "ports_added",
                "ports_removed",
                "snapshots_kept",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Improving");
        assert_eq!(v["checkups_count"], 2);
        assert_eq!(v["snapshots_kept"], 20);
        assert_eq!(v["category_trend_available"], true);
        assert_eq!(v["sparkline"].as_str().unwrap().chars().count(), 2);

        let checkups = v["checkups"].as_array().unwrap();
        expect_keys(
            &checkups[0],
            &[
                "taken_at",
                "taken_at_unix",
                "score_total",
                "mood",
                "findings_count",
                "score_delta",
            ],
        );
        // The first delta is null, never absent; later
        // deltas are signed integers.
        assert!(checkups[0]["score_delta"].is_null());
        assert_eq!(checkups[1]["score_delta"], 29);
        assert_eq!(checkups[0]["mood"], "sluggish");
        assert_eq!(checkups[1]["mood"], "thriving");

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "first_score",
                "latest_score",
                "score_change",
                "best_score",
                "best_at_unix",
                "worst_score",
                "worst_at_unix",
                "average_score",
                "findings_change",
                "span_seconds",
                "span_days",
            ],
        );
        assert_eq!(summary["score_change"], 29);
        assert_eq!(summary["average_score"], 76.5);
        assert_eq!(summary["findings_change"], -7);
        assert_eq!(summary["span_days"], 14.0);

        let categories = v["categories"].as_array().unwrap();
        assert_eq!(categories.len(), 1);
        expect_keys(
            &categories[0],
            &[
                "category",
                "first_deducted",
                "latest_deducted",
                "deducted_change",
            ],
        );
        assert_eq!(categories[0]["category"], "hygiene");
        assert_eq!(categories[0]["deducted_change"], -5.0);

        let movers = v["home_movers"].as_array().unwrap();
        assert_eq!(movers.len(), 1);
        expect_keys(
            &movers[0],
            &["name", "first_bytes", "latest_bytes", "change_bytes"],
        );
        assert_eq!(movers[0]["name"], ".cache");
        assert_eq!(movers[0]["change_bytes"], 300 * 1024 * 1024);
        assert_eq!(v["hidden_movers"], 0);
        assert_eq!(v["services_added"], serde_json::json!(["b.service"]));
        assert_eq!(v["ports_added"], serde_json::json!([8080]));

        assert_round_trip::<HistoryReport>(&v);

        // With no recorded checkups the summary is null,
        // never absent, and the verdict says so.
        let bare = history::collect_from(vec![], 1_796_601_600, &HistoryOptions::default(), vec![]);
        let v = value(&bare);
        assert_eq!(v["verdict"], "No checkup history yet");
        assert!(v["summary"].is_null());
        assert_eq!(v["checkups"].as_array().unwrap().len(), 0);
        assert_eq!(v["category_trend_available"], false);
    }

    #[test]
    fn history_old_json_still_loads() {
        let report =
            history::collect_from(vec![], 1_796_601_600, &HistoryOptions::default(), vec![]);
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: HistoryReport = serde_json::from_value(v).expect("old history JSON must load");
        assert_eq!(back.schema_version, 1);
    }

    // ---- jobs -------------------------------------------------------------

    fn jobs_fixture() -> JobsReport {
        let list = "Tue 2026-12-08 03:30:00 UTC 2h Mon 2026-12-07 03:30:00 UTC 1d ago backup.timer backup.service\n- - - - idle.timer idle.service\nTue 2026-12-08 04:00:00 UTC 3h - - gone.timer gone.service\n";
        let healthy = "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\nDescription=Daily backup\nTriggers=backup.service\nTimersCalendar={ OnCalendar=*-*-* 03:30:00 ; next_elapse=Tue 2026-12-08 03:30:00 UTC }\nTimersMonotonic=\nNextElapseUSecRealtime=Tue 2026-12-08 03:30:00 UTC\nNextElapseUSecMonotonic=\nLastTriggerUSec=Mon 2026-12-07 03:30:00 UTC\n";
        let idle = healthy
            .replace("ActiveState=active", "ActiveState=inactive")
            .replace("SubState=waiting", "SubState=dead")
            .replace("backup.service", "idle.service")
            .replace(
                "NextElapseUSecRealtime=Tue 2026-12-08 03:30:00 UTC",
                "NextElapseUSecRealtime=",
            );
        let gone = healthy.replace("backup.service", "gone.service");
        let shows = [
            ("backup.timer", Some(healthy)),
            ("idle.timer", Some(idle.as_str())),
            ("gone.timer", Some(gone.as_str())),
        ];
        let loads = [
            ("backup.service", Some("loaded")),
            ("idle.service", Some("loaded")),
            ("gone.service", Some("not-found")),
        ];
        let daily_files = [RunPartsFile {
            name: "logrotate",
            regular: true,
            executable: true,
        }];
        let run_parts = [(RunPeriod::Daily, RunPartsInput::Files(&daily_files))];
        let input = JobsInput {
            now_unix: 1_796_601_600,
            boot_unix: Some(1_796_515_200),
            utc_offset_seconds: Some(0),
            system_timers: TimerScopeInput {
                list: TimerListInput::Text(list),
                shows: &shows,
                trigger_loads: &loads,
            },
            user_timers: TimerScopeInput {
                list: TimerListInput::Text(""),
                shows: &[],
                trigger_loads: &[],
            },
            system_crontab: SourceText::Text(
                "30 3 * * * root /usr/bin/backup --full\n*/15 * * * * root /usr/bin/certbot renew\n@reboot root /bin/true\n99 3 * * * root /usr/bin/backup\n0 5 * * * root /usr/local/bin/gone --now\n",
            ),
            cron_d: CronDirInput::Missing,
            user_crontab: UserCrontabInput::Text("0 4 * * 1 /usr/local/bin/report weekly\n"),
            current_user: Some("mehdi"),
            run_parts: &run_parts,
            anacrontab: SourceText::Text(
                "1 5 cron.daily /usr/sbin/logrotate /etc/logrotate.conf\n",
            ),
            at: AtInput::Output("1\tTue Dec  8 09:00:00 2026 a mehdi\n"),
        };
        let probes = JobsProbes {
            program_exists: &|path: &str| {
                matches!(
                    path,
                    "/usr/bin/backup"
                        | "/usr/bin/certbot"
                        | "/bin/true"
                        | "/usr/local/bin/report"
                        | "/usr/sbin/logrotate"
                )
            },
        };
        jobs::collect_from(input, &probes)
    }

    #[test]
    fn jobs_shape() {
        let report = jobs_fixture();
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "summary",
                "timers",
                "hidden_timers",
                "cron",
                "hidden_cron",
                "anacron",
                "hidden_anacron",
                "problems",
                "hidden_problems",
                "dead_jobs",
                "hidden_dead_jobs",
                "at_queue",
                "attention",
                "hidden_attention",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "timers",
                "timers_system",
                "timers_user",
                "timers_waiting",
                "cron_entries",
                "anacron_entries",
                "problems",
                "dead_jobs",
                "attention",
                "skipped_files",
            ],
        );
        assert_eq!(summary["timers"], 3);
        assert_eq!(summary["timers_system"], 3);
        assert_eq!(summary["timers_user"], 0);
        assert_eq!(summary["timers_waiting"], 2);
        assert_eq!(summary["cron_entries"], 6);
        assert_eq!(summary["anacron_entries"], 1);
        assert_eq!(summary["problems"], 1);
        assert_eq!(summary["dead_jobs"], 2);
        assert_eq!(summary["attention"], 4);

        // Timers sort by next run, then unit; no-next-run last.
        let timers = v["timers"].as_array().unwrap();
        assert_eq!(timers.len(), 3);
        assert_eq!(timers[0]["unit"], "backup.timer");
        assert_eq!(timers[1]["unit"], "gone.timer");
        assert_eq!(timers[2]["unit"], "idle.timer");
        expect_keys(
            &timers[0],
            &[
                "unit",
                "scope",
                "description",
                "triggers",
                "trigger_load_state",
                "load_state",
                "active_state",
                "sub_state",
                "unit_file_state",
                "enabled",
                "schedule_words",
                "next_run_unix",
                "next_run_at",
                "last_run_unix",
                "last_run_at",
            ],
        );
        assert_eq!(timers[0]["scope"], "system");
        assert_eq!(timers[0]["description"], "Daily backup");
        assert_eq!(timers[0]["triggers"], "backup.service");
        assert_eq!(timers[0]["trigger_load_state"], "loaded");
        assert_eq!(timers[0]["enabled"], true);
        assert_eq!(timers[0]["schedule_words"], "every day at 03:30");
        assert_eq!(timers[0]["next_run_at"], "2026-12-08T03:30:00Z");
        assert_eq!(timers[0]["last_run_at"], "2026-12-07T03:30:00Z");
        // Nulls are present, never absent.
        assert!(timers[2]["next_run_unix"].is_null());
        assert!(timers[2]["next_run_at"].is_null());
        assert_eq!(timers[1]["trigger_load_state"], "not-found");

        // Cron sorts by source rank, then path, then line.
        let cron = v["cron"].as_array().unwrap();
        assert_eq!(cron.len(), 6);
        expect_keys(
            &cron[0],
            &[
                "source",
                "source_path",
                "line",
                "user",
                "schedule",
                "schedule_words",
                "command",
            ],
        );
        assert_eq!(cron[0]["source"], "system-crontab");
        assert_eq!(cron[0]["source_path"], "/etc/crontab");
        assert_eq!(cron[0]["line"], 1);
        assert_eq!(cron[0]["user"], "root");
        assert_eq!(cron[0]["schedule"], "30 3 * * *");
        assert_eq!(cron[0]["schedule_words"], "every day at 03:30");
        assert_eq!(cron[1]["schedule_words"], "every 15 minutes");
        assert_eq!(cron[2]["schedule"], "@reboot");
        assert_eq!(cron[2]["schedule_words"], "at boot");
        assert_eq!(cron[4]["source"], "user-crontab");
        assert_eq!(cron[4]["source_path"], "crontab -l");
        assert_eq!(cron[4]["user"], "mehdi");
        assert_eq!(cron[4]["schedule_words"], "on Mondays at 04:00");
        assert_eq!(cron[5]["source"], "run-parts");
        assert_eq!(cron[5]["source_path"], "/etc/cron.daily/logrotate");
        assert!(cron[5]["line"].is_null());
        assert_eq!(cron[5]["schedule"], "daily");

        let anacron = v["anacron"].as_array().unwrap();
        assert_eq!(anacron.len(), 1);
        expect_keys(
            &anacron[0],
            &[
                "line",
                "period",
                "period_days",
                "period_words",
                "delay_minutes",
                "job_id",
                "command",
            ],
        );
        assert_eq!(anacron[0]["period_days"], 1);
        assert_eq!(anacron[0]["period_words"], "every day");
        assert_eq!(anacron[0]["delay_minutes"], 5);

        let problems = v["problems"].as_array().unwrap();
        assert_eq!(problems.len(), 1);
        expect_keys(
            &problems[0],
            &["source", "source_path", "line", "text", "reason"],
        );
        assert_eq!(problems[0]["source"], "system-crontab");
        assert_eq!(problems[0]["line"], 4);

        // Dead jobs sort by source rank, then path, then
        // line: the skipped line 4 before the missing
        // program on line 5.
        let dead = v["dead_jobs"].as_array().unwrap();
        assert_eq!(dead.len(), 2);
        assert_eq!(v["hidden_dead_jobs"], 0);
        expect_keys(
            &dead[0],
            &[
                "kind",
                "source",
                "source_path",
                "line",
                "user",
                "schedule_words",
                "text",
                "program",
                "reason",
            ],
        );
        assert_eq!(dead[0]["kind"], "skipped-line");
        assert_eq!(dead[0]["source"], "system-crontab");
        assert_eq!(dead[0]["source_path"], "/etc/crontab");
        assert_eq!(dead[0]["line"], 4);
        assert!(dead[0]["user"].is_null());
        assert!(dead[0]["schedule_words"].is_null());
        assert!(dead[0]["program"].is_null());
        assert!(dead[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("minute value 99")));
        assert_eq!(dead[1]["kind"], "missing-program");
        assert_eq!(dead[1]["source"], "system-crontab");
        assert_eq!(dead[1]["source_path"], "/etc/crontab");
        assert_eq!(dead[1]["line"], 5);
        assert_eq!(dead[1]["user"], "root");
        assert_eq!(dead[1]["schedule_words"], "every day at 05:00");
        assert_eq!(dead[1]["text"], "/usr/local/bin/gone --now");
        assert_eq!(dead[1]["program"], "/usr/local/bin/gone");
        assert!(dead[1]["reason"].is_null());

        let queue = &v["at_queue"];
        expect_keys(queue, &["queued", "earliest_unix", "earliest_at"]);
        assert_eq!(queue["queued"], 1);
        assert_eq!(queue["earliest_at"], "2026-12-08T09:00:00Z");

        // Attention order: timers in timer order, skipped
        // lines, then missing programs.
        let attention = v["attention"].as_array().unwrap();
        assert_eq!(attention.len(), 4);
        expect_keys(&attention[0], &["kind", "subject", "text"]);
        let kinds: Vec<&str> = attention
            .iter()
            .map(|a| a["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            vec![
                "timer-missing-target",
                "timer-enabled-not-running",
                "cron-line-skipped",
                "missing-program"
            ]
        );
        assert_eq!(attention[0]["subject"], "gone.timer");
        assert_eq!(attention[2]["subject"], "/etc/crontab:4");
        assert_eq!(attention[3]["subject"], "/usr/local/bin/gone");

        assert_round_trip::<JobsReport>(&v);

        // Without atq the queue is null, never absent, and
        // unavailable names the reason.
        let mut bare_input = JobsInput {
            now_unix: 1_796_601_600,
            boot_unix: None,
            utc_offset_seconds: None,
            system_timers: TimerScopeInput {
                list: TimerListInput::Unavailable("systemctl is not available"),
                shows: &[],
                trigger_loads: &[],
            },
            user_timers: TimerScopeInput {
                list: TimerListInput::Unavailable("systemctl is not available"),
                shows: &[],
                trigger_loads: &[],
            },
            system_crontab: SourceText::Missing,
            cron_d: CronDirInput::Missing,
            user_crontab: UserCrontabInput::NoCrontab,
            current_user: None,
            run_parts: &[],
            anacrontab: SourceText::Missing,
            at: AtInput::Unavailable("the atq command is not installed"),
        };
        bare_input.now_unix = 1_796_601_600;
        let probes = JobsProbes {
            program_exists: &|_: &str| true,
        };
        let bare = jobs::collect_from(bare_input, &probes);
        let v = value(&bare);
        assert!(v["at_queue"].is_null());
        assert_eq!(v["verdict"], "All quiet");
        assert!(v["unavailable"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u.as_str().unwrap().contains("atq")));
    }

    #[test]
    fn jobs_old_json_still_loads() {
        let report = jobs_fixture();
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        // JSON written before the dead-jobs fields existed
        // loads with the empty defaults.
        obj.remove("dead_jobs");
        obj.remove("hidden_dead_jobs");
        obj["summary"].as_object_mut().unwrap().remove("dead_jobs");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: JobsReport = serde_json::from_value(v).expect("old jobs JSON must load");
        assert_eq!(back.schema_version, 1);
        assert!(back.dead_jobs.is_empty());
        assert_eq!(back.hidden_dead_jobs, 0);
        assert_eq!(back.summary.dead_jobs, 0);
    }

    // ---- env --------------------------------------------------------------

    fn env_fixture() -> EnvReport {
        let probes = EnvProbes {
            probe_dir: &|path: &str, _scan: bool| match path {
                "/home/mehdi/bin" => DirProbe {
                    exists: true,
                    is_directory: true,
                    mode: Some(0o777),
                    symlink: false,
                    canonical: Some("/home/mehdi/bin".to_string()),
                    executables: vec!["python3".to_string()],
                    truncated: false,
                    readable: true,
                },
                "/usr/bin" => DirProbe {
                    exists: true,
                    is_directory: true,
                    mode: Some(0o755),
                    symlink: false,
                    canonical: Some("/usr/bin".to_string()),
                    executables: vec!["python3".to_string(), "ls".to_string()],
                    truncated: false,
                    readable: true,
                },
                _ => DirProbe::default(),
            },
            file_exists: &|path: &str| path == "/bin/bash",
            file_size: &|path: &str| match path {
                "/home/mehdi/.bashrc" => Some((Some(2048), false)),
                _ => None,
            },
            dir_mode: &|path: &str| match path {
                "/run/user/1000" => Some(0o700),
                _ => None,
            },
        };
        let vars: Vec<(String, Option<String>)> = ALLOWED_VARS
            .iter()
            .map(|(name, _)| {
                let value = match *name {
                    "HOME" => Some("/home/mehdi".to_string()),
                    "SHELL" => Some("/bin/bash".to_string()),
                    "LANG" => Some("en_US.UTF-8".to_string()),
                    "XDG_RUNTIME_DIR" => Some("/run/user/1000".to_string()),
                    _ => None,
                };
                ((*name).to_string(), value)
            })
            .collect();
        env::collect_from(
            EnvInput {
                now_unix: 1_796_601_600,
                path_var: Some("/home/mehdi/bin:/usr/bin:/gone:".to_string()),
                home: Some("/home/mehdi".to_string()),
                login_shell: Some("/bin/bash".to_string()),
                umask: Some(0o022),
                vars,
                startup_candidates: vec![
                    ("/home/mehdi/.bashrc".to_string(), "home"),
                    ("/home/mehdi/.zshrc".to_string(), "home"),
                    ("/etc/profile".to_string(), "system"),
                ],
            },
            &EnvOptions { top: 15 },
            &probes,
        )
    }

    #[test]
    fn env_shape() {
        let report = env_fixture();
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "summary",
                "shell",
                "path_entries",
                "hidden_path_entries",
                "shadowed",
                "hidden_shadowed",
                "startup_files",
                "variables",
                "xdg_dirs",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "path_state",
                "path_entries",
                "path_missing",
                "path_duplicates",
                "path_risks",
                "shadowed_commands",
                "startup_files_present",
                "umask",
                "default_file_mode",
                "default_dir_mode",
            ],
        );
        assert_eq!(summary["path_state"], "present");
        assert_eq!(summary["path_entries"], 4);
        assert_eq!(summary["path_missing"], 1);
        assert_eq!(summary["path_risks"], 2);
        assert_eq!(summary["shadowed_commands"], 1);
        assert_eq!(summary["umask"], "0022");
        assert_eq!(summary["default_file_mode"], "0644");

        let shell = &v["shell"];
        expect_keys(
            shell,
            &[
                "shell_env",
                "shell_name",
                "shell_exists",
                "login_shell",
                "login_shell_name",
                "matches",
            ],
        );
        assert_eq!(shell["shell_name"], "bash");
        assert_eq!(shell["shell_exists"], true);
        assert_eq!(shell["matches"], true);

        // PATH entries stay in search order.
        let entries = v["path_entries"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        expect_keys(
            &entries[0],
            &[
                "position",
                "entry",
                "kind",
                "exists",
                "is_directory",
                "mode",
                "world_writable",
                "group_writable",
                "symlink",
                "duplicate_of",
                "canonical",
                "executable_count",
                "truncated",
            ],
        );
        assert_eq!(entries[0]["position"], 1);
        assert_eq!(entries[0]["kind"], "absolute");
        assert_eq!(entries[0]["mode"], "0777");
        assert_eq!(entries[0]["world_writable"], true);
        assert_eq!(entries[0]["executable_count"], 1);
        assert_eq!(entries[2]["exists"], false);
        assert!(entries[2]["executable_count"].is_null());
        // The trailing colon is an empty entry; unjudged
        // fields are null, never absent.
        assert_eq!(entries[3]["kind"], "empty");
        assert_eq!(entries[3]["entry"], "");
        assert!(entries[3]["exists"].is_null());
        assert!(entries[3]["mode"].is_null());
        assert!(entries[3]["canonical"].is_null());

        let shadowed = v["shadowed"].as_array().unwrap();
        assert_eq!(shadowed.len(), 1);
        expect_keys(
            &shadowed[0],
            &[
                "name",
                "winner",
                "winner_position",
                "shadowed_in",
                "shadowed_positions",
            ],
        );
        assert_eq!(shadowed[0]["name"], "python3");
        assert_eq!(shadowed[0]["winner"], "/home/mehdi/bin");
        assert_eq!(shadowed[0]["shadowed_positions"][0], 2);

        let startup = v["startup_files"].as_array().unwrap();
        expect_keys(
            &startup[0],
            &["path", "scope", "exists", "size_bytes", "symlink"],
        );
        assert_eq!(startup[0]["path"], "~/.bashrc");
        assert_eq!(startup[0]["size_bytes"], 2048);
        assert_eq!(startup[1]["exists"], false);
        assert!(startup[1]["size_bytes"].is_null());

        // Only the allowlisted variables appear, in order.
        let variables = v["variables"].as_array().unwrap();
        assert_eq!(variables.len(), ALLOWED_VARS.len());
        expect_keys(&variables[0], &["name", "value", "meaning"]);
        assert_eq!(variables[0]["name"], "HOME");
        assert_eq!(variables[0]["value"], "/home/mehdi");
        let editor = variables
            .iter()
            .find(|x| x["name"] == "EDITOR")
            .expect("EDITOR row");
        assert!(editor["value"].is_null());

        let xdg = v["xdg_dirs"].as_array().unwrap();
        assert_eq!(xdg.len(), 5);
        expect_keys(
            &xdg[0],
            &["name", "variable", "path", "source", "exists", "mode"],
        );
        assert_eq!(xdg[0]["name"], "config");
        assert_eq!(xdg[0]["source"], "default");
        assert_eq!(xdg[0]["path"], "~/.config");
        let runtime = xdg.iter().find(|x| x["name"] == "runtime").unwrap();
        assert_eq!(runtime["source"], "environment");
        assert_eq!(runtime["mode"], "0700");

        assert_round_trip::<EnvReport>(&v);
    }

    #[test]
    fn env_old_json_still_loads() {
        let report = env_fixture();
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: EnvReport = serde_json::from_value(v).expect("old env JSON must load");
        assert_eq!(back.schema_version, 1);
    }

    // ---- startup ------------------------------------------------------------

    fn startup_fixture() -> StartupReport {
        use std::collections::HashMap;
        let files: HashMap<String, String> = [
            (
                "/home/mehdi/.config/autostart/gone.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Gone App\nExec=/opt/gone/gone\n"
                    .to_string(),
            ),
            (
                "/home/mehdi/.config/autostart/off.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Off App\nExec=fixture-app\nHidden=true\n"
                    .to_string(),
            ),
            (
                "/etc/xdg/autostart/fixture.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Fixture App\nExec=fixture-app --flag\nX-GNOME-Autostart-Delay=5\n"
                    .to_string(),
            ),
            (
                "/etc/xdg/autostart/off.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Off App\nExec=fixture-app\n".to_string(),
            ),
            (
                "/etc/xdg/autostart/kde-only.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=KDE App\nExec=fixture-app\nOnlyShowIn=KDE;\n"
                    .to_string(),
            ),
        ]
        .into_iter()
        .collect();
        let list_dir = |dir: &str| {
            let prefix = format!("{}/", dir);
            let mut names: Vec<String> = files
                .keys()
                .filter_map(|p| p.strip_prefix(&prefix).map(|s| s.to_string()))
                .filter(|n| !n.contains('/'))
                .collect();
            names.sort();
            startup::DirListing::Files(names)
        };
        let read_file = |path: &str| files.get(path).cloned();
        let program_found = |program: &str| Some(program == "fixture-app");
        let probes = StartupProbes {
            list_dir: &list_dir,
            read_file: &read_file,
            program_found: &program_found,
        };
        startup::collect_from(
            StartupInput {
                now_unix: 1_796_601_600,
                home: Some("/home/mehdi".to_string()),
                dirs: vec![
                    ("/home/mehdi/.config/autostart".to_string(), "user"),
                    ("/etc/xdg/autostart".to_string(), "system"),
                ],
                current_desktops: vec!["GNOME".to_string()],
            },
            &StartupOptions,
            &probes,
        )
    }

    #[test]
    fn startup_shape() {
        let report = startup_fixture();
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "verdict",
                "notes",
                "current_desktops",
                "summary",
                "directories",
                "entries",
                "hidden_entries",
                "unavailable",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Worth a look");
        assert_eq!(v["current_desktops"][0], "GNOME");

        let summary = &v["summary"];
        expect_keys(
            summary,
            &[
                "directories",
                "files",
                "starts",
                "broken",
                "disabled",
                "other_desktop",
                "shadowed",
                "invalid",
            ],
        );
        assert_eq!(summary["files"], 5);
        assert_eq!(summary["starts"], 1);
        assert_eq!(summary["broken"], 1);
        assert_eq!(summary["disabled"], 1);
        assert_eq!(summary["other_desktop"], 1);
        assert_eq!(summary["shadowed"], 1);
        assert_eq!(summary["invalid"], 0);

        let directories = v["directories"].as_array().unwrap();
        assert_eq!(directories.len(), 2);
        expect_keys(
            &directories[0],
            &["path", "scope", "present", "readable", "files"],
        );
        assert_eq!(directories[0]["present"], true);
        assert_eq!(directories[0]["path"], "~/.config/autostart");
        assert_eq!(directories[0]["scope"], "user");
        assert_eq!(directories[0]["files"], 2);
        assert_eq!(directories[1]["scope"], "system");

        // Entries sort by status group, then name: the
        // starting entry leads.
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 5);
        expect_keys(
            &entries[0],
            &[
                "id",
                "name",
                "file",
                "scope",
                "status",
                "exec",
                "program",
                "program_found",
                "hidden",
                "gnome_enabled",
                "only_show_in",
                "not_show_in",
                "delay_seconds",
                "shadowed_by",
                "reason",
            ],
        );
        assert_eq!(entries[0]["status"], "starts");
        assert_eq!(entries[0]["program"], "fixture-app");
        assert_eq!(entries[0]["program_found"], true);
        assert_eq!(entries[0]["delay_seconds"], 5);
        assert!(entries[0]["gnome_enabled"].is_null());
        assert!(entries[0]["shadowed_by"].is_null());

        let broken = entries
            .iter()
            .find(|e| e["status"] == "broken")
            .expect("broken entry");
        assert_eq!(broken["program_found"], false);
        assert_eq!(broken["file"], "~/.config/autostart/gone.desktop");

        // Unjudged fields are null, never absent.
        let disabled = entries
            .iter()
            .find(|e| e["status"] == "disabled")
            .expect("disabled entry");
        assert_eq!(disabled["hidden"], true);
        assert!(disabled["program_found"].is_null());
        assert!(disabled["delay_seconds"].is_null());

        let other = entries
            .iter()
            .find(|e| e["status"] == "other_desktop")
            .expect("other-desktop entry");
        assert_eq!(other["only_show_in"][0], "KDE");

        let shadowed = entries
            .iter()
            .find(|e| e["status"] == "shadowed")
            .expect("shadowed entry");
        assert_eq!(shadowed["shadowed_by"], "~/.config/autostart/off.desktop");
        assert!(shadowed["exec"].is_null());

        assert_round_trip::<StartupReport>(&v);
    }

    #[test]
    fn startup_old_json_still_loads() {
        let report = startup_fixture();
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: StartupReport = serde_json::from_value(v).expect("old startup JSON must load");
        assert_eq!(back.schema_version, 1);
    }

    #[test]
    fn users_old_json_still_loads() {
        let report = users::collect_from(
            UsersInput {
                now_unix: 1_796_601_600,
                ..Default::default()
            },
            &users_probes(),
        );
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: UsersReport = serde_json::from_value(v).expect("old users JSON must load");
        assert_eq!(back.schema_version, 1);
    }

    // ---- bundle -----------------------------------------------------------

    #[test]
    fn bundle_shape() {
        let report = bundle::fixture_bundle();
        let v = value(&report);
        expect_keys(
            &v,
            &[
                "schema_version",
                "generated_at_unix",
                "generated_at",
                "clinic_version",
                "verdict",
                "notes",
                "distro",
                "health",
                "machine",
                "now",
                "boot",
                "services",
                "packages",
                "accounts",
                "scheduled",
                "errors",
                "trend",
                "privacy",
                "unavailable",
                "unavailable_total",
            ],
        );
        assert_eq!(v["schema_version"], 1);
        assert_timestamp(&v);
        assert_eq!(v["verdict"], "Ready to share");
        assert!(!v["clinic_version"].as_str().unwrap().is_empty());

        expect_keys(&v["distro"], &["name", "id", "version_id", "family"]);
        assert_eq!(v["distro"]["name"], "Ubuntu");
        assert_eq!(v["distro"]["family"], "debian");

        let health = &v["health"];
        expect_keys(
            health,
            &[
                "score",
                "mood",
                "findings_total",
                "findings_by_severity",
                "reclaimable_bytes",
                "flagged_bytes",
                "flagged_seconds",
                "categories",
                "top_findings",
                "hidden_findings",
                "skipped",
                "skipped_total",
                "hidden_skipped",
                "changes",
            ],
        );
        assert_eq!(health["score"], 87);
        assert_eq!(health["mood"], "healthy");
        expect_keys(
            &health["findings_by_severity"],
            &["info", "low", "medium", "high", "critical"],
        );
        assert_eq!(health["findings_by_severity"]["critical"], 1);
        assert_eq!(health["categories"].as_array().unwrap().len(), 6);
        expect_keys(
            &health["categories"][0],
            &["category", "weight", "deducted"],
        );
        assert_eq!(health["categories"][0]["category"], "disk-pressure");
        let findings = health["top_findings"].as_array().unwrap();
        assert_eq!(findings.len(), 8);
        expect_keys(
            &findings[0],
            &[
                "id", "title", "severity", "family", "points", "reason", "fixable", "bytes",
                "seconds",
            ],
        );
        assert_eq!(findings[0]["severity"], "critical");
        assert_eq!(findings[0]["family"], "disk");
        assert_eq!(findings[0]["points"], 8.0);
        assert_eq!(findings[0]["fixable"], false);
        assert!(findings[0]["bytes"].is_null());
        assert!(findings[1]["title"].as_str().unwrap().contains("~/Videos"));
        assert_eq!(findings[1]["fixable"], true);
        expect_keys(&health["skipped"][0], &["check_id", "reason"]);

        let machine = &v["machine"];
        expect_keys(
            machine,
            &[
                "system",
                "cpu_model",
                "physical_cores",
                "threads",
                "max_mhz",
                "memory_total_bytes",
                "swap_total_bytes",
                "kernel_version",
                "architecture",
                "disks",
                "disks_total",
                "hidden_disks",
                "graphics",
                "hidden_graphics",
                "drive_health",
                "battery_health",
                "hottest_sensor",
                "ecc_corrected",
                "ecc_uncorrected",
                "secure_boot",
                "disk_encryption",
                "udev_rules_problems",
                "udev_rules_broken",
            ],
        );
        expect_keys(
            &machine["drive_health"][0],
            &[
                "name",
                "verdict",
                "percentage_used",
                "wear_remaining_percent",
                "power_on_hours",
                "temperature_c",
            ],
        );
        assert_eq!(machine["drive_health"][0]["name"], "nvme0n1");
        assert_eq!(machine["drive_health"][0]["verdict"], "watch");
        assert_eq!(machine["drive_health"][0]["percentage_used"], 85);
        expect_keys(
            &machine["battery_health"][0],
            &["name", "health_percent", "cycles", "verdict"],
        );
        assert_eq!(machine["battery_health"][0]["health_percent"], 75.0);
        assert_eq!(machine["battery_health"][0]["cycles"], 812);
        expect_keys(&machine["hottest_sensor"], &["label", "celsius"]);
        assert_eq!(machine["hottest_sensor"]["celsius"], 62.0);
        assert_eq!(machine["ecc_corrected"], 3);
        assert_eq!(machine["ecc_uncorrected"], 0);
        assert_eq!(machine["secure_boot"], "on");
        assert_eq!(machine["disk_encryption"], "encrypted");
        assert_eq!(machine["udev_rules_problems"], 2);
        assert_eq!(machine["udev_rules_broken"], true);
        expect_keys(
            &machine["system"],
            &[
                "vendor",
                "product",
                "board",
                "chassis",
                "firmware_version",
                "firmware_date",
                "virtual_machine",
            ],
        );
        assert!(machine["system"]["virtual_machine"].is_null());
        expect_keys(
            &machine["disks"][0],
            &["name", "model", "size_bytes", "kind", "holds_system"],
        );
        assert_eq!(machine["disks"][0]["kind"], "nvme");
        assert_eq!(machine["disks"][0]["holds_system"], true);
        expect_keys(&machine["graphics"][0], &["name", "vendor", "driver"]);

        let now = &v["now"];
        expect_keys(
            now,
            &[
                "verdict",
                "cpu_busy_percent",
                "cpu_cores",
                "load",
                "memory",
                "uptime_seconds",
                "hottest_temperature",
                "top_cpu",
                "top_memory",
            ],
        );
        expect_keys(
            &now["load"],
            &["one", "five", "fifteen", "running", "total_tasks"],
        );
        expect_keys(
            &now["memory"],
            &[
                "total_bytes",
                "available_bytes",
                "used_bytes",
                "swap_total_bytes",
                "swap_used_bytes",
            ],
        );
        expect_keys(&now["hottest_temperature"], &["label", "celsius"]);
        // Processes carry names and numbers, never a command line.
        expect_keys(
            &now["top_cpu"][0],
            &["name", "cpu_percent", "cpu_share_percent", "rss_bytes"],
        );
        assert_eq!(now["top_cpu"][0]["name"], "fixture");

        let boot = &v["boot"];
        expect_keys(
            boot,
            &[
                "verdict",
                "total_seconds",
                "partial",
                "phases",
                "slowest",
                "failed_units",
                "failed_total",
                "system_state",
                "mount_problems",
                "mount_broken",
                "boot_entry_problems",
                "boot_entries_broken",
                "initramfs_problems",
                "initramfs_broken",
                "sysctl_problems",
                "sysctl_broken",
                "modules_load_problems",
                "modules_load_broken",
                "crypttab_problems",
                "crypttab_broken",
                "tmpfiles_problems",
                "tmpfiles_broken",
            ],
        );
        assert_eq!(boot["mount_problems"], 0);
        assert_eq!(boot["mount_broken"], false);
        assert_eq!(boot["boot_entry_problems"], 0);
        assert_eq!(boot["boot_entries_broken"], false);
        assert_eq!(boot["initramfs_problems"], 1);
        assert_eq!(boot["initramfs_broken"], true);
        assert_eq!(boot["sysctl_problems"], 2);
        assert_eq!(boot["sysctl_broken"], true);
        assert_eq!(boot["modules_load_problems"], 2);
        assert_eq!(boot["modules_load_broken"], true);
        assert_eq!(boot["crypttab_problems"], 2);
        assert_eq!(boot["crypttab_broken"], true);
        assert_eq!(boot["tmpfiles_problems"], 2);
        assert_eq!(boot["tmpfiles_broken"], true);
        assert!(boot["total_seconds"].is_null());
        assert_eq!(boot["partial"], true);
        expect_keys(
            &boot["phases"][0],
            &["phase", "seconds", "percent_of_total"],
        );
        assert_eq!(boot["phases"][0]["phase"], "kernel");
        expect_keys(&boot["slowest"][0], &["unit", "seconds"]);

        expect_keys(
            &v["services"],
            &[
                "verdict",
                "installed",
                "running",
                "running_system",
                "running_user",
                "finished",
                "enabled_at_boot",
                "enabled_not_running",
                "failed",
                "failed_total",
                "masked",
                "unit_programs_state",
                "unit_programs_faults",
            ],
        );
        assert_eq!(v["services"]["failed"][0], "sshd.service");
        assert_eq!(v["services"]["unit_programs_state"], "broken");
        assert_eq!(v["services"]["unit_programs_faults"], 1);

        let packages = &v["packages"];
        expect_keys(
            packages,
            &[
                "verdict",
                "package_manager",
                "installed",
                "size_known",
                "total_size_bytes",
                "manual_count",
                "dependency_count",
                "foreign_count",
                "held_count",
                "orphan_count",
                "orphan_size_bytes",
                "pending_updates",
                "security_updates",
                "cache_bytes",
                "snap_packages",
                "flatpak_apps",
                "flatpak_runtimes",
                "trust_state",
                "unsigned_sources",
                "package_state",
                "package_state_issues",
                "biggest",
            ],
        );
        assert_eq!(packages["package_manager"], "apt");
        assert!(packages["foreign_count"].is_null());
        assert_eq!(packages["trust_state"], "unsigned-accepted");
        assert_eq!(packages["unsigned_sources"], 1);
        assert_eq!(packages["package_state"], "broken");
        assert_eq!(packages["package_state_issues"], 1);
        expect_keys(&packages["biggest"][0], &["name", "version", "size_bytes"]);

        expect_keys(
            &v["accounts"],
            &[
                "verdict",
                "accounts_total",
                "human_accounts",
                "system_accounts",
                "root_accounts",
                "administrators",
                "can_log_in",
                "hidden_users",
                "empty_passwords",
                "extra_root_accounts",
                "account_faults",
                "passwordless_root",
                "root_equivalent_members",
                "system_login_shells",
                "failed_logins_sampled",
                "shadow_readable",
                "sudoers_readable",
                "sudo_config_state",
                "sudo_config_errors",
                "pam_config_state",
                "pam_config_faults",
                "sysusers_problems",
                "sysusers_broken",
                "login_config_problems",
                "login_config_broken",
            ],
        );
        assert_eq!(v["accounts"]["administrators"], 2);
        assert_eq!(v["accounts"]["account_faults"], 2);
        assert_eq!(v["accounts"]["sudo_config_state"], "broken");
        assert_eq!(v["accounts"]["sudo_config_errors"], 1);
        assert_eq!(v["accounts"]["pam_config_state"], "broken");
        assert_eq!(v["accounts"]["pam_config_faults"], 1);
        assert_eq!(v["accounts"]["sysusers_problems"], 2);
        assert_eq!(v["accounts"]["sysusers_broken"], true);
        assert_eq!(v["accounts"]["login_config_problems"], 2);
        assert_eq!(v["accounts"]["login_config_broken"], true);
        assert_eq!(v["accounts"]["failed_logins_sampled"], 73);

        let scheduled = &v["scheduled"];
        expect_keys(
            scheduled,
            &[
                "verdict",
                "timers",
                "timers_waiting",
                "cron_entries",
                "anacron_entries",
                "problems",
                "dead_jobs",
                "attention",
                "attention_total",
                "hidden_attention",
                "next_job",
                "at_queued",
            ],
        );
        expect_keys(&scheduled["attention"][0], &["kind", "subject"]);
        assert_eq!(
            scheduled["attention"][0]["kind"],
            "timer-enabled-not-running"
        );
        expect_keys(
            &scheduled["next_job"],
            &["unit", "schedule_words", "next_run_unix", "next_run_at"],
        );
        assert_eq!(scheduled["next_job"]["unit"], "backup.timer");
        assert_eq!(scheduled["dead_jobs"], 2);

        let errors = &v["errors"];
        expect_keys(
            errors,
            &[
                "source",
                "window",
                "scanned",
                "total_errors",
                "groups",
                "hidden_groups",
                "busiest",
                "logrotate_problems",
                "logrotate_broken",
            ],
        );
        assert_eq!(errors["source"], "journal");
        assert_eq!(errors["logrotate_problems"], 1);
        assert_eq!(errors["logrotate_broken"], true);
        // Groups carry no message text: no sample, no signature.
        expect_keys(
            &errors["groups"][0],
            &[
                "unit",
                "count",
                "worst_priority",
                "first_seen_unix",
                "last_seen_unix",
                "hint",
            ],
        );
        expect_keys(&errors["busiest"], &["unit", "count"]);

        let trend = &v["trend"];
        expect_keys(
            trend,
            &[
                "verdict",
                "checkups",
                "first_score",
                "latest_score",
                "score_change",
                "best_score",
                "worst_score",
                "average_score",
                "span_days",
                "sparkline",
            ],
        );
        assert_eq!(trend["score_change"], -10);

        expect_keys(&v["privacy"], &["excluded", "redactions"]);
        assert!(v["unavailable_total"].as_u64().unwrap() >= 1);

        assert_round_trip::<BundleReport>(&v);

        // With fewer than two recorded checkups the trend is
        // null, never absent.
        let mut f = bundle::fixture_reports();
        f.history.summary = None;
        let bare = bundle::build_bundle(
            &bundle::BundleInput {
                report: &f.report,
                vitals: &f.vitals,
                hardware: &f.hardware,
                boot: &f.boot,
                services: &f.services,
                packages: &f.packages,
                users: &f.users,
                jobs: &f.jobs,
                logs: &f.logs,
                history: &f.history,
                now_unix: 1_796_601_600,
            },
            &bundle::fixture_redaction(),
            &BundleOptions::default(),
        );
        let v = value(&bare);
        assert!(v["trend"].is_null());
    }

    #[test]
    fn bundle_old_json_still_loads() {
        let report = bundle::fixture_bundle();
        let mut v = value(&report);
        let obj = v.as_object_mut().unwrap();
        obj.remove("schema_version");
        obj["machine"]
            .as_object_mut()
            .unwrap()
            .remove("secure_boot");
        obj["machine"]
            .as_object_mut()
            .unwrap()
            .remove("disk_encryption");
        // Same for the device rule fields.
        obj["machine"]
            .as_object_mut()
            .unwrap()
            .remove("udev_rules_problems");
        obj["machine"]
            .as_object_mut()
            .unwrap()
            .remove("udev_rules_broken");
        // JSON written before the package trust fields
        // existed loads with the unknown defaults.
        obj["packages"]
            .as_object_mut()
            .unwrap()
            .remove("trust_state");
        obj["packages"]
            .as_object_mut()
            .unwrap()
            .remove("unsigned_sources");
        // Same for the package state fields.
        obj["packages"]
            .as_object_mut()
            .unwrap()
            .remove("package_state");
        obj["packages"]
            .as_object_mut()
            .unwrap()
            .remove("package_state_issues");
        obj["scheduled"]
            .as_object_mut()
            .unwrap()
            .remove("dead_jobs");
        // Same for the sudo configuration fields.
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("sudo_config_state");
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("sudo_config_errors");
        // Same for the early-boot image fields.
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("initramfs_problems");
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("initramfs_broken");
        // Same for the kernel setting fields.
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("sysctl_problems");
        obj["boot"].as_object_mut().unwrap().remove("sysctl_broken");
        // Same for the boot module request fields.
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("modules_load_problems");
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("modules_load_broken");
        // Same for the encrypted-drive unlock fields.
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("crypttab_problems");
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("crypttab_broken");
        // Same for the temporary file rule fields.
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("tmpfiles_problems");
        obj["boot"]
            .as_object_mut()
            .unwrap()
            .remove("tmpfiles_broken");
        // Same for the PAM configuration fields.
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("pam_config_state");
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("pam_config_faults");
        // Same for the system account rule fields.
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("sysusers_problems");
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("sysusers_broken");
        // Same for the account setting fields.
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("login_config_problems");
        obj["accounts"]
            .as_object_mut()
            .unwrap()
            .remove("login_config_broken");
        // Same for the log rotation fields.
        obj["errors"]
            .as_object_mut()
            .unwrap()
            .remove("logrotate_problems");
        obj["errors"]
            .as_object_mut()
            .unwrap()
            .remove("logrotate_broken");
        // Same for the enabled service program fields.
        obj["services"]
            .as_object_mut()
            .unwrap()
            .remove("unit_programs_state");
        obj["services"]
            .as_object_mut()
            .unwrap()
            .remove("unit_programs_faults");
        obj.insert("future_field".into(), serde_json::json!(7));
        let back: BundleReport = serde_json::from_value(v).expect("old bundle JSON must load");
        assert_eq!(back.schema_version, 1);
        assert!(back.machine.secure_boot.is_none());
        assert!(back.machine.disk_encryption.is_none());
        assert_eq!(back.machine.udev_rules_problems, 0);
        assert!(!back.machine.udev_rules_broken);
        assert_eq!(
            back.packages.trust_state,
            crate::package_trust::TrustState::Unknown
        );
        assert_eq!(back.packages.unsigned_sources, 0);
        assert_eq!(
            back.packages.package_state,
            crate::package_state::PackageStateKind::Unknown
        );
        assert_eq!(back.packages.package_state_issues, 0);
        assert_eq!(back.scheduled.dead_jobs, 0);
        assert_eq!(
            back.accounts.sudo_config_state,
            crate::sudo_config::SudoConfigState::Unknown
        );
        assert_eq!(back.accounts.sudo_config_errors, 0);
        assert_eq!(
            back.accounts.pam_config_state,
            crate::pam_config::PamConfigState::Unknown
        );
        assert_eq!(back.accounts.pam_config_faults, 0);
        assert_eq!(back.accounts.sysusers_problems, 0);
        assert!(!back.accounts.sysusers_broken);
        assert_eq!(back.accounts.login_config_problems, 0);
        assert!(!back.accounts.login_config_broken);
        assert_eq!(back.boot.initramfs_problems, 0);
        assert!(!back.boot.initramfs_broken);
        assert_eq!(back.boot.sysctl_problems, 0);
        assert!(!back.boot.sysctl_broken);
        assert_eq!(back.boot.modules_load_problems, 0);
        assert!(!back.boot.modules_load_broken);
        assert_eq!(back.boot.crypttab_problems, 0);
        assert!(!back.boot.crypttab_broken);
        assert_eq!(back.boot.tmpfiles_problems, 0);
        assert!(!back.boot.tmpfiles_broken);
        assert_eq!(back.errors.logrotate_problems, 0);
        assert!(!back.errors.logrotate_broken);
        assert_eq!(
            back.services.unit_programs_state,
            crate::unit_programs::UnitProgramsState::Unknown
        );
        assert_eq!(back.services.unit_programs_faults, 0);
    }
}
