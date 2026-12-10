//! Every Linux CI run of a suite that starts processes goes through the leak
//! check: each `cargo test` step carries Cargo's target runner
//! (`target/debug/xtask leak-check --`), and each wire suite
//! (`pnpm test:cancel-wire`, `pnpm test:relay-chaos*`, `pnpm test:released-daemon`) runs under
//! `xtask leak-check --`. Exempt, by rule: doctests (rustdoc runs them
//! without the runner), the vendored russh crate's own tests (another
//! manifest) and macOS/Windows steps (no subreaper there).
use std::path::Path;

const RUNNER: &str = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER";

/// A workflow's steps: from each `- ` list item to the next one at the
/// same indentation (or a line indented less), with comment lines dropped.
fn steps(workflow: &str) -> Vec<String> {
    let lines: Vec<&str> = workflow
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    let indent = |line: &str| line.len() - line.trim_start().len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let starts_step = line.trim_start().starts_with("- ")
            && ["name:", "run:", "uses:", "id:", "if:"]
                .iter()
                .any(|key| line.trim_start()[2..].starts_with(key));
        if !starts_step {
            i += 1;
            continue;
        }
        let at = indent(line);
        let mut step = vec![line];
        let mut j = i + 1;
        while j < lines.len() {
            let next = lines[j];
            if !next.trim().is_empty() && indent(next) <= at {
                break;
            }
            step.push(next);
            j += 1;
        }
        out.push(step.join("\n"));
        i = j;
    }
    out
}

#[test]
fn every_process_bearing_ci_suite_runs_under_the_leak_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let workflows = root.join(".github/workflows");
    let mut checked = 0;
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&workflows).expect("workflows") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|ext| ext != "yml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for step in steps(&std::fs::read_to_string(&path).expect("workflow")) {
            let other_os =
                step.contains("runner.os == 'Windows'") || step.contains("runner.os == 'macOS'");
            let wire = step.contains("pnpm test:cancel-wire")
                || step.contains("pnpm test:relay-chaos")
                || step.contains("pnpm test:released-daemon");
            if wire {
                checked += 1;
                if !step.contains("xtask leak-check --") {
                    missing.push(format!("{name}: {step}"));
                }
            }
            let rust_tests = step.lines().any(|line| {
                line.contains("cargo test")
                    && !line.contains("--doc")
                    && !line.contains("--manifest-path")
            });
            if rust_tests && !other_os {
                checked += 1;
                if !step.contains(RUNNER) {
                    missing.push(format!("{name}: {step}"));
                }
            }
        }
    }
    assert!(checked >= 8, "the scan found only {checked} suite steps");
    assert!(
        missing.is_empty(),
        "CI suite steps outside the leak check:\n{}",
        missing.join("\n---\n")
    );
}

/// A workflow's jobs (the keys under `jobs:`), with comment lines dropped.
fn jobs(workflow: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        let job_key =
            line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':');
        if job_key {
            out.push(String::new());
        }
        if let Some(job) = out.last_mut() {
            job.push_str(line);
            job.push('\n');
        }
    }
    out
}

/// Every job that runs the leak check builds the xtask binary first (a
/// `--bin` filter elsewhere would not build it).
#[test]
fn every_job_using_the_leak_check_builds_it_first() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut users = 0;
    for entry in std::fs::read_dir(root.join(".github/workflows")).expect("workflows") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|ext| ext != "yml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for job in jobs(&std::fs::read_to_string(&path).expect("workflow")) {
            let Some(used) = job
                .find("xtask leak-check")
                .into_iter()
                .chain(job.find(RUNNER))
                .min()
            else {
                continue;
            };
            users += 1;
            let built = job
                .lines()
                .scan(0, |at, line| {
                    let start = *at;
                    *at += line.len() + 1;
                    Some((start, line))
                })
                .any(|(start, line)| {
                    let line = line.trim();
                    let line = line.strip_prefix("- ").unwrap_or(line);
                    let line = line.strip_prefix("run: ").unwrap_or(line);
                    start < used && line == "cargo build -p xtask --locked"
                });
            assert!(
                built,
                "{name}: a job uses the leak check before `cargo build -p xtask --locked`:\n{job}"
            );
        }
    }
    assert!(
        users >= 5,
        "the scan found only {users} jobs using the leak check"
    );
}

#[test]
fn the_step_splitter_keeps_a_steps_env_and_drops_comments() {
    let steps = steps(
        "    steps:\n      # cargo test in a comment\n      - run: cargo test --workspace\n        env:\n          A: 1\n      - name: x\n        run: >-\n          pnpm test:relay-chaos:full\n",
    );
    assert_eq!(steps.len(), 2);
    assert!(steps[0].contains("A: 1"));
    assert!(steps[1].contains("pnpm test:relay-chaos:full"));
    assert!(!steps.iter().any(|s| s.contains("comment")));
}
