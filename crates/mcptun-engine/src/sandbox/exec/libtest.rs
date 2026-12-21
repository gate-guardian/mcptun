//! Observe the default libtest stdout format before the transcript is truncated.

use crate::runtime::report::{Inconclusive, Outcome, TestEvidence};

const MAX_LINE: usize = 1024;

#[derive(Default)]
enum State {
    #[default]
    Idle,
    Running {
        expected: u64,
        in_failures: bool,
    },
}

#[derive(Default)]
pub(super) struct Summaries {
    line: Vec<u8>,
    state: State,
    passed: u64,
    failed: u64,
    ignored: u64,
    seen: bool,
    invalid: bool,
}

impl Summaries {
    pub(super) fn for_command(program: &str, args: &[String]) -> Option<Self> {
        let mut args = args.iter().map(String::as_str).peekable();
        args.next_if(|arg| arg.starts_with('+'));
        (program == "cargo" && args.next() == Some("test")).then(Self::default)
    }

    pub(super) fn push(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|&b| b == b'\n') {
            let room = MAX_LINE + 1 - self.line.len();
            self.line.extend_from_slice(&part[..part.len().min(room)]);
            if part.ends_with(b"\n") {
                if self.parse_line().is_none() {
                    self.invalid = true;
                }
                self.line.clear();
            }
        }
    }

    fn parse_line(&mut self) -> Option<()> {
        if let State::Running {
            expected,
            in_failures: true,
        } = self.state
        {
            if !self.line.starts_with(b"test result:") || self.line.len() > MAX_LINE {
                return Some(());
            }
            if let Ok(raw) = std::str::from_utf8(&self.line)
                && let Some((passed, failed, ignored)) = parse_summary(raw.trim_end(), expected)
                && failed > 0
            {
                self.passed = self.passed.checked_add(passed)?;
                self.failed = self.failed.checked_add(failed)?;
                self.ignored = self.ignored.checked_add(ignored)?;
                self.seen = true;
                self.state = State::Idle;
            }
            return Some(());
        }

        if let State::Running {
            expected,
            in_failures: false,
        } = self.state
            && matches!(self.line.as_slice(), b"failures:\n" | b"failures:\r\n")
        {
            self.state = State::Running {
                expected,
                in_failures: true,
            };
            return Some(());
        }

        if !self.line.starts_with(b"running ") && !self.line.starts_with(b"test result:") {
            return Some(());
        }
        if self.line.len() > MAX_LINE {
            return None;
        }
        let line = std::str::from_utf8(&self.line).ok()?.trim_end();
        if let Some(header) = line.strip_prefix("running ") {
            if !matches!(self.state, State::Idle) {
                return None;
            }
            let (count, label) = header.split_once(' ')?;
            if !matches!(label, "test" | "tests") {
                return None;
            }
            self.state = State::Running {
                expected: count.parse().ok()?,
                in_failures: false,
            };
            return Some(());
        }

        let State::Running {
            expected,
            in_failures: false,
        } = self.state
        else {
            return None;
        };
        let (passed, failed, ignored) = parse_summary(line, expected)?;
        self.passed = self.passed.checked_add(passed)?;
        self.failed = self.failed.checked_add(failed)?;
        self.ignored = self.ignored.checked_add(ignored)?;
        self.seen = true;
        self.state = State::Idle;
        Some(())
    }

    pub(super) fn finish(self, outcome: &Outcome, complete: bool) -> TestEvidence {
        let incomplete = TestEvidence::Inconclusive {
            reason: Inconclusive::IncompleteOutput,
        };
        if !complete
            || self.invalid
            || !self.seen
            || !matches!(self.state, State::Idle)
            || !self.line.is_empty()
        {
            return incomplete;
        }
        if self.failed != 0 {
            TestEvidence::Failed {
                passed: self.passed,
                failed: self.failed,
                ignored: self.ignored,
            }
        } else if !matches!(outcome, Outcome::Ok { exit_code: Some(0) }) {
            incomplete
        } else if self.passed == 0 {
            TestEvidence::Inconclusive {
                reason: Inconclusive::ZeroTestsRun,
            }
        } else {
            TestEvidence::Passed {
                passed: self.passed,
                ignored: self.ignored,
            }
        }
    }
}

fn parse_summary(line: &str, expected: u64) -> Option<(u64, u64, u64)> {
    let (status, counts) = line.strip_prefix("test result: ")?.split_once(". ")?;
    let mut fields = counts.split("; ");
    let mut count = |label: &str| fields.next()?.strip_suffix(label)?.parse::<u64>().ok();
    let passed = count(" passed")?;
    let failed = count(" failed")?;
    let ignored = count(" ignored")?;
    let measured = count(" measured")?;
    count(" filtered out")?;
    let total = passed
        .checked_add(failed)?
        .checked_add(ignored)?
        .checked_add(measured)?;
    if expected != total
        || status != if failed == 0 { "ok" } else { "FAILED" }
        || fields
            .next()
            .is_some_and(|field| !field.starts_with("finished in "))
        || fields.next().is_some()
    {
        return None;
    }
    Some((passed, failed, ignored))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::capbuf::CappedBuffer;

    const PASS: &str = "running 2 tests\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s\n";
    const FAIL: &str = "running 1 test\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    const ZERO: &str = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s\n";
    const OK: Outcome = Outcome::Ok { exit_code: Some(0) };

    #[test]
    fn only_direct_cargo_test_commands_enable_evidence() {
        for (program, argv, expected) in [
            ("cargo", "test --workspace --locked", true),
            ("cargo", "+stable test -p sample -- --ignored", true),
            ("cargo", "check --tests", false),
            ("cargo", "run -- test", false),
            ("cargo", "", false),
            ("sh", "-c cargo test", false),
            ("./cargo", "test", false),
        ] {
            let args: Vec<_> = argv.split_whitespace().map(str::to_owned).collect();
            assert_eq!(
                Summaries::for_command(program, &args).is_some(),
                expected,
                "{program} {argv}"
            );
        }
    }

    #[test]
    fn aggregates_complete_targets_across_chunks_before_truncation() {
        let mut parser = Summaries::default();
        let mut log = CappedBuffer::new(64);
        let output = format!("{}\n{PASS}{PASS}{ZERO}", "x".repeat(20_000));
        for chunk in output.as_bytes().chunks(7) {
            parser.push(chunk);
            log.push(chunk);
        }
        assert!(log.is_truncated());
        assert!(!log.render_string().contains("2 passed"));
        assert_eq!(
            parser.finish(&OK, true),
            TestEvidence::Passed {
                passed: 4,
                ignored: 0
            }
        );
    }

    #[test]
    fn failures_and_zero_tests_are_distinct() {
        let mut parser = Summaries::default();
        parser.push(PASS.as_bytes());
        parser.push(FAIL.as_bytes());
        assert_eq!(
            parser.finish(&Outcome::exited(101, &Default::default()), true),
            TestEvidence::Failed {
                passed: 2,
                failed: 1,
                ignored: 0
            }
        );
        let mut parser = Summaries::default();
        parser.push(ZERO.as_bytes());
        assert_eq!(
            parser.finish(&OK, true),
            TestEvidence::Inconclusive {
                reason: Inconclusive::ZeroTestsRun
            }
        );
    }

    #[test]
    fn failing_test_stdout_with_running_and_result_lines_keeps_failed_evidence() {
        let output = "\
running 2 tests
test ok_case ... ok
test bad_case ... FAILED

failures:

---- bad_case stdout ----
running server on 127.0.0.1:8080
running 99 tests
test result: custom
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

failures:
    bad_case

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";
        let mut parser = Summaries::default();
        parser.push(output.as_bytes());
        assert_eq!(
            parser.finish(&Outcome::exited(101, &Default::default()), true),
            TestEvidence::Failed {
                passed: 1,
                failed: 1,
                ignored: 0
            }
        );
    }

    #[test]
    fn unclosed_or_spoofed_failures_block_is_incomplete() {
        let unclosed = "\
running 1 test
test bad_case ... FAILED

failures:

---- bad_case stdout ----
running server
";
        let spoofed_ok_only = format!(
            "{unclosed}test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        );
        for output in [unclosed.to_owned(), spoofed_ok_only] {
            let mut parser = Summaries::default();
            parser.push(output.as_bytes());
            assert_eq!(
                parser.finish(&Outcome::exited(101, &Default::default()), true),
                TestEvidence::Inconclusive {
                    reason: Inconclusive::IncompleteOutput
                }
            );
        }
    }

    #[test]
    fn ignored_counts_are_preserved_unless_zero_tests_ran() {
        let partial = "running 3 tests\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
        let mut parser = Summaries::default();
        parser.push(partial.as_bytes());
        let evidence = parser.finish(&OK, true);
        assert_eq!(
            evidence,
            TestEvidence::Passed {
                passed: 2,
                ignored: 1
            }
        );
        assert_eq!(
            evidence.to_string(),
            "tests=passed passed=2 failed=0 ignored=1"
        );

        let all_ignored = "running 2 tests\ntest result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
        let mut parser = Summaries::default();
        parser.push(all_ignored.as_bytes());
        assert_eq!(
            parser.finish(&OK, true),
            TestEvidence::Inconclusive {
                reason: Inconclusive::ZeroTestsRun
            }
        );
    }

    #[test]
    fn partial_or_unrecognized_results_cannot_pass() {
        for (output, status, complete) in [
            ("tests passed\n".to_owned(), OK, true),
            (format!("{PASS}running 2 tests\n"), OK, true),
            (format!("{PASS}test result: unknown\n"), OK, true),
            (PASS.replace("running 2", "running 3"), OK, true),
            (PASS.replace("2 passed", "3 passed"), OK, true),
            (PASS.trim_end().to_owned(), OK, true),
            (PASS.to_owned(), Outcome::Timeout, true),
            (
                PASS.to_owned(),
                Outcome::Ok {
                    exit_code: Some(101),
                },
                true,
            ),
            (PASS.to_owned(), OK, false),
        ] {
            let mut parser = Summaries::default();
            parser.push(output.as_bytes());
            assert_eq!(
                parser.finish(&status, complete),
                TestEvidence::Inconclusive {
                    reason: Inconclusive::IncompleteOutput
                }
            );
        }
    }
}
