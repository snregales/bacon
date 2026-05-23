//! An analyzer for oxitest ( https://github.com/snregales/oxitest )
//!
//! oxitest produces box-style diagnostic output with `┌─ file:line` locations.
//! This analyzer extracts those locations for bacon's jump-to-error feature.

use {
    crate::*,
    anyhow::Result,
    lazy_regex::*,
};

#[derive(Debug, Default)]
pub struct OxitestAnalyzer {
    lines: Vec<CommandOutputLine>,
}

impl Analyzer for OxitestAnalyzer {
    fn start(
        &mut self,
        _mission: &Mission,
    ) {
        self.lines.clear();
    }

    fn receive_line(
        &mut self,
        line: CommandOutputLine,
        command_output: &mut CommandOutput,
    ) {
        self.lines.push(line.clone());
        command_output.push(line);
    }

    fn build_report(&mut self) -> Result<Report> {
        Ok(build_report(&self.lines))
    }
}

/// Extract raw text from a TLine, handling both styled and unstyled output.
///
/// For unstyled lines, returns the line content directly.
/// For styled lines, concatenates all TString raw parts (stripping ANSI codes).
fn extract_raw(tline: &TLine) -> String {
    match tline.if_unstyled() {
        Some(s) => s.to_string(),
        None => tline.strings.iter().map(|ts| ts.raw.as_str()).collect(),
    }
}

/// Classify a raw line and return (label, test_name) if it matches an outcome label.
///
/// Matches both TTY labels (`FAIL `, `WARN `, `TIME `) and CI labels (`FAILED`, `TIMEOUT`).
fn recognize_outcome(raw: &str) -> Option<(&str, &str)> {
    regex_captures!(
        r"^\s*(FAIL\S*|ERROR|WARN\S*|XPASS|TIME\S*)\s+(\S+)",
        raw,
    )
    .map(|(_, label, name)| (label, name))
}

pub fn build_report(cmd_lines: &[CommandOutputLine]) -> Report {
    let mut items = ItemAccumulator::default();

    for cmd_line in cmd_lines {
        let raw = extract_raw(&cmd_line.content);

        // Summary separator: ═══════════
        if regex_is_match!(r"^═{3,}", &raw) {
            items.close_item();
            continue;
        }

        // Outcome label: FAIL/FAILED, ERROR, WARN/WARNED, XPASS, TIME/TIMEOUT
        if let Some((label, name)) = recognize_outcome(&raw) {
            match label {
                _ if label.starts_with("FAIL") || label == "XPASS" => {
                    items.push_failure_title(burp::failure_line(name));
                }
                "ERROR" => {
                    items.push_error_title(burp::error_line(name));
                }
                _ if label.starts_with("WARN") => {
                    items.start_item(Kind::Warning);
                    items.push_line(
                        LineType::Title(Kind::Warning),
                        burp::warning_line_ts(&[TString::new("", name)]),
                    );
                }
                _ => {
                    // Remaining matches are TIME* variants (per regex)
                    items.push_error_title(burp::error_line(name));
                }
            }
            continue;
        }

        // Location in diagnostic block: ┌─ file:line
        if let Some((_, path, line)) =
            regex_captures!(r"^\s+┌─\s+(.+):(\d+)$", &raw)
        {
            items.push_line(
                LineType::Location,
                burp::location_line(format!("{path}:{line}")),
            );
            continue;
        }

        // Everything else
        items.push_line(LineType::Normal, cmd_line.content.clone());
    }

    items.report()
}
