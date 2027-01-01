//! Terminal output boundary. Escape controls except for explicitly permitted file layout.
use std::io::{self, Write};

pub fn line(text: &str) {
    display_lines([crate::platform::escape_controls(text)]);
}

// Diagnostic output is best effort. A downstream reader may leave early,
// but proof status and the record location must still reach stderr.
fn display_lines(lines: impl IntoIterator<Item = String>) {
    if let Err(e) = write_stdout(lines) {
        err(&e);
    }
}

fn write_stdout(lines: impl IntoIterator<Item = String>) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    for line in lines {
        match writeln!(stdout, "{line}") {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
            Err(e) => return Err(format!("cannot write stdout: {e}")),
        }
    }
    Ok(())
}

pub fn err(text: &str) {
    let _ = writeln!(
        io::stderr().lock(),
        "{}",
        crate::platform::escape_controls(text)
    );
}

/// Approval previews must be written before asking for a decision.
pub(crate) fn err_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    for line in lines {
        writeln!(stderr, "{}", crate::platform::escape_controls(line))?;
    }
    stderr.flush()
}

pub fn text(text: &str) {
    print!("{}", crate::platform::escape_controls(text));
}

/// Mark every captured line, including an unterminated final line.
pub fn captured(text: &str) {
    display_lines(captured_lines(text));
}

fn captured_lines(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines()
        .map(|line| format!("  | {}", crate::platform::escape_controls(line)))
}

/// Preserve file layout without allowing a lone carriage return to overwrite output.
pub fn scope_text(text: &str) {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let layout = matches!(c, '\n' | '\t') || (c == '\r' && chars.peek() == Some(&'\n'));
        if !layout && crate::platform::display_control(c) {
            output.extend(c.escape_default());
        } else {
            output.push(c);
        }
    }
    print!("{output}");
}

/// Write logical lines while preserving the status command's broken-pipe contract.
pub fn lines(text: &[String]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    for line in text {
        writeln!(stdout, "{}", crate::platform::escape_controls(line))?;
    }
    Ok(())
}

/// Keep serialized data valid without activating controls in display.
pub fn json(value: &impl serde::Serialize) -> Result<(), String> {
    write_stdout([encode_json(value, false)?])
}

pub fn pretty_json(value: &impl serde::Serialize) -> Result<(), String> {
    write_stdout([encode_json(value, true)?])
}

fn encode_json(value: &impl serde::Serialize, pretty: bool) -> Result<String, String> {
    // Serde escapes embedded newlines. Only formatter line breaks remain.
    let serialized = if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .map_err(|e| e.to_string())?;
    Ok(serialized
        .chars()
        .map(|c| {
            if c != '\n' && crate::platform::display_control(c) {
                c.encode_utf16(&mut [0; 2])
                    .iter()
                    .map(|unit| format!("\\u{unit:04x}"))
                    .collect::<String>()
            } else {
                c.to_string()
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn captured_status_and_controls_stay_quoted() {
        let lines =
            super::captured_lines("first\r\nexit 0\n\n\x1b[2J\r\u{202e}last").collect::<Vec<_>>();
        assert_eq!(
            lines,
            [
                "  | first",
                "  | exit 0",
                "  | ",
                r"  | \u{1b}[2J\r\u{202e}last"
            ]
        );
    }

    #[test]
    fn pretty_json_preserves_only_formatter_newlines() {
        let value = ["first\nexit 0\r\x1b\u{202e}\u{85}\u{e0001}"];
        let encoded = super::encode_json(&value, true).unwrap();
        assert_eq!(encoded.lines().count(), 3);
        assert!(!encoded
            .lines()
            .any(|line| line.chars().any(crate::platform::display_control)));
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&encoded).unwrap(),
            value
        );
    }

    #[test]
    fn json_controls_are_inert_and_lossless_for_every_class() {
        let text = "a\0\n\t\u{1b}\u{7f}\u{85}\u{9f}\u{202e}\u{200b}\u{2066}\u{feff}\u{2028}\u{2029}\u{e0001} café";
        let encoded = super::encode_json(&text, false).unwrap();
        assert!(!encoded.chars().any(crate::platform::display_control));
        assert_eq!(
            serde_json::from_str::<String>(&encoded).unwrap().as_bytes(),
            text.as_bytes()
        );
        assert_eq!(crate::platform::escape_controls(&encoded), encoded);
        assert!(encoded.contains("\\udb40\\udc01"));
    }
}
