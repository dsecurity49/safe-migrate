//! Interactive terminal UI (`--output interactive`) for browsing migration findings with `crossterm`.

use crate::_internal::analysis::state::Confidence;
use crate::_internal::report::reporter::{human_not_evaluated, terminal_block, terminal_inline};
use crate::_internal::report::violations::{NotEvaluated, ReportFinding};
use crate::api::Certainty;
use anyhow::Result;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{
        Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use std::io::{IsTerminal, Write, stdin, stdout};
use terminal_size::{Height, Width, terminal_size};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = stdout();
        let _ = execute!(
            stdout,
            cursor::Show,
            Clear(ClearType::All),
            LeaveAlternateScreen,
            cursor::MoveTo(0, 0)
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
enum InteractiveAction {
    Quit,
    Up,
    Down,
    None,
}

fn map_key_event(key: KeyEvent, selected: usize, total: usize) -> InteractiveAction {
    if key.kind != KeyEventKind::Press {
        return InteractiveAction::None;
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => InteractiveAction::Quit,
        KeyCode::Char('c') | KeyCode::Char('C')
            if key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            InteractiveAction::Quit
        }
        KeyCode::Up if selected > 0 => InteractiveAction::Up,
        KeyCode::Down if selected + 1 < total => InteractiveAction::Down,
        _ => InteractiveAction::None,
    }
}

fn require_interactive_terminal(stdin_is_terminal: bool, stdout_is_terminal: bool) -> Result<()> {
    if !stdin_is_terminal || !stdout_is_terminal {
        anyhow::bail!(
            "Interactive mode requires a terminal connected to standard input and output"
        );
    }
    Ok(())
}

/// Launches an interactive terminal session allowing the user to step through findings, filter by severity, and inspect fix suggestions.
pub(crate) fn run_interactive(
    findings: &[ReportFinding],
    confidence: &Confidence,
    not_evaluated: &[NotEvaluated],
) -> Result<()> {
    if findings.is_empty() {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "No findings found!");
        if !not_evaluated.is_empty() {
            let _ = writeln!(out);
            let _ = write!(out, "{}", human_not_evaluated(not_evaluated));
        }
        return Ok(());
    }

    require_interactive_terminal(stdin().is_terminal(), stdout().is_terminal())?;

    let _ = write!(
        std::io::stdout().lock(),
        "{}",
        human_not_evaluated(not_evaluated)
    );

    enable_raw_mode()?;
    let _guard = TerminalGuard;

    let mut stdout = stdout();
    execute!(
        stdout,
        EnterAlternateScreen,
        cursor::Hide,
        Clear(ClearType::All),
        cursor::MoveTo(0, 0)
    )?;

    let mut selected: usize = 0;
    let skipped = if not_evaluated.is_empty() {
        String::new()
    } else {
        format!("; {} not evaluated", not_evaluated.len())
    };

    loop {
        queue!(stdout, Clear(ClearType::All), cursor::MoveTo(0, 0))?;
        queue!(
            stdout,
            SetForegroundColor(Color::Cyan),
            Print(format!(
                "Safe-Migrate Interactive Viewer ({} findings{}) [Confidence: {:?}]\r\n\r\n",
                findings.len(),
                skipped,
                confidence
            )),
            ResetColor,
        )?;

        let (_w, Height(h)) = terminal_size().unwrap_or((Width(80), Height(24)));
        // Reserve space for wrapped details without scrolling the alternate screen.
        let window_size = (h.saturating_sub(18) as usize).max(3);

        let start = selected.saturating_sub(window_size / 2);
        let end = std::cmp::min(start + window_size, findings.len());

        if start > 0 {
            queue!(stdout, Print("   ...\r\n"))?;
        }

        for (i, entry) in findings.iter().enumerate().take(end).skip(start) {
            let prefix = if i == selected { " > " } else { "   " };
            let v = &entry.violation;
            let color = match v.tier {
                crate::_internal::report::violations::ViolationTier::Tier1 => Color::Red,
                crate::_internal::report::violations::ViolationTier::Tier2 => Color::Yellow,
                crate::_internal::report::violations::ViolationTier::Tier3 => Color::Green,
            };

            queue!(
                stdout,
                Print(prefix),
                SetForegroundColor(color),
                Print(format!("[{:?}] ", v.tier)),
                ResetColor,
                Print(format!(
                    "{} ({})\r\n",
                    terminal_inline(
                        crate::_internal::rules::registry::rule_title(v.rule_id)
                            .unwrap_or(v.rule_id)
                    ),
                    terminal_inline(v.rule_id)
                ))
            )?;
        }

        if end < findings.len() {
            queue!(stdout, Print("   ...\r\n"))?;
        }

        queue!(
            stdout,
            Print("\r\n------------------------------------------------------------\r\n")
        )?;

        let active = &findings[selected];
        let violation = &active.violation;
        queue!(
            stdout,
            SetForegroundColor(Color::White),
            Print("Reason: "),
            ResetColor,
            Print(format!("{}\r\n", terminal_inline(&violation.reason))),
            SetForegroundColor(Color::White),
            Print("Recipe: "),
            ResetColor,
            Print(format!("{}\r\n", terminal_inline(violation.recipe))),
        )?;

        if active.certainty != Certainty::Exact {
            queue!(
                stdout,
                SetForegroundColor(Color::White),
                Print("Certainty: "),
                ResetColor,
                Print(format!("{}\r\n", active.certainty)),
            )?;
        }

        if let Some(sql) = &violation.sql {
            // Bound detail height so navigation remains visible.
            let mut sql_lines: Vec<&str> = sql.lines().collect();
            let mut truncated = false;
            if sql_lines.len() > 5 {
                sql_lines.truncate(5);
                truncated = true;
            }

            queue!(
                stdout,
                SetForegroundColor(Color::White),
                Print("\r\nSQL Context:\r\n"),
                SetForegroundColor(Color::DarkGrey),
                // Raw terminal output uses CRLF line endings.
                Print(format!(
                    "{}\r\n",
                    terminal_block(&sql_lines.join("\n")).replace('\n', "\r\n")
                )),
            )?;

            if truncated {
                queue!(stdout, Print("... (truncated)\r\n"))?;
            }
            queue!(stdout, ResetColor)?;
        }

        queue!(
            stdout,
            Print("\r\n[Up/Down] Navigate  |  [q/Esc/Ctrl+C] Quit\r\n")
        )?;

        stdout.flush()?;

        if let Event::Key(key) = event::read()? {
            match map_key_event(key, selected, findings.len()) {
                InteractiveAction::Quit => break,
                InteractiveAction::Up => selected -= 1,
                InteractiveAction::Down => selected += 1,
                InteractiveAction::None => {}
            }
        }
    }

    drop(_guard);
    let _ = writeln!(std::io::stdout().lock(), "Exited interactive mode.");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interactive_mode_explains_when_terminal_is_incomplete() {
        for (stdin_is_terminal, stdout_is_terminal) in
            [(false, false), (false, true), (true, false)]
        {
            let error =
                require_interactive_terminal(stdin_is_terminal, stdout_is_terminal).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("requires a terminal connected to standard input and output")
            );
        }

        assert!(require_interactive_terminal(true, true).is_ok());
    }

    #[test]
    fn interactive_key_mapping_exits_on_ctrl_c_q_and_esc() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(map_key_event(ctrl_c, 0, 3), InteractiveAction::Quit);
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE), 0, 3),
            InteractiveAction::Quit
        );
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), 0, 3),
            InteractiveAction::Quit
        );
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE), 0, 3),
            InteractiveAction::None
        );
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE), 0, 3),
            InteractiveAction::None
        );
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), 0, 3),
            InteractiveAction::Down
        );
        assert_eq!(
            map_key_event(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), 2, 3),
            InteractiveAction::None
        );
    }
}
