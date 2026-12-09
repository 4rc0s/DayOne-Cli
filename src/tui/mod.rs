mod actions;
mod app;
pub mod data;
mod editor;
mod event;
mod markdown;
mod preview;
mod state;
mod ui;
mod watch;

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::cursor::{SetCursorStyle, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    KeyEventKind, poll, read,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::external_editor as external;
use crate::store::sqlite::Store;
use crate::tui::app::{App, ExternalEditOutcome, ExternalEditRequest, kept_notice};
use crate::tui::event::{Action, translate};
use crate::tui::markdown::make_skin;
use crate::tui::state::TuiState;
use crate::tui::watch::DbWatcher;

/// Reopen with the Journals pane hidden if it was hidden when last changed.
/// Goes through the same toggle as Ctrl+B so focus moves off the hidden pane.
fn restore_layout(app: &mut App, state: TuiState, store: &Store) {
    if state.sidebar_hidden && !app.sidebar_hidden {
        app.apply(Action::ToggleSidebar, store);
    }
}

/// Save the layout whenever an action showed or hid the Journals pane
/// (Ctrl+B, the `»` strip, or going back to the journals). A failed save only
/// costs the next run its layout, so it's reported in the footer, not raised.
fn save_layout_if_changed(app: &mut App, config_dir: &Path, sidebar_was_hidden: bool) {
    if app.sidebar_hidden == sidebar_was_hidden {
        return;
    }
    let state = TuiState {
        sidebar_hidden: app.sidebar_hidden,
    };
    if let Err(e) = state.save(config_dir) {
        app.status = Some(format!("couldn't save pane layout: {e:#}"));
    }
}

/// Put the terminal into the TUI's mode: raw input, alternate screen, mouse
/// capture, bracketed paste.
fn enter_tui_terminal() -> Result<()> {
    enable_raw_mode().context("failed to enable raw mode")?;
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        EnableMouseCapture,
        EnableBracketedPaste,
        // A bar cursor sits at the insertion point (left edge of the cell)
        // rather than covering the cell to its right, so edit-mode typing and
        // backspace land where the cursor visually is. The cursor is only
        // shown in edit mode, so a bar everywhere is harmless.
        SetCursorStyle::SteadyBar,
    )
    .context("failed to enter alternate screen")?;
    Ok(())
}

/// Undo `enter_tui_terminal`, best effort: used on exit, on panic, and while
/// an external editor has the terminal.
fn leave_tui_terminal() {
    let _ = execute!(
        io::stdout(),
        SetCursorStyle::DefaultUserShape,
        // Browse mode hides the cursor; whatever runs next needs it back.
        Show,
        DisableBracketedPaste,
        DisableMouseCapture,
        LeaveAlternateScreen
    );
    let _ = disable_raw_mode();
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enter_tui_terminal()?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        leave_tui_terminal();
    }
}

/// Run the user's editor on a temp copy of the entry: hand it the terminal,
/// take the terminal back with a full redraw, then let `App` apply the result.
fn run_external_edit(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    store: &Store,
    request: ExternalEditRequest,
    configured_editor: Option<&str>,
) -> Result<()> {
    let editor = match external::resolve_editor(None, configured_editor) {
        Ok(editor) => editor,
        Err(e) => {
            app.status = Some(e.to_string());
            return Ok(());
        }
    };
    let file = match external::write_temp(&request.text) {
        Ok(file) => file,
        Err(e) => {
            app.status = Some(format!("external edit failed: {e:#}"));
            return Ok(());
        }
    };
    leave_tui_terminal();
    let outcome = match external::run_editor(&editor, file.path()) {
        Err(e) => ExternalEditOutcome::Failed(format!("{e:#}")),
        Ok(()) => match std::fs::read_to_string(file.path()) {
            Ok(text) => ExternalEditOutcome::Edited(text),
            Err(e) => {
                ExternalEditOutcome::Unreadable(format!("could not read the edited file: {e}"))
            }
        },
    };
    // The editor drew over the screen, so ratatui's idea of it is stale.
    if let Err(e) = enter_tui_terminal().and_then(|()| Ok(terminal.clear()?)) {
        // No TUI to report in: keep the text and name the file on stderr,
        // not in the error, which can reach crash reporting.
        let kept = file.keep();
        leave_tui_terminal();
        eprintln!("dayone: {}", kept_notice(&kept, "the TUI could not resume"));
        return Err(e.context("the TUI could not resume after the external editor"));
    }
    if app.finish_external_edit(store, request, outcome, file.path()) {
        file.keep();
    }
    Ok(())
}

pub fn run(
    store: &Store,
    profile_name: &str,
    base_url: &str,
    configured_editor: Option<&str>,
    config_dir: &Path,
) -> Result<()> {
    let _guard = TerminalGuard::enter()?;
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        leave_tui_terminal();
        default_hook(info);
    }));

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("failed to init terminal")?;

    let mut watcher = DbWatcher::new(store)?;
    let mut app = App::new(profile_name.to_string(), base_url, store)?;
    let skin = make_skin();
    restore_layout(&mut app, TuiState::load(config_dir), store);

    app.ensure_middle_loaded(store);
    app.ensure_right_loaded(store);
    if watcher.changed()? {
        app.refresh_from_store(store, base_url);
    }
    let tick = Duration::from_millis(500);
    // Footer status messages auto-clear so they don't linger as stale state.
    // The `tick`-bounded poll guarantees we re-check the deadline at least
    // twice a second even when the user is idle.
    let status_ttl = Duration::from_secs(4);
    let mut last_status = app.status.clone();
    let mut status_at = app.status.as_ref().map(|_| Instant::now());

    // Draw once, then redraw after input or after another SQLite connection
    // commits new data. `poll` keeps the TUI responsive without busy-looping.
    terminal.draw(|frame| ui::draw(frame, &mut app, &skin))?;
    loop {
        let mut should_draw = false;
        if poll(tick)? {
            let ev = read()?;
            // Ignore key-release events so one physical press doesn't fire twice.
            if let Event::Key(k) = &ev
                && k.kind != KeyEventKind::Press
            {
                continue;
            }
            // A key press dismisses a notice and does nothing else, so a stray
            // key can't act before the notice has been read.
            if matches!(ev, Event::Key(_)) && app.dismiss_notice() {
                terminal.draw(|frame| ui::draw(frame, &mut app, &skin))?;
                continue;
            }
            let action = translate(
                app.focus,
                app.pane_rects,
                app.is_editing(),
                app.prompt(),
                ev,
            );
            let sidebar_was_hidden = app.sidebar_hidden;
            app.apply(action, store);
            save_layout_if_changed(&mut app, config_dir, sidebar_was_hidden);
            if let Some(request) = app.take_external_edit() {
                run_external_edit(&mut terminal, &mut app, store, request, configured_editor)?;
                // Time spent in the editor doesn't count toward the result
                // message's display time, even if it repeats the last one.
                last_status = None;
            }
            should_draw = true;
        }

        if watcher.changed()? {
            app.refresh_from_store(store, base_url);
            should_draw = true;
        }

        // Restart the auto-clear timer whenever the message changes; expire it
        // once it has been visible for `status_ttl`.
        if app.status != last_status {
            last_status = app.status.clone();
            status_at = app.status.as_ref().map(|_| Instant::now());
        }
        if let Some(shown_at) = status_at
            && shown_at.elapsed() >= status_ttl
        {
            app.status = None;
            last_status = None;
            status_at = None;
            should_draw = true;
        }

        if app.should_quit {
            break;
        }
        if should_draw {
            terminal.draw(|frame| ui::draw(frame, &mut app, &skin))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod layout_tests {
    use super::{restore_layout, save_layout_if_changed};
    use crate::store::sqlite::{STAGING_URL, Store};
    use crate::tui::app::App;
    use crate::tui::event::{Action, Focus};
    use crate::tui::state::TuiState;

    fn app_with_journal() -> (tempfile::TempDir, Store, App) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open_at(dir.path().join("dayone.db")).expect("store");
        store
            .upsert_json_row(
                "journals",
                "J1",
                Some("2026-05-01T00:00:00.000Z"),
                None,
                r#"{"id":"J1","name":"Journal One"}"#,
            )
            .expect("journal");
        let app = App::new("staging".to_string(), STAGING_URL, &store).expect("app");
        (dir, store, app)
    }

    #[test]
    fn restoring_hidden_layout_hides_pane_and_moves_focus_off_it() {
        let (_dir, store, mut app) = app_with_journal();
        assert_eq!(app.focus, Focus::Sidebar);
        restore_layout(
            &mut app,
            TuiState {
                sidebar_hidden: true,
            },
            &store,
        );
        assert!(app.sidebar_hidden);
        assert_eq!(app.focus, Focus::Middle);
    }

    #[test]
    fn restoring_default_layout_changes_nothing() {
        let (_dir, store, mut app) = app_with_journal();
        restore_layout(&mut app, TuiState::default(), &store);
        assert!(!app.sidebar_hidden);
        assert_eq!(app.focus, Focus::Sidebar);
    }

    #[test]
    fn toggling_saves_layout_and_back_saves_it_shown() {
        let (dir, store, mut app) = app_with_journal();
        let cfg = dir.path().join("cfg");

        let was = app.sidebar_hidden;
        app.apply(Action::ToggleSidebar, &store);
        save_layout_if_changed(&mut app, &cfg, was);
        assert!(TuiState::load(&cfg).sidebar_hidden);

        // Going back to the journals shows the pane, and that is saved too.
        let was = app.sidebar_hidden;
        app.apply(Action::Back, &store);
        save_layout_if_changed(&mut app, &cfg, was);
        assert!(!app.sidebar_hidden);
        assert!(!TuiState::load(&cfg).sidebar_hidden);
    }

    #[test]
    fn unchanged_layout_writes_nothing() {
        let (dir, store, mut app) = app_with_journal();
        let cfg = dir.path().join("cfg");
        let was = app.sidebar_hidden;
        app.apply(Action::Cycle(crate::tui::event::CycleDir::Forward), &store);
        save_layout_if_changed(&mut app, &cfg, was);
        assert!(!cfg.exists());
    }

    #[test]
    fn failed_save_is_reported_in_status() {
        let (dir, store, mut app) = app_with_journal();
        // A regular file where the config directory should be makes the save fail.
        let cfg = dir.path().join("not-a-dir");
        std::fs::write(&cfg, "").expect("write");
        let was = app.sidebar_hidden;
        app.apply(Action::ToggleSidebar, &store);
        save_layout_if_changed(&mut app, &cfg, was);
        let status = app.status.clone().unwrap_or_default();
        assert!(status.starts_with("couldn't save pane layout"), "{status}");
    }
}
