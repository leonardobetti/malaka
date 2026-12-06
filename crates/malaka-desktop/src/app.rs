//! Root GPUI application view, keyboard actions, file picker, and worker polling loop.

use std::path::PathBuf;
use std::time::Duration;

use gpui::{
    App, Bounds, Context, Div, Entity, FocusHandle, Focusable, KeyBinding, PathPromptOptions,
    QuitMode, Render, Subscription, Task, TitlebarOptions, Window, WindowBounds, WindowOptions,
    actions, div, prelude::*, px, size,
};

use crate::input::{
    FieldValidation, PassphraseInput, PassphraseInputEvent, bind_passphrase_input_keys,
};
use crate::state::{AppState, FlowPhase, OperationMode, TargetKind};
use crate::theme::{self, ThemePalette};
use crate::views::dropzone::{ModeToggleState, render_file_section, render_header};
use crate::views::modal::render_completion_modal;
use crate::views::passphrase::render_passphrase_section;
use crate::views::progress::{CancelStatus, render_progress_section};
use crate::worker::{WorkerEvent, WorkerHandle};

const APP_CONTEXT: &str = "MalakaApp";
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(40);

actions!(
    malaka_app,
    [FocusNext, FocusPrevious, ConfirmOrSubmit, CancelOrBack]
);

/// Root GPUI view for Malaka Desktop.
pub(crate) struct MalakaApp {
    state: AppState,
    passphrase_input: Entity<PassphraseInput>,
    confirm_input: Entity<PassphraseInput>,
    select_button_focus: FocusHandle,
    select_folder_button_focus: FocusHandle,
    submit_focus: FocusHandle,
    cancel_focus: FocusHandle,
    ok_focus: FocusHandle,
    worker: Option<WorkerHandle>,
    poll_task: Option<Task<()>>,
    picker_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl MalakaApp {
    fn new(window: &mut Window, cx: &mut Context<'_, Self>) -> Self {
        let passphrase_input =
            cx.new(|cx| PassphraseInput::new("passphrase-primary", "Enter passphrase", 2, cx));
        let confirm_input =
            cx.new(|cx| PassphraseInput::new("passphrase-confirm", "Confirm passphrase", 3, cx));

        let select_button_focus = cx.focus_handle().tab_stop(true).tab_index(0);
        let select_folder_button_focus = cx.focus_handle().tab_stop(true).tab_index(1);
        let submit_focus = cx.focus_handle().tab_stop(true).tab_index(4);
        let cancel_focus = cx.focus_handle().tab_stop(true).tab_index(5);
        let ok_focus = cx.focus_handle().tab_stop(true).tab_index(6);

        window.focus(&select_button_focus, cx);

        let subscriptions = vec![
            cx.subscribe(
                &passphrase_input,
                |this, _, _: &PassphraseInputEvent, cx| {
                    this.state.clear_inline_error();
                    this.sync_inputs(cx);
                },
            ),
            cx.subscribe(&confirm_input, |this, _, _: &PassphraseInputEvent, cx| {
                this.state.clear_inline_error();
                this.sync_inputs(cx);
            }),
            cx.observe_window_appearance(window, |this, _window, cx| {
                this.passphrase_input.update(cx, |_, cx| cx.notify());
                this.confirm_input.update(cx, |_, cx| cx.notify());
                cx.notify();
            }),
        ];

        Self {
            state: AppState::new(),
            passphrase_input,
            confirm_input,
            select_button_focus,
            select_folder_button_focus,
            submit_focus,
            cancel_focus,
            ok_focus,
            worker: None,
            poll_task: None,
            picker_task: None,
            _subscriptions: subscriptions,
        }
    }

    fn sync_inputs(&mut self, cx: &mut Context<'_, Self>) {
        let primary_entity = self.passphrase_input.clone();
        let confirm_entity = self.confirm_input.clone();
        {
            let primary = primary_entity.read(cx).as_str();
            let confirm = confirm_entity.read(cx).as_str();
            self.state.sync_passphrase_feedback(primary, confirm);
        }

        let confirm_validation = if self.state.mode == OperationMode::Encrypt
            && self.state.has_confirm_passphrase
            && !self.state.passphrases_match
        {
            FieldValidation::Invalid
        } else {
            FieldValidation::Valid
        };
        self.confirm_input
            .update(cx, |input, cx| input.set_validation(confirm_validation, cx));
        cx.notify();
    }

    pub(crate) fn switch_mode(
        &mut self,
        mode: OperationMode,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.state.mode == mode
            || matches!(
                self.state.phase,
                FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
            )
        {
            return;
        }
        self.state.set_mode(mode);
        self.confirm_input.update(cx, PassphraseInput::clear_silent);
        self.sync_inputs(cx);
        if matches!(self.state.phase, FlowPhase::Ready(_)) {
            let focus = self.passphrase_input.focus_handle(cx);
            window.focus(&focus, cx);
        }
        cx.notify();
    }

    pub(crate) fn open_file_picker(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if matches!(
            self.state.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }

        let receiver = cx.prompt_for_paths(path_prompt_options(self.state.mode, TargetKind::File));

        self.picker_task = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let _ = view.update_in(cx, |this, window, cx| {
                this.handle_file_selected(path, window, cx);
            });
        }));
    }

    pub(crate) fn open_folder_picker(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if matches!(
            self.state.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }

        let receiver =
            cx.prompt_for_paths(path_prompt_options(self.state.mode, TargetKind::Directory));

        self.picker_task = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let _ = view.update_in(cx, |this, window, cx| {
                this.handle_folder_selected(path, window, cx);
            });
        }));
    }

    pub(crate) fn handle_folder_selected(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if matches!(
            self.state.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }
        self.state.set_mode(OperationMode::Encrypt);
        self.handle_file_selected(path, window, cx);
    }

    pub(crate) fn handle_file_selected(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if matches!(
            self.state.phase,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. }
        ) {
            return;
        }
        self.passphrase_input
            .update(cx, PassphraseInput::clear_silent);
        self.confirm_input.update(cx, PassphraseInput::clear_silent);
        self.sync_inputs(cx);
        self.state.select_file(path);

        if matches!(self.state.phase, FlowPhase::Ready(_)) {
            let focus = self.passphrase_input.focus_handle(cx);
            window.focus(&focus, cx);
        }
        cx.notify();
    }

    pub(crate) fn reset_to_idle(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if matches!(self.state.phase, FlowPhase::Processing { .. }) {
            return;
        }
        self.passphrase_input
            .update(cx, PassphraseInput::clear_silent);
        self.confirm_input.update(cx, PassphraseInput::clear_silent);
        self.state.reset_to_idle();
        window.focus(&self.select_button_focus, cx);
        cx.notify();
    }

    pub(crate) fn submit(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let primary_entity = self.passphrase_input.clone();
        let confirm_entity = self.confirm_input.clone();
        let begin = {
            let primary_val = primary_entity.read(cx).as_str();
            let confirm_val = confirm_entity.read(cx).as_str();
            self.state.try_begin_processing(primary_val, confirm_val)
        };
        let Some((mode, input_path)) = begin else {
            cx.notify();
            return;
        };

        let passphrase = self.passphrase_input.read(cx).to_core_passphrase();
        self.worker = Some(WorkerHandle::spawn(mode, input_path, passphrase));
        window.focus(&self.cancel_focus, cx);
        self.start_worker_poll(window, cx);
        cx.notify();
    }

    fn start_worker_poll(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.poll_task = Some(cx.spawn_in(window, async move |view, cx| {
            loop {
                cx.background_executor().timer(WORKER_POLL_INTERVAL).await;
                let keep_running = view.update_in(cx, |this, window, cx| {
                    let Some(worker) = &this.worker else {
                        return false;
                    };
                    let outcome = worker.drain_events();
                    let mut finished: Option<Result<PathBuf, String>> = None;

                    for event in outcome.events {
                        match event {
                            WorkerEvent::Progress(update) => this.state.apply_progress(update),
                            WorkerEvent::Finished(res) => finished = Some(res),
                        }
                    }

                    if let Some(result) = finished {
                        this.worker = None;
                        this.poll_task = None;
                        let succeeded = result.is_ok();
                        this.state.finish_processing(result);
                        if succeeded {
                            this.passphrase_input
                                .update(cx, PassphraseInput::clear_silent);
                            this.confirm_input.update(cx, PassphraseInput::clear_silent);
                            this.sync_inputs(cx);
                        }
                        if matches!(this.state.phase, FlowPhase::CompletedModal { .. }) {
                            window.focus(&this.ok_focus, cx);
                        } else if matches!(this.state.phase, FlowPhase::Ready(_)) {
                            let focus = this.passphrase_input.focus_handle(cx);
                            window.focus(&focus, cx);
                        }
                        cx.notify();
                        return false;
                    }

                    if outcome.disconnected {
                        this.worker = None;
                        this.poll_task = None;
                        this.state
                            .finish_processing(Err("Worker exited unexpectedly.".to_owned()));
                        if matches!(this.state.phase, FlowPhase::Ready(_)) {
                            let focus = this.passphrase_input.focus_handle(cx);
                            window.focus(&focus, cx);
                        }
                        cx.notify();
                        return false;
                    }

                    cx.notify();
                    true
                });

                match keep_running {
                    Ok(true) => {}
                    Ok(false) | Err(_) => break,
                }
            }
        }));
    }

    pub(crate) fn cancel_processing(&mut self, cx: &mut Context<'_, Self>) {
        if let Some(worker) = &self.worker {
            worker.cancel();
            self.state.request_cancel();
            cx.notify();
        }
    }

    pub(crate) fn dismiss_modal(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.passphrase_input
            .update(cx, PassphraseInput::clear_silent);
        self.confirm_input.update(cx, PassphraseInput::clear_silent);
        self.state.dismiss_completion_modal();
        window.focus(&self.select_button_focus, cx);
        cx.notify();
    }

    fn on_confirm_or_submit(
        &mut self,
        _: &ConfirmOrSubmit,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match &self.state.phase {
            FlowPhase::Idle => self.open_file_picker(window, cx),
            FlowPhase::Ready(_) => self.submit(window, cx),
            FlowPhase::Processing { .. } => {}
            FlowPhase::CompletedModal { .. } => self.dismiss_modal(window, cx),
        }
    }

    fn on_cancel_or_back(
        &mut self,
        _: &CancelOrBack,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match &self.state.phase {
            FlowPhase::Idle => {}
            FlowPhase::Ready(_) => self.reset_to_idle(window, cx),
            FlowPhase::Processing { .. } => self.cancel_processing(cx),
            FlowPhase::CompletedModal { .. } => self.dismiss_modal(window, cx),
        }
    }

    fn render_body(&self, palette: &'static ThemePalette, cx: &mut Context<'_, Self>) -> Div {
        match &self.state.phase {
            FlowPhase::Idle => div().flex().flex_col().gap_4().child(render_file_section(
                &self.state.phase,
                self.state.inline_error.as_deref(),
                &self.select_button_focus,
                &self.select_folder_button_focus,
                palette,
                cx,
            )),
            FlowPhase::Ready(file) => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(render_file_section(
                    &self.state.phase,
                    self.state.inline_error.as_deref(),
                    &self.select_button_focus,
                    &self.select_folder_button_focus,
                    palette,
                    cx,
                ))
                .child(render_passphrase_section(
                    &self.state,
                    file,
                    &self.passphrase_input,
                    &self.confirm_input,
                    &self.submit_focus,
                    palette,
                    cx,
                )),
            FlowPhase::Processing {
                stage,
                bytes_processed,
                total_bytes,
                cancelling,
                ..
            } => {
                let cancel_status = if *cancelling {
                    CancelStatus::Cancelling
                } else {
                    CancelStatus::Running
                };
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(render_file_section(
                        &self.state.phase,
                        None,
                        &self.select_button_focus,
                        &self.select_folder_button_focus,
                        palette,
                        cx,
                    ))
                    .child(render_progress_section(
                        self.state.mode,
                        *stage,
                        *bytes_processed,
                        *total_bytes,
                        cancel_status,
                        &self.cancel_focus,
                        palette,
                        cx,
                    ))
            }
            FlowPhase::CompletedModal { .. } => div(),
        }
    }
}

impl Render for MalakaApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let palette = ThemePalette::for_appearance(window.appearance());
        let toggle_state = match self.state.phase {
            FlowPhase::Idle | FlowPhase::Ready(_) => ModeToggleState::Interactive,
            FlowPhase::Processing { .. } | FlowPhase::CompletedModal { .. } => {
                ModeToggleState::Locked
            }
        };

        let body = self.render_body(palette, cx);
        let modal_overlay =
            if let FlowPhase::CompletedModal { mode, output_path } = &self.state.phase {
                Some(render_completion_modal(
                    *mode,
                    output_path,
                    self.state.last_input_kind(),
                    &self.ok_focus,
                    palette,
                    cx,
                ))
            } else {
                None
            };

        div()
            .id("malaka-root")
            .key_context(APP_CONTEXT)
            .on_action(cx.listener(|_, _: &FocusNext, window, cx| {
                window.focus_next(cx);
            }))
            .on_action(cx.listener(|_, _: &FocusPrevious, window, cx| {
                window.focus_prev(cx);
            }))
            .on_action(cx.listener(Self::on_confirm_or_submit))
            .on_action(cx.listener(Self::on_cancel_or_back))
            .relative()
            .size_full()
            .bg(palette.bg_canvas)
            .text_color(palette.text_primary)
            .p_6()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(560.0))
                    .p_6()
                    .rounded(theme::RADIUS_MAX)
                    .border_1()
                    .border_color(palette.border_hairline)
                    .bg(palette.bg_card)
                    .flex()
                    .flex_col()
                    .gap_5()
                    .child(render_header(self.state.mode, toggle_state, palette, cx))
                    .child(body),
            )
            .when_some(modal_overlay, gpui::ParentElement::child)
    }
}

/// Launches the native GPUI Malaka desktop application.
///
/// # Panics
///
/// Panics if the platform windowing backend cannot open the initial application window.
pub fn run_app() {
    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx: &mut App| {
            bind_passphrase_input_keys(cx);
            cx.bind_keys([
                KeyBinding::new("tab", FocusNext, Some(APP_CONTEXT)),
                KeyBinding::new("shift-tab", FocusPrevious, Some(APP_CONTEXT)),
                KeyBinding::new("enter", ConfirmOrSubmit, Some(APP_CONTEXT)),
                KeyBinding::new("escape", CancelOrBack, Some(APP_CONTEXT)),
            ]);

            let bounds =
                Bounds::centered(None, size(theme::WINDOW_WIDTH, theme::WINDOW_HEIGHT), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Malaka".into()),
                    ..Default::default()
                }),
                window_min_size: Some(size(theme::MIN_WINDOW_WIDTH, theme::MIN_WINDOW_HEIGHT)),
                app_id: Some("org.malaka.desktop".to_owned()),
                ..Default::default()
            };

            cx.open_window(options, |window, cx| {
                cx.new(|cx| MalakaApp::new(window, cx))
            })
            .expect("open Malaka desktop window");
            cx.activate(true);
        });
}

pub(crate) fn path_prompt_options(mode: OperationMode, target: TargetKind) -> PathPromptOptions {
    let (files, directories) = match target {
        TargetKind::File => (true, false),
        TargetKind::Directory => (false, true),
    };
    PathPromptOptions {
        files,
        directories,
        multiple: false,
        prompt: Some(mode.picker_prompt(target).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_prompt_options_sets_concise_accept_button_labels() {
        let encrypt_file = path_prompt_options(OperationMode::Encrypt, TargetKind::File);
        assert!(encrypt_file.files, "encrypt file picker must allow files");
        assert!(
            !encrypt_file.directories,
            "encrypt file picker must reject directories"
        );
        assert!(
            !encrypt_file.multiple,
            "encrypt file picker must be single-select"
        );
        assert_eq!(encrypt_file.prompt.as_deref(), Some("Select"));

        let decrypt_file = path_prompt_options(OperationMode::Decrypt, TargetKind::File);
        assert!(decrypt_file.files, "decrypt file picker must allow files");
        assert!(
            !decrypt_file.directories,
            "decrypt file picker must reject directories"
        );
        assert!(
            !decrypt_file.multiple,
            "decrypt file picker must be single-select"
        );
        assert_eq!(decrypt_file.prompt.as_deref(), Some("Select .mlk"));

        for mode in [OperationMode::Encrypt, OperationMode::Decrypt] {
            let folder = path_prompt_options(mode, TargetKind::Directory);
            assert!(!folder.files, "folder picker must reject regular files");
            assert!(folder.directories, "folder picker must allow directories");
            assert!(!folder.multiple, "folder picker must be single-select");
            assert_eq!(folder.prompt.as_deref(), Some("Select"));
        }
    }
}
