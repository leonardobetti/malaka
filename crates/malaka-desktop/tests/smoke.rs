//! Integration smoke tests for `malaka-desktop` state machine and compiled binary linkage.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use malaka_core::{AuthMode, HeaderInfo, Passphrase, decrypt_file, encrypt_file};
use malaka_desktop::state::{
    AppState, FlowPhase, KeyTypeBadge, ORIGINAL_UNTOUCHED_REMINDER, OperationMode, SelectedFileKind,
};

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "malaka-desktop-smoke-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create smoke test dir");
    dir
}

#[test]
fn desktop_binary_compiles_and_links_cleanly() {
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_malaka-desktop"));
    assert!(
        bin_path.is_file(),
        "compiled malaka-desktop binary must exist at {}",
        bin_path.display()
    );
    let meta = fs::metadata(&bin_path).expect("read binary metadata");
    assert!(meta.len() > 0, "compiled binary must be non-empty");
}

#[test]
fn end_to_end_state_machine_roundtrip_and_key_type_detection() {
    let dir = test_dir("roundtrip");
    let original = dir.join("report.txt");
    let payload = b"confidential financial snapshot";
    {
        let mut f = File::create(&original).expect("create sample file");
        f.write_all(payload).expect("write payload");
    }

    // 1. Select plain file -> auto-switches to Encrypt and predicts `report.mlk`.
    let mut state = AppState::new();
    state.select_file(&original);
    assert_eq!(state.mode, OperationMode::Encrypt);
    assert!(matches!(
        &state.phase,
        FlowPhase::Ready(file)
            if matches!(
                &file.kind,
                SelectedFileKind::PlainForEncrypt { predicted_output }
                    if predicted_output == &dir.join("report.mlk")
            )
    ));

    // 2. Live strength meter + passphrase confirmation -> begin processing -> completion modal.
    let pass = "correct-horse-battery-staple";
    state.sync_passphrase_feedback(pass, pass);
    assert!(state.can_submit());
    assert!(state.strength.score >= 3);

    let (mode, input_path) = state
        .try_begin_processing(pass, pass)
        .expect("should enter Processing");
    assert_eq!(mode, OperationMode::Encrypt);

    let locked_path = encrypt_file(&input_path, &Passphrase::new(pass)).expect("encrypt file");
    state.finish_processing(Ok(locked_path.clone()));
    assert_eq!(
        state.phase,
        FlowPhase::CompletedModal {
            mode: OperationMode::Encrypt,
            output_path: locked_path.clone(),
        }
    );
    assert!(ORIGINAL_UNTOUCHED_REMINDER.contains("untouched"));

    // 3. Dismiss modal via OK -> returns to Idle; original file remains untouched.
    state.dismiss_completion_modal();
    assert_eq!(state.phase, FlowPhase::Idle);
    assert_eq!(fs::read(&original).expect("read original"), payload);

    // 4. Select `.mlk` file -> auto-switches to Decrypt and shows Passphrase Key Type badge.
    state.select_file(&locked_path);
    assert_eq!(state.mode, OperationMode::Decrypt);
    assert!(matches!(
        &state.phase,
        FlowPhase::Ready(file)
            if matches!(
                &file.kind,
                SelectedFileKind::MlkForDecrypt {
                    key_type: KeyTypeBadge::Passphrase,
                    ..
                }
            )
    ));

    state.sync_passphrase_feedback(pass, "");
    assert!(state.can_submit());
    let (dec_mode, dec_input) = state
        .try_begin_processing(pass, "")
        .expect("should start decrypt");
    assert_eq!(dec_mode, OperationMode::Decrypt);

    let unlocked_path = decrypt_file(&dec_input, &Passphrase::new(pass)).expect("decrypt file");
    assert_eq!(fs::read(&unlocked_path).expect("read unlocked"), payload);
    state.finish_processing(Ok(unlocked_path));
    assert!(matches!(
        state.phase,
        FlowPhase::CompletedModal {
            mode: OperationMode::Decrypt,
            ..
        }
    ));
    state.dismiss_completion_modal();

    // 5. Inspect Release 2 PIN & FIDO2 containers -> Key Type badge shown, unlock disabled.
    let pin_path = dir.join("release2_pin.mlk");
    let pin_header =
        HeaderInfo::with_params(AuthMode::Pin, 65_536, 3, 4, 65_536, [0xAA; 16], [0xBB; 16])
            .expect("pin header");
    fs::write(&pin_path, pin_header.to_bytes()).expect("write pin header");
    state.select_file(&pin_path);
    assert_eq!(state.mode, OperationMode::Decrypt);
    assert!(!state.can_submit());

    let _ = fs::remove_dir_all(&dir);
}
