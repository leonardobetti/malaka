//! End-to-end integration tests driving the compiled `malaka` binary.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use malaka_core::{AuthMode, HeaderInfo, MAX_FILE_SIZE};

fn malaka_bin() -> &'static str {
    env!("CARGO_BIN_EXE_malaka-cli")
}

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("malaka-cli-e2e-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create e2e temp dir");
    dir
}

fn run_with_stdin(args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(malaka_bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn malaka binary");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("open child stdin");
        stdin
            .write_all(input.as_bytes())
            .expect("write passphrase to stdin");
    }

    child.wait_with_output().expect("wait for malaka binary")
}

fn assert_no_temp_files(dir: &Path) {
    for entry in fs::read_dir(dir).expect("read dir for tmp check") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let has_tmp_ext = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"));
        assert!(
            !name.starts_with(".malaka-tmp-") && !has_tmp_ext,
            "unexpected leftover temporary file: {name}"
        );
    }
}

fn assert_inspect_outputs(mlk_path: &Path) {
    let inspect_out = run_with_stdin(&["inspect", mlk_path.to_str().expect("utf8 path")], None);
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_out.status.success(), "inspect should succeed");
    assert!(
        inspect_stdout.contains("Format Version: 1"),
        "missing version: {inspect_stdout}"
    );
    assert!(
        inspect_stdout.contains("Key Type:       Passphrase"),
        "missing Passphrase key type: {inspect_stdout}"
    );
    assert!(
        inspect_stdout.contains("Argon2id"),
        "missing Argon2id KDF: {inspect_stdout}"
    );
    assert!(
        inspect_stdout.contains("XChaCha20-Poly1305"),
        "missing XChaCha20-Poly1305 cipher: {inspect_stdout}"
    );
    assert!(
        inspect_stdout.contains("65536 bytes"),
        "missing chunk size: {inspect_stdout}"
    );

    let inspect_json = run_with_stdin(
        &["inspect", "--json", mlk_path.to_str().expect("utf8 path")],
        None,
    );
    let json_stdout = String::from_utf8_lossy(&inspect_json.stdout);
    assert!(
        inspect_json.status.success(),
        "inspect --json should succeed"
    );
    assert!(
        json_stdout.contains("\"format_version\": 1"),
        "missing JSON version: {json_stdout}"
    );
    assert!(
        json_stdout.contains("\"key_type\": \"Passphrase\""),
        "missing JSON key_type: {json_stdout}"
    );
    assert!(
        json_stdout.contains("\"kdf\": \"Argon2id\""),
        "missing JSON kdf: {json_stdout}"
    );
    assert!(
        json_stdout.contains("\"cipher\": \"XChaCha20-Poly1305\""),
        "missing JSON cipher: {json_stdout}"
    );
    assert!(
        json_stdout.contains("\"chunk_size\": 65536"),
        "missing JSON chunk_size: {json_stdout}"
    );
}

#[test]
fn end_to_end_lock_inspect_unlock_wrong_passphrase_and_cleanup() {
    let dir = test_dir("roundtrip");
    let orig_path = dir.join("alice.png");

    // 200 KiB deterministic binary payload crossing multiple 64 KiB chunks.
    let original_bytes: Vec<u8> = (0..204_800_usize)
        .map(|i| u8::try_from((i * 31 + 7) % 256).expect("mod 256 fits in u8"))
        .collect();
    fs::write(&orig_path, &original_bytes).expect("write alice.png");

    let passphrase = "correct-horse-battery-staple-42!\n";

    // 1. Lock alice.png -> creates alice.mlk, leaves alice.png untouched.
    let lock_out = run_with_stdin(
        &[
            "lock",
            orig_path.to_str().expect("utf8 path"),
            "--passphrase-stdin",
        ],
        Some(passphrase),
    );
    let lock_stdout = String::from_utf8_lossy(&lock_out.stdout);
    let lock_stderr = String::from_utf8_lossy(&lock_out.stderr);
    assert!(
        lock_out.status.success(),
        "lock failed: stdout={lock_stdout}\nstderr={lock_stderr}"
    );

    let mlk_path = dir.join("alice.mlk");
    assert!(mlk_path.exists(), "alice.mlk should be created");
    assert_eq!(
        fs::read(&orig_path).expect("read original"),
        original_bytes,
        "original file must remain untouched"
    );
    assert!(
        lock_stdout.contains("alice.mlk"),
        "stdout should print output path: {lock_stdout}"
    );
    assert!(
        lock_stdout.contains("untouched"),
        "stdout should remind that original file remains untouched: {lock_stdout}"
    );
    assert_no_temp_files(&dir);

    // 2. Inspect alice.mlk (human & JSON) without passphrase.
    assert_inspect_outputs(&mlk_path);

    // 3. Wrong passphrase unlock fails with non-zero exit code and leaves no temp/output files.
    let bad_unlock = run_with_stdin(
        &[
            "unlock",
            mlk_path.to_str().expect("utf8 path"),
            "--passphrase-stdin",
        ],
        Some("wrong-passphrase\n"),
    );
    let bad_stdout = String::from_utf8_lossy(&bad_unlock.stdout);
    assert!(
        !bad_unlock.status.success(),
        "wrong passphrase must exit non-zero"
    );
    assert!(
        bad_stdout.contains("Key Type: Passphrase"),
        "unlock should display detected Key Type before decrypt: {bad_stdout}"
    );
    assert!(
        !dir.join("alice (1).png").exists(),
        "failed unlock must not create output file"
    );
    assert_no_temp_files(&dir);

    // 4. Correct passphrase unlock creates collision-safe alice (1).png with identical bytes.
    let unlock_out = run_with_stdin(
        &[
            "unlock",
            mlk_path.to_str().expect("utf8 path"),
            "--passphrase-stdin",
        ],
        Some(passphrase),
    );
    let unlock_stdout = String::from_utf8_lossy(&unlock_out.stdout);
    let unlock_stderr = String::from_utf8_lossy(&unlock_out.stderr);
    assert!(
        unlock_out.status.success(),
        "unlock failed: stdout={unlock_stdout}\nstderr={unlock_stderr}"
    );

    let restored_path = dir.join("alice (1).png");
    assert!(
        restored_path.exists(),
        "collision-safe alice (1).png should be created"
    );
    assert_eq!(
        fs::read(&restored_path).expect("read restored bytes"),
        original_bytes,
        "restored bytes must match original byte-for-byte"
    );
    assert!(mlk_path.exists(), ".mlk file must remain untouched");
    assert!(
        unlock_stdout.contains("untouched"),
        "unlock stdout should remind that original .mlk file remains untouched"
    );
    assert_no_temp_files(&dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_and_unlock_handle_release2_key_types_cleanly() {
    let dir = test_dir("r2_modes");

    for (filename, mode, expected_label) in [
        ("fido.mlk", AuthMode::Fido2, "FIDO2 USB"),
        ("pin.mlk", AuthMode::Pin, "PIN"),
    ] {
        let path = dir.join(filename);
        let header = HeaderInfo::with_params(mode, 65_536, 3, 4, 65_536, [0xAA; 16], [0xBB; 16])
            .expect("valid R2 test header");
        fs::write(&path, header.to_bytes()).expect("write R2 header");

        let inspect_out = run_with_stdin(&["inspect", path.to_str().expect("utf8")], None);
        let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
        assert!(
            inspect_out.status.success(),
            "inspect should succeed for {filename}"
        );
        assert!(
            inspect_stdout.contains(expected_label),
            "inspect output should display {expected_label}: {inspect_stdout}"
        );

        let unlock_out = run_with_stdin(&["unlock", path.to_str().expect("utf8")], None);
        let unlock_stdout = String::from_utf8_lossy(&unlock_out.stdout);
        let unlock_stderr = String::from_utf8_lossy(&unlock_out.stderr);
        assert!(
            !unlock_out.status.success(),
            "R2 key type unlock must exit non-zero in v1"
        );
        assert!(
            unlock_stdout.contains(&format!("Key Type: {expected_label}")),
            "unlock should print detected Key Type before refusing: {unlock_stdout}"
        );
        assert!(
            unlock_stderr.contains("Release 2"),
            "stderr should explain R2 unsupported reason: {unlock_stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_missing_directory_oversized_and_non_tty_tui() {
    let dir = test_dir("errors");

    // Missing file.
    let missing = dir.join("does-not-exist.bin");
    let missing_out = run_with_stdin(
        &[
            "lock",
            missing.to_str().expect("utf8"),
            "--passphrase-stdin",
        ],
        Some("pass\n"),
    );
    assert!(
        !missing_out.status.success(),
        "missing file must fail with non-zero status"
    );

    // Directory input.
    let dir_out = run_with_stdin(
        &["lock", dir.to_str().expect("utf8"), "--passphrase-stdin"],
        Some("pass\n"),
    );
    assert!(
        !dir_out.status.success(),
        "directory input must fail with non-zero status"
    );

    // Oversized > 1 GiB sparse file.
    let huge = dir.join("too_big.bin");
    let f = File::create(&huge).expect("create sparse file");
    f.set_len(MAX_FILE_SIZE + 1).expect("extend sparse file");
    let huge_out = run_with_stdin(
        &["lock", huge.to_str().expect("utf8"), "--passphrase-stdin"],
        Some("pass\n"),
    );
    assert!(
        !huge_out.status.success(),
        "oversized file must fail with non-zero status"
    );

    // Bare `malaka` without a TTY fails cleanly instead of hanging.
    let tui_out = run_with_stdin(&["tui"], None);
    assert!(
        !tui_out.status.success(),
        "tui without TTY must fail cleanly"
    );

    assert_no_temp_files(&dir);
    let _ = fs::remove_dir_all(&dir);
}
