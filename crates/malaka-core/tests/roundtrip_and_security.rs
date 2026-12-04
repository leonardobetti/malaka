//! Integration tests for `malaka-core` public API using production Argon2id parameters.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use malaka_core::format::{
    AuthMode, CipherId, DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST,
    DEFAULT_CHUNK_SIZE, HEADER_SIZE, KdfId, MAGIC,
};
use malaka_core::{
    CompressionPolicy, EncryptOptions, FORMAT_VERSION_2, MAX_FILE_SIZE, MalakaError,
    OperationStage, Passphrase, decrypt_file, decrypt_file_with_progress, encrypt_file,
    encrypt_file_with_progress, encrypt_path_with_options, evaluate_passphrase, inspect_file,
};
use proptest::prelude::*;

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "malaka-integ-{}-{}-{seq}",
        std::process::id(),
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create integration temp dir");
    dir
}

fn count_tmp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".malaka-tmp-"))
        })
        .count()
}

#[test]
fn production_roundtrip_boundary_collision_and_original_intact() {
    let dir = fresh_temp_dir("prod_roundtrip");
    let filename = "alice_résumé_64k+1.dat";
    let src = dir.join(filename);
    let payload: Vec<u8> = (0..65_537_usize)
        .map(|i| u8::try_from(i % 251).expect("mod fits u8"))
        .collect();
    fs::write(&src, &payload).expect("write source");

    let pass = Passphrase::new("correct-horse-battery-staple-2026");
    let mlk_first = encrypt_file(&src, &pass).expect("first encrypt_file should succeed");
    let mlk_second = encrypt_file(&src, &pass).expect("second encrypt_file should auto-suffix");

    assert_eq!(
        mlk_first,
        dir.join("alice_résumé_64k+1.mlk"),
        "first lock output filename mismatch"
    );
    assert_eq!(
        mlk_second,
        dir.join("alice_résumé_64k+1 (1).mlk"),
        "second lock output must auto-suffix"
    );
    assert!(src.exists(), "original input file must remain untouched");
    assert_eq!(
        fs::read(&src).expect("read original"),
        payload,
        "original file contents must remain unchanged"
    );

    let info = inspect_file(&mlk_first).expect("inspect_file should succeed without passphrase");
    assert_eq!(info.version, 1, "expected version 1");
    assert_eq!(
        info.auth_mode,
        AuthMode::Passphrase,
        "expected Passphrase auth mode"
    );
    assert_eq!(info.kdf_id, KdfId::Argon2id, "expected Argon2id KDF");
    assert_eq!(
        info.cipher_id,
        CipherId::XChaCha20Poly1305,
        "expected XChaCha20Poly1305"
    );
    assert_eq!(info.argon2_m_kib, DEFAULT_ARGON2_M_KIB, "unexpected m_kib");
    assert_eq!(
        info.argon2_t_cost, DEFAULT_ARGON2_T_COST,
        "unexpected t_cost"
    );
    assert_eq!(
        info.argon2_p_cost, DEFAULT_ARGON2_P_COST,
        "unexpected p_cost"
    );
    assert_eq!(info.chunk_size, DEFAULT_CHUNK_SIZE, "unexpected chunk_size");

    // Unlock while original still exists -> collision auto-suffixes to `alice_résumé_64k+1 (1).dat`.
    let unlocked_collision =
        decrypt_file(&mlk_first, &pass).expect("decrypt with existing original");
    assert_eq!(
        unlocked_collision,
        dir.join("alice_résumé_64k+1 (1).dat"),
        "unlock collision must auto-suffix"
    );
    assert_eq!(
        fs::read(&unlocked_collision).expect("read unlocked"),
        payload,
        "decrypted payload mismatch"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn guards_reject_directories_and_oversized_files() {
    let dir = fresh_temp_dir("guards");
    let pass = Passphrase::new("guard-pass");

    assert!(
        matches!(
            encrypt_file(&dir, &pass),
            Err(MalakaError::DirectoryNotSupported)
        ),
        "encrypt_file must reject directories"
    );
    assert!(
        matches!(
            decrypt_file(&dir, &pass),
            Err(MalakaError::DirectoryNotSupported)
        ),
        "decrypt_file must reject directories"
    );
    assert!(
        matches!(inspect_file(&dir), Err(MalakaError::DirectoryNotSupported)),
        "inspect_file must reject directories"
    );

    let big = dir.join("too_big.bin");
    let f = File::create(&big).expect("create sparse file");
    f.set_len(MAX_FILE_SIZE + 1).expect("set sparse length");

    assert!(
        matches!(
            encrypt_file(&big, &pass),
            Err(MalakaError::FileTooLarge { .. })
        ),
        "encrypt_file must reject files larger than 1 GiB"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn production_wrong_passphrase_and_tamper_fail_without_artifacts() {
    let dir = fresh_temp_dir("prod_tamper");
    let src = dir.join("doc.txt");
    fs::write(&src, b"confidential notes").expect("write source");

    let good_pass = Passphrase::new("right-passphrase-2026");
    let wrong_pass = Passphrase::new("wrong-passphrase-2026");
    let mlk_path = encrypt_file(&src, &good_pass).expect("encrypt source");
    fs::remove_file(&src).expect("remove source");

    assert!(
        matches!(
            decrypt_file(&mlk_path, &wrong_pass),
            Err(MalakaError::AuthenticationFailed)
        ),
        "wrong passphrase must fail with AuthenticationFailed"
    );

    let mut bytes = fs::read(&mlk_path).expect("read mlk");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let tampered = dir.join("tampered.mlk");
    fs::write(&tampered, &bytes).expect("write tampered");
    assert!(
        matches!(
            decrypt_file(&tampered, &good_pass),
            Err(MalakaError::AuthenticationFailed)
        ),
        "tampered ciphertext must fail authentication"
    );

    assert_eq!(
        count_tmp_files(&dir),
        0,
        "no temp files may remain after errors"
    );
    assert!(
        !dir.join("doc.txt").exists(),
        "failed decrypt must not emit output"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_file_detects_all_auth_modes() {
    let dir = fresh_temp_dir("inspect_modes");
    for (mode_byte, expected) in [
        (1_u8, AuthMode::Passphrase),
        (2_u8, AuthMode::Fido2),
        (3_u8, AuthMode::Pin),
    ] {
        let mut header = [0_u8; HEADER_SIZE];
        header[0..4].copy_from_slice(&MAGIC);
        header[4] = 1;
        header[5] = mode_byte;
        header[6] = 1;
        header[7] = 1;
        header[8..12].copy_from_slice(&DEFAULT_ARGON2_M_KIB.to_le_bytes());
        header[12..16].copy_from_slice(&DEFAULT_ARGON2_T_COST.to_le_bytes());
        header[16..20].copy_from_slice(&DEFAULT_ARGON2_P_COST.to_le_bytes());
        header[20..24].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_le_bytes());

        let path = dir.join(format!("mode_{mode_byte}.mlk"));
        fs::write(&path, header).expect("write header fixture");
        let info = inspect_file(&path).expect("inspect_file should succeed");
        assert_eq!(info.auth_mode, expected, "unexpected auth mode");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn progress_and_cancellation_work_end_to_end() {
    let dir = fresh_temp_dir("cancel_e2e");
    let src = dir.join("cancel_me.bin");
    fs::write(&src, b"small payload").expect("write data");
    let pass = Passphrase::new("cancel-test-passphrase");

    // Cancel during DerivingKey stage (before KDF even starts!).
    let cancel_early = AtomicBool::new(false);
    let mut saw_kdf_stage = false;
    let enc_res = encrypt_file_with_progress(&src, &pass, &cancel_early, |progress| {
        if matches!(progress.stage, OperationStage::DerivingKey) {
            saw_kdf_stage = true;
            cancel_early.store(true, Ordering::Release);
        }
    });
    assert!(saw_kdf_stage, "must report DerivingKey stage");
    assert!(
        matches!(enc_res, Err(MalakaError::Cancelled)),
        "encrypt should return Cancelled"
    );
    assert_eq!(count_tmp_files(&dir), 0, "no temp file left on cancel");

    let mlk = encrypt_file(&src, &pass).expect("encrypt succeeds");
    fs::remove_file(&src).expect("remove source");

    let cancel_dec = AtomicBool::new(false);
    let dec_res = decrypt_file_with_progress(&mlk, &pass, &cancel_dec, |progress| {
        if matches!(progress.stage, OperationStage::Decrypting) {
            cancel_dec.store(true, Ordering::Release);
        }
    });
    assert!(
        matches!(dec_res, Err(MalakaError::Cancelled)),
        "decrypt should return Cancelled"
    );
    assert_eq!(
        count_tmp_files(&dir),
        0,
        "decrypt temp file must be deleted on cancel"
    );
    assert!(
        !dir.join("cancel_me.bin").exists(),
        "cancelled decrypt must not commit"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strength_evaluation_matches_expected_bands() {
    let weak = evaluate_passphrase("123456");
    assert_eq!(weak.score, 0, "123456 must score 0");
    let strong = evaluate_passphrase("correct-horse-battery-staple-91!");
    assert!(strong.score >= 3, "multi-word passphrase must score >= 3");
}

#[test]
fn golden_vector_decrypts_identically() {
    let vector_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join("hello_v1.mlk");
    assert!(
        vector_path.exists(),
        "golden vector file must exist at {}",
        vector_path.display()
    );

    let info = inspect_file(&vector_path).expect("inspect golden vector");
    assert_eq!(info.version, 1, "golden vector version mismatch");
    assert_eq!(
        info.auth_mode,
        AuthMode::Passphrase,
        "golden vector auth mode mismatch"
    );
    assert_eq!(info.argon2_m_kib, 65_536, "golden vector m_kib mismatch");
    assert_eq!(info.argon2_t_cost, 3, "golden vector t_cost mismatch");
    assert_eq!(info.argon2_p_cost, 4, "golden vector p_cost mismatch");
    assert_eq!(info.chunk_size, 65_536, "golden vector chunk_size mismatch");

    let dir = fresh_temp_dir("golden_vector");
    let copied_mlk = dir.join("hello_v1.mlk");
    fs::copy(&vector_path, &copied_mlk).expect("copy golden vector to temp dir");

    let pass = Passphrase::new("malaka-golden-vector-2026");
    let unlocked = decrypt_file(&copied_mlk, &pass).expect("golden vector must decrypt");

    assert_eq!(
        unlocked.file_name().and_then(|s| s.to_str()),
        Some("hello_vector.txt"),
        "golden vector restored filename mismatch"
    );
    assert_eq!(
        fs::read(&unlocked).expect("read decrypted golden vector"),
        b"Malaka v1 golden test vector: offline XChaCha20-Poly1305 + Argon2id.\n",
        "golden vector plaintext mismatch"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn production_v2_folder_and_compressed_file_roundtrip() {
    let dir = fresh_temp_dir("prod_v2_roundtrip");
    let pass = Passphrase::new("malaka-v2-production-passphrase");
    let cancel = AtomicBool::new(false);

    // 1. v2 directory round-trip via public API.
    let folder = dir.join("vault-folder");
    fs::create_dir_all(folder.join("nested/empty")).expect("mkdirs");
    let text = "Malaka v2 streaming tar + deflate + XChaCha20-Poly1305.\n".repeat(1_000);
    fs::write(folder.join("notes.txt"), text.as_bytes()).expect("write notes.txt");
    fs::write(folder.join("nested/.secret"), b"hidden").expect("write dotfile");

    let mlk = encrypt_path_with_options(
        &folder,
        &pass,
        EncryptOptions::new(CompressionPolicy::Auto),
        &cancel,
        |_| {},
    )
    .expect("v2 folder encrypt should succeed");
    assert_eq!(
        mlk,
        dir.join("vault-folder.mlk"),
        "folder mlk path mismatch"
    );

    let info = inspect_file(&mlk).expect("inspect v2 mlk");
    assert_eq!(info.version, FORMAT_VERSION_2, "expected format version 2");

    let unlocked = decrypt_file(&mlk, &pass).expect("v2 folder decrypt should succeed");
    assert_eq!(
        unlocked,
        dir.join("vault-folder (1)"),
        "colliding folder decrypt must auto-suffix"
    );
    assert!(
        unlocked.join("nested/empty").is_dir(),
        "empty subdir must be restored"
    );
    assert_eq!(
        fs::read(unlocked.join("notes.txt")).expect("read notes"),
        text.as_bytes(),
        "restored notes.txt mismatch"
    );
    assert_eq!(
        fs::read(unlocked.join("nested/.secret")).expect("read dotfile"),
        b"hidden",
        "restored dotfile mismatch"
    );

    let _ = fs::remove_dir_all(&dir);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2))]

    #[test]
    fn proptest_production_kdf_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 0..=70_000),
        passphrase in "[a-zA-Z0-9!@#\\-]{1,32}",
    ) {
        let dir = fresh_temp_dir("proptest_prod");
        let src = dir.join("prop_input.bin");
        fs::write(&src, &payload).expect("write prop input");

        let pass = Passphrase::new(passphrase);
        let mlk = encrypt_file(&src, &pass).expect("encrypt should succeed");
        fs::remove_file(&src).expect("remove source");

        let unlocked = decrypt_file(&mlk, &pass).expect("decrypt should succeed");
        prop_assert_eq!(
            unlocked.file_name().and_then(|s| s.to_str()),
            Some("prop_input.bin"),
            "original filename must be restored"
        );
        prop_assert_eq!(
            fs::read(&unlocked).expect("read unlocked"),
            payload,
            "decrypted payload must equal original"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
