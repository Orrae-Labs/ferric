use super::*;
use ferric_core::config::{
    ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationValue,
};
use std::io::Write;
use std::time::Instant;
use tempfile::NamedTempFile;

fn create_temp_key_file(data: &[u8]) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("Failed to create temp file");
    file.write_all(data).expect("Failed to write to temp file");
    file.flush().expect("Failed to flush temp file");
    file
}

fn generate_valid_key_record() -> [u8; TICKET_KEY_RECORD_SIZE] {
    let mut record = [0u8; TICKET_KEY_RECORD_SIZE];
    for (i, byte) in record.iter_mut().enumerate() {
        *byte = u8::try_from(i % 256).unwrap();
    }
    record
}

#[test]
fn generated_ticket_keys_differ() {
    assert_ne!(
        generate_ticket_key().unwrap(),
        generate_ticket_key().unwrap()
    );
}

#[test]
fn test_generate_ticket_key_randomness() {
    let key = generate_ticket_key().unwrap();
    let zero_count = key
        .iter()
        .fold(0_usize, |zeros, &b| zeros + usize::from(b == 0));
    assert!(zero_count < 5, "Key appears to have insufficient entropy");
}

#[test]
fn test_generate_initial_ticket_keys_creates_file() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("session_tickets.keys");

    generate_initial_ticket_keys(key_file.to_str().unwrap(), 3).expect("Failed to generate keys");

    assert!(key_file.exists());
    let data = std::fs::read(&key_file).expect("Failed to read key file");
    assert_eq!(data.len(), 3 * TICKET_KEY_RECORD_SIZE);
}

#[test]
fn test_generate_initial_ticket_keys_single_key() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("single.keys");

    generate_initial_ticket_keys(key_file.to_str().unwrap(), 1).expect("Failed to generate keys");

    let data = std::fs::read(&key_file).expect("Failed to read key file");
    assert_eq!(data.len(), TICKET_KEY_RECORD_SIZE);
}

#[test]
fn test_generate_initial_ticket_keys_clamps_max() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("max.keys");

    generate_initial_ticket_keys(key_file.to_str().unwrap(), 10).expect("Failed to generate keys");

    let data = std::fs::read(&key_file).expect("Failed to read key file");
    assert_eq!(data.len(), 5 * TICKET_KEY_RECORD_SIZE);
}

#[test]
fn test_generate_initial_ticket_keys_clamps_min() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("min.keys");

    generate_initial_ticket_keys(key_file.to_str().unwrap(), 0).expect("Failed to generate keys");

    let data = std::fs::read(&key_file).expect("Failed to read key file");
    assert_eq!(data.len(), TICKET_KEY_RECORD_SIZE);
}

#[test]
fn test_generate_initial_ticket_keys_creates_parent_dirs() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir
        .path()
        .join("subdir")
        .join("nested")
        .join("keys.keys");

    generate_initial_ticket_keys(key_file.to_str().unwrap(), 1).expect("Failed to generate keys");

    assert!(key_file.exists());
}

#[test]
fn test_persist_ticket_keys_atomic_write() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("atomic.keys");

    let initial_key = generate_valid_key_record();
    std::fs::write(&key_file, initial_key).expect("Failed to create initial file");

    let new_keys = vec![
        parse_ticket_key_record(&generate_ticket_key().unwrap()),
        parse_ticket_key_record(&generate_ticket_key().unwrap()),
    ];

    persist_ticket_keys(key_file.to_str().unwrap(), &new_keys).expect("Failed to persist keys");

    let loaded_keys = load_ticket_keys(key_file.to_str().unwrap()).expect("Failed to load keys");

    let fields = |keys: &[TicketKey]| -> Vec<_> {
        keys.iter()
            .map(|key| (key.key_name, key.aes_key, key.hmac_key))
            .collect()
    };
    assert_eq!(loaded_keys.len(), 2);
    assert_eq!(fields(&loaded_keys), fields(&new_keys));
}

#[test]
fn test_persist_ticket_keys_empty_fails() {
    let result = persist_ticket_keys("/tmp/test.keys", &[]);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn test_validate_single_valid_key() {
    let record = generate_valid_key_record();
    let file = create_temp_key_file(&record);

    let num_keys =
        validate_ticket_keys_file(file.path().to_str().unwrap()).expect("Should validate");
    assert_eq!(num_keys, 1);
}

#[test]
fn test_validate_multiple_valid_keys() {
    let record1 = generate_valid_key_record();
    let mut record2 = generate_valid_key_record();
    record2[0] = 0xFF;

    let mut data = Vec::new();
    data.extend_from_slice(&record1);
    data.extend_from_slice(&record2);

    let file = create_temp_key_file(&data);

    let num_keys =
        validate_ticket_keys_file(file.path().to_str().unwrap()).expect("Should validate");
    assert_eq!(num_keys, 2);
}

#[test]
fn test_validate_max_keys_warning() {
    let mut data = Vec::new();
    for _ in 0..5 {
        data.extend_from_slice(&generate_valid_key_record());
    }

    let file = create_temp_key_file(&data);

    let num_keys =
        validate_ticket_keys_file(file.path().to_str().unwrap()).expect("Should validate");
    assert_eq!(num_keys, 5);
}

#[test]
fn test_validate_empty_file_fails() {
    let file = create_temp_key_file(&[]);

    let result = validate_ticket_keys_file(file.path().to_str().unwrap());
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("empty"));
}

#[test]
fn test_validate_invalid_size_not_multiple_of_80() {
    let data = vec![0u8; 100];
    let file = create_temp_key_file(&data);

    let result = validate_ticket_keys_file(file.path().to_str().unwrap());
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("not a multiple"));
}

#[test]
fn test_validate_file_too_small() {
    let data = vec![0u8; 40];
    let file = create_temp_key_file(&data);

    let result = validate_ticket_keys_file(file.path().to_str().unwrap());
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn test_validate_nonexistent_file() {
    let result = validate_ticket_keys_file("/nonexistent/path/ticket.keys");
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn test_load_single_valid_key() {
    let record = generate_valid_key_record();
    let file = create_temp_key_file(&record);

    let keys = load_ticket_keys(file.path().to_str().unwrap()).expect("Should load single key");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_name, record[0..16]);
    assert_eq!(keys[0].aes_key, record[16..48]);
    assert_eq!(keys[0].hmac_key, record[48..80]);
}

#[test]
fn test_load_multiple_valid_keys() {
    let record1 = generate_valid_key_record();
    let mut record2 = generate_valid_key_record();
    record2[0] = 0xFF;

    let mut data = Vec::new();
    data.extend_from_slice(&record1);
    data.extend_from_slice(&record2);

    let file = create_temp_key_file(&data);

    let keys = load_ticket_keys(file.path().to_str().unwrap()).expect("Should load multiple keys");
    assert_eq!(keys.len(), 2);
}

#[test]
fn test_load_max_keys_respects_limit() {
    let mut data = Vec::new();
    for _ in 0..MAX_TICKET_KEYS + 2 {
        data.extend_from_slice(&generate_valid_key_record());
    }

    let file = create_temp_key_file(&data);

    let keys = load_ticket_keys(file.path().to_str().unwrap()).expect("Should load keys");
    assert_eq!(keys.len(), MAX_TICKET_KEYS);
}

#[test]
fn a_partial_record_is_refused_on_load() {
    for size in [40, TICKET_KEY_RECORD_SIZE + 40] {
        let file = create_temp_key_file(&vec![1u8; size]);
        let err = load_ticket_keys(file.path().to_str().unwrap()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            err.to_string(),
            format!("TLS ticket key file size ({size}) is not a multiple of 80 bytes")
        );
    }
}

#[test]
fn test_parse_record_valid() {
    let record = generate_valid_key_record();
    let key = parse_ticket_key_record(&record);

    assert_eq!(key.key_name, record[0..16]);
    assert_eq!(key.aes_key, record[16..48]);
    assert_eq!(key.hmac_key, record[48..80]);
}

// Requirement: only the owner may read a key file, whichever function wrote it.
#[cfg(unix)]
#[test]
fn key_files_are_readable_by_the_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("private.keys");
    let path = key_file.to_str().unwrap();
    let mode = || std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    generate_initial_ticket_keys(path, 1).unwrap();
    assert_eq!(mode(), 0o600);

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();
    assert_eq!(mode(), 0o600);
}

// Requirement: neither errors nor `Debug` output, which can end up in a log,
// contain key bytes.
#[test]
fn test_key_content_not_logged() {
    let data = vec![b'K'; 100];
    let file = create_temp_key_file(&data);
    let path = file.path().to_str().unwrap();
    for error in [
        load_ticket_keys(path).unwrap_err(),
        validate_ticket_keys_file(path).unwrap_err(),
    ] {
        let text = format!("{error} {error:?}");
        for key_bytes in ["KK", "75, 75", "4b4b", "4B4B"] {
            assert!(!text.contains(key_bytes), "{text}");
        }
    }

    let key = TicketKey {
        key_name: [1; 16],
        aes_key: [171; 32],
        hmac_key: [205; 32],
    };
    let rotator = TicketKeyRotator::new(std::slice::from_ref(&key), None, String::new(), 3)
        .expect("Failed to create rotator");
    let text = format!("{key:?} {rotator:?}");
    for key_byte in ["171", "205"] {
        assert!(!text.contains(key_byte), "{text}");
    }
}

fn create_test_ticket_key() -> TicketKey {
    let raw_key = generate_ticket_key().unwrap();
    parse_ticket_key_record(&raw_key)
}

#[test]
fn test_decrypt_with_wrong_key_fails() {
    let key1 = create_test_ticket_key();
    let key2 = create_test_ticket_key();

    let encryptor1 = CustomTicketEncryptor::new(&key1).expect("Failed to create encryptor");
    let encryptor2 = CustomTicketEncryptor::new(&key2).expect("Failed to create encryptor");

    let plaintext = b"secret session data";
    let ticket = encryptor1.encrypt(plaintext).expect("Failed to encrypt");

    let result = encryptor2.decrypt(&ticket);
    assert!(result.is_none(), "Decryption with wrong key should fail");
}

#[test]
fn test_decrypt_too_short_ticket() {
    let key = create_test_ticket_key();
    let encryptor = CustomTicketEncryptor::new(&key).expect("Failed to create encryptor");

    let short_ticket = vec![0u8; 40];
    let result = encryptor.decrypt(&short_ticket);
    assert!(result.is_none(), "Decryption of short ticket should fail");
}

#[test]
fn test_decrypt_tampered_ticket() {
    let key = create_test_ticket_key();
    let encryptor = CustomTicketEncryptor::new(&key).expect("Failed to create encryptor");

    let plaintext = b"tamper test";
    let mut ticket = encryptor.encrypt(plaintext).expect("Failed to encrypt");
    ticket[20] ^= 0xFF;

    let result = encryptor.decrypt(&ticket);
    assert!(
        result.is_none(),
        "Decryption of tampered ticket should fail"
    );
}

#[test]
fn test_different_plaintexts() {
    let key = create_test_ticket_key();
    let encryptor = CustomTicketEncryptor::new(&key).expect("Failed to create encryptor");

    let test_cases = vec![
        vec![],
        vec![0x00],
        vec![0xFF; 16],
        vec![0xAB; 100],
        vec![0x12, 0x34, 0x56, 0x78],
    ];

    for plaintext in test_cases {
        let ticket = encryptor.encrypt(&plaintext).expect("Failed to encrypt");
        let decrypted = encryptor.decrypt(&ticket).expect("Failed to decrypt");
        assert_eq!(
            decrypted,
            plaintext,
            "Roundtrip failed for plaintext of length {}",
            plaintext.len()
        );
    }
}

#[test]
fn test_ticket_key_rotator_encrypt_decrypt() {
    let keys = vec![create_test_ticket_key()];
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("rotator2.keys");

    persist_ticket_keys(key_file.to_str().unwrap(), &keys).expect("Failed to persist keys");

    let rotator = TicketKeyRotator::new(&keys, None, key_file.to_str().unwrap().to_string(), 3)
        .expect("Failed to create rotator");

    let plaintext = b"rotator test data";
    let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, plaintext)
        .expect("Failed to encrypt");

    let decrypted = <TicketKeyRotator as ProducesTickets>::decrypt(&rotator, &ticket)
        .expect("Failed to decrypt");

    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ticket_key_rotator_multiple_keys() {
    let keys = vec![create_test_ticket_key(), create_test_ticket_key()];
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("rotator3.keys");

    persist_ticket_keys(key_file.to_str().unwrap(), &keys).expect("Failed to persist keys");

    let rotator = TicketKeyRotator::new(&keys, None, key_file.to_str().unwrap().to_string(), 3)
        .expect("Failed to create rotator");

    let plaintext = b"multi-key test";
    let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, plaintext)
        .expect("Failed to encrypt");

    let decrypted = <TicketKeyRotator as ProducesTickets>::decrypt(&rotator, &ticket)
        .expect("Failed to decrypt");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn encrypt_and_decrypt_rotate_when_the_interval_has_passed() {
    // Requirement: the next ticket operation after the interval rotates the
    // keys, whichever operation it is.
    type Operation = fn(&TicketKeyRotator, &[u8]) -> Option<Vec<u8>>;
    let operations: [(&str, Operation); 2] = [
        ("encrypt", |rotator, _| {
            <TicketKeyRotator as ProducesTickets>::encrypt(rotator, b"new")
        }),
        ("decrypt", |rotator, ticket| {
            <TicketKeyRotator as ProducesTickets>::decrypt(rotator, ticket)
        }),
    ];
    for (name, operation) in operations {
        let keys = vec![create_test_ticket_key()];
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let key_file = temp_dir.path().join("due.keys");
        let path = key_file.to_str().unwrap();
        persist_ticket_keys(path, &keys).expect("Failed to persist keys");
        let rotator =
            TicketKeyRotator::new(&keys, Some(Duration::from_hours(1)), path.to_owned(), 3)
                .expect("Failed to create rotator");
        let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, b"old")
            .expect("Failed to encrypt");
        let before = std::fs::read(&key_file).expect("Failed to read key file");

        assert!(operation(&rotator, &ticket).is_some(), "{name}");
        assert_eq!(
            std::fs::read(&key_file).expect("Failed to read key file"),
            before,
            "{name} rotated before the interval passed"
        );

        rotator.state.write().current_since -= 2 * 60 * 60;
        assert!(operation(&rotator, &ticket).is_some(), "{name}");
        assert_ne!(
            std::fs::read(&key_file).expect("Failed to read key file"),
            before,
            "{name} did not rotate after the interval passed"
        );
    }
}

#[test]
fn test_ticket_key_rotator_rotates() {
    let keys = vec![create_test_ticket_key()];
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("rotator4.keys");

    persist_ticket_keys(key_file.to_str().unwrap(), &keys).expect("Failed to persist keys");

    let rotator = TicketKeyRotator::new(
        &keys,
        Some(Duration::from_hours(1)),
        key_file.to_str().unwrap().to_string(),
        3,
    )
    .expect("Failed to create rotator");

    let plaintext = b"rotate test";
    let ticket_key_contents_before = std::fs::read(&key_file).expect("Failed to read key file");
    let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, plaintext)
        .expect("Failed to encrypt");
    let ticket_key_contents = std::fs::read(&key_file).expect("Failed to read key file");
    assert_eq!(
        ticket_key_contents, ticket_key_contents_before,
        "Key file should not change before rotation"
    );

    let after_the_interval =
        UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 7200));
    drop(rotator.maybe_roll(after_the_interval));
    let ticket_key_contents_after = std::fs::read(&key_file).expect("Failed to read key file");
    assert_ne!(
        ticket_key_contents_after, ticket_key_contents_before,
        "Key file should change after rotation"
    );

    let decrypted = <TicketKeyRotator as ProducesTickets>::decrypt(&rotator, &ticket)
        .expect("Failed to decrypt after rotation");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ticket_key_rotator_empty_keys_fails() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("empty.keys");

    let error =
        TicketKeyRotator::new(&[], None, key_file.to_str().unwrap().to_string(), 3).unwrap_err();

    std::assert_matches!(error, TicketKeyError::NoKeys);
}

#[test]
fn rotation_keeps_generating_keys_after_the_first() {
    let keys = vec![create_test_ticket_key()];
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("repeat.keys");
    let path = key_file.to_str().unwrap();
    persist_ticket_keys(path, &keys).expect("Failed to persist keys");
    let rotator = TicketKeyRotator::new(&keys, Some(Duration::from_secs(10)), path.to_owned(), 3)
        .expect("Failed to create rotator");
    let start = UnixTime::now().as_secs();
    let at = |offset: u64| UnixTime::since_unix_epoch(Duration::from_secs(start + offset));

    drop(rotator.maybe_roll(at(20)));
    let after_first = load_ticket_keys(path).expect("Failed to load keys");
    drop(rotator.maybe_roll(at(40)));
    let after_second = load_ticket_keys(path).expect("Failed to load keys");

    assert_eq!(after_first.len(), 2);
    assert_eq!(after_second.len(), 3);
    assert_ne!(
        after_second[0].key_name, after_first[0].key_name,
        "no new key was written"
    );
    let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, b"probe")
        .expect("Failed to encrypt");
    let newest = CustomTicketEncryptor::new(&after_second[0]).expect("Bad key");
    assert_eq!(
        newest.decrypt(&ticket).as_deref(),
        Some(&b"probe"[..]),
        "tickets are not issued with the newest key"
    );
}

#[test]
fn rotation_keeps_max_keys_in_the_file() {
    for max_keys in [2, 5] {
        let keys = vec![create_test_ticket_key()];
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let key_file = temp_dir.path().join("max.keys");
        let path = key_file.to_str().unwrap();
        persist_ticket_keys(path, &keys).expect("Failed to persist keys");
        let rotator = TicketKeyRotator::new(
            &keys,
            Some(Duration::from_secs(10)),
            path.to_owned(),
            max_keys,
        )
        .expect("Failed to create rotator");
        let start = UnixTime::now().as_secs();
        for round in 1..=6 {
            let at = UnixTime::since_unix_epoch(Duration::from_secs(start + round * 20));
            drop(rotator.maybe_roll(at));
        }
        let stored = load_ticket_keys(path).expect("Failed to load keys");
        assert_eq!(stored.len(), max_keys, "max_keys {max_keys}");
    }
}

#[test]
fn tickets_stay_decryptable_for_max_keys_minus_one_rotations() {
    let keys = vec![create_test_ticket_key()];
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let key_file = temp_dir.path().join("window.keys");
    let path = key_file.to_str().unwrap();
    persist_ticket_keys(path, &keys).expect("Failed to persist keys");
    let rotator = TicketKeyRotator::new(&keys, Some(Duration::from_secs(10)), path.to_owned(), 4)
        .expect("Failed to create rotator");
    assert_eq!(rotator.lifetime(), 30);
    let ticket = <TicketKeyRotator as ProducesTickets>::encrypt(&rotator, b"old")
        .expect("Failed to encrypt");
    let start = UnixTime::now().as_secs();
    let decrypt_after = |round: u64| {
        let at = UnixTime::since_unix_epoch(Duration::from_secs(start + round * 20));
        rotator
            .maybe_roll(at)?
            .previous
            .iter()
            .find_map(|key| key.decrypt(&ticket))
    };

    for round in 1..=3 {
        assert_eq!(
            decrypt_after(round).as_deref(),
            Some(&b"old"[..]),
            "round {round}"
        );
    }
    assert_eq!(
        decrypt_after(4),
        None,
        "the key should be dropped after 3 rotations"
    );
}

// Requirement: the documented form, a file name without a directory, works for
// rotation too.
#[test]
fn keys_are_persisted_to_a_file_name_without_a_directory() {
    let name = format!("ferric-test-{}.keys", std::process::id());
    let _removed_on_drop = tempfile::TempPath::try_from_path(&name).unwrap();
    let key = create_test_ticket_key();
    persist_ticket_keys(&name, std::slice::from_ref(&key)).unwrap();
    assert_eq!(load_ticket_keys(&name).unwrap()[0].key_name, key.key_name);
}

// Requirement: writers in one directory never touch each other's temporary file.
#[test]
fn writing_a_key_file_leaves_other_files_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.keys");
    let path = path.to_str().unwrap();
    // The name that every writer used.
    let other = dir.path().join("host.keys.tmp");
    std::fs::write(&other, "of another writer").unwrap();

    generate_initial_ticket_keys(path, 1).unwrap();
    persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();

    assert_eq!(std::fs::read(&other).unwrap(), b"of another writer");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

// Requirement: keys that are due are rotated however often the server starts or
// reloads its configuration.
#[test]
fn the_rotation_interval_starts_when_the_file_was_written() {
    let hour = Duration::from_hours(1);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("age.keys");
    let path = path.to_str().unwrap();
    persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();
    let write_at = |time| {
        let file = std::fs::File::options().append(true).open(path).unwrap();
        file.set_modified(time).unwrap();
    };
    let start = || {
        let keys = load_ticket_keys(path).unwrap();
        TicketKeyRotator::new(&keys, Some(hour), path.to_owned(), 5).unwrap()
    };
    let keys_after_use = |rotator: &TicketKeyRotator| {
        assert!(rotator.encrypt(b"ticket").is_some());
        load_ticket_keys(path).unwrap().len()
    };
    let now = std::time::SystemTime::now();

    write_at(now - hour / 2);
    assert_eq!(keys_after_use(&start()), 1);
    let running = start();
    write_at(now - hour * 2);
    assert_eq!(keys_after_use(&start()), 2);
    assert_eq!(keys_after_use(&start()), 2);

    // The same for keys of another server.
    write_at(now - hour / 2);
    std::assert_matches!(
        running.rotate(UnixTime::now().as_secs()),
        Some(Rotation::Reloaded)
    );
    let age = UnixTime::now().as_secs() - running.state.read().current_since;
    assert!((1790..1900).contains(&age), "{age}");

    // The clock of the file server can be wrong. The keys that another server
    // has just written are not rotated again at once.
    persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();
    write_at(now - hour * 24);
    std::assert_matches!(
        running.rotate(UnixTime::now().as_secs()),
        Some(Rotation::Reloaded)
    );
    assert_eq!(keys_after_use(&running), 1);
    write_at(now + hour * 24 * 365);
    assert!(start().state.read().current_since <= UnixTime::now().as_secs());
}

// Requirement: when two hosts or servers rotate the keys of one file at once,
// the file has the key that each of them uses.
#[test]
fn rotators_that_share_a_file_do_not_lose_a_key() {
    for round in 0..100 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.keys");
        let path = path.to_str().unwrap();
        let keys = [create_test_ticket_key()];
        persist_ticket_keys(path, &keys).unwrap();
        let rotators = [(); 2].map(|()| {
            let interval = Some(Duration::from_hours(1));
            let rotator = TicketKeyRotator::new(&keys, interval, path.to_owned(), 5).unwrap();
            rotator.state.write().current_since = 0;
            rotator
        });
        let start = std::sync::Barrier::new(rotators.len());
        let tickets = std::thread::scope(|scope| {
            let threads = rotators.each_ref().map(|rotator| {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    rotator.encrypt(b"ticket").unwrap()
                })
            });
            threads.map(|thread| thread.join().unwrap())
        });

        let stored = load_ticket_keys(path).unwrap();
        for ticket in tickets {
            let is_known = stored.iter().any(|key| {
                let key = CustomTicketEncryptor::new(key).unwrap();
                key.decrypt(&ticket).is_some()
            });
            assert!(is_known, "round {round}: the file lacks a key in use");
        }
    }
}

// Requirement: servers that start at once on an empty volume have equal keys.
#[test]
fn servers_that_start_together_create_one_key_file() {
    for round in 0..50 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume/first.keys");
        let path = path.to_str().unwrap();
        let start = std::sync::Barrier::new(4);
        let loaded = std::thread::scope(|scope| {
            let threads = [(); 4].map(|()| {
                scope.spawn(|| {
                    start.wait();
                    create_ticket_keys(path, 3, &AbandonedLocks::default()).unwrap();
                    TicketKey::hash_all(&load_ticket_keys(path).unwrap())
                })
            });
            threads.map(|thread| thread.join().unwrap())
        });
        assert!(
            loaded.iter().all(|keys| *keys == loaded[0]),
            "round {round}"
        );
    }
}

// Requirement: a lock that nobody releases does not keep Ferric from starting.
#[test]
fn creating_a_key_file_does_not_wait_forever() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("locked.keys");
    let path = path.to_str().unwrap();
    let _lock = lock_key_file(path).unwrap();
    let registry = ferric_core::registry::Registry::new();
    let wait_for = |patience| {
        let start = Instant::now();
        let result = create_ticket_keys_within(path, 3, &registry.shared(), patience);
        (result.map_err(|error| error.kind()), start.elapsed())
    };
    let timed_out = Err(std::io::ErrorKind::TimedOut);
    assert_eq!(wait_for(Duration::from_millis(50)).0, timed_out);
    assert!(!Path::new(path).exists());
    // The next host with this file does not wait again.
    let (result, waited) = wait_for(Duration::from_secs(20));
    assert_eq!(result, timed_out);
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    // The file counts, not the lock, even if there is no time left.
    persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();
    assert_eq!(wait_for(Duration::ZERO).0, Ok(()));
}

// Requirement: a start goes on once another server has created the file, even if
// that server keeps the lock.
#[test]
fn waiting_for_a_key_file_ends_when_it_appears() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("late.keys");
    let path = path.to_str().unwrap();
    let _lock = lock_key_file(path).unwrap();
    let start = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            persist_ticket_keys(path, &[create_test_ticket_key()]).unwrap();
        });
        let patience = Duration::from_secs(20);
        create_ticket_keys_within(path, 3, &AbandonedLocks::default(), patience).unwrap();
    });
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(load_ticket_keys(path).unwrap().len(), 1);
}

// Requirement: a handshake does not wait for the server that writes the file.
#[test]
fn a_rotation_is_put_off_while_the_key_file_is_locked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("locked.keys");
    let path = path.to_str().unwrap();
    let keys = [create_test_ticket_key()];
    persist_ticket_keys(path, &keys).unwrap();
    let rotator =
        TicketKeyRotator::new(&keys, Some(Duration::from_hours(1)), path.to_owned(), 3).unwrap();
    rotator.state.write().current_since = 0;

    let lock = lock_key_file(path).unwrap();
    assert!(rotator.encrypt(b"ticket").is_some());
    assert_eq!(load_ticket_keys(path).unwrap().len(), 1);
    drop(lock);
    assert!(rotator.encrypt(b"ticket").is_some());
    assert_eq!(load_ticket_keys(path).unwrap().len(), 2);
}

// Requirement: the operator learns once that a lock which nobody releases keeps
// the keys from being rotated. Ferric does not rotate them without the lock.
#[test]
fn a_rotation_that_is_put_off_for_long_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stale.keys");
    let path = path.to_str().unwrap();
    let keys = [create_test_ticket_key()];
    persist_ticket_keys(path, &keys).unwrap();
    let rotator =
        TicketKeyRotator::new(&keys, Some(Duration::from_secs(100)), path.to_owned(), 3).unwrap();
    rotator.state.write().current_since = 0;
    let use_at = |seconds| {
        let now = UnixTime::since_unix_epoch(Duration::from_secs(seconds));
        assert!(rotator.maybe_roll(now).is_some());
        let delay = rotator.rotating.lock();
        delay.as_ref().map(|delay| (delay.since, delay.is_reported))
    };

    let lock = lock_key_file(path).unwrap();
    // A server without connections notices late, which is no reason to warn.
    assert_eq!(use_at(1000), Some((1000, false)));
    assert_eq!(use_at(1100), Some((1000, false)));
    assert_eq!(use_at(1101), Some((1000, true)));
    assert_eq!(use_at(5000), Some((1000, true)));
    assert_eq!(load_ticket_keys(path).unwrap().len(), 1);
    drop(lock);
    assert_eq!(use_at(5001), None);
    assert_eq!(load_ticket_keys(path).unwrap().len(), 2);
}

// Requirement: other servers and tools that use the target of a symbolic link
// get the new keys, and the link stays.
#[cfg(unix)]
#[test]
fn a_linked_key_file_is_replaced_behind_the_link() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir(path("shared")).unwrap();
    symlink("shared/keys", path("second")).unwrap();
    symlink(path("second"), path("first")).unwrap();
    let link = path("first");
    let link = link.to_str().unwrap();

    // First while the target does not exist yet.
    generate_initial_ticket_keys(link, 1).unwrap();
    let keys = load_ticket_keys(link).unwrap();
    let rotator =
        TicketKeyRotator::new(&keys, Some(Duration::from_hours(1)), link.to_owned(), 3).unwrap();
    std::assert_matches!(rotator.rotate(1), Some(Rotation::Saved { unlocked: None }));

    let target = path("shared/keys");
    assert_eq!(load_ticket_keys(target.to_str().unwrap()).unwrap().len(), 2);
    for name in ["first", "second"] {
        assert!(path(name).is_symlink(), "{name}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    assert!(path("shared/keys.lock").exists());

    symlink("loop", path("loop")).unwrap();
    generate_initial_ticket_keys(path("loop").to_str().unwrap(), 1).unwrap_err();
    assert!(path("loop").is_symlink());
}

// Requirement: threads that find the interval expired at the same time rotate
// once, and the key file holds the key that encrypts.
#[test]
fn concurrent_rotations_keep_the_file_and_the_memory_equal() {
    for _ in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("race.keys");
        let path = path.to_str().unwrap();
        let keys = [create_test_ticket_key()];
        persist_ticket_keys(path, &keys).unwrap();
        let rotator =
            TicketKeyRotator::new(&keys, Some(Duration::from_hours(1)), path.to_owned(), 5)
                .unwrap();
        rotator.state.write().current_since -= 2 * 60 * 60;
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    assert!(rotator.encrypt(b"ticket").is_some());
                });
            }
        });

        let stored = load_ticket_keys(path).unwrap();
        assert_eq!(stored.len(), 2, "the keys were rotated more than once");
        let newest = CustomTicketEncryptor::new(&stored[0]).unwrap();
        let ticket = rotator.encrypt(b"ticket").unwrap();
        assert!(
            newest.decrypt(&ticket).is_some(),
            "the file lacks the key in use"
        );
    }
}

// Requirement: RFC 9846 section 4.7.1 forbids a lifetime above 7 days.
#[test]
fn the_ticket_lifetime_is_at_most_seven_days() {
    let keys = [create_test_ticket_key()];
    for (interval, expected) in [
        (None, 604_800),
        (Some(Duration::from_hours(12)), 86_400),
        (Some(Duration::from_hours(84)), 604_800),
        (Some(Duration::from_hours(24 * 7)), 604_800),
        (Some(Duration::from_secs(u64::MAX)), 604_800),
    ] {
        let rotator = TicketKeyRotator::new(&keys, interval, String::new(), 3).unwrap();
        assert_eq!(rotator.lifetime(), expected, "{interval:?}");
    }
}

/// A `tls` block with `ticket_keys <args> { file "/a.keys"; <settings> }`.
fn ticket_keys_block(
    args: Vec<ServerConfigurationValue>,
    settings: &[(&str, &[ServerConfigurationValue])],
) -> ServerConfigurationBlock {
    let file = [ServerConfigurationValue::String("/a.keys".to_owned(), None)];
    let settings: Vec<_> = std::iter::once(("file", file.as_slice()))
        .chain(settings.iter().copied())
        .collect();
    ticket_keys_without_file(args, Some(&settings))
}

/// A `tls` block with `ticket_keys <args> { <settings> }`.
fn ticket_keys_without_file(
    args: Vec<ServerConfigurationValue>,
    settings: Option<&[(&str, &[ServerConfigurationValue])]>,
) -> ServerConfigurationBlock {
    let block = |directives: Vec<(String, ServerConfigurationDirectiveEntry)>| {
        let directives = directives.into_iter();
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(directives.map(|(n, e)| (n, vec![e])).collect()),
            ..Default::default()
        }
    };
    let children = settings.map(|settings| {
        let settings = settings.iter().map(|(name, args)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: args.to_vec(),
                ..Default::default()
            };
            ((*name).to_owned(), entry)
        });
        block(settings.collect())
    });
    let ticket_keys = ServerConfigurationDirectiveEntry {
        args,
        children,
        span: None,
    };
    block(vec![("ticket_keys".to_owned(), ticket_keys)])
}

// Requirement: `ticket_keys false` leaves the key file alone.
#[test]
fn disabled_ticket_keys_are_not_used() {
    let flag = |value| ServerConfigurationValue::Boolean(value, None);
    for (args, is_used) in [
        (vec![], true),
        (vec![flag(true)], true),
        (vec![flag(false)], false),
    ] {
        let config = ticket_keys_block(args.clone(), &[("auto_rotate", &[])]);
        assert_eq!(
            TicketKeyRotationConfig::from_config(&config)
                .unwrap()
                .is_some(),
            is_used,
            "{args:?}"
        );
    }
}

// Requirement: a rotation interval that cannot be read is refused, not
// replaced by the default.
#[test]
fn an_unreadable_rotation_interval_is_refused() {
    let text = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
    let variable = |suffix: &str| {
        ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::Variable(
                    "env.FERRIC_TEST_UNSET_INTERVAL".to_owned(),
                ),
                ServerConfigurationInterpolatedStringPart::String(suffix.to_owned()),
            ],
            None,
        )
    };
    for values in [
        vec![text("12x")],
        vec![text("")],
        vec![variable("h")],
        vec![ServerConfigurationValue::Number(-1, None)],
        vec![ServerConfigurationValue::Boolean(true, None)],
        vec![],
        vec![text("1h"), text("2h")],
        // Tickets have a lifetime in whole seconds.
        vec![text("0s")],
        vec![text("999ms")],
        vec![text("0.5s")],
        vec![ServerConfigurationValue::Number(0, None)],
    ] {
        for auto_rotate in [true, false] {
            let auto_rotate = [ServerConfigurationValue::Boolean(auto_rotate, None)];
            let settings: [(&str, &[_]); 2] = [
                ("auto_rotate", &auto_rotate),
                ("rotation_interval", &values),
            ];
            let config = ticket_keys_block(vec![], &settings);
            let error = TicketKeyRotationConfig::from_config(&config).unwrap_err();
            assert!(
                error.to_string().contains("`rotation_interval`"),
                "{values:?}: {error}"
            );
            let disabled = vec![ServerConfigurationValue::Boolean(false, None)];
            let config = ticket_keys_block(disabled, &settings);
            assert!(
                TicketKeyRotationConfig::from_config(&config)
                    .unwrap()
                    .is_none()
            );
        }
    }

    let interpolated = ServerConfigurationValue::InterpolatedString(
        vec![ServerConfigurationInterpolatedStringPart::String(
            "2h".to_owned(),
        )],
        None,
    );
    for (value, hours) in [
        (text("2h"), 2),
        (interpolated, 2),
        (ServerConfigurationValue::Number(3600, None), 1),
        (text("3600s"), 1),
    ] {
        let config = ticket_keys_block(
            vec![],
            &[("auto_rotate", &[]), ("rotation_interval", &[value])],
        );
        let keys = TicketKeyRotationConfig::from_config(&config)
            .unwrap()
            .unwrap();
        assert_eq!(keys.rotation_interval, Some(Duration::from_hours(hours)));
    }
}

// Requirement: ticket keys that are on have a file, as other servers and the
// next start would otherwise not know the keys, without a hint.
#[test]
fn ticket_keys_without_a_usable_file_are_refused() {
    let text = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
    let unset = ServerConfigurationValue::InterpolatedString(
        vec![ServerConfigurationInterpolatedStringPart::Variable(
            "env.FERRIC_TEST_UNSET_TICKET_KEYS".to_owned(),
        )],
        None,
    );
    let files: [&[_]; 6] = [
        &[],
        &[text("")],
        &[unset],
        &[ServerConfigurationValue::Number(1, None)],
        &[ServerConfigurationValue::Boolean(true, None)],
        &[text("/a.keys"), text("/b.keys")],
    ];
    let with_file: Vec<_> = files.iter().map(|file| [("file", *file)]).collect();
    let settings = [None, Some([].as_slice())]
        .into_iter()
        .chain(with_file.iter().map(|settings| Some(settings.as_slice())));
    for settings in settings {
        for is_on in [None, Some(true)] {
            let args = is_on.map(|value| ServerConfigurationValue::Boolean(value, None));
            let config = ticket_keys_without_file(args.into_iter().collect(), settings);
            for error in [
                TicketKeyRotationConfig::from_config(&config).err(),
                validate_ticket_keys(&config).err(),
            ] {
                let error = error.unwrap_or_else(|| panic!("{settings:?} is accepted"));
                assert!(error.to_string().contains("`file`"), "{error}");
            }
        }
        // Random keys are what `ticket_keys false` is documented to use.
        let disabled = vec![ServerConfigurationValue::Boolean(false, None)];
        let config = ticket_keys_without_file(disabled, settings);
        std::assert_matches!(TicketKeyRotationConfig::from_config(&config), Ok(None));
        validate_ticket_keys(&config).unwrap();
    }
}

// Requirement: a number of keys that cannot be used is refused. The nearest
// supported number is used for the others.
#[test]
fn unusable_max_keys_are_refused() {
    let number = |value| ServerConfigurationValue::Number(value, None);
    let refused: [&[_]; 7] = [
        &[],
        &[number(0)],
        &[number(-1)],
        &[number(i64::MIN)],
        &[ServerConfigurationValue::Float(2.5, None)],
        &[ServerConfigurationValue::String("3".to_owned(), None)],
        &[number(2), number(3)],
    ];
    for values in refused {
        let config = ticket_keys_block(vec![], &[("max_keys", values)]);
        let error = TicketKeyRotationConfig::from_config(&config).unwrap_err();
        assert!(error.to_string().contains("`max_keys`"), "{error}");
        assert!(validate_ticket_keys(&config).is_err(), "{values:?}");
    }
    for (value, expected) in [(1, 2), (2, 2), (5, 5), (6, 5), (i64::MAX, 5)] {
        let config = ticket_keys_block(vec![], &[("max_keys", &[number(value)])]);
        validate_ticket_keys(&config).unwrap();
        let keys = TicketKeyRotationConfig::from_config(&config).unwrap();
        assert_eq!(keys.unwrap().max_keys, expected, "{value}");
    }
}

// Requirement: a record with a zeroed secret is not a random key, and anyone
// could make or read its tickets.
#[test]
fn records_with_an_all_zero_part_are_skipped() {
    let valid = generate_valid_key_record();
    for part in [0..16, 16..48, 48..80] {
        let mut zeroed = generate_valid_key_record();
        zeroed[part.clone()].fill(0);

        let file = create_temp_key_file(&[zeroed, valid].concat());
        let keys = load_ticket_keys(file.path().to_str().unwrap()).unwrap();
        assert_eq!(keys.len(), 1, "{part:?}");
        assert_eq!(keys[0].aes_key, valid[16..48], "{part:?}");
        assert_eq!(keys[0].hmac_key, valid[48..80], "{part:?}");

        let file = create_temp_key_file(&zeroed);
        let err = load_ticket_keys(file.path().to_str().unwrap()).unwrap_err();
        assert_eq!(err.to_string(), "No valid ticket keys found in file");
    }
}

// Requirement: a rotation that other servers cannot see is reported as such.
#[test]
fn a_rotation_that_does_not_reach_the_file_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.keys");
    let keys = [create_test_ticket_key()];
    persist_ticket_keys(path.to_str().unwrap(), &keys).unwrap();
    let interval = Some(Duration::from_hours(1));
    let rotator =
        TicketKeyRotator::new(&keys, interval, path.to_str().unwrap().to_owned(), 3).unwrap();
    let ticket = rotator.encrypt(b"old").unwrap();
    let now = UnixTime::now().as_secs();

    std::assert_matches!(
        rotator.rotate(now),
        Some(Rotation::Saved { unlocked: None })
    );

    // A file that someone else has to repair stays as it is.
    std::fs::write(&path, b"cut off").unwrap();
    std::assert_matches!(
        rotator.rotate(now),
        Some(Rotation::InMemoryOnly(error)) if error.kind() == std::io::ErrorKind::InvalidData
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"cut off");
    assert_eq!(rotator.decrypt(&ticket).as_deref(), Some(&b"old"[..]));

    // A missing file is written again.
    std::fs::remove_file(&path).unwrap();
    std::assert_matches!(
        rotator.rotate(now),
        Some(Rotation::Saved { unlocked: None })
    );
    let stored = load_ticket_keys(path.to_str().unwrap()).unwrap();
    let newest = CustomTicketEncryptor::new(&stored[0]).unwrap();
    assert!(newest.decrypt(&rotator.encrypt(b"new").unwrap()).is_some());

    // The directory is missing, and a file is in its place.
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir_all(dir.path()).unwrap();
    std::fs::write(dir.path(), b"").unwrap();
    std::assert_matches!(rotator.rotate(now), Some(Rotation::InMemoryOnly(_)));
    std::fs::remove_file(dir.path()).unwrap();
}
