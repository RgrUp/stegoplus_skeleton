//! All credentials/passwords here are synthetic test fixtures, never
//! real secrets.

use super::codec::{deserialize, serialize, VAULT_MAGIC, VAULT_VERSION};
use super::credential::Credential;
use super::*;

fn vault_with(n: usize) -> (Vault, Vec<u64>) {
    let mut vault = Vault::new();
    let mut ids = Vec::with_capacity(n);
    for i in 0..n {
        let id = vault
            .add_credential(
                format!("service-{i}"),
                format!("user-{i}"),
                format!("pw-{i}-S3cret!"),
                Some(format!("https://example.com/{i}")),
                Some(format!("note {i}")),
            )
            .unwrap();
        ids.push(id);
    }
    (vault, ids)
}

// ---------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------

#[test]
fn empty_vault_starts_empty() {
    let vault = Vault::new();
    assert_eq!(vault.len(), 0);
    assert!(vault.is_empty());
    assert!(vault.list().is_empty());
}

#[test]
fn adding_multiple_credentials_increases_len() {
    let (vault, ids) = vault_with(5);
    assert_eq!(vault.len(), 5);
    assert_eq!(ids.len(), 5);
}

#[test]
fn ids_are_unique_across_many_additions() {
    let (_, ids) = vault_with(2000);
    let unique: std::collections::HashSet<u64> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "add_credential produced a duplicate id");
}

#[test]
fn id_is_stable_across_retrieval() {
    let (vault, ids) = vault_with(3);
    for id in ids {
        assert_eq!(vault.get(id).unwrap().id(), id);
    }
}

#[test]
fn get_by_id_returns_stored_fields() {
    let mut vault = Vault::new();
    let id = vault
        .add_credential("github", "octocat", "correct-horse-battery-staple", Some("https://github.com".into()), Some("work account".into()))
        .unwrap();

    let cred = vault.get(id).unwrap();
    assert_eq!(cred.service(), "github");
    assert_eq!(cred.username(), "octocat");
    assert_eq!(cred.password(), "correct-horse-battery-staple");
    assert_eq!(cred.url(), Some("https://github.com"));
    assert_eq!(cred.notes(), Some("work account"));
}

#[test]
fn get_missing_id_returns_not_found() {
    let vault = Vault::new();
    assert_eq!(vault.get(42), Err(VaultError::NotFound(42)));
}

#[test]
fn update_preserves_id_and_changes_fields() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "alice", "old-pass", None, None).unwrap();
    let before_updated_at = vault.get(id).unwrap().updated_at();

    vault
        .update_credential(id, CredentialUpdate::new().username("alice2").password("new-pass"))
        .unwrap();

    let cred = vault.get(id).unwrap();
    assert_eq!(cred.id(), id);
    assert_eq!(cred.service(), "svc", "fields not in the update must be untouched");
    assert_eq!(cred.username(), "alice2");
    assert_eq!(cred.password(), "new-pass");
    assert!(cred.updated_at() >= before_updated_at);
}

#[test]
fn update_can_set_and_clear_optional_fields() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", None, None).unwrap();

    vault.update_credential(id, CredentialUpdate::new().url(Some("https://a.example".into()))).unwrap();
    assert_eq!(vault.get(id).unwrap().url(), Some("https://a.example"));

    vault.update_credential(id, CredentialUpdate::new().url(None)).unwrap();
    assert_eq!(vault.get(id).unwrap().url(), None, "Some(None) must clear the field");
}

#[test]
fn update_missing_id_returns_not_found() {
    let mut vault = Vault::new();
    assert_eq!(
        vault.update_credential(999, CredentialUpdate::new().username("x")),
        Err(VaultError::NotFound(999))
    );
}

#[test]
fn update_rejects_empty_service() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", None, None).unwrap();
    assert_eq!(
        vault.update_credential(id, CredentialUpdate::new().service("")),
        Err(VaultError::EmptyService)
    );
}

#[test]
fn delete_removes_entry() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", None, None).unwrap();
    assert_eq!(vault.len(), 1);

    vault.delete_credential(id).unwrap();
    assert_eq!(vault.len(), 0);
    assert_eq!(vault.get(id), Err(VaultError::NotFound(id)));
}

#[test]
fn deleting_twice_returns_not_found_the_second_time() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", None, None).unwrap();
    vault.delete_credential(id).unwrap();
    assert_eq!(vault.delete_credential(id), Err(VaultError::NotFound(id)));
}

#[test]
fn add_rejects_empty_service() {
    let mut vault = Vault::new();
    assert_eq!(vault.add_credential("", "user", "pw", None, None), Err(VaultError::EmptyService));
}

#[test]
fn add_does_not_modify_the_password() {
    // No complexity rules: a generator-produced or imported password must
    // be stored byte-for-byte, including "weird" characters/length.
    let mut vault = Vault::new();
    let weird = "p@$$ ' \" \\ \t 👍 短い 28-char-ish-ZZZZZZZZZZ";
    let id = vault.add_credential("svc", "user", weird, None, None).unwrap();
    assert_eq!(vault.get(id).unwrap().password(), weird);
}

// ---------------------------------------------------------------------
// Search / list
// ---------------------------------------------------------------------

#[test]
fn search_matches_by_service_username_or_url() {
    let mut vault = Vault::new();
    vault.add_credential("GitHub", "octocat", "pw1", Some("https://github.com".into()), None).unwrap();
    vault.add_credential("GitLab", "someone", "pw2", Some("https://gitlab.com".into()), None).unwrap();
    vault.add_credential("Email", "octocat@example.com", "pw3", None, None).unwrap();

    assert_eq!(vault.search("github").len(), 1);
    assert_eq!(vault.search("octocat").len(), 2, "matches username on one entry and the email-as-username on another");
    assert_eq!(vault.search("gitlab.com").len(), 1);
    assert_eq!(vault.search("nonexistent").len(), 0);
}

#[test]
fn search_is_case_insensitive() {
    let mut vault = Vault::new();
    vault.add_credential("GitHub", "OctoCat", "pw", Some("https://GitHub.com".into()), None).unwrap();

    assert_eq!(vault.search("github").len(), 1);
    assert_eq!(vault.search("GITHUB").len(), 1);
    assert_eq!(vault.search("octocat").len(), 1);
    assert_eq!(vault.search("OCTOCAT").len(), 1);
    assert_eq!(vault.search("github.com").len(), 1);
}

#[test]
fn search_never_matches_or_returns_notes_or_password() {
    let mut vault = Vault::new();
    vault
        .add_credential("svc", "user", "very-secret-password", None, Some("super secret note".into()))
        .unwrap();

    // Searching for the password/notes content must not match (they are
    // not search fields) ...
    assert_eq!(vault.search("very-secret-password").len(), 0);
    assert_eq!(vault.search("super secret note").len(), 0);

    // ... and nothing in a list()/search() result ever contains them,
    // including via Debug formatting.
    for summary in vault.list() {
        let rendered = format!("{summary:?}");
        assert!(!rendered.contains("very-secret-password"));
        assert!(!rendered.contains("super secret note"));
    }
}

#[test]
fn list_returns_password_free_summaries_for_every_entry() {
    let (vault, ids) = vault_with(4);
    let summaries = vault.list();
    assert_eq!(summaries.len(), 4);
    let summary_ids: std::collections::HashSet<u64> = summaries.iter().map(|s| s.id).collect();
    assert_eq!(summary_ids, ids.into_iter().collect());
}

#[test]
fn credential_debug_output_never_contains_the_password_or_notes() {
    let mut vault = Vault::new();
    let id = vault
        .add_credential("svc", "user", "top-secret-pw", None, Some("top-secret-note".into()))
        .unwrap();
    let rendered = format!("{:?}", vault.get(id).unwrap());
    assert!(!rendered.contains("top-secret-pw"));
    assert!(!rendered.contains("top-secret-note"));
}

// ---------------------------------------------------------------------
// Serialization round trips
// ---------------------------------------------------------------------

fn assert_vaults_equal(a: &Vault, b: &Vault) {
    assert_eq!(a.len(), b.len());
    for cred in a.iter() {
        let other = b.get(cred.id()).expect("id present in both vaults");
        assert_eq!(cred, other);
    }
}

#[test]
fn roundtrip_preserves_all_fields_and_ids() {
    let (vault, _) = vault_with(10);
    let bytes = serialize(&vault).unwrap();
    let decoded = deserialize(&bytes).unwrap();
    assert_vaults_equal(&vault, &decoded);
}

#[test]
fn roundtrip_preserves_none_optional_fields_as_none() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", None, None).unwrap();

    let decoded = deserialize(&serialize(&vault).unwrap()).unwrap();
    let cred = decoded.get(id).unwrap();
    assert_eq!(cred.url(), None);
    assert_eq!(cred.notes(), None);
}

#[test]
fn roundtrip_preserves_empty_string_optional_fields_distinctly_from_none() {
    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", "pw", Some(String::new()), Some(String::new())).unwrap();

    let decoded = deserialize(&serialize(&vault).unwrap()).unwrap();
    let cred = decoded.get(id).unwrap();
    assert_eq!(cred.url(), Some(""));
    assert_eq!(cred.notes(), Some(""));
}

#[test]
fn roundtrip_preserves_unicode_service_and_notes() {
    let mut vault = Vault::new();
    let service = "日本語サービス 👍 café";
    let notes = "emoji 🔐🔑, CJK 漢字, combining é, newline:\nend";
    let id = vault.add_credential(service, "user", "pw", None, Some(notes.into())).unwrap();

    let decoded = deserialize(&serialize(&vault).unwrap()).unwrap();
    let cred = decoded.get(id).unwrap();
    assert_eq!(cred.service(), service);
    assert_eq!(cred.notes(), Some(notes));
}

#[test]
fn empty_vault_roundtrips() {
    let vault = Vault::new();
    let decoded = deserialize(&serialize(&vault).unwrap()).unwrap();
    assert!(decoded.is_empty());
}

#[test]
fn serialize_exact_bytes_for_a_single_known_entry() {
    // Built independently of `serialize`'s own code path, from the format
    // table in CREDENTIAL_VAULT_FORMAT_DESIGN.md §3, so this is a genuine
    // cross-check of the byte layout rather than a tautology.
    let mut vault = Vault::new();
    vault.insert_decoded(Credential::from_parts(1, "svc".into(), "user".into(), "pw".into(), None, None, 0)).unwrap();

    let mut expected = Vec::new();
    expected.extend_from_slice(&VAULT_MAGIC); // "VLT1"
    expected.extend_from_slice(&VAULT_VERSION.to_be_bytes()); // vault_ver
    expected.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    expected.extend_from_slice(&1u64.to_be_bytes()); // id
    expected.extend_from_slice(&0i64.to_be_bytes()); // updated_at
    expected.push(3); // field_count: service, username, password
    expected.push(1); // TAG_SERVICE
    expected.extend_from_slice(&3u16.to_be_bytes());
    expected.extend_from_slice(b"svc");
    expected.push(2); // TAG_USERNAME
    expected.extend_from_slice(&4u16.to_be_bytes());
    expected.extend_from_slice(b"user");
    expected.push(3); // TAG_PASSWORD
    expected.extend_from_slice(&2u16.to_be_bytes());
    expected.extend_from_slice(b"pw");

    assert_eq!(serialize(&vault).unwrap(), expected);
}

// ---------------------------------------------------------------------
// Malformed / untrusted input
// ---------------------------------------------------------------------

fn raw_field(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn raw_entry(id: u64, updated_at: i64, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&updated_at.to_be_bytes());
    out.push(fields.len() as u8);
    for f in fields {
        out.extend_from_slice(f);
    }
    out
}

fn raw_blob(vault_ver: u16, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&VAULT_MAGIC);
    out.extend_from_slice(&vault_ver.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        out.extend_from_slice(e);
    }
    out
}

fn minimal_entry(id: u64) -> Vec<u8> {
    raw_entry(id, 0, &[raw_field(1, b"svc"), raw_field(2, b"user"), raw_field(3, b"pw")])
}

#[test]
fn rejects_bad_magic() {
    let mut data = raw_blob(VAULT_VERSION, &[]);
    data[0] = b'X';
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::BadMagic);
}

#[test]
fn rejects_unsupported_version_too_high() {
    let data = raw_blob(VAULT_VERSION + 1, &[]);
    assert_eq!(
        deserialize(&data).unwrap_err(),
        VaultError::UnsupportedVersion { found: VAULT_VERSION + 1, max: VAULT_VERSION }
    );
}

#[test]
fn rejects_version_zero() {
    let data = raw_blob(0, &[]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::UnsupportedVersion { found: 0, max: VAULT_VERSION });
}

#[test]
fn rejects_truncated_header() {
    let full = raw_blob(VAULT_VERSION, &[minimal_entry(1)]);
    for cut in 0..9 {
        let truncated = &full[..cut];
        assert!(deserialize(truncated).is_err(), "expected an error for a {cut}-byte prefix");
    }
}

#[test]
fn rejects_truncated_entry() {
    let full = raw_blob(VAULT_VERSION, &[minimal_entry(1)]);
    // Cut somewhere inside the single entry's bytes, after a valid header.
    let cut_point = full.len() - 3;
    let truncated = &full[..cut_point];
    assert!(matches!(deserialize(truncated), Err(VaultError::Truncated(_))));
}

#[test]
fn rejects_field_length_longer_than_remaining_data() {
    let mut entry = raw_entry(1, 0, &[raw_field(1, b"svc"), raw_field(2, b"user")]);
    // A PASSWORD field that claims 50 bytes but supplies none.
    entry.push(3); // tag
    entry.extend_from_slice(&50u16.to_be_bytes());
    // field_count must say 3 to reach this field during decode.
    entry[16] = 3; // position of field_count byte: 8 (id) + 8 (updated_at) = 16
    let data = raw_blob(VAULT_VERSION, &[entry]);
    assert!(matches!(deserialize(&data), Err(VaultError::Truncated(_))));
}

#[test]
fn rejects_missing_required_field() {
    // Only SERVICE and USERNAME, no PASSWORD.
    let entry = raw_entry(1, 0, &[raw_field(1, b"svc"), raw_field(2, b"user")]);
    let data = raw_blob(VAULT_VERSION, &[entry]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::MissingField("password"));
}

#[test]
fn rejects_duplicate_field_tag_within_an_entry() {
    let entry = raw_entry(1, 0, &[raw_field(1, b"svc"), raw_field(1, b"svc-again"), raw_field(2, b"user"), raw_field(3, b"pw")]);
    let data = raw_blob(VAULT_VERSION, &[entry]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::DuplicateField(1));
}

#[test]
fn rejects_invalid_utf8_in_a_field() {
    let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0xFD];
    let entry = raw_entry(1, 0, &[raw_field(1, invalid_utf8), raw_field(2, b"user"), raw_field(3, b"pw")]);
    let data = raw_blob(VAULT_VERSION, &[entry]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::InvalidUtf8);
}

#[test]
fn rejects_duplicate_ids_across_entries() {
    let data = raw_blob(VAULT_VERSION, &[minimal_entry(7), minimal_entry(7)]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::DuplicateIdInBlob(7));
}

#[test]
fn skips_unknown_field_tags_without_error() {
    let entry = raw_entry(
        1,
        0,
        &[
            raw_field(1, b"svc"),
            raw_field(2, b"user"),
            raw_field(3, b"pw"),
            raw_field(200, b"from-the-future"), // unknown tag
        ],
    );
    // field_count must be 4 to visit the unknown field too.
    let mut entry = entry;
    entry[16] = 4;
    let data = raw_blob(VAULT_VERSION, &[entry]);

    let vault = deserialize(&data).unwrap();
    let cred = vault.get(1).unwrap();
    assert_eq!(cred.service(), "svc");
    assert_eq!(cred.username(), "user");
    assert_eq!(cred.password(), "pw");
}

#[test]
fn rejects_entry_count_above_the_maximum() {
    let mut data = raw_blob(VAULT_VERSION, &[]);
    // Overwrite the entry_count field (bytes 6..10) with something over
    // MAX_ENTRIES, without actually providing that many entries.
    let too_many = (MAX_ENTRIES + 1).to_be_bytes();
    data[6..10].copy_from_slice(&too_many);
    assert_eq!(
        deserialize(&data).unwrap_err(),
        VaultError::TooManyEntries { declared: MAX_ENTRIES + 1, max: MAX_ENTRIES }
    );
}

#[test]
fn rejects_field_longer_than_max_field_len() {
    let oversized = vec![b'a'; MAX_FIELD_LEN + 1];
    let entry = raw_entry(1, 0, &[raw_field(1, b"svc"), raw_field(2, b"user"), raw_field(3, &oversized)]);
    let data = raw_blob(VAULT_VERSION, &[entry]);
    assert_eq!(deserialize(&data).unwrap_err(), VaultError::FieldTooLarge { len: MAX_FIELD_LEN + 1, max: MAX_FIELD_LEN });
}

#[test]
fn rejects_blob_longer_than_max_blob_len() {
    let oversized = vec![0u8; MAX_BLOB_LEN + 1];
    assert_eq!(deserialize(&oversized).unwrap_err(), VaultError::BlobTooLarge { len: MAX_BLOB_LEN + 1, max: MAX_BLOB_LEN });
}

#[test]
fn serialize_rejects_a_field_value_longer_than_max_field_len() {
    let mut vault = Vault::new();
    let oversized = "x".repeat(MAX_FIELD_LEN + 1);
    vault.insert_decoded(Credential::from_parts(1, "svc".into(), "user".into(), "pw".into(), None, Some(oversized), 0)).unwrap();
    assert!(matches!(serialize(&vault), Err(VaultError::FieldTooLarge { .. })));
}

#[test]
fn decoding_never_panics_on_arbitrary_or_truncated_input() {
    let valid = raw_blob(VAULT_VERSION, &[minimal_entry(1), minimal_entry(2)]);

    let mut candidates: Vec<Vec<u8>> = vec![Vec::new(), vec![0u8], vec![0xFF; 1], vec![0xFF; 3]];
    for cut in 0..=valid.len() {
        candidates.push(valid[..cut].to_vec());
    }
    for len in [1usize, 5, 13, 50, 200] {
        let mut data = vec![0u8; len];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data);
        candidates.push(data);
    }

    for data in candidates {
        let result = std::panic::catch_unwind(|| deserialize(&data));
        assert!(result.is_ok(), "deserialize panicked on input of length {}", data.len());
    }
}

// ---------------------------------------------------------------------
// Plaintext memory handling (Phase 3C hardening)
// ---------------------------------------------------------------------

#[test]
fn serialize_writes_into_a_single_exactly_sized_allocation() {
    // Mixed optional fields and lengths, so a growing Vec would almost
    // certainly end with spare capacity.
    let mut vault = Vault::new();
    for i in 0..37 {
        vault
            .add_credential(
                format!("svc-{i}"),
                "u".repeat(i),
                format!("pw-{}", "x".repeat(i * 3)),
                (i % 2 == 0).then(|| format!("https://example.test/{i}")),
                (i % 3 == 0).then(|| "n".repeat(i * 7)),
            )
            .unwrap();
    }
    let out = serialize(&vault).unwrap();
    assert_eq!(out.capacity(), out.len(), "serialize must not over-allocate or reallocate");
    // Still the same wire format.
    let back = deserialize(&out).unwrap();
    assert_eq!(back.len(), vault.len());
    for cred in vault.iter() {
        assert_eq!(back.get(cred.id()).unwrap(), cred);
    }
}

#[test]
fn serialize_rejects_oversized_vault_before_allocating() {
    let mut vault = Vault::new();
    vault.add_credential("svc", "u", "x".repeat(MAX_FIELD_LEN + 1), None, None).unwrap();
    assert!(matches!(serialize(&vault), Err(VaultError::FieldTooLarge { .. })));
}

#[test]
fn decoder_failure_after_a_decoded_password_is_reported_cleanly() {
    // One entry: valid password field, then a field with invalid UTF-8.
    let mut blob = Vec::new();
    blob.extend_from_slice(&VAULT_MAGIC);
    blob.extend_from_slice(&VAULT_VERSION.to_be_bytes());
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend_from_slice(&7u64.to_be_bytes());
    blob.extend_from_slice(&0i64.to_be_bytes());
    blob.push(3);
    for (tag, value) in [(3u8, &b"decoded-secret"[..]), (1, b"svc"), (2, &[0xFF, 0xFE][..])] {
        blob.push(tag);
        blob.extend_from_slice(&(value.len() as u16).to_be_bytes());
        blob.extend_from_slice(value);
    }
    assert!(matches!(deserialize(&blob), Err(VaultError::InvalidUtf8)));

    // Duplicate password tag after a decoded password.
    let mut dup = blob[..blob.len() - (1 + 2 + 2)].to_vec();
    dup.push(3);
    dup.extend_from_slice(&3u16.to_be_bytes());
    dup.extend_from_slice(b"two");
    assert!(matches!(deserialize(&dup), Err(VaultError::DuplicateField(3))));
}

#[test]
fn rejected_update_leaves_credential_unchanged() {
    let (mut vault, ids) = vault_with(1);
    let before = vault.get(ids[0]).unwrap().password().to_string();
    let update = CredentialUpdate::new().service("").password("new-secret").notes(Some("new-notes".into()));
    assert_eq!(vault.update_credential(ids[0], update), Err(VaultError::EmptyService));
    assert_eq!(vault.get(ids[0]).unwrap().password(), before);

    // A discarded (never applied) update, and a clone of one, drop cleanly.
    let update = CredentialUpdate::new().password("unused-secret");
    let copy = update.clone();
    drop(update);
    assert!(format!("{copy:?}").contains("<redacted>"));
    drop(copy);
    assert_eq!(vault.update_credential(999, CredentialUpdate::new().password("x")), Err(VaultError::NotFound(999)));
}
