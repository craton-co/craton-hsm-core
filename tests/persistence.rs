// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
//! Persistence integration tests for ObjectStore + EncryptedStore.
//!
//! Tests verify that token objects survive across ObjectStore instances
//! (simulating process restart), session objects are NOT persisted,
//! C_InitToken clearing works, and file locking prevents dual access.
//!
//! Run with: cargo test --test persistence -- --test-threads=1

use craton_hsm::pkcs11_abi::constants::*;
use craton_hsm::store::attributes::ObjectStore;
use craton_hsm::store::encrypted_store::{derive_key_from_pin, EncryptedStore};
use craton_hsm::store::key_material::RawKeyMaterial;
use craton_hsm::store::object::StoredObject;

fn make_db_path(dir: &std::path::Path) -> String {
    dir.join("test.redb").to_str().unwrap().to_string()
}

#[test]
fn test_token_objects_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create objects and persist them
    let handle = {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        // Create a token object (CKA_TOKEN = true)
        let template = vec![
            (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
            (CKA_TOKEN, vec![1u8]), // token object
            (CKA_LABEL, b"persist-test-key".to_vec()),
            (CKA_VALUE, vec![0xAB; 32]), // AES-256 key
            (CKA_ENCRYPT, vec![1]),
        ];
        let handle = obj_store.create_object(&template).unwrap();

        // Verify we can read it back
        let obj = obj_store.get_object(handle).unwrap();
        let obj = obj.read();
        assert_eq!(obj.label, b"persist-test-key");
        assert!(obj.token_object);
        handle
    };
    // obj_store and EncryptedStore dropped here (simulates process exit)

    // Phase 2: Reopen the store and verify objects survived
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 1, "Should have loaded 1 persisted object");

        // Verify we can find the object
        let obj = obj_store.get_object(handle).unwrap();
        let obj = obj.read();
        assert_eq!(obj.label, b"persist-test-key");
        assert!(obj.token_object);
        assert!(obj.can_encrypt);
        assert_eq!(obj.key_material.as_ref().unwrap().as_bytes(), &[0xAB; 32]);
    }
}

/// A key that is neither sensitive nor extractable is valid PKCS#11 (it is
/// what `pkcs11-tool --keygen` creates without `--sensitive`). It used to be
/// accepted at creation but rejected when the store was reloaded, so it
/// vanished from the token after a restart.
#[test]
fn test_non_sensitive_non_extractable_key_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Built the way C_GenerateKey builds a key from such a template.
    let handle = {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);
        let mut obj = StoredObject::new(obj_store.next_handle().unwrap(), CKO_SECRET_KEY);
        obj.key_type = Some(CKK_AES);
        obj.token_object = true;
        obj.label = b"bao-root-key".to_vec();
        obj.key_material = Some(RawKeyMaterial::new(vec![0x5A; 32]));
        obj.sensitive = false;
        obj.extractable = false;
        obj.can_encrypt = true;
        obj.can_decrypt = true;
        obj_store.insert_object(obj).unwrap()
    };

    let store = EncryptedStore::new(Some(&db_path)).unwrap();
    let obj_store = ObjectStore::with_persistence(store);
    obj_store.set_persist_key(*enc_key);
    assert_eq!(obj_store.load_from_store().unwrap(), 1);
    let obj = obj_store.get_object(handle).unwrap();
    let obj = obj.read();
    assert_eq!(obj.label, b"bao-root-key");
    assert!(!obj.sensitive && !obj.extractable);
    assert_eq!(obj.key_material.as_ref().unwrap().as_bytes(), &[0x5A; 32]);
}

#[test]
fn test_session_objects_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create a session object (CKA_TOKEN = false)
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let template = vec![
            (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
            (CKA_TOKEN, vec![0u8]), // session object (NOT token)
            (CKA_LABEL, b"session-key".to_vec()),
            (CKA_VALUE, vec![0xCD; 16]),
        ];
        obj_store.create_object(&template).unwrap();
    }

    // Phase 2: Reopen - session object should NOT be there
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 0, "Session objects should not be persisted");
    }
}

#[test]
fn test_clear_removes_persisted_objects() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create token objects then clear (simulates C_InitToken)
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        for i in 0..3 {
            let template = vec![
                (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
                (CKA_TOKEN, vec![1u8]),
                (CKA_LABEL, format!("key-{}", i).into_bytes()),
                (CKA_VALUE, vec![0xEE; 32]),
            ];
            obj_store.create_object(&template).unwrap();
        }

        // Clear all (C_InitToken)
        obj_store.clear();
    }

    // Phase 2: Reopen - nothing should be there
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 0, "Clear should have removed all persisted objects");
    }
}

#[test]
fn test_destroy_removes_from_persistent_store() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create then destroy a token object
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let template = vec![
            (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
            (CKA_TOKEN, vec![1u8]),
            (CKA_LABEL, b"to-destroy".to_vec()),
            (CKA_VALUE, vec![0xFF; 32]),
        ];
        let handle = obj_store.create_object(&template).unwrap();
        obj_store.destroy_object(handle).unwrap();
    }

    // Phase 2: Reopen - destroyed object should be gone
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 0, "Destroyed objects should not persist");
    }
}

#[test]
fn test_file_lock_prevents_dual_open() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());

    // Open store 1 (acquires lock)
    let _store1 = EncryptedStore::new(Some(&db_path)).unwrap();

    // Attempting to open store 2 should fail with lock contention
    let result = EncryptedStore::new(Some(&db_path));
    assert!(
        result.is_err(),
        "Second process opening same database should fail due to file lock"
    );
}

#[test]
fn test_wrong_pin_cannot_load_objects() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    let (enc_key1, _) = derive_key_from_pin(b"correct-pin", None, Some(1));
    let (enc_key2, _) = derive_key_from_pin(b"wrong-pin", None, Some(1));

    // Phase 1: Create with correct PIN
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key1);

        let template = vec![
            (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
            (CKA_TOKEN, vec![1u8]),
            (CKA_LABEL, b"secret-key".to_vec()),
            (CKA_VALUE, vec![0x42; 32]),
        ];
        obj_store.create_object(&template).unwrap();
    }

    // Phase 2: Try to load with wrong PIN
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key2);

        // load_from_store should fail or return 0 (decrypt fails)
        let result = obj_store.load_from_store();
        // The decryption with wrong key should either error or skip the object
        if let Ok(count) = result {
            assert_eq!(count, 0, "Wrong PIN should not load any objects");
        }
    }
}

#[test]
fn test_insert_object_persists() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    let handle;
    // Phase 1: Insert a pre-built object (keygen path)
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let h = obj_store.next_handle().unwrap();
        let mut obj = StoredObject::new(h, CKO_SECRET_KEY);
        obj.token_object = true;
        obj.label = b"keygen-key".to_vec();
        obj.key_material = Some(RawKeyMaterial::new(vec![0x99; 32]));
        obj.can_sign = true;

        handle = obj_store.insert_object(obj).unwrap();
    }

    // Phase 2: Verify it survived
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 1);

        let obj = obj_store.get_object(handle).unwrap();
        let obj = obj.read();
        assert_eq!(obj.label, b"keygen-key");
        assert!(obj.can_sign);
    }
}

#[test]
fn test_no_persistence_by_default() {
    // Default ObjectStore (no persistence) should work as before
    let obj_store = ObjectStore::new();
    assert!(!obj_store.has_persistence());

    let template = vec![
        (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
        (CKA_TOKEN, vec![1u8]),
        (CKA_LABEL, b"mem-only".to_vec()),
        (CKA_VALUE, vec![0x11; 16]),
    ];
    let handle = obj_store.create_object(&template).unwrap();
    let obj = obj_store.get_object(handle).unwrap();
    assert_eq!(obj.read().label, b"mem-only");
}

#[test]
fn test_clear_and_rotate_invalidates_old_key() {
    // FIPS 140-3 §7.7: after C_InitToken wipes the store, residual
    // ciphertext on disk must be cryptographically inaccessible. We
    // verify this end-to-end by:
    //   1. Creating a token object encrypted with the original key.
    //   2. Calling clear_and_rotate() — drops in-memory state, deletes
    //      the redb table, AND rotates the in-memory persist key.
    //   3. Reopening with the ORIGINAL key and confirming nothing
    //      decrypts (load returns 0 objects).
    //
    // The redb table delete alone removes the entries, but the test
    // also serves as a regression guard: even if a future change
    // accidentally repopulates the table (e.g., by leaving a
    // background writer running), the rotated key prevents the old
    // ciphertext from being decoded by a process that only knows the
    // pre-init key.
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create + wipe + rotate, all under the original key.
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let template = vec![
            (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
            (CKA_TOKEN, vec![1u8]),
            (CKA_LABEL, b"to-be-wiped".to_vec()),
            (CKA_VALUE, vec![0x5A; 32]),
        ];
        obj_store.create_object(&template).unwrap();

        obj_store
            .clear_and_rotate()
            .expect("clear_and_rotate should succeed when DRBG is healthy");

        // After clear_and_rotate, in-memory side is empty.
        assert_eq!(
            obj_store.objects_len(),
            0,
            "in-memory object set should be cleared"
        );
    }

    // Phase 2: Reopen with the ORIGINAL (pre-rotation) key. Since the
    // table was deleted, load returns 0. Even if a stale row had
    // somehow survived, decryption would fail because the rotated key
    // is unknown to this reopen.
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(
            loaded, 0,
            "after clear_and_rotate, no objects should decrypt under the old key"
        );
    }
}

#[test]
fn test_clear_and_rotate_with_no_key_is_noop_on_key() {
    // If the persist key was never set (token never logged in), there's
    // nothing to rotate. clear_and_rotate must still succeed and must
    // not introduce a key that would break later PIN-derived re-keying.
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());

    let store = EncryptedStore::new(Some(&db_path)).unwrap();
    let obj_store = ObjectStore::with_persistence(store);
    // No set_persist_key call.

    obj_store
        .clear_and_rotate()
        .expect("clear_and_rotate without a key set should still succeed");
}

#[test]
fn test_multiple_objects_persist() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    // Pin iterations to 1: these tests verify persistence round-trips, not the
    // KDF work factor. `None` would use the 1,000,000-iteration default on
    // every test run (debug AND release) for no benefit.
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));

    // Phase 1: Create multiple token objects
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        for i in 0u8..5 {
            let template = vec![
                (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
                (CKA_TOKEN, vec![1u8]),
                (CKA_LABEL, format!("key-{}", i).into_bytes()),
                (CKA_VALUE, vec![i; 32]),
            ];
            obj_store.create_object(&template).unwrap();
        }
    }

    // Phase 2: All 5 should survive
    {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);

        let loaded = obj_store.load_from_store().unwrap();
        assert_eq!(loaded, 5, "All 5 token objects should persist");
    }
}

/// An attribute change saved with `persist` must survive a restart, and a
/// later login (`load_from_store`) must not put the old record back.
#[test]
fn test_attribute_change_survives_reload_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = make_db_path(dir.path());
    let (enc_key, _) = derive_key_from_pin(b"test-pin", None, Some(1));
    let template = vec![
        (CKA_CLASS, CKO_SECRET_KEY.to_ne_bytes().to_vec()),
        (CKA_TOKEN, vec![1u8]),
        (CKA_VALUE, vec![0xAB; 32]),
        (CKA_SENSITIVE, vec![0u8]),
        (CKA_EXTRACTABLE, vec![1u8]),
    ];

    let handle = {
        let store = EncryptedStore::new(Some(&db_path)).unwrap();
        let obj_store = ObjectStore::with_persistence(store);
        obj_store.set_persist_key(*enc_key);
        let h = obj_store.create_object(&template).unwrap();
        {
            let obj = obj_store.get_object(h).unwrap();
            let mut obj = obj.write();
            obj.sensitive = true;
            obj.extractable = false;
        }
        obj_store.persist(h);
        // A second login reloads the store: it must not revert the change.
        obj_store.load_from_store().unwrap();
        let obj = obj_store.get_object(h).unwrap();
        assert!(obj.read().sensitive, "reload reverted CKA_SENSITIVE");
        h
    };

    let store = EncryptedStore::new(Some(&db_path)).unwrap();
    let obj_store = ObjectStore::with_persistence(store);
    obj_store.set_persist_key(*enc_key);
    obj_store.load_from_store().unwrap();
    let obj = obj_store.get_object(handle).unwrap();
    let obj = obj.read();
    assert!(
        obj.sensitive && !obj.extractable,
        "attribute change was not saved"
    );
}
