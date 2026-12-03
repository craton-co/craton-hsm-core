// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
//! Regression tests for the access-control findings of the 2026-12 security
//! audit. Each test drives the C ABI the way an application would.
//!
//! NOTE: shares the global HSM instance — run with --test-threads=1.

use craton_hsm::pkcs11_abi::constants::*;
use craton_hsm::pkcs11_abi::functions::*;
use craton_hsm::pkcs11_abi::types::*;
use std::ptr;

mod common;

const SO_PIN: &[u8] = b"sopin123";
const USER_PIN: &[u8] = b"userpin1";
const P256_OID: [u8; 10] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

fn ensure_init() {
    let rv = C_Initialize(ptr::null_mut());
    assert!(rv == CKR_OK || rv == CKR_CRYPTOKI_ALREADY_INITIALIZED);
}

fn open_rw() -> CK_SESSION_HANDLE {
    let mut s = 0;
    let rv = C_OpenSession(
        0,
        CKF_RW_SESSION | CKF_SERIAL_SESSION,
        ptr::null_mut(),
        None,
        &mut s,
    );
    assert_eq!(rv, CKR_OK);
    s
}

fn login(s: CK_SESSION_HANDLE, user: CK_ULONG, pin: &[u8]) -> CK_RV {
    C_Login(s, user, pin.as_ptr() as *mut _, pin.len() as CK_ULONG)
}

/// Fresh token with SO and user PINs set; returns a R/W session logged in as user.
fn fresh_user_session() -> CK_SESSION_HANDLE {
    ensure_init();
    let label = [b' '; 32];
    let rv = C_InitToken(
        0,
        SO_PIN.as_ptr() as *mut _,
        SO_PIN.len() as CK_ULONG,
        label.as_ptr() as *mut _,
    );
    assert_eq!(rv, CKR_OK);
    let s = open_rw();
    assert_eq!(login(s, CKU_SO, SO_PIN), CKR_OK);
    assert_eq!(
        C_InitPIN(s, USER_PIN.as_ptr() as *mut _, USER_PIN.len() as CK_ULONG),
        CKR_OK
    );
    assert_eq!(C_Logout(s), CKR_OK);
    assert_eq!(login(s, CKU_USER, USER_PIN), CKR_OK);
    s
}

fn bool_attr(t: CK_ATTRIBUTE_TYPE, v: &CK_BBOOL) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        attr_type: t,
        p_value: v as *const _ as CK_VOID_PTR,
        value_len: 1,
    }
}

static T: CK_BBOOL = CK_TRUE;
static F: CK_BBOOL = CK_FALSE;

fn b(v: bool) -> &'static CK_BBOOL {
    if v {
        &T
    } else {
        &F
    }
}

/// Token AES-256 key with the given boolean attributes.
fn aes_key(s: CK_SESSION_HANDLE, flags: &[(CK_ATTRIBUTE_TYPE, bool)]) -> CK_OBJECT_HANDLE {
    let len = (32 as CK_ULONG).to_ne_bytes();
    let mut tmpl = vec![
        CK_ATTRIBUTE {
            attr_type: CKA_VALUE_LEN,
            p_value: len.as_ptr() as CK_VOID_PTR,
            value_len: len.len() as CK_ULONG,
        },
        bool_attr(CKA_TOKEN, &T),
    ];
    tmpl.extend(flags.iter().map(|&(t, v)| bool_attr(t, b(v))));
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_GEN,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let mut h = 0;
    let rv = C_GenerateKey(
        s,
        &mut mech,
        tmpl.as_mut_ptr(),
        tmpl.len() as CK_ULONG,
        &mut h,
    );
    assert_eq!(rv, CKR_OK, "C_GenerateKey");
    h
}

/// Token P-256 key pair; returns (public, private).
fn ec_pair(s: CK_SESSION_HANDLE) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    let mut pub_t = vec![
        CK_ATTRIBUTE {
            attr_type: CKA_EC_PARAMS,
            p_value: P256_OID.as_ptr() as CK_VOID_PTR,
            value_len: P256_OID.len() as CK_ULONG,
        },
        bool_attr(CKA_TOKEN, &T),
        bool_attr(CKA_VERIFY, &T),
    ];
    let mut priv_t = vec![
        bool_attr(CKA_TOKEN, &T),
        bool_attr(CKA_SIGN, &T),
        bool_attr(CKA_DERIVE, &T),
    ];
    let mut mech = CK_MECHANISM {
        mechanism: CKM_EC_KEY_PAIR_GEN,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let (mut pb, mut pv) = (0, 0);
    let rv = C_GenerateKeyPair(
        s,
        &mut mech,
        pub_t.as_mut_ptr(),
        pub_t.len() as CK_ULONG,
        priv_t.as_mut_ptr(),
        priv_t.len() as CK_ULONG,
        &mut pb,
        &mut pv,
    );
    assert_eq!(rv, CKR_OK, "C_GenerateKeyPair");
    (pb, pv)
}

fn object_exists(s: CK_SESSION_HANDLE, h: CK_OBJECT_HANDLE) -> bool {
    let mut size: CK_ULONG = 0;
    C_GetObjectSize(s, h, &mut size) == CKR_OK
}

/// Log the user out and return a fresh public session on the same token.
fn public_session(user_session: CK_SESSION_HANDLE) -> CK_SESSION_HANDLE {
    assert_eq!(C_Logout(user_session), CKR_OK);
    open_rw()
}

// ── Finding 1: C_InitToken must check the SO PIN before wiping anything ──

#[test]
fn wrong_so_pin_in_init_token_keeps_objects() {
    let s = fresh_user_session();
    let k = aes_key(s, &[(CKA_PRIVATE, false)]);
    let wrong = b"wrong999";
    let label = [b' '; 32];
    let rv = C_InitToken(
        0,
        wrong.as_ptr() as *mut _,
        wrong.len() as CK_ULONG,
        label.as_ptr() as *mut _,
    );
    assert_eq!(rv, CKR_PIN_INCORRECT);
    assert!(
        object_exists(s, k),
        "a rejected C_InitToken must not destroy objects"
    );
}

// ── Finding 4: private objects must not be usable without a user login ──

#[test]
fn public_session_cannot_wrap_private_key() {
    let s = fresh_user_session();
    let wrapping = aes_key(
        s,
        &[
            (CKA_PRIVATE, false),
            (CKA_WRAP, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    );
    let target = aes_key(s, &[(CKA_PRIVATE, true), (CKA_EXTRACTABLE, true)]);
    let p = public_session(s);
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let mut out = [0u8; 64];
    let mut len = out.len() as CK_ULONG;
    let rv = C_WrapKey(p, &mut mech, wrapping, target, out.as_mut_ptr(), &mut len);
    assert_ne!(rv, CKR_OK, "a public session wrapped a private key out");
}

#[test]
fn public_session_cannot_destroy_private_key() {
    let s = fresh_user_session();
    let k = aes_key(s, &[(CKA_PRIVATE, true)]);
    let p = public_session(s);
    assert_ne!(C_DestroyObject(p, k), CKR_OK);
    assert_eq!(login(p, CKU_USER, USER_PIN), CKR_OK);
    assert!(object_exists(p, k));
}

#[test]
fn public_session_cannot_digest_private_key() {
    let s = fresh_user_session();
    let k = aes_key(s, &[(CKA_PRIVATE, true), (CKA_SENSITIVE, false)]);
    let p = public_session(s);
    let mut mech = CK_MECHANISM {
        mechanism: CKM_SHA256,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    assert_eq!(C_DigestInit(p, &mut mech), CKR_OK);
    assert_ne!(C_DigestKey(p, k), CKR_OK);
}

#[test]
fn public_session_cannot_derive_from_private_key() {
    let s = fresh_user_session();
    let (_pubk, privk) = ec_pair(s);
    let p = public_session(s);
    // Any well-formed ECDH request: the login check must come first.
    let peer = [0x04u8; 65];
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        shared_data_len: 0,
        p_shared_data: ptr::null_mut(),
        public_data_len: peer.len() as CK_ULONG,
        p_public_data: peer.as_ptr() as *mut _,
    };
    let mut mech = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        p_parameter: &mut params as *mut _ as CK_VOID_PTR,
        parameter_len: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
    };
    let mut h = 0;
    let rv = C_DeriveKey(p, &mut mech, privk, ptr::null_mut(), 0, &mut h);
    assert_eq!(rv, CKR_USER_NOT_LOGGED_IN);
}

// ── Finding 5: the SO must not see or use the user's private objects ──

#[test]
fn so_session_cannot_sign_with_user_private_key() {
    let s = fresh_user_session();
    let (_pubk, privk) = ec_pair(s);
    assert_eq!(C_Logout(s), CKR_OK);
    assert_eq!(login(s, CKU_SO, SO_PIN), CKR_OK);
    let mut mech = CK_MECHANISM {
        mechanism: CKM_ECDSA_SHA256,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    assert_ne!(C_SignInit(s, &mut mech, privk), CKR_OK);
}

#[test]
fn so_session_cannot_find_user_private_objects() {
    let s = fresh_user_session();
    let _ = aes_key(s, &[(CKA_PRIVATE, true)]);
    assert_eq!(C_Logout(s), CKR_OK);
    assert_eq!(login(s, CKU_SO, SO_PIN), CKR_OK);
    let mut tmpl = [bool_attr(CKA_PRIVATE, &T)];
    assert_eq!(C_FindObjectsInit(s, tmpl.as_mut_ptr(), 1), CKR_OK);
    let mut found = [0 as CK_OBJECT_HANDLE; 8];
    let mut n: CK_ULONG = 0;
    assert_eq!(C_FindObjects(s, found.as_mut_ptr(), 8, &mut n), CKR_OK);
    assert_eq!(C_FindObjectsFinal(s), CKR_OK);
    assert_eq!(n, 0, "SO session listed private objects");
}

// ── Finding 6: C_SetOperationState must not swap the key ──

fn saved_sign_state(s: CK_SESSION_HANDLE, key: CK_OBJECT_HANDLE) -> Vec<u8> {
    let mut mech = CK_MECHANISM {
        mechanism: CKM_ECDSA_SHA256,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    assert_eq!(C_SignInit(s, &mut mech, key), CKR_OK);
    let mut len: CK_ULONG = 0;
    assert_eq!(C_GetOperationState(s, ptr::null_mut(), &mut len), CKR_OK);
    let mut blob = vec![0u8; len as usize];
    assert_eq!(C_GetOperationState(s, blob.as_mut_ptr(), &mut len), CKR_OK);
    blob
}

#[test]
fn set_operation_state_rejects_different_key() {
    let s = fresh_user_session();
    let (_a_pub, a_priv) = ec_pair(s);
    let (_b_pub, b_priv) = ec_pair(s);
    let mut blob = saved_sign_state(s, a_priv);
    let rv = C_SetOperationState(s, blob.as_mut_ptr(), blob.len() as CK_ULONG, 0, b_priv);
    assert_eq!(rv, CKR_KEY_CHANGED);
}

#[test]
fn set_operation_state_needs_login_for_private_key() {
    let s = fresh_user_session();
    let (_pubk, privk) = ec_pair(s);
    let mut blob = saved_sign_state(s, privk);
    assert_eq!(C_Logout(s), CKR_OK);
    let rv = C_SetOperationState(s, blob.as_mut_ptr(), blob.len() as CK_ULONG, 0, 0);
    assert_eq!(rv, CKR_USER_NOT_LOGGED_IN);
}

// ── Finding 7: CKA_TRUSTED / CKA_WRAP_WITH_TRUSTED cannot be bypassed ──

#[test]
fn user_cannot_mark_key_trusted() {
    let s = fresh_user_session();
    let len = (32 as CK_ULONG).to_ne_bytes();
    let mut tmpl = [
        CK_ATTRIBUTE {
            attr_type: CKA_VALUE_LEN,
            p_value: len.as_ptr() as CK_VOID_PTR,
            value_len: len.len() as CK_ULONG,
        },
        bool_attr(CKA_WRAP, &T),
        bool_attr(CKA_TRUSTED, &T),
    ];
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_GEN,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let mut h = 0;
    let rv = C_GenerateKey(
        s,
        &mut mech,
        tmpl.as_mut_ptr(),
        tmpl.len() as CK_ULONG,
        &mut h,
    );
    assert_eq!(rv, CKR_ATTRIBUTE_READ_ONLY);
}

#[test]
fn copy_cannot_clear_wrap_with_trusted() {
    let s = fresh_user_session();
    let k = aes_key(s, &[(CKA_EXTRACTABLE, true), (CKA_WRAP_WITH_TRUSTED, true)]);
    let mut tmpl = [bool_attr(CKA_WRAP_WITH_TRUSTED, &F)];
    let mut copy = 0;
    let rv = C_CopyObject(s, k, tmpl.as_mut_ptr(), 1, &mut copy);
    assert_eq!(rv, CKR_ATTRIBUTE_READ_ONLY);
}

// ── Finding 8: a digest that absorbed a key cannot be exported ──

#[test]
fn digest_key_state_is_unsaveable() {
    let s = fresh_user_session();
    let k = aes_key(s, &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, false)]);
    let mut mech = CK_MECHANISM {
        mechanism: CKM_SHA256,
        p_parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    assert_eq!(C_DigestInit(s, &mut mech), CKR_OK);
    assert_eq!(C_DigestKey(s, k), CKR_OK);
    let mut len: CK_ULONG = 0;
    assert_eq!(
        C_GetOperationState(s, ptr::null_mut(), &mut len),
        CKR_STATE_UNSAVEABLE
    );
}
