// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
#![deny(unsafe_op_in_unsafe_fn)]
// PKCS#11 C ABI exports — all exported functions with #[no_mangle].
// Every function uses catch_unwind at the FFI boundary to prevent panics
// from crossing into C code (undefined behavior).
//
// # Safety — Unsafe Code in This Module
//
// All unsafe code in this module falls into a small number of patterns,
// all at the PKCS#11 C ABI boundary. No unsafe exists in crypto paths.
//
// **Pattern 1 — Dereferencing caller-provided output pointers:**
//   `unsafe { *p_info = info; }` or `unsafe { *pul_count = n; }`
//   SAFETY: The PKCS#11 spec requires the caller to provide valid, aligned,
//   writable pointers for output parameters. Null checks are performed where
//   specified by the spec. The function signature guarantees size/alignment.
//
// **Pattern 2 — Constructing slices from (pointer, length) pairs:**
//   `unsafe { slice::from_raw_parts(ptr, len) }` / `from_raw_parts_mut`
//   SAFETY: The PKCS#11 caller is required to provide a valid buffer of at
//   least `len` bytes. Null pointer checks are done before slice construction.
//   The resulting slice borrows for the duration of the function call only.
//
// **Pattern 3 — Reading CK_MECHANISM through a raw pointer:**
//   `unsafe { (*p_mechanism).mechanism }`
//   SAFETY: p_mechanism is checked for null before dereferencing. The caller
//   must provide a valid, aligned CK_MECHANISM struct per PKCS#11 spec.
//
// **Pattern 4 — Casting CK_C_INITIALIZE_ARGS pointer:**
//   `unsafe { &*(p_init_args as *const CK_C_INITIALIZE_ARGS) }`
//   SAFETY: Only performed after null check. The caller must pass a valid
//   CK_C_INITIALIZE_ARGS struct or NULL per PKCS#11 §5.10.
//
// **Pattern 5 — Multi-field struct dereference in extract_mechanism_param:**
//   `unsafe { let mech = &*p_mechanism; ... slice::from_raw_parts(...) }`
//   SAFETY: p_mechanism validity ensured by Pattern 3 guard. The p_parameter
//   field and parameter_len are checked before slice construction.
//
// **Pattern 6 — Dual output pointer dereference in C_GenerateKeyPair:**
//   `unsafe { *ph_public_key = pub_handle; *ph_private_key = priv_handle; }`
//   SAFETY: Both output pointers are checked for null at function entry.
//   The caller must provide valid, aligned, writable CK_OBJECT_HANDLE pointers.
//
// Total: 43 unsafe blocks (41 in this file, 2 in mlock.rs), plus the
// register-only inline asm in crypto/vector_scrub.rs.

use std::cell::RefCell;
use std::panic::catch_unwind;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use crate::audit::log::{AuditOperation, AuditResult};
use crate::core::HsmCore;
use crate::crypto::backend::CryptoBackend;
use crate::crypto::encrypt::{GCM_IV_LEN, GCM_TAG_LEN};
use crate::crypto::vector_scrub::ScrubOnDrop;
use crate::crypto::{approved_services, derive, mechanisms, pairwise_test, pqc, sign};
use crate::error::{HsmError, HsmResult};
use crate::pkcs11_abi::constants::*;
use crate::pkcs11_abi::types::*;
use crate::session::session::{ActiveOperation, FindContext, Session};
use crate::store::key_material::RawKeyMaterial;
use crate::store::object::StoredObject;
use zeroize::Zeroizing;

/// Global singleton — PKCS#11 §5.10 requires exactly one `C_Initialize` / `C_Finalize`
/// pair per process. Uses `Mutex<Option<...>>` so `C_Finalize` can reset the state,
/// allowing a subsequent `C_Initialize` to succeed (required by PKCS#11 spec).
///
/// Uses `parking_lot::Mutex` for lower uncontended overhead (spin-then-park
/// instead of immediate syscall). No poisoning — panics are caught by `catch_unwind`.
static HSM: parking_lot::Mutex<Option<Arc<HsmCore>>> = parking_lot::Mutex::new(None);
static POST_FAILED: AtomicBool = AtomicBool::new(false);

/// Generation counter — bumped on every C_Initialize / C_Finalize to invalidate
/// thread-local caches of the HSM reference.
static HSM_GENERATION: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Thread-local cache of the HSM Arc to avoid mutex lock on every C_* call.
    /// Stores (Arc<HsmCore>, generation) — invalidated when generation changes.
    static CACHED_HSM: RefCell<Option<(Arc<HsmCore>, u64)>> = const { RefCell::new(None) };
}
/// Maximum bytes that multi-part Update functions may accumulate before
/// returning CKR_DATA_LEN_RANGE.  64 MiB is generous for any realistic
/// HSM workload while still bounding memory consumption.
const MAX_MULTIPART_ACCUMULATION: usize = 64 * 1024 * 1024;
/// Maximum PIN length in bytes. Defense-in-depth bound to prevent
/// `slice::from_raw_parts` with a caller-supplied length that exceeds
/// the actual allocation. 256 bytes is far above any realistic PIN.
const MAX_PIN_BYTES: usize = 256;
/// Maximum single-shot data buffer (encrypt/decrypt/sign/verify input).
/// Same as multi-part bound — 64 MiB.
const MAX_SINGLE_BUFFER: usize = 64 * 1024 * 1024;
/// Maximum number of attributes in a template. Defense-in-depth bound
/// to prevent `slice::from_raw_parts` with a caller-supplied count that
/// exceeds the actual allocation. 256 attributes is far above any
/// realistic PKCS#11 template.
const MAX_TEMPLATE_ATTRS: usize = 256;
/// Maximum size of a single attribute value in bytes. Defense-in-depth
/// bound to prevent `slice::from_raw_parts` with a bogus `value_len`
/// that exceeds the actual allocation. 64 KiB is far above any
/// realistic PKCS#11 attribute (RSA-4096 modulus is 512 bytes, PQC
/// keys are a few KiB).
const MAX_ATTR_VALUE_LEN: usize = 64 * 1024;
/// Maximum number of object handles returned in a single C_FindObjects call.
/// Defense-in-depth bound to prevent `slice::from_raw_parts_mut` with a
/// caller-supplied max_count that exceeds the actual allocation, and to
/// avoid u64→usize truncation surprises on 32-bit targets. Callers needing
/// more results can simply call C_FindObjects again.
const MAX_FIND_OBJECTS_PER_CALL: usize = 65_536;
/// Operation type tags for C_GetOperationState / C_SetOperationState serialization.
const OP_TYPE_ENCRYPT: u8 = 0;
const OP_TYPE_DECRYPT: u8 = 1;
const OP_TYPE_SIGN: u8 = 2;
const OP_TYPE_VERIFY: u8 = 3;
const OP_TYPE_DIGEST: u8 = 4;
/// PID recorded at C_Initialize time; used for fork detection on Unix.
static INIT_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Get the current process ID (portable).
fn current_pid() -> u32 {
    #[cfg(unix)]
    {
        (unsafe { libc::getpid() }) as u32
    }
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Fork detection unavailable on this platform (e.g., WASM).
        // PID 0 disables the init_pid != current_pid() check in get_hsm().
        use std::sync::Once;
        static WARN_ONCE: Once = Once::new();
        WARN_ONCE.call_once(|| {
            tracing::warn!("Fork detection unavailable: unsupported platform (not unix/windows)");
        });
        0
    }
}

/// Check if FIPS POST (or conditional self-test) has failed.
/// Used by integration tests to verify error state behavior.
pub fn is_post_failed() -> bool {
    POST_FAILED.load(Ordering::Acquire)
}

fn get_hsm() -> Result<Arc<HsmCore>, CK_RV> {
    if POST_FAILED.load(Ordering::Acquire) {
        return Err(CKR_GENERAL_ERROR);
    }

    // Fork detection: if the current PID differs from the PID at init time,
    // this process is a fork child that inherited stale state.
    // PKCS#11 §5.10: the child must call C_Initialize before using the library.
    let init_pid = INIT_PID.load(Ordering::Acquire);
    if init_pid != 0 && init_pid != current_pid() {
        let _ = CACHED_HSM.try_with(|c| *c.borrow_mut() = None);
        tracing::error!(
            "Fork detected: initialized in PID {} but running in PID {}. \
             The child process must call C_Initialize.",
            init_pid,
            current_pid()
        );
        return Err(CKR_CRYPTOKI_NOT_INITIALIZED);
    }

    // Fast path: check thread-local cache (avoids mutex lock on every C_* call).
    //
    // `try_with`, not `with`: pkcs11-provider calls C_Finalize (and other
    // C_* functions) from OpenSSL exit-time cleanup, after this thread's
    // thread-locals are destroyed. `with` would panic there; the cache is
    // only an optimisation, so fall through to the slow path instead.
    let current_gen = HSM_GENERATION.load(Ordering::Acquire);
    let cached = CACHED_HSM
        .try_with(|c| {
            let borrow = c.borrow();
            if let Some((ref arc, gen)) = *borrow {
                if gen == current_gen {
                    return Some(arc.clone());
                }
            }
            None
        })
        .ok()
        .flatten();
    if let Some(hsm) = cached {
        return Ok(hsm);
    }

    // Slow path: lock mutex, clone Arc, cache in TLS.
    let guard = HSM.lock();
    let hsm = guard
        .as_ref()
        .cloned()
        .ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let _ = CACHED_HSM.try_with(|c| {
        *c.borrow_mut() = Some((hsm.clone(), current_gen));
    });
    Ok(hsm)
}

/// Helper: convert HsmError to CK_RV
fn err_to_rv(e: HsmError) -> CK_RV {
    e.into()
}

/// Best-effort recovery of a stored key's size in bits, used by the FIPS
/// approved-services key-size enforcement.  Returns None when the object's
/// size is not encoded in a directly usable form (e.g. raw EC private keys).
/// Record the creating session on an object inserted by `C_*` so that a
/// session object dies with its session (PKCS#11 §5.6.2).
fn set_creator_session(hsm: &HsmCore, handle: CK_OBJECT_HANDLE, session: CK_SESSION_HANDLE) {
    if let Ok(obj) = hsm.object_store.get_object(handle) {
        obj.write().session_handle = Some(session);
    }
}

/// PKCS#11 §5.6.2 / §5.6.3: destroy the session objects of every closed session.
fn destroy_closed_session_objects(hsm: &HsmCore) {
    hsm.object_store
        .destroy_session_objects(|h| !hsm.session_manager.is_open(h));
}

/// PKCS#11 §4.10: an operation on a CKA_ALWAYS_AUTHENTICATE key needs a
/// C_Login(CKU_CONTEXT_SPECIFIC) after its *Init. Without it, end the matching
/// operation(s) and return CKR_USER_NOT_LOGGED_IN.
fn enforce_context_login(
    hsm: &HsmCore,
    sess: &mut Session,
    is_kind: fn(&ActiveOperation) -> bool,
) -> Result<(), CK_RV> {
    if sess.context_authenticated {
        return Ok(());
    }
    let mut denied = false;
    for slot in [&mut sess.active_operation, &mut sess.active_sign_verify] {
        if slot
            .as_ref()
            .is_some_and(|op| is_kind(op) && op_needs_context_login(hsm, op))
        {
            *slot = None;
            denied = true;
        }
    }
    if denied {
        Err(CKR_USER_NOT_LOGGED_IN)
    } else {
        Ok(())
    }
}

/// Whether `op` uses a key with CKA_ALWAYS_AUTHENTICATE set.
fn op_needs_context_login(hsm: &HsmCore, op: &ActiveOperation) -> bool {
    let (key, cached) = match op {
        ActiveOperation::Sign {
            key_handle,
            cached_object,
            ..
        }
        | ActiveOperation::SignRecover {
            key_handle,
            cached_object,
            ..
        }
        | ActiveOperation::Decrypt {
            key_handle,
            cached_object,
            ..
        } => (*key_handle, cached_object),
        _ => return false,
    };
    match cached {
        Some(obj) => obj.read().always_authenticate(),
        // Restored by C_SetOperationState: look the key up.
        None => hsm
            .object_store
            .get_object(key)
            .is_ok_and(|obj| obj.read().always_authenticate()),
    }
}

fn stored_key_bits(obj: &StoredObject) -> Option<u32> {
    if let Some(bits) = obj.modulus_bits {
        return Some(bits as u32);
    }
    if let Some(bytes) = obj.value_len {
        return Some((bytes as u32).saturating_mul(8));
    }
    None
}

/// Parse CK_RSA_PKCS_OAEP_PARAMS mechanism parameter into internal encoding [hash_id, label...].
fn parse_oaep_params(p_mechanism: CK_MECHANISM_PTR) -> Result<Vec<u8>, CK_RV> {
    let mech = unsafe { &*p_mechanism };
    if mech.p_parameter.is_null() || mech.parameter_len == 0 {
        return Ok(vec![1u8]);
    }
    let param_len = mech.parameter_len as usize;
    if param_len == std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>() {
        let p =
            unsafe { std::ptr::read_unaligned(mech.p_parameter as *const CK_RSA_PKCS_OAEP_PARAMS) };
        let hash_alg = p.hash_alg;
        let mgf = p.mgf;
        let source = p.source;
        let p_source_data = p.p_source_data;
        let source_data_len = p.source_data_len;
        let hash_id = match hash_alg {
            CKM_SHA_1 => {
                tracing::error!("RSA-OAEP with SHA-1 is rejected — use SHA-256 or stronger");
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            CKM_SHA256 => 1u8,
            CKM_SHA384 => 2u8,
            CKM_SHA512 => 3u8,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        let expected_mgf = match hash_alg {
            CKM_SHA256 => CKG_MGF1_SHA256,
            CKM_SHA384 => CKG_MGF1_SHA384,
            CKM_SHA512 => CKG_MGF1_SHA512,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        if mgf != expected_mgf {
            tracing::error!(
                "RSA-OAEP: MGF1 ({:#x}) does not match hashAlg ({:#x})",
                mgf,
                expected_mgf
            );
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        let label = if source_data_len > 0 {
            if source != CKZ_DATA_SPECIFIED {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            copy_param_buffer(p_source_data as CK_BYTE_PTR, source_data_len)?
        } else {
            if source != 0 && source != CKZ_DATA_SPECIFIED {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Vec::new()
        };
        let mut encoded = Vec::with_capacity(1 + label.len());
        encoded.push(hash_id);
        encoded.extend_from_slice(&label);
        Ok(encoded)
    } else if param_len >= std::mem::size_of::<CK_ULONG>() {
        let hash_mech = CK_ULONG::from_ne_bytes(
            match unsafe {
                slice::from_raw_parts(
                    mech.p_parameter as *const u8,
                    std::mem::size_of::<CK_ULONG>(),
                )
            }
            .try_into()
            {
                Ok(b) => b,
                Err(_) => return Err(CKR_MECHANISM_PARAM_INVALID),
            },
        );
        let hash_id = match hash_mech {
            CKM_SHA_1 => return Err(CKR_MECHANISM_PARAM_INVALID),
            CKM_SHA256 => 1u8,
            CKM_SHA384 => 2u8,
            CKM_SHA512 => 3u8,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        Ok(vec![hash_id])
    } else {
        Err(CKR_MECHANISM_PARAM_INVALID)
    }
}

fn decode_oaep_param(param: &[u8]) -> Result<(crate::crypto::sign::OaepHash, &[u8]), CK_RV> {
    use crate::crypto::sign::OaepHash;
    if param.is_empty() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    let hash = match param[0] {
        1 => OaepHash::Sha256,
        2 => OaepHash::Sha384,
        3 => OaepHash::Sha512,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
    };
    let label = &param[1..];
    Ok((hash, label))
}

/// Parsed `CKM_ECDH1_DERIVE` / `CKM_ECDH1_COFACTOR_DERIVE` parameters.
struct EcdhDeriveParams {
    /// KDF from `CK_ECDH1_DERIVE_PARAMS`, or `None` for the legacy form in
    /// which the mechanism parameter is the bare peer public key. The legacy
    /// form keeps the backend-specific derivation of earlier releases so
    /// that existing callers keep deriving the same keys.
    kdf: Option<CK_EC_KDF_TYPE>,
    shared_data: Vec<u8>,
    /// Peer public key as a raw SEC1 point (DER wrapper, if any, removed).
    public_data: Vec<u8>,
}

/// Parse the ECDH mechanism parameter.
///
/// A parameter whose length is exactly `sizeof(CK_ECDH1_DERIVE_PARAMS)` is
/// read as that struct, per PKCS#11. Any other length is treated as the
/// legacy bare peer point. The two cannot collide: the struct is 20, 28 or
/// 40 bytes depending on platform, and no raw or DER-wrapped P-256/P-384
/// point has one of those lengths.
///
/// SAFETY: caller must ensure `p_mechanism` is a valid, non-null pointer.
fn parse_ecdh1_derive_params(p_mechanism: CK_MECHANISM_PTR) -> Result<EcdhDeriveParams, CK_RV> {
    let mech = unsafe { &*p_mechanism };
    let (kdf, shared_data, public_data) = if !mech.p_parameter.is_null()
        && mech.parameter_len as usize == std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>()
    {
        // The caller's buffer carries no alignment guarantee.
        let params =
            unsafe { std::ptr::read_unaligned(mech.p_parameter as *const CK_ECDH1_DERIVE_PARAMS) };
        let shared_data = copy_param_buffer(params.p_shared_data, params.shared_data_len)?;
        let public_data = copy_param_buffer(params.p_public_data, params.public_data_len)?;
        (Some(params.kdf), shared_data, public_data)
    } else {
        (None, Vec::new(), extract_mechanism_param(p_mechanism))
    };
    if public_data.is_empty() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // PKCS#11 allows the peer public key as either a raw point or the
    // DER-encoded ECPoint read from another token's CKA_EC_POINT.
    let public_data = crate::store::ec_point::decode(&public_data).to_vec();
    Ok(EcdhDeriveParams {
        kdf,
        shared_data,
        public_data,
    })
}

/// Parse the `CKM_AES_GCM` mechanism parameter into the form kept in the
/// session's `mechanism_param`.
///
/// A parameter whose length is exactly `sizeof(CK_GCM_PARAMS)` (current
/// layout, or the pre-errata v2.40 layout without `ulIvBits`) is read as that
/// struct, per PKCS#11: the caller supplies the IV and AAD, and the
/// ciphertext is `ciphertext || tag`. The result is encoded as
/// `iv (12 bytes) || aad`.
///
/// Any other parameter selects the legacy Craton mode, returned as an empty
/// vector: the token generates the nonce and the ciphertext is
/// `nonce || ciphertext || tag`. The two cannot collide: the structs are
/// 20–48 bytes depending on platform, and legacy callers pass nothing or a
/// bare 12-byte IV that was ignored.
///
/// SAFETY: caller must ensure `p_mechanism` is a valid, non-null pointer.
fn parse_gcm_params(p_mechanism: CK_MECHANISM_PTR) -> Result<Vec<u8>, CK_RV> {
    let mech = unsafe { &*p_mechanism };
    if mech.p_parameter.is_null() {
        return Ok(Vec::new());
    }
    // The caller's buffer carries no alignment guarantee.
    let (p_iv, iv_len, p_aad, aad_len, tag_bits) = if mech.parameter_len as usize
        == std::mem::size_of::<CK_GCM_PARAMS>()
    {
        let p = unsafe { std::ptr::read_unaligned(mech.p_parameter as *const CK_GCM_PARAMS) };
        (p.p_iv, p.iv_len, p.p_aad, p.aad_len, p.tag_bits)
    } else if mech.parameter_len as usize == std::mem::size_of::<CK_GCM_PARAMS_V240>() {
        let p = unsafe { std::ptr::read_unaligned(mech.p_parameter as *const CK_GCM_PARAMS_V240) };
        (p.p_iv, p.iv_len, p.p_aad, p.aad_len, p.tag_bits)
    } else {
        return Ok(Vec::new());
    };
    if tag_bits as usize != GCM_TAG_LEN * 8 || iv_len as usize != GCM_IV_LEN {
        tracing::error!(
            "CKM_AES_GCM: unsupported CK_GCM_PARAMS (ulIvLen={}, ulTagBits={}); \
             only a 96-bit IV and 128-bit tag are supported",
            iv_len,
            tag_bits
        );
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    let mut encoded = copy_param_buffer(p_iv, iv_len)?;
    encoded.extend_from_slice(&copy_param_buffer(p_aad, aad_len)?);
    Ok(encoded)
}

/// Resolve a PKCS#11 v3.2 PQC key-pair-generation mechanism
/// (`CKM_ML_DSA_KEY_PAIR_GEN`, ...) to the vendor mechanism for the
/// `CKA_PARAMETER_SET` given in the public (or private) key template. Other
/// mechanisms are returned unchanged.
fn resolve_pqc_keypair_gen_mechanism(
    mechanism: CK_MECHANISM_TYPE,
    pub_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    priv_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<CK_MECHANISM_TYPE, CK_RV> {
    if !matches!(
        mechanism,
        CKM_ML_KEM_KEY_PAIR_GEN | CKM_ML_DSA_KEY_PAIR_GEN | CKM_SLH_DSA_KEY_PAIR_GEN
    ) {
        return Ok(mechanism);
    }
    let parameter_set = read_ulong_attr(pub_template, CKA_PARAMETER_SET)
        .or_else(|| read_ulong_attr(priv_template, CKA_PARAMETER_SET))
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    pqc::mechanism_for_parameter_set(mechanism, parameter_set).ok_or(CKR_ATTRIBUTE_VALUE_INVALID)
}

/// Resolve `CKM_ML_DSA` / `CKM_SLH_DSA` (PKCS#11 v3.2) to the vendor
/// mechanism for the parameter set of `key`, after validating the optional
/// `CK_SIGN_ADDITIONAL_CONTEXT`. Other mechanisms are returned unchanged.
///
/// Signing is deterministic with an empty context string, so a non-empty
/// context or `CKH_HEDGE_REQUIRED` is refused rather than silently ignored.
///
/// SAFETY: caller must ensure `p_mechanism` is a valid, non-null pointer.
fn resolve_pqc_sign_mechanism(
    hsm: &HsmCore,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> Result<CK_MECHANISM_TYPE, CK_RV> {
    let mech = unsafe { &*p_mechanism };
    let expected_key_type = match mech.mechanism {
        CKM_ML_DSA => CKK_ML_DSA,
        CKM_SLH_DSA => CKK_SLH_DSA,
        other => return Ok(other),
    };
    if !mech.p_parameter.is_null() && mech.parameter_len != 0 {
        if mech.parameter_len as usize != std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        // The caller's buffer carries no alignment guarantee.
        let params = unsafe {
            std::ptr::read_unaligned(mech.p_parameter as *const CK_SIGN_ADDITIONAL_CONTEXT)
        };
        if params.hedge_variant == CKH_HEDGE_REQUIRED
            || params.hedge_variant > CKH_DETERMINISTIC_REQUIRED
            || params.context_len != 0
        {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
    }
    let obj = hsm
        .object_store
        .get_object(key)
        .map_err(|_| CKR_KEY_HANDLE_INVALID)?;
    let obj = obj.read();
    if obj.key_type != Some(expected_key_type) {
        return Err(CKR_KEY_TYPE_INCONSISTENT);
    }
    obj.parameter_set()
        .and_then(|ps| pqc::mechanism_for_parameter_set(mech.mechanism, ps))
        .ok_or(CKR_KEY_TYPE_INCONSISTENT)
}

/// PKCS#11 v3.2 §5.1.6: a key whose type or class does not fit the mechanism
/// is refused with `CKR_KEY_TYPE_INCONSISTENT`, which ranks above
/// `CKR_KEY_FUNCTION_NOT_PERMITTED`, so callers run this before the usage check.
/// `private_side` is true for sign, sign-recover, decrypt, unwrap and derive.
pub fn check_key_for_mechanism(
    mechanism: CK_MECHANISM_TYPE,
    obj: &StoredObject,
    private_side: bool,
) -> Result<(), CK_RV> {
    let expected = match mechanism {
        m if sign::is_pss_mechanism(m) => CKK_RSA,
        CKM_RSA_PKCS | CKM_SHA256_RSA_PKCS | CKM_SHA384_RSA_PKCS | CKM_SHA512_RSA_PKCS
        | CKM_RSA_PKCS_OAEP => CKK_RSA,
        m if sign::is_ecdsa_mechanism(m) => CKK_EC,
        CKM_ECDH1_DERIVE | CKM_ECDH1_COFACTOR_DERIVE => CKK_EC,
        CKM_EDDSA => CKK_EC_EDWARDS,
        m if pqc::is_ml_dsa_mechanism(m) => CKK_ML_DSA,
        m if pqc::is_slh_dsa_mechanism(m) => CKK_SLH_DSA,
        m if mechanisms::is_kem_mechanism(m) => CKK_ML_KEM,
        CKM_AES_GCM | CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_CTR | CKM_AES_KEY_WRAP
        | CKM_AES_KEY_WRAP_KWP => CKK_AES,
        // Hybrid and any mechanism not listed here: unchanged behaviour.
        _ => return Ok(()),
    };
    let expected_class = if expected == CKK_AES {
        CKO_SECRET_KEY
    } else if private_side {
        CKO_PRIVATE_KEY
    } else {
        CKO_PUBLIC_KEY
    };
    if obj.key_type != Some(expected) || obj.class != expected_class {
        return Err(CKR_KEY_TYPE_INCONSISTENT);
    }
    Ok(())
}

/// Copy a caller-owned `(pointer, length)` buffer out of a mechanism
/// parameter struct.
fn copy_param_buffer(ptr: CK_BYTE_PTR, len: CK_ULONG) -> Result<Vec<u8>, CK_RV> {
    let len = len as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() || len > MAX_SINGLE_BUFFER {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // SAFETY: non-null and bounded; validity of the caller's buffer for
    // `len` bytes is the caller's PKCS#11 contract.
    Ok(unsafe { slice::from_raw_parts(ptr as *const u8, len) }.to_vec())
}

// ============================================================================
// Core library functions
// ============================================================================

/// Install a default stderr tracing subscriber if none is registered yet.
///
/// This library is most commonly loaded as a bare shared object (`pkcs11-tool`,
/// OpenSSL engines, Java PKCS#11 providers, etc.), which never registers a
/// `tracing` subscriber. Without one, every `tracing::warn!` / `tracing::error!`
/// call in this crate — including security-relevant events like "FIPS mode is
/// ignoring your config file", lockouts, and permission failures — is silently
/// discarded, with no way for the operator to learn why something didn't work.
///
/// Defaults to WARN level (no `RUST_LOG` support — that would need the
/// `env-filter` tracing-subscriber feature, an extra dependency not worth
/// pulling in for this). WARN+ surfaces exactly the security-relevant events
/// this exists for, without the per-operation INFO noise (session opens,
/// logins, etc.) a bare CLI-driven consumer would not want by default.
///
/// `try_init()` returns `Err` (ignored) if a subscriber is already registered,
/// so this is a no-op for consumers that install their own (e.g. the daemon,
/// which calls `tracing_subscriber::fmt().init()` in `main()` before ever
/// touching `HsmCore`) and for repeated `C_Initialize` calls within one process.
fn ensure_default_tracing_subscriber() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .try_init();
}

#[no_mangle]
pub extern "C" fn C_Initialize(p_init_args: CK_VOID_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let mut guard = HSM.lock();

        if guard.is_some() {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }

        // Surface tracing::warn!/error! (config-load results, lockouts,
        // permission failures) to stderr for bare-.so consumers that never
        // register their own subscriber. Must run before config loading below
        // so the FIPS-mode "ignoring your config file" warning is visible.
        ensure_default_tracing_subscriber();

        // Validate init args if provided
        if !p_init_args.is_null() {
            // SAFETY: p_init_args is non-null (checked above). Caller must provide a valid
            // CK_C_INITIALIZE_ARGS per PKCS#11 §5.10. (Pattern 4)
            let _args = unsafe { &*(p_init_args as *const CK_C_INITIALIZE_ARGS) };
            // We always support OS locking — accept CKF_OS_LOCKING_OK
            // If mutex callbacks provided without OS_LOCKING_OK, that's fine too (we ignore them)
        }

        // Reset per-key GCM encryption counters so re-initialization starts fresh
        crate::crypto::encrypt::reset_gcm_counters();

        // Reset POST failure flag so re-initialization after C_Finalize gets a fresh chance.
        // If POST fails again below, POST_FAILED will be set back to true.
        POST_FAILED.store(false, Ordering::Release);

        // FIPS 140-3 Power-On Self-Tests, in two phases.
        //
        // The §9.4 integrity test runs first, before anything else. The
        // algorithm KATs must run against the backend the module will actually
        // use, and that is chosen by the configuration — so the config is read
        // in between. Reading and validating a config file is not a
        // cryptographic service, and no service is offered until C_Initialize
        // returns, so the pre-operational ordering still holds.
        if crate::crypto::self_test::run_post_integrity().is_err() {
            POST_FAILED.store(true, Ordering::Release);
            return CKR_GENERAL_ERROR;
        }

        let config = match crate::config::config::HsmConfig::load() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Configuration loading/validation failed: {}", e);
                return CKR_GENERAL_ERROR;
            }
        };

        // Select once and hand the same instance to the core, so the KATs and
        // the served operations cannot diverge.
        let backend = HsmCore::select_crypto_backend(&config);
        if crate::crypto::self_test::run_post_algorithms(backend.as_ref()).is_err() {
            POST_FAILED.store(true, Ordering::Release);
            return CKR_GENERAL_ERROR;
        }

        // Fallible constructor: opening the object store (e.g. while another
        // process holds its lock) or the audit log can fail, and that must
        // be a CK_RV, not a panic.
        let core = match HsmCore::try_new_with_backend(&config, backend) {
            Ok(core) => Arc::new(core),
            Err(e) => {
                tracing::error!("C_Initialize: HSM core initialization failed: {:?}", e);
                return err_to_rv(e);
            }
        };

        // Record the PID for fork detection
        INIT_PID.store(current_pid(), Ordering::Release);
        let _ = core
            .audit_log
            .record(0, AuditOperation::Initialize, AuditResult::Success, None);
        *guard = Some(core);
        // Bump generation so any stale TLS caches from a prior init/finalize
        // cycle are invalidated.
        HSM_GENERATION.fetch_add(1, Ordering::Release);
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        if !p_reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let mut guard = HSM.lock();

        let hsm = match guard.as_ref() {
            Some(h) => h.clone(),
            None => return CKR_CRYPTOKI_NOT_INITIALIZED,
        };

        let _ = hsm
            .audit_log
            .record(0, AuditOperation::Finalize, AuditResult::Success, None);
        if let Err(e) = hsm.audit_log.flush() {
            tracing::error!(error = %e, "C_Finalize refused: audit log flush failed");
            return CKR_GENERAL_ERROR;
        }

        // Reset state so a subsequent C_Initialize can succeed (PKCS#11 spec compliant)
        *guard = None;
        INIT_PID.store(0, Ordering::Release);
        // Invalidate all thread-local HSM caches.
        HSM_GENERATION.fetch_add(1, Ordering::Release);
        let _ = CACHED_HSM.try_with(|c| *c.borrow_mut() = None);
        // Drop every backend handle-cache entry. The process is winding down
        // its Cryptoki state; the next C_Initialize gets a clean cache.
        crate::crypto::sign::clear_all();
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetInfo(p_info: CK_INFO_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        if get_hsm().is_err() {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let mut info = CK_INFO {
            cryptoki_version: CK_VERSION { major: 3, minor: 0 },
            manufacturer_id: [b' '; 32],
            flags: 0,
            library_description: [b' '; 32],
            library_version: CRATE_VERSION,
        };
        pad_string(&mut info.manufacturer_id, "Craton HSM Project");
        pad_string(&mut info.library_description, "Craton HSM Software HSM");

        // SAFETY: p_info non-null (checked above), caller provides aligned writable CK_INFO. (Pattern 1)
        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetFunctionList(pp_function_list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        if pp_function_list.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        unsafe {
            *pp_function_list = &FUNCTION_LIST as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Slot and Token management
// ============================================================================

#[no_mangle]
pub extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    p_slot_list: CK_SLOT_ID_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        // In this software HSM, all slots always have a token present.
        // When token_present is CK_TRUE, we filter to only slots with tokens —
        // which is all of them. The parameter is accepted for spec compliance.
        let _ = token_present;
        let slots = hsm.slot_manager.get_slot_ids();

        if p_slot_list.is_null() {
            unsafe {
                *pul_count = slots.len() as CK_ULONG;
            }
            return CKR_OK;
        }

        let count = unsafe { *pul_count } as usize;
        if count < slots.len() {
            unsafe {
                *pul_count = slots.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let slot_slice = unsafe { slice::from_raw_parts_mut(p_slot_list, slots.len()) };
        for (i, &slot_id) in slots.iter().enumerate() {
            slot_slice[i] = slot_id;
        }
        unsafe {
            *pul_count = slots.len() as CK_ULONG;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetSlotInfo(slot_id: CK_SLOT_ID, p_info: CK_SLOT_INFO_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(e) = hsm.slot_manager.validate_slot(slot_id) {
            return err_to_rv(e);
        }

        let mut info = CK_SLOT_INFO {
            slot_description: [b' '; 64],
            manufacturer_id: [b' '; 32],
            flags: CKF_SLOT_TOKEN_PRESENT,
            hardware_version: CK_VERSION { major: 0, minor: 1 },
            firmware_version: CRATE_VERSION,
        };
        pad_string(&mut info.slot_description, "Craton HSM Virtual Slot");
        pad_string(&mut info.manufacturer_id, "Craton HSM Project");

        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetTokenInfo(slot_id: CK_SLOT_ID, p_info: CK_TOKEN_INFO_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        let mut info = CK_TOKEN_INFO {
            label: *token.label.read(),
            manufacturer_id: [b' '; 32],
            model: [b' '; 16],
            serial_number: hsm.serial_number,
            flags: token.flags(),
            max_session_count: token.max_sessions() as CK_ULONG,
            session_count: token.session_count() as CK_ULONG,
            max_rw_session_count: token.max_rw_sessions() as CK_ULONG,
            rw_session_count: token.rw_session_count() as CK_ULONG,
            max_pin_len: token.pin_max_len(),
            min_pin_len: token.pin_min_len(),
            total_public_memory: CK_UNAVAILABLE_INFORMATION,
            free_public_memory: CK_UNAVAILABLE_INFORMATION,
            total_private_memory: CK_UNAVAILABLE_INFORMATION,
            free_private_memory: CK_UNAVAILABLE_INFORMATION,
            hardware_version: CK_VERSION { major: 0, minor: 1 },
            firmware_version: CRATE_VERSION,
            utc_time: [b' '; 16],
        };
        pad_string(&mut info.manufacturer_id, "Craton HSM Project");
        pad_string(&mut info.model, "Craton HSM");

        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_InitToken(
    slot_id: CK_SLOT_ID,
    p_pin: CK_UTF8CHAR_PTR,
    pin_len: CK_ULONG,
    p_label: CK_UTF8CHAR_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_pin.is_null() || p_label.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        if (pin_len as usize) > MAX_PIN_BYTES {
            return CKR_PIN_LEN_RANGE;
        }
        // SAFETY: p_pin non-null (checked above), caller must provide pin_len valid bytes. (Pattern 2)
        let pin = unsafe { slice::from_raw_parts(p_pin, pin_len as usize) };
        // SAFETY: p_label non-null (checked above), PKCS#11 labels are always 32 bytes. (Pattern 2)
        let label_bytes = unsafe { slice::from_raw_parts(p_label, 32) };
        let mut label = [b' '; 32];
        label.copy_from_slice(label_bytes);

        // Check the SO PIN before touching anything: a rejected call must not
        // close sessions or destroy objects.
        if let Err(e) = token.init_token(pin, &label) {
            return err_to_rv(e);
        }

        hsm.session_manager.close_all_sessions(slot_id, &token);

        // Per PKCS#11 spec: C_InitToken destroys all objects on the token
        hsm.object_store.clear();
        // Drop the in-memory object-encryption key: the token's object-key
        // salt has been rotated by `init_token`, so the old key is now stale.
        // A fresh key is derived on the next user login after `C_InitPIN`.
        hsm.object_store.clear_persist_key();
        // All keys are destroyed — safe to reset all GCM/IV counters
        crate::crypto::encrypt::force_reset_all_counters();
        // Drop every backend handle-cache entry for this slot. The token wipe
        // invalidates the (slot_id, handle) keys, so a later handle-reuse
        // must not be served from a stale cache.
        crate::crypto::sign::clear_for_slot(slot_id as u64);
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_InitPIN(
    session: CK_SESSION_HANDLE,
    p_pin: CK_UTF8CHAR_PTR,
    pin_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_pin.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess = sess.read();
        let token = match hsm.slot_manager.get_token(sess.slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        // PKCS#11: C_InitPIN requires SO role
        if !sess.state.is_so() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if (pin_len as usize) > MAX_PIN_BYTES {
            return CKR_PIN_LEN_RANGE;
        }
        let pin = unsafe { slice::from_raw_parts(p_pin, pin_len as usize) };
        match token.init_pin(pin) {
            Ok(()) => CKR_OK,
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SetPIN(
    session: CK_SESSION_HANDLE,
    p_old_pin: CK_UTF8CHAR_PTR,
    old_len: CK_ULONG,
    p_new_pin: CK_UTF8CHAR_PTR,
    new_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_old_pin.is_null() || p_new_pin.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess = sess.read();
        let token = match hsm.slot_manager.get_token(sess.slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        if (old_len as usize) > MAX_PIN_BYTES || (new_len as usize) > MAX_PIN_BYTES {
            return CKR_PIN_LEN_RANGE;
        }
        let old_pin = unsafe { slice::from_raw_parts(p_old_pin, old_len as usize) };
        let new_pin = unsafe { slice::from_raw_parts(p_new_pin, new_len as usize) };
        match token.set_pin(old_pin, new_pin) {
            Ok(()) => CKR_OK,
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    p_mechanism_list: CK_MECHANISM_TYPE_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(e) = hsm.slot_manager.validate_slot(slot_id) {
            return err_to_rv(e);
        }

        // Filter mechanisms by algorithm policy (FIPS mode, PQC enable, etc.)
        let mechs = mechanisms::supported_mechanisms_filtered(&hsm.algorithm_config);

        if p_mechanism_list.is_null() {
            unsafe {
                *pul_count = mechs.len() as CK_ULONG;
            }
            return CKR_OK;
        }

        let count = unsafe { *pul_count } as usize;
        if count < mechs.len() {
            unsafe {
                *pul_count = mechs.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let out = unsafe { slice::from_raw_parts_mut(p_mechanism_list, mechs.len()) };
        for (i, &m) in mechs.iter().enumerate() {
            out[i] = m;
        }
        unsafe {
            *pul_count = mechs.len() as CK_ULONG;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetMechanismInfo(
    slot_id: CK_SLOT_ID,
    mechanism_type: CK_MECHANISM_TYPE,
    p_info: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(e) = hsm.slot_manager.validate_slot(slot_id) {
            return err_to_rv(e);
        }

        let info = match mechanism_type {
            CKM_RSA_PKCS_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 2048 as CK_ULONG,
                max_key_size: 4096 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            // Raw CKM_RSA_PKCS works only with the recover calls: without CKF_SIGN,
            // applications stay off C_Sign, which needs a hash alg.
            CKM_RSA_PKCS => CK_MECHANISM_INFO {
                min_key_size: 2048 as CK_ULONG,
                max_key_size: 4096 as CK_ULONG,
                flags: CKF_SIGN_RECOVER_FLAG | CKF_VERIFY_RECOVER_FLAG,
            },
            CKM_SHA256_RSA_PKCS | CKM_SHA384_RSA_PKCS | CKM_SHA512_RSA_PKCS => CK_MECHANISM_INFO {
                min_key_size: 2048 as CK_ULONG,
                max_key_size: 4096 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            CKM_RSA_PKCS_PSS
            | CKM_SHA256_RSA_PKCS_PSS
            | CKM_SHA384_RSA_PKCS_PSS
            | CKM_SHA512_RSA_PKCS_PSS => CK_MECHANISM_INFO {
                min_key_size: 2048 as CK_ULONG,
                max_key_size: 4096 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            CKM_RSA_PKCS_OAEP => CK_MECHANISM_INFO {
                min_key_size: 2048 as CK_ULONG,
                max_key_size: 4096 as CK_ULONG,
                flags: CKF_ENCRYPT_FLAG | CKF_DECRYPT_FLAG,
            },
            CKM_EC_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 256 as CK_ULONG,
                max_key_size: 521 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            CKM_ECDSA | CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => {
                CK_MECHANISM_INFO {
                    min_key_size: 256 as CK_ULONG,
                    max_key_size: 521 as CK_ULONG,
                    flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
                }
            }
            CKM_ECDH1_DERIVE | CKM_ECDH1_COFACTOR_DERIVE => CK_MECHANISM_INFO {
                min_key_size: 256 as CK_ULONG,
                max_key_size: 521 as CK_ULONG,
                flags: CKF_DERIVE_FLAG,
            },
            // PKCS#11 v3.2 §6.3: EdDSA key sizes are 255 (Ed25519) or 448
            // (Ed448) bits; only Ed25519 is implemented.
            CKM_EC_EDWARDS_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 255 as CK_ULONG,
                max_key_size: 255 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            CKM_EDDSA => CK_MECHANISM_INFO {
                min_key_size: 255 as CK_ULONG,
                max_key_size: 255 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG | CKF_GENERATE_KEY_PAIR_FLAG,
            },
            CKM_AES_KEY_GEN => CK_MECHANISM_INFO {
                min_key_size: 16 as CK_ULONG,
                max_key_size: 32 as CK_ULONG,
                flags: CKF_GENERATE_FLAG,
            },
            CKM_AES_GCM | CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_CTR => CK_MECHANISM_INFO {
                min_key_size: 16 as CK_ULONG,
                max_key_size: 32 as CK_ULONG,
                flags: CKF_ENCRYPT_FLAG | CKF_DECRYPT_FLAG,
            },
            CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_KWP => CK_MECHANISM_INFO {
                min_key_size: 16 as CK_ULONG,
                max_key_size: 32 as CK_ULONG,
                flags: CKF_WRAP_FLAG | CKF_UNWRAP_FLAG,
            },
            CKM_SHA_1 | CKM_SHA256 | CKM_SHA384 | CKM_SHA512 | CKM_SHA3_256 | CKM_SHA3_384
            | CKM_SHA3_512 => CK_MECHANISM_INFO {
                min_key_size: 0 as CK_ULONG,
                max_key_size: 0 as CK_ULONG,
                flags: CKF_DIGEST_FLAG,
            },
            // PKCS#11 v3.2: ML-KEM key sizes are public key lengths in
            // bytes (ML-KEM-512..1024).
            CKM_ML_KEM_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 800 as CK_ULONG,
                max_key_size: 1568 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            // PKCS#11 v3.2 §6.67 / §6.69: ML-DSA and SLH-DSA key sizes are
            // public key lengths in bytes (ML-DSA-44..87, SLH-DSA 128s..256s).
            CKM_ML_DSA_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 1312 as CK_ULONG,
                max_key_size: 2592 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            CKM_ML_DSA => CK_MECHANISM_INFO {
                min_key_size: 1312 as CK_ULONG,
                max_key_size: 2592 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            CKM_SLH_DSA_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                min_key_size: 32 as CK_ULONG,
                max_key_size: 64 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG,
            },
            CKM_SLH_DSA => CK_MECHANISM_INFO {
                min_key_size: 32 as CK_ULONG,
                max_key_size: 64 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            // Post-Quantum: ML-KEM (Key Encapsulation)
            CKM_ML_KEM_512 | CKM_ML_KEM_768 | CKM_ML_KEM_1024 => CK_MECHANISM_INFO {
                min_key_size: 512 as CK_ULONG,
                max_key_size: 1024 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG | CKF_DERIVE_FLAG,
            },
            // Post-Quantum: ML-DSA (Digital Signatures)
            CKM_ML_DSA_44 | CKM_ML_DSA_65 | CKM_ML_DSA_87 => CK_MECHANISM_INFO {
                min_key_size: 44 as CK_ULONG,
                max_key_size: 87 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG | CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            // Post-Quantum: SLH-DSA (Hash-Based Signatures)
            CKM_SLH_DSA_SHA2_128S | CKM_SLH_DSA_SHA2_256S => CK_MECHANISM_INFO {
                min_key_size: 128 as CK_ULONG,
                max_key_size: 256 as CK_ULONG,
                flags: CKF_GENERATE_KEY_PAIR_FLAG | CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            // Hybrid ML-DSA + ECDSA
            CKM_HYBRID_ML_DSA_ECDSA => CK_MECHANISM_INFO {
                min_key_size: 256 as CK_ULONG,
                max_key_size: 256 as CK_ULONG,
                flags: CKF_SIGN_FLAG | CKF_VERIFY_FLAG,
            },
            _ => return CKR_MECHANISM_INVALID,
        };

        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Session management
// ============================================================================

#[no_mangle]
pub extern "C" fn C_OpenSession(
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    _p_application: CK_VOID_PTR,
    _notify: CK_NOTIFY,
    ph_session: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if ph_session.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        match hsm.session_manager.open_session(slot_id, flags, &token) {
            Ok(handle) => {
                unsafe {
                    *ph_session = handle;
                }
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        // Need to get the slot_id from the session first
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let slot_id = sess.read().slot_id;
        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        match hsm.session_manager.close_session(session, &token) {
            Ok(()) => {
                destroy_closed_session_objects(&hsm);
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_CloseAllSessions(slot_id: CK_SLOT_ID) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        hsm.session_manager.close_all_sessions(slot_id, &token);
        destroy_closed_session_objects(&hsm);
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    p_info: CK_SESSION_INFO_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };

        unsafe {
            *p_info = sess.read().get_info();
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    p_pin: CK_UTF8CHAR_PTR,
    pin_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let slot_id = sess.read().slot_id;
        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        // SO login not allowed if there are RO sessions
        if user_type == CKU_SO && hsm.session_manager.has_ro_sessions(slot_id) {
            return CKR_SESSION_READ_ONLY_EXISTS;
        }

        if !p_pin.is_null() && (pin_len as usize) > MAX_PIN_BYTES {
            return CKR_PIN_LEN_RANGE;
        }
        let pin = if p_pin.is_null() {
            &[]
        } else {
            unsafe { slice::from_raw_parts(p_pin, pin_len as usize) }
        };

        // PKCS#11 §5.6.8: re-authenticate for the operation just initialized
        // on a CKA_ALWAYS_AUTHENTICATE key; session login state is unchanged.
        if user_type == CKU_CONTEXT_SPECIFIC {
            let mut s = sess.write();
            let pending = [&s.active_operation, &s.active_sign_verify]
                .into_iter()
                .flatten()
                .any(|op| op_needs_context_login(&hsm, op));
            if !pending {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            let rv = match token.context_login(pin) {
                Ok(()) => {
                    s.context_authenticated = true;
                    CKR_OK
                }
                Err(e) => err_to_rv(e),
            };
            let result = if rv == CKR_OK {
                AuditResult::Success
            } else {
                AuditResult::Failure(u64::from(rv))
            };
            let _ = hsm.audit_log.record(
                u64::from(session),
                AuditOperation::Login {
                    user_type: u64::from(user_type),
                },
                result,
                None,
            );
            return rv;
        }

        match token.login(user_type, pin) {
            Ok(()) => {
                // Update all sessions for this slot
                let _ = hsm.session_manager.login_all(slot_id, user_type);

                // If object persistence is enabled, unwrap the object master
                // key with the user PIN and load any previously persisted token
                // objects. The master key is stable across PIN changes (only
                // its wrapping changes), so prior ciphertext always decrypts.
                // SO logins do not touch object persistence.
                if hsm.persist_objects && user_type == CKU_USER {
                    match token.unwrap_object_key(pin) {
                        Some(omk) => {
                            hsm.object_store.set_persist_key(*omk);
                            match hsm.object_store.load_from_store() {
                                Ok(n) if n > 0 => {
                                    tracing::info!("loaded {} persisted token object(s)", n);
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    tracing::error!("failed to load persisted objects: {:?}", e);
                                }
                            }
                        }
                        None => {
                            tracing::warn!(
                                "object persistence enabled but no object master key available; \
                                 persisted objects unavailable until the user PIN is (re)initialized"
                            );
                        }
                    }
                }

                let _ = hsm.audit_log.record(
                    u64::from(session),
                    AuditOperation::Login {
                        user_type: u64::from(user_type),
                    },
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    u64::from(session),
                    AuditOperation::Login {
                        user_type: u64::from(user_type),
                    },
                    AuditResult::Failure(u64::from(rv)),
                    None,
                );
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let slot_id = sess.read().slot_id;
        let token = match hsm.slot_manager.get_token(slot_id) {
            Ok(t) => t,
            Err(e) => return err_to_rv(e),
        };

        match token.logout() {
            Ok(()) => {
                // Cancel every session on this slot. This zeroizes each
                // session's `active_operation` and `find_context` and resets
                // its per-session login state to public, defending against
                // a "stash-and-race" attacker who captured a session
                // reference during a valid login and might otherwise use
                // leftover operation state (or the cached logged-in state
                // of the session) after the token-level logout.
                //
                // Session handles remain valid per the PKCS#11 spec — the
                // caller may continue to use the session for public
                // operations or close it explicitly — but every CSP that
                // could outlive the logout has been zeroized.
                hsm.session_manager.cancel_sessions_for_slot(slot_id);
                // Drop the in-memory object-encryption key on logout so it does
                // not outlive the authenticated session (FIPS 140-3 §7.7). The
                // key is re-derived from the user PIN on the next login.
                hsm.object_store.clear_persist_key();
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Logout,
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Object management
// ============================================================================

#[no_mangle]
pub extern "C" fn C_CreateObject(
    session: CK_SESSION_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    ph_object: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_template.is_null() || ph_object.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        // Check session is valid and RW
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess_read = sess.read();
        if !sess_read.is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        let template = match parse_template(p_template, count) {
            Ok(t) => t,
            Err(rv) => return rv,
        };
        if let Err(rv) = check_trusted_attr(&template, &sess_read.state) {
            return rv;
        }

        // EC keys must name a supported curve (A1-25): an unusable key is
        // refused at creation instead of failing at first use.
        if let Some((_, params)) = template.iter().find(|(t, _)| *t == CKA_EC_PARAMS) {
            let is_ec = template.iter().any(|(t, v)| {
                *t == CKA_KEY_TYPE
                    && v.len() >= std::mem::size_of::<CK_ULONG>()
                    && CK_ULONG::from_ne_bytes(
                        v[..std::mem::size_of::<CK_ULONG>()]
                            .try_into()
                            .unwrap_or([0; std::mem::size_of::<CK_ULONG>()]),
                    ) == CKK_EC
            });
            if is_ec
                && !is_p256_params(params)
                && !is_p384_params(params)
                && !is_p521_params(params)
            {
                return CKR_CURVE_NOT_SUPPORTED;
            }
        }

        if let Err(rv) = check_curve25519_template(&template) {
            return rv;
        }

        // PKCS#11 §5.7.1: Creating private/secret key objects requires login.
        let is_key_object = template.iter().any(|(attr_type, value)| {
            *attr_type == CKA_CLASS && value.len() >= std::mem::size_of::<CK_ULONG>() && {
                let class = CK_ULONG::from_ne_bytes(
                    value[..std::mem::size_of::<CK_ULONG>()]
                        .try_into()
                        .unwrap_or([0; std::mem::size_of::<CK_ULONG>()]),
                );
                class == CKO_PRIVATE_KEY || class == CKO_SECRET_KEY
            }
        });
        if is_key_object && !sess_read.state.is_logged_in() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        drop(sess_read);

        match hsm.object_store.create_object(&template) {
            Ok(handle) => {
                set_creator_session(&hsm, handle, session);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::CreateObject,
                    AuditResult::Success,
                    None,
                );
                unsafe {
                    *ph_object = handle;
                }
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DestroyObject(session: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        if !sess.read().is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        // PKCS#11: check CKA_DESTROYABLE before destroying
        let obj = match hsm.object_store.get_object(object) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let obj_read = obj.read();
        if obj_read.private && !sess.read().state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if !obj_read.destroyable {
            return CKR_ATTRIBUTE_READ_ONLY;
        }
        // Capture key material reference for GCM counter cleanup
        let key_bytes: Option<Vec<u8>> = obj_read
            .key_material
            .as_ref()
            .map(|km| km.as_bytes().to_vec());
        drop(obj_read);
        drop(obj);

        let slot_id = sess.read().slot_id;
        match hsm.object_store.destroy_object(object) {
            Ok(()) => {
                // Clean up per-key GCM/IV counters now that the key is destroyed
                if let Some(ref kb) = key_bytes {
                    crate::crypto::encrypt::remove_gcm_counter(kb);
                }
                // Evict any cached parsed RSA keys for this handle so the
                // cache does not retain key material past destruction.
                crate::crypto::sign::evict_cached_keys(slot_id as u64, object as u64);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::DestroyObject,
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetObjectSize(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    pul_size: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_size.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };

        // PKCS#11 §4.4: Private objects must not be accessible without login.
        let obj_ref = match hsm.object_store.get_object(object) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        if obj_ref.read().private && !sess.read().state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }

        match hsm.object_store.get_object_size(object) {
            Ok(size) => {
                unsafe {
                    *pul_size = size;
                }
                CKR_OK
            }
            Err(e) => err_to_rv(e),
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_template.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // Defense-in-depth: cap caller-supplied count before constructing a
        // slice from raw parts. A bogus count (e.g. u32::MAX) would otherwise
        // synthesise a slice spanning unrelated memory. Matches the bound
        // enforced by parse_template() for C_GetAttributeValue's write path.
        if (count as usize) > MAX_TEMPLATE_ATTRS {
            return CKR_ARGUMENTS_BAD;
        }
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };

        let obj = match hsm.object_store.get_object(object) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let obj = obj.read();

        // PKCS#11 §4.4: Private objects must not be accessible without login.
        let is_logged_in = sess.read().state.is_user();
        if obj.private && !is_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }

        // SAFETY: p_template non-null, count ≤ MAX_TEMPLATE_ATTRS (checked above),
        // caller provides count valid CK_ATTRIBUTEs. We write back value_len and
        // optionally copy data into p_value buffers. (Pattern 2)
        let attrs = unsafe { slice::from_raw_parts_mut(p_template, count as usize) };
        let mut rv = CKR_OK;

        for attr in attrs.iter_mut() {
            match crate::store::attributes::read_attribute(&obj, attr.attr_type, is_logged_in) {
                Ok(Some(value)) => {
                    if attr.p_value.is_null() {
                        attr.value_len = value.len() as CK_ULONG;
                    } else if (attr.value_len as usize) < value.len() {
                        attr.value_len = value.len() as CK_ULONG;
                        rv = CKR_BUFFER_TOO_SMALL;
                    } else {
                        // SAFETY: p_value non-null, buffer size verified >= value.len() above.
                        let dest = unsafe {
                            slice::from_raw_parts_mut(attr.p_value as *mut u8, value.len())
                        };
                        dest.copy_from_slice(&value);
                        attr.value_len = value.len() as CK_ULONG;
                    }
                }
                Ok(None) => {
                    attr.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_TYPE_INVALID;
                }
                Err(HsmError::AttributeSensitive) => {
                    attr.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_SENSITIVE;
                }
                Err(_) => {
                    attr.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_GENERAL_ERROR;
                }
            }
        }
        rv
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_template.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        {
            let sess_read = sess.read();
            if !sess_read.is_rw() {
                return CKR_SESSION_READ_ONLY;
            }
        }

        let obj = match hsm.object_store.get_object(object) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let mut obj = obj.write();

        // PKCS#11 §4.4: Private objects must not be accessible without login.
        if obj.private && !sess.read().state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }

        if !obj.modifiable {
            return CKR_ATTRIBUTE_READ_ONLY;
        }

        let template = match parse_template(p_template, count) {
            Ok(t) => t,
            Err(rv) => return rv,
        };
        for (attr_type, value) in &template {
            match *attr_type {
                CKA_LABEL => obj.label = value.clone(),
                CKA_ID => obj.id = value.clone(),
                CKA_SENSITIVE => {
                    let new_val = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                    if obj.sensitive && !new_val {
                        return CKR_ATTRIBUTE_READ_ONLY;
                    }
                    obj.sensitive = new_val;
                }
                CKA_EXTRACTABLE => {
                    let new_val = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                    if !obj.extractable && new_val {
                        return CKR_ATTRIBUTE_READ_ONLY;
                    }
                    obj.extractable = new_val;
                }
                // Hybrid signature mechanisms (e.g. CKM_HYBRID_ML_DSA_ECDSA)
                // attach the ECDSA component to a PQC key object via
                // CKA_EC_POINT. The hybrid sign/verify paths look this up in
                // `extra_attributes`, so allow it to be set on ML-DSA keys.
                CKA_EC_POINT if obj.key_type == Some(CKK_ML_DSA) => {
                    obj.extra_attributes
                        .insert(CKA_EC_POINT, crate::store::ec_point::decode(value).to_vec());
                }
                // Reject all other attributes as read-only
                _ => {
                    return CKR_ATTRIBUTE_READ_ONLY;
                }
            }
        }
        drop(obj);
        // Save the change, or the next login reloads the old record.
        hsm.object_store.persist(object);

        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if sess.find_context.is_some() {
            return CKR_OPERATION_ACTIVE;
        }

        let template = if p_template.is_null() || count == 0 {
            vec![]
        } else {
            match parse_template(p_template, count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };

        let is_logged_in = sess.state.is_user();
        let results = hsm.object_store.find_objects(&template, is_logged_in);

        sess.find_context = Some(FindContext {
            results,
            position: 0,
        });

        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    ph_object: CK_OBJECT_HANDLE_PTR,
    max_count: CK_ULONG,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if ph_object.is_null() || pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // Defense-in-depth: clamp caller-supplied max_count. Also guards against
        // u64→usize truncation on 32-bit targets, where casting a value above
        // usize::MAX would silently wrap rather than fail. Callers requesting
        // more handles than the cap can simply call C_FindObjects again.
        let max_count_usize = (max_count as u64).min(MAX_FIND_OBJECTS_PER_CALL as u64) as usize;

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let ctx = match sess.find_context.as_mut() {
            Some(c) => c,
            None => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let remaining = ctx.results.len() - ctx.position;
        let to_return = remaining.min(max_count_usize);
        // SAFETY: ph_object non-null (checked above); to_return ≤ max_count_usize
        // ≤ caller's buffer (PKCS#11 contract) and ≤ MAX_FIND_OBJECTS_PER_CALL.
        let out = unsafe { slice::from_raw_parts_mut(ph_object, to_return) };

        out.copy_from_slice(&ctx.results[ctx.position..ctx.position + to_return]);
        ctx.position += to_return;

        unsafe {
            *pul_count = to_return as CK_ULONG;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if sess.find_context.is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }
        sess.find_context = None;
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Crypto operations
// ============================================================================

#[no_mangle]
pub extern "C" fn C_EncryptInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if matches!(
            &sess.active_operation,
            Some(ActiveOperation::Encrypt { .. } | ActiveOperation::Decrypt { .. })
        ) {
            return CKR_OPERATION_ACTIVE;
        }
        if sess
            .active_operation
            .as_ref()
            .map_or(false, |op| matches!(op, ActiveOperation::Digest { .. }))
        {
            sess.active_digest = sess.active_operation.take();
        } else if sess.active_operation.as_ref().map_or(false, |op| {
            matches!(
                op,
                ActiveOperation::Sign { .. }
                    | ActiveOperation::Verify { .. }
                    | ActiveOperation::SignRecover { .. }
                    | ActiveOperation::VerifyRecover { .. }
            )
        }) {
            sess.active_sign_verify = sess.active_operation.take();
        }

        // SAFETY: p_mechanism non-null (checked above), caller provides valid CK_MECHANISM. (Pattern 3)
        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_encrypt_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        // Verify key exists and has CKA_ENCRYPT
        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            // Private keys require login before use
            if obj_read.private && !sess.state.is_user() {
                return CKR_USER_NOT_LOGGED_IN;
            }
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, false) {
                return rv;
            }
            if !obj_read.can_encrypt {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // SP 800-57 lifecycle check
            if obj_read.check_lifecycle("encrypt").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // FIPS approved-services key-size enforcement
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        let mech_param = if mechanism == CKM_AES_GCM {
            match parse_gcm_params(p_mechanism) {
                Ok(p) => p,
                Err(rv) => return rv,
            }
        } else if mechanism == CKM_RSA_PKCS_OAEP {
            match parse_oaep_params(p_mechanism) {
                Ok(p) => p,
                Err(rv) => return rv,
            }
        } else {
            extract_mechanism_param(p_mechanism)
        };

        // Early validation: reject all-zero IV/nonce for CBC, CTR and GCM.
        // An all-zero IV indicates an initialization error or IV reuse risk.
        // (Legacy-mode GCM has no caller IV: the backend generates the nonce.)
        match mechanism {
            CKM_AES_GCM
                if mech_param.len() >= GCM_IV_LEN
                    && mech_param[..GCM_IV_LEN].iter().all(|&b| b == 0) =>
            {
                tracing::error!("C_EncryptInit: all-zero IV rejected for AES-GCM");
                return CKR_MECHANISM_PARAM_INVALID;
            }
            CKM_AES_CBC | CKM_AES_CBC_PAD
                if mech_param.len() == 16 && mech_param.iter().all(|&b| b == 0) =>
            {
                tracing::error!("C_EncryptInit: all-zero IV rejected for AES-CBC");
                return CKR_MECHANISM_PARAM_INVALID;
            }
            CKM_AES_CTR if mech_param.len() >= 16 && mech_param[..16].iter().all(|&b| b == 0) => {
                tracing::error!("C_EncryptInit: all-zero IV rejected for AES-CTR");
                return CKR_MECHANISM_PARAM_INVALID;
            }
            _ => {}
        }

        sess.active_operation = Some(ActiveOperation::Encrypt {
            mechanism,
            key_handle: key,
            mechanism_param: Zeroizing::new(mech_param),
            data: Zeroizing::new(Vec::new()),
            cached_object: Some(obj.clone()),
        });
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// Helper to extract mechanism parameter bytes.
/// SAFETY: Caller must ensure p_mechanism is a valid, non-null pointer to CK_MECHANISM.
/// The p_parameter field is checked for null before constructing a slice.
fn extract_mechanism_param(p_mechanism: CK_MECHANISM_PTR) -> Vec<u8> {
    unsafe {
        let mech = &*p_mechanism;
        if mech.p_parameter.is_null() || mech.parameter_len == 0 {
            return Vec::new();
        }
        let len = mech.parameter_len as usize;
        // Defense-in-depth: reject absurdly large parameter lengths to prevent
        // out-of-bounds reads from a malicious or buggy C caller.
        // No PKCS#11 mechanism parameter should approach 64 MiB.
        if len > MAX_SINGLE_BUFFER {
            return Vec::new();
        }
        slice::from_raw_parts(mech.p_parameter as *const u8, len).to_vec()
    }
}

#[no_mangle]
pub extern "C" fn C_Encrypt(
    session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    data_len: CK_ULONG,
    p_encrypted_data: CK_BYTE_PTR,
    pul_encrypted_data_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_data.is_null() || pul_encrypted_data_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let (mechanism, key_handle, mech_param) = match &sess.active_operation {
            Some(ActiveOperation::Encrypt {
                mechanism,
                key_handle,
                mechanism_param,
                data,
                ..
            }) => {
                // PKCS#11 v3.0 §5.9: C_Encrypt is single-shot; reject if EncryptUpdate was already called
                if !data.is_empty() {
                    sess.active_operation = None;
                    return CKR_OPERATION_ACTIVE;
                }
                (*mechanism, *key_handle, mechanism_param.clone())
            }
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        if (data_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            return CKR_DATA_LEN_RANGE;
        }
        let data = unsafe { slice::from_raw_parts(p_data, data_len as usize) };

        // Get key material
        let obj = match hsm.object_store.get_object(key_handle) {
            Ok(o) => o,
            Err(e) => {
                sess.active_operation = None;
                return err_to_rv(e);
            }
        };
        let obj = obj.read();
        if mechanism != CKM_RSA_PKCS_OAEP && obj.key_material.is_none() {
            sess.active_operation = None;
            return CKR_KEY_HANDLE_INVALID;
        }

        // Compute the output size WITHOUT performing the actual encryption,
        // so a length query (NULL buffer) or an undersized buffer leaves the
        // operation state intact for the real call. Encrypting first would
        // record the caller's IV in the reuse tracker and reject the retry
        // that PKCS#11 v3.0 §5.2 allows after CKR_BUFFER_TOO_SMALL.
        let estimated = match mechanism {
            // CK_GCM_PARAMS: ciphertext || tag.
            CKM_AES_GCM if !mech_param.is_empty() => data.len() + GCM_TAG_LEN,
            // Legacy: nonce (12) || ciphertext (= plaintext len) || tag (16).
            CKM_AES_GCM => data.len() + GCM_IV_LEN + GCM_TAG_LEN,
            CKM_AES_CBC => {
                if data.is_empty() || !data.len().is_multiple_of(16) {
                    sess.active_operation = None;
                    return CKR_DATA_LEN_RANGE;
                }
                data.len()
            }
            CKM_AES_CBC_PAD => (data.len() / 16 + 1) * 16,
            CKM_AES_CTR => data.len(),
            CKM_RSA_PKCS_OAEP => {
                // RSA-OAEP output = modulus size in bytes
                match &obj.modulus {
                    Some(m) => m.len(),
                    None => {
                        sess.active_operation = None;
                        return CKR_KEY_HANDLE_INVALID;
                    }
                }
            }
            _ => {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
        };
        if p_encrypted_data.is_null() {
            unsafe {
                *pul_encrypted_data_len = estimated as CK_ULONG;
            }
            return CKR_OK;
        }
        if (unsafe { *pul_encrypted_data_len } as usize) < estimated {
            unsafe {
                *pul_encrypted_data_len = estimated as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let result = match mechanism {
            CKM_RSA_PKCS_OAEP => {
                let modulus = match &obj.modulus {
                    Some(m) => m.as_slice(),
                    None => {
                        sess.active_operation = None;
                        return CKR_KEY_HANDLE_INVALID;
                    }
                };
                let pub_exp = match &obj.public_exponent {
                    Some(e) => e.as_slice(),
                    None => {
                        sess.active_operation = None;
                        return CKR_KEY_HANDLE_INVALID;
                    }
                };
                let (oaep_hash, label) = match decode_oaep_param(&mech_param) {
                    Ok(p) => p,
                    Err(rv) => {
                        sess.active_operation = None;
                        return rv;
                    }
                };
                let slot_id = sess.slot_id;
                hsm.crypto_backend.rsa_oaep_encrypt_with_handle(
                    slot_id as u64,
                    key_handle as u64,
                    modulus,
                    pub_exp,
                    data,
                    oaep_hash,
                    label,
                )
            }
            CKM_AES_GCM | CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_CTR => {
                let key_bytes = match &obj.key_material {
                    Some(km) => km.as_bytes(),
                    None => {
                        sess.active_operation = None;
                        return CKR_KEY_HANDLE_INVALID;
                    }
                };
                match mechanism {
                    CKM_AES_GCM if !mech_param.is_empty() => {
                        let (iv, aad) = mech_param.split_at(GCM_IV_LEN);
                        crate::crypto::encrypt::check_gcm_caller_iv(key_bytes, iv).and_then(|()| {
                            hsm.crypto_backend
                                .aes_256_gcm_encrypt_with_iv(key_bytes, iv, aad, data)
                        })
                    }
                    CKM_AES_GCM => hsm.crypto_backend.aes_256_gcm_encrypt(key_bytes, data),
                    CKM_AES_CBC => {
                        if mech_param.is_empty() {
                            Err(HsmError::MechanismParamInvalid)
                        } else {
                            hsm.crypto_backend.aes_cbc_encrypt_unpadded(
                                key_bytes,
                                &mech_param,
                                data,
                            )
                        }
                    }
                    CKM_AES_CBC_PAD => {
                        if mech_param.is_empty() {
                            Err(HsmError::MechanismParamInvalid)
                        } else {
                            hsm.crypto_backend
                                .aes_cbc_encrypt(key_bytes, &mech_param, data)
                        }
                    }
                    CKM_AES_CTR => {
                        if mech_param.is_empty() {
                            Err(HsmError::MechanismParamInvalid)
                        } else {
                            hsm.crypto_backend
                                .aes_ctr_encrypt(key_bytes, &mech_param, data)
                        }
                    }
                    _ => unreachable!(),
                }
            }
            _ => {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        match result {
            Ok(encrypted) => {
                let buf_len = unsafe { *pul_encrypted_data_len } as usize;
                if buf_len < encrypted.len() {
                    unsafe {
                        *pul_encrypted_data_len = encrypted.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }

                let out = unsafe { slice::from_raw_parts_mut(p_encrypted_data, encrypted.len()) };
                out.copy_from_slice(&encrypted);
                unsafe {
                    *pul_encrypted_data_len = encrypted.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Encrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Encrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                sess.active_operation = None;
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DecryptInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if matches!(
            &sess.active_operation,
            Some(ActiveOperation::Encrypt { .. } | ActiveOperation::Decrypt { .. })
        ) {
            return CKR_OPERATION_ACTIVE;
        }
        if sess
            .active_operation
            .as_ref()
            .map_or(false, |op| matches!(op, ActiveOperation::Digest { .. }))
        {
            sess.active_digest = sess.active_operation.take();
        } else if sess.active_operation.as_ref().map_or(false, |op| {
            matches!(
                op,
                ActiveOperation::Sign { .. }
                    | ActiveOperation::Verify { .. }
                    | ActiveOperation::SignRecover { .. }
                    | ActiveOperation::VerifyRecover { .. }
            )
        }) {
            sess.active_sign_verify = sess.active_operation.take();
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_encrypt_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            // Private keys require login before use
            if obj_read.private && !sess.state.is_user() {
                return CKR_USER_NOT_LOGGED_IN;
            }
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, true) {
                return rv;
            }
            if !obj_read.can_decrypt {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // SP 800-57 lifecycle check
            if obj_read.check_lifecycle("decrypt").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // FIPS approved-services key-size enforcement
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        let mech_param = if mechanism == CKM_AES_GCM {
            match parse_gcm_params(p_mechanism) {
                Ok(p) => p,
                Err(rv) => return rv,
            }
        } else if mechanism == CKM_RSA_PKCS_OAEP {
            match parse_oaep_params(p_mechanism) {
                Ok(p) => p,
                Err(rv) => return rv,
            }
        } else {
            extract_mechanism_param(p_mechanism)
        };
        if obj.read().always_authenticate() {
            sess.context_authenticated = false;
        }
        sess.active_operation = Some(ActiveOperation::Decrypt {
            mechanism,
            key_handle: key,
            mechanism_param: Zeroizing::new(mech_param),
            data: Zeroizing::new(Vec::new()),
            cached_object: Some(obj.clone()),
        });
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Decrypt(
    session: CK_SESSION_HANDLE,
    p_encrypted_data: CK_BYTE_PTR,
    encrypted_data_len: CK_ULONG,
    p_data: CK_BYTE_PTR,
    pul_data_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_encrypted_data.is_null() || pul_data_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Decrypt { .. })
        }) {
            return rv;
        }

        let (mechanism, key_handle, mech_param) = match &sess.active_operation {
            Some(ActiveOperation::Decrypt {
                mechanism,
                key_handle,
                mechanism_param,
                data,
                ..
            }) => {
                // PKCS#11 v3.0 §5.10: C_Decrypt is single-shot; reject if DecryptUpdate was already called
                if !data.is_empty() {
                    sess.active_operation = None;
                    return CKR_OPERATION_ACTIVE;
                }
                (*mechanism, *key_handle, mechanism_param.clone())
            }
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        if (encrypted_data_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            return CKR_DATA_LEN_RANGE;
        }
        let data = unsafe { slice::from_raw_parts(p_encrypted_data, encrypted_data_len as usize) };

        let obj = match hsm.object_store.get_object(key_handle) {
            Ok(o) => o,
            Err(e) => {
                sess.active_operation = None;
                return err_to_rv(e);
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        // Length query: estimate output size WITHOUT performing the actual
        // decryption, preserving the operation state for the real call.
        if p_data.is_null() {
            let estimated = match mechanism {
                // CK_GCM_PARAMS: plaintext = ciphertext - tag (16).
                CKM_AES_GCM if !mech_param.is_empty() => data.len().saturating_sub(GCM_TAG_LEN),
                // Legacy: plaintext = ciphertext - nonce (12) - tag (16).
                CKM_AES_GCM => data.len().saturating_sub(GCM_IV_LEN + GCM_TAG_LEN),
                CKM_AES_CBC | CKM_AES_CBC_PAD => data.len(),
                CKM_AES_CTR => data.len(),
                CKM_RSA_PKCS_OAEP => {
                    // RSA-OAEP plaintext is at most modulus size
                    data.len()
                }
                _ => {
                    sess.active_operation = None;
                    return CKR_MECHANISM_INVALID;
                }
            };
            unsafe {
                *pul_data_len = estimated as CK_ULONG;
            }
            return CKR_OK;
        }

        let result = match mechanism {
            CKM_AES_GCM if !mech_param.is_empty() => {
                let (iv, aad) = mech_param.split_at(GCM_IV_LEN);
                hsm.crypto_backend
                    .aes_256_gcm_decrypt_with_iv(key_bytes, iv, aad, data)
            }
            CKM_AES_GCM => hsm.crypto_backend.aes_256_gcm_decrypt(key_bytes, data),
            CKM_AES_CBC => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_decrypt_unpadded(key_bytes, &mech_param, data)
                }
            }
            CKM_AES_CBC_PAD => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_decrypt(key_bytes, &mech_param, data)
                }
            }
            CKM_AES_CTR => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_ctr_decrypt(key_bytes, &mech_param, data)
                }
            }
            CKM_RSA_PKCS_OAEP => {
                let (oaep_hash, label) = match decode_oaep_param(&mech_param) {
                    Ok(p) => p,
                    Err(rv) => {
                        sess.active_operation = None;
                        return rv;
                    }
                };
                let slot_id = sess.slot_id;
                hsm.crypto_backend.rsa_oaep_decrypt_with_handle(
                    slot_id as u64,
                    key_handle as u64,
                    key_bytes,
                    data,
                    oaep_hash,
                    label,
                )
            }
            _ => {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        match result {
            Ok(decrypted) => {
                let buf_len = unsafe { *pul_data_len } as usize;
                if buf_len < decrypted.len() {
                    unsafe {
                        *pul_data_len = decrypted.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }

                let out = unsafe { slice::from_raw_parts_mut(p_data, decrypted.len()) };
                out.copy_from_slice(&decrypted);
                unsafe {
                    *pul_data_len = decrypted.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Decrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Decrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                sess.active_operation = None;
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if !sess.state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if sess.active_sign_verify.is_some()
            || matches!(
                &sess.active_operation,
                Some(
                    ActiveOperation::Sign { .. }
                        | ActiveOperation::Verify { .. }
                        | ActiveOperation::SignRecover { .. }
                        | ActiveOperation::VerifyRecover { .. }
                )
            )
        {
            return CKR_OPERATION_ACTIVE;
        }

        // CKM_ML_DSA / CKM_SLH_DSA take the parameter set from the key.
        let mechanism = match resolve_pqc_sign_mechanism(&hsm, p_mechanism, key) {
            Ok(m) => m,
            Err(rv) => return rv,
        };

        // Explicit SHA-1 rejection: CKM_SHA1_RSA_PKCS is deprecated per
        // NIST SP 800-131A Rev.2.  Block it at the ABI boundary regardless
        // of what the mechanisms module says, as defense-in-depth.
        if mechanism == CKM_SHA1_RSA_PKCS {
            tracing::error!(
                "C_SignInit: SHA-1 based RSA signing (CKM_SHA1_RSA_PKCS) is prohibited"
            );
            return CKR_MECHANISM_INVALID;
        }

        if !mechanisms::is_sign_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check (signing context)
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, true)
        {
            return rv;
        }

        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, true) {
                return rv;
            }
            if !obj_read.can_sign {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // SP 800-57 lifecycle check
            if obj_read.check_lifecycle("sign").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // FIPS approved-services key-size enforcement
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        // Create a hasher if the mechanism has a built-in hash (for multi-part support)
        let hasher = sign::sign_mechanism_to_digest_mechanism(mechanism)
            .and_then(|digest_mech| hsm.crypto_backend.create_hasher(digest_mech).ok());

        if obj.read().always_authenticate() {
            sess.context_authenticated = false;
        }
        let op = ActiveOperation::Sign {
            mechanism,
            key_handle: key,
            data: Zeroizing::new(Vec::new()),
            hasher,
            cached_object: Some(obj.clone()),
        };
        if sess.active_operation.is_none() {
            sess.active_operation = Some(op);
        } else {
            sess.active_sign_verify = Some(op);
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Sign(
    session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_data.is_null() || pul_signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Sign { .. })
        }) {
            return rv;
        }

        let (mechanism, key_handle) = match &sess.active_operation {
            Some(ActiveOperation::Sign {
                mechanism,
                key_handle,
                ..
            }) => (*mechanism, *key_handle),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        if (data_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            return CKR_DATA_LEN_RANGE;
        }
        let data = unsafe { slice::from_raw_parts(p_data, data_len as usize) };

        let obj = match hsm.object_store.get_object(key_handle) {
            Ok(o) => o,
            Err(e) => {
                sess.active_operation = None;
                return err_to_rv(e);
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        // Length query: estimate output size WITHOUT performing the actual
        // signature, preserving the operation state and avoiding RNG waste
        // (important for ECDSA which consumes a random nonce per signature).
        if p_signature.is_null() {
            let est = match estimated_signature_len(mechanism, &obj) {
                Some(n) => n,
                None => {
                    sess.active_operation = None;
                    return CKR_MECHANISM_INVALID;
                }
            };
            unsafe {
                *pul_signature_len = est as CK_ULONG;
            }
            return CKR_OK;
        }

        let slot_id = sess.slot_id;
        let result = sign_single_shot(
            &*hsm.crypto_backend,
            slot_id as u64,
            key_handle as u64,
            mechanism,
            key_bytes,
            data,
            &obj,
        );

        match result {
            Ok(signature) => {
                let buf_len = unsafe { *pul_signature_len } as usize;
                if buf_len < signature.len() {
                    unsafe {
                        *pul_signature_len = signature.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }

                let out = unsafe { slice::from_raw_parts_mut(p_signature, signature.len()) };
                out.copy_from_slice(&signature);
                unsafe {
                    *pul_signature_len = signature.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Sign {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Sign {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                sess.active_operation = None;
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// Helper to check if EC params correspond to P-256 (secp256r1 / prime256v1)
fn is_p256_params(ec_params: &[u8]) -> bool {
    // OID for secp256r1: 1.2.840.10045.3.1.7 = 06 08 2A 86 48 CE 3D 03 01 07
    const P256_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    ec_params == P256_OID
}

/// Helper to check if EC params correspond to P-384 (secp384r1)
fn is_p384_params(ec_params: &[u8]) -> bool {
    // OID for secp384r1: 1.3.132.0.34 = 06 05 2B 81 04 00 22
    const P384_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    ec_params == P384_OID
}

/// Helper to check if EC params correspond to P-521 (secp521r1)
fn is_p521_params(ec_params: &[u8]) -> bool {
    // OID for secp521r1: 1.3.132.0.35 = 06 05 2B 81 04 00 23
    const P521_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];
    ec_params == P521_OID
}

/// Single-shot sign: hash + sign in one step (used by C_Sign and C_SignFinal for non-hashed mechanisms).
///
/// `slot_id` and `key_handle` identify the PKCS#11 object backing `key_bytes`;
/// for RSA mechanisms they are forwarded to `*_with_handle` backend methods so
/// the backend can hit the handle-based RSA private-key cache and avoid
/// re-parsing PKCS#8 DER on every call (see ROADMAP.md "Eliminate
/// per-operation RSA key re-parsing").
fn sign_single_shot(
    backend: &dyn CryptoBackend,
    slot_id: u64,
    key_handle: u64,
    mechanism: CK_MECHANISM_TYPE,
    key_bytes: &[u8],
    data: &[u8],
    obj: &crate::store::object::StoredObject,
) -> HsmResult<Vec<u8>> {
    if sign::is_pss_mechanism(mechanism) {
        let hash = sign::pss_mechanism_to_hash(mechanism)?;
        backend.rsa_pss_sign_with_handle(slot_id, key_handle, key_bytes, data, hash)
    } else if sign::is_ecdsa_mechanism(mechanism) {
        let key_type = obj.key_type.unwrap_or(0);
        match key_type {
            CKK_EC => {
                let digest_buf;
                let digest: &[u8] = match sign::ecdsa_mechanism_to_hash(mechanism)? {
                    Some(sign::HashAlg::Sha256) => {
                        digest_buf = backend.compute_digest(CKM_SHA256, data)?;
                        &digest_buf
                    }
                    Some(sign::HashAlg::Sha384) => {
                        digest_buf = backend.compute_digest(CKM_SHA384, data)?;
                        &digest_buf
                    }
                    Some(sign::HashAlg::Sha512) => {
                        digest_buf = backend.compute_digest(CKM_SHA512, data)?;
                        &digest_buf
                    }
                    None => data,
                };
                let ec_params = obj.ec_params.as_deref().unwrap_or(&[]);
                if is_p521_params(ec_params) {
                    backend.ecdsa_p521_sign_prehashed(key_bytes, digest)
                } else if is_p384_params(ec_params) {
                    backend.ecdsa_p384_sign_prehashed(key_bytes, digest)
                } else {
                    backend.ecdsa_p256_sign_prehashed(key_bytes, digest)
                }
            }
            _ => Err(HsmError::KeyTypeInconsistent),
        }
    } else if sign::is_eddsa_mechanism(mechanism) {
        backend.ed25519_sign(key_bytes, data)
    } else if pqc::is_ml_dsa_mechanism(mechanism) {
        let variant = pqc::mechanism_to_ml_dsa_variant(mechanism).unwrap();
        backend.ml_dsa_sign(key_bytes, data, variant)
    } else if pqc::is_slh_dsa_mechanism(mechanism) {
        let variant = pqc::mechanism_to_slh_dsa_variant(mechanism).unwrap();
        backend.slh_dsa_sign(key_bytes, data, variant)
    } else if pqc::is_hybrid_mechanism(mechanism) {
        let ecdsa_key = obj
            .extra_attributes
            .get(&CKA_EC_POINT)
            .or(obj.ec_point.as_ref())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        backend.hybrid_sign(key_bytes, ecdsa_key, data)
    } else {
        // RSA PKCS#1 v1.5
        let hash_alg = sign::mechanism_to_hash(mechanism);
        backend.rsa_pkcs1v15_sign_with_handle(slot_id, key_handle, key_bytes, data, hash_alg)
    }
}

/// Prehashed sign: used by C_SignFinal when data was hashed via multi-part C_SignUpdate.
/// The `digest` is the finalized hash output.
///
/// `slot_id` and `key_handle` are forwarded to `*_with_handle` backend methods
/// for the RSA paths (see `sign_single_shot`).
fn sign_prehashed(
    backend: &dyn CryptoBackend,
    slot_id: u64,
    key_handle: u64,
    mechanism: CK_MECHANISM_TYPE,
    key_bytes: &[u8],
    digest: &[u8],
    obj: &crate::store::object::StoredObject,
) -> HsmResult<Vec<u8>> {
    if sign::is_pss_mechanism(mechanism) {
        let hash = sign::pss_mechanism_to_hash(mechanism)?;
        backend.rsa_pss_sign_prehashed_with_handle(slot_id, key_handle, key_bytes, digest, hash)
    } else if sign::is_ecdsa_mechanism(mechanism) {
        let key_type = obj.key_type.unwrap_or(0);
        match key_type {
            CKK_EC => {
                let ec_params = obj.ec_params.as_deref().unwrap_or(&[]);
                if is_p521_params(ec_params) {
                    backend.ecdsa_p521_sign_prehashed(key_bytes, digest)
                } else if is_p384_params(ec_params) {
                    backend.ecdsa_p384_sign_prehashed(key_bytes, digest)
                } else {
                    backend.ecdsa_p256_sign_prehashed(key_bytes, digest)
                }
            }
            _ => Err(HsmError::KeyTypeInconsistent),
        }
    } else {
        // RSA PKCS#1 v1.5 prehashed
        let hash_alg = sign::mechanism_to_hash(mechanism).ok_or(HsmError::MechanismInvalid)?;
        backend.rsa_pkcs1v15_sign_prehashed_with_handle(
            slot_id, key_handle, key_bytes, digest, hash_alg,
        )
    }
}

/// Single-shot verify: hash + verify in one step (used by C_Verify and C_VerifyFinal for non-hashed mechanisms).
///
/// `slot_id` and `key_handle` identify the PKCS#11 object backing the public
/// key; for RSA mechanisms they are forwarded to `*_with_handle` backend
/// methods so the backend can hit the handle-based RSA public-key cache and
/// avoid rebuilding the BigUint modulus + exponent on every call (see
/// ROADMAP.md "Cache parsed RSA public keys").
fn verify_single_shot(
    backend: &dyn CryptoBackend,
    slot_id: u64,
    key_handle: u64,
    mechanism: CK_MECHANISM_TYPE,
    data: &[u8],
    signature: &[u8],
    obj: &crate::store::object::StoredObject,
) -> HsmResult<bool> {
    if sign::is_pss_mechanism(mechanism) {
        let modulus = obj.modulus.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let pub_exp = obj
            .public_exponent
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let hash = sign::pss_mechanism_to_hash(mechanism)?;
        backend.rsa_pss_verify_with_handle(
            slot_id, key_handle, modulus, pub_exp, data, signature, hash,
        )
    } else if sign::is_ecdsa_mechanism(mechanism) {
        let ec_point = obj.ec_point.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let digest_buf;
        let digest: &[u8] = match sign::ecdsa_mechanism_to_hash(mechanism)? {
            Some(sign::HashAlg::Sha256) => {
                digest_buf = backend.compute_digest(CKM_SHA256, data)?;
                &digest_buf
            }
            Some(sign::HashAlg::Sha384) => {
                digest_buf = backend.compute_digest(CKM_SHA384, data)?;
                &digest_buf
            }
            Some(sign::HashAlg::Sha512) => {
                digest_buf = backend.compute_digest(CKM_SHA512, data)?;
                &digest_buf
            }
            None => data,
        };
        let ec_params = obj.ec_params.as_deref().unwrap_or(&[]);
        if is_p521_params(ec_params) {
            backend.ecdsa_p521_verify_prehashed(ec_point, digest, signature)
        } else if is_p384_params(ec_params) {
            backend.ecdsa_p384_verify_prehashed(ec_point, digest, signature)
        } else {
            backend.ecdsa_p256_verify_prehashed(ec_point, digest, signature)
        }
    } else if sign::is_eddsa_mechanism(mechanism) {
        let pub_key = obj
            .public_key_data
            .as_deref()
            .or(obj.ec_point.as_deref())
            .ok_or(HsmError::KeyHandleInvalid)?;
        backend.ed25519_verify(pub_key, data, signature)
    } else if pqc::is_ml_dsa_mechanism(mechanism) {
        let pub_key = obj
            .public_key_data
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let variant = pqc::mechanism_to_ml_dsa_variant(mechanism).unwrap();
        backend.ml_dsa_verify(pub_key, data, signature, variant)
    } else if pqc::is_slh_dsa_mechanism(mechanism) {
        let pub_key = obj
            .public_key_data
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let variant = pqc::mechanism_to_slh_dsa_variant(mechanism).unwrap();
        backend.slh_dsa_verify(pub_key, data, signature, variant)
    } else if pqc::is_hybrid_mechanism(mechanism) {
        let ml_dsa_vk = obj
            .public_key_data
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let ecdsa_pk = obj
            .extra_attributes
            .get(&CKA_EC_POINT)
            .or(obj.ec_point.as_ref())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        backend.hybrid_verify(ml_dsa_vk, ecdsa_pk, data, signature)
    } else {
        // RSA PKCS#1 v1.5
        let modulus = obj.modulus.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let pub_exp = obj
            .public_exponent
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let hash_alg = sign::mechanism_to_hash(mechanism);
        backend.rsa_pkcs1v15_verify_with_handle(
            slot_id, key_handle, modulus, pub_exp, data, signature, hash_alg,
        )
    }
}

/// Prehashed verify: used by C_VerifyFinal when data was hashed via multi-part C_VerifyUpdate.
/// The `digest` is the finalized hash output.
///
/// `slot_id` and `key_handle` are forwarded to `*_with_handle` backend methods
/// for the RSA paths (see `verify_single_shot`).
fn verify_prehashed(
    backend: &dyn CryptoBackend,
    slot_id: u64,
    key_handle: u64,
    mechanism: CK_MECHANISM_TYPE,
    digest: &[u8],
    signature: &[u8],
    obj: &crate::store::object::StoredObject,
) -> HsmResult<bool> {
    if sign::is_pss_mechanism(mechanism) {
        let modulus = obj.modulus.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let pub_exp = obj
            .public_exponent
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let hash = sign::pss_mechanism_to_hash(mechanism)?;
        backend.rsa_pss_verify_prehashed_with_handle(
            slot_id, key_handle, modulus, pub_exp, digest, signature, hash,
        )
    } else if sign::is_ecdsa_mechanism(mechanism) {
        let ec_point = obj.ec_point.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let ec_params = obj.ec_params.as_deref().unwrap_or(&[]);
        if is_p521_params(ec_params) {
            backend.ecdsa_p521_verify_prehashed(ec_point, digest, signature)
        } else if is_p384_params(ec_params) {
            backend.ecdsa_p384_verify_prehashed(ec_point, digest, signature)
        } else {
            backend.ecdsa_p256_verify_prehashed(ec_point, digest, signature)
        }
    } else {
        // RSA PKCS#1 v1.5 prehashed
        let modulus = obj.modulus.as_deref().ok_or(HsmError::KeyHandleInvalid)?;
        let pub_exp = obj
            .public_exponent
            .as_deref()
            .ok_or(HsmError::KeyHandleInvalid)?;
        let hash_alg = sign::mechanism_to_hash(mechanism).ok_or(HsmError::MechanismInvalid)?;
        backend.rsa_pkcs1v15_verify_prehashed_with_handle(
            slot_id, key_handle, modulus, pub_exp, digest, signature, hash_alg,
        )
    }
}

#[no_mangle]
pub extern "C" fn C_VerifyInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if sess.active_sign_verify.is_some()
            || matches!(
                &sess.active_operation,
                Some(
                    ActiveOperation::Sign { .. }
                        | ActiveOperation::Verify { .. }
                        | ActiveOperation::SignRecover { .. }
                        | ActiveOperation::VerifyRecover { .. }
                )
            )
        {
            return CKR_OPERATION_ACTIVE;
        }

        // CKM_ML_DSA / CKM_SLH_DSA take the parameter set from the key.
        let mechanism = match resolve_pqc_sign_mechanism(&hsm, p_mechanism, key) {
            Ok(m) => m,
            Err(rv) => return rv,
        };
        if !mechanisms::is_sign_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check (verify is not a signing context)
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            // Private keys require login before use
            if obj_read.private && !sess.state.is_user() {
                return CKR_USER_NOT_LOGGED_IN;
            }
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, false) {
                return rv;
            }
            if !obj_read.can_verify {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // SP 800-57 lifecycle check
            if obj_read.check_lifecycle("verify").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            // FIPS approved-services key-size enforcement
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        // Create a hasher if the mechanism has a built-in hash (for multi-part support)
        let hasher = sign::sign_mechanism_to_digest_mechanism(mechanism)
            .and_then(|digest_mech| hsm.crypto_backend.create_hasher(digest_mech).ok());

        let op = ActiveOperation::Verify {
            mechanism,
            key_handle: key,
            data: Zeroizing::new(Vec::new()),
            hasher,
            cached_object: Some(obj.clone()),
        };
        if sess.active_operation.is_none() {
            sess.active_operation = Some(op);
        } else {
            sess.active_sign_verify = Some(op);
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Verify(
    session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    signature_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_data.is_null() || p_signature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let (mechanism, key_handle) = match &sess.active_operation {
            Some(ActiveOperation::Verify {
                mechanism,
                key_handle,
                ..
            }) => (*mechanism, *key_handle),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        if (data_len as usize) > MAX_SINGLE_BUFFER || (signature_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            return CKR_DATA_LEN_RANGE;
        }
        let data = unsafe { slice::from_raw_parts(p_data, data_len as usize) };
        let signature = unsafe { slice::from_raw_parts(p_signature, signature_len as usize) };

        let obj = match hsm.object_store.get_object(key_handle) {
            Ok(o) => o,
            Err(e) => {
                sess.active_operation = None;
                return err_to_rv(e);
            }
        };
        let obj = obj.read();

        let slot_id = sess.slot_id;
        let result = verify_single_shot(
            &*hsm.crypto_backend,
            slot_id as u64,
            key_handle as u64,
            mechanism,
            data,
            signature,
            &obj,
        );

        sess.active_operation = None;

        match result {
            Ok(true) => {
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Ok(false) => {
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(CKR_SIGNATURE_INVALID as u64),
                    None,
                );
                CKR_SIGNATURE_INVALID
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Key generation
// ============================================================================

#[no_mangle]
pub extern "C" fn C_GenerateKey(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    ph_key: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() || ph_key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        if !sess.read().is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if mechanism != CKM_AES_KEY_GEN {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let template = if p_template.is_null() {
            vec![]
        } else {
            match parse_template(p_template, count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };
        if let Err(rv) = check_trusted_attr(&template, &sess.read().state) {
            return rv;
        }

        // Get value_len from template (default 32 for AES-256)
        let key_len = template
            .iter()
            .find(|(t, _)| *t == CKA_VALUE_LEN)
            .and_then(|(_, v)| {
                if v.len() >= std::mem::size_of::<CK_ULONG>() {
                    let mut buf = [0u8; std::mem::size_of::<CK_ULONG>()];
                    buf.copy_from_slice(&v[..std::mem::size_of::<CK_ULONG>()]);
                    Some(CK_ULONG::from_ne_bytes(buf) as usize)
                } else {
                    None
                }
            })
            .unwrap_or(32);

        // FIPS approved-services key-size enforcement (key length is in bytes)
        if let Err(e) = approved_services::enforce(
            mechanism,
            &hsm.algorithm_config,
            Some((key_len as u32).saturating_mul(8)),
        ) {
            return err_to_rv(e);
        }

        let key_material = match hsm
            .crypto_backend
            .generate_aes_key(key_len, hsm.algorithm_config.fips_approved_only)
        {
            Ok(k) => k,
            Err(e) => return err_to_rv(e),
        };

        let handle = match hsm.object_store.next_handle() {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };
        let mut obj = StoredObject::new(handle, CKO_SECRET_KEY);
        obj.key_type = Some(CKK_AES);
        obj.key_material = Some(key_material);
        obj.value_len = Some(key_len as CK_ULONG);
        obj.can_encrypt = true;
        obj.can_decrypt = true;
        obj.sensitive = true;
        obj.extractable = false;
        obj.private = true;

        // Apply template overrides
        for (attr_type, value) in &template {
            match *attr_type {
                CKA_LABEL => obj.label = value.clone(),
                CKA_ID => obj.id = value.clone(),
                CKA_TOKEN => {
                    obj.token_object = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_PRIVATE => {
                    obj.private = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_SENSITIVE => {
                    obj.sensitive = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_EXTRACTABLE => {
                    obj.extractable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_ENCRYPT => {
                    obj.can_encrypt = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_DECRYPT => {
                    obj.can_decrypt = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_WRAP => {
                    obj.can_wrap = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_UNWRAP => {
                    obj.can_unwrap = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_START_DATE => {
                    if value.len() == 8 {
                        let mut date = [0u8; 8];
                        date.copy_from_slice(value);
                        obj.start_date = Some(date);
                    } else if value.is_empty() {
                        obj.start_date = None;
                    }
                }
                CKA_END_DATE => {
                    if value.len() == 8 {
                        let mut date = [0u8; 8];
                        date.copy_from_slice(value);
                        obj.end_date = Some(date);
                    } else if value.is_empty() {
                        obj.end_date = None;
                    }
                }
                CKA_MODIFIABLE => {
                    obj.modifiable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_DESTROYABLE => {
                    obj.destroyable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_COPYABLE => {
                    obj.copyable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_WRAP_TEMPLATE
                | CKA_UNWRAP_TEMPLATE
                | CKA_WRAP_WITH_TRUSTED
                | CKA_TRUSTED
                | CKA_SIGN_RECOVER
                | CKA_VERIFY_RECOVER => {
                    obj.extra_attributes.insert(*attr_type, value.clone());
                }
                _ => {}
            }
        }

        obj.session_handle = Some(session);
        obj.mark_generated();
        if let Err(e) = hsm.object_store.insert_object(obj) {
            return err_to_rv(e);
        }

        let _ = hsm.audit_log.record(
            session as u64,
            AuditOperation::GenerateKey {
                mechanism: mechanism as u64,
                key_length: key_len as u32,
                fips_approved: mechanisms::is_fips_approved(mechanism),
            },
            AuditResult::Success,
            None,
        );

        unsafe {
            *ph_key = handle;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GenerateKeyPair(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    p_public_key_template: CK_ATTRIBUTE_PTR,
    public_key_attr_count: CK_ULONG,
    p_private_key_template: CK_ATTRIBUTE_PTR,
    private_key_attr_count: CK_ULONG,
    ph_public_key: CK_OBJECT_HANDLE_PTR,
    ph_private_key: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() || ph_public_key.is_null() || ph_private_key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        if !sess.read().is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_keypair_gen_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let pub_template = if p_public_key_template.is_null() {
            vec![]
        } else {
            match parse_template(p_public_key_template, public_key_attr_count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };
        if let Err(rv) = check_trusted_attr(&pub_template, &sess.read().state) {
            return rv;
        }
        let priv_template = if p_private_key_template.is_null() {
            vec![]
        } else {
            match parse_template(p_private_key_template, private_key_attr_count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };
        if let Err(rv) = check_trusted_attr(&priv_template, &sess.read().state) {
            return rv;
        }

        let mechanism =
            match resolve_pqc_keypair_gen_mechanism(mechanism, &pub_template, &priv_template) {
                Ok(m) => m,
                Err(rv) => return rv,
            };

        // FIPS approved-services key-size enforcement.  Only RSA carries a
        // caller-supplied bit size (CKA_MODULUS_BITS); for EC / PQC the curve
        // or parameter set names imply size and approved_services::enforce
        // does not check size for those mechanisms.
        let keygen_bits = if mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN {
            Some(read_ulong_attr(&pub_template, CKA_MODULUS_BITS).unwrap_or(2048) as u32)
        } else {
            None
        };
        if let Err(e) = approved_services::enforce(mechanism, &hsm.algorithm_config, keygen_bits) {
            return err_to_rv(e);
        }

        let result = match mechanism {
            CKM_RSA_PKCS_KEY_PAIR_GEN => generate_rsa_keypair(&hsm, &pub_template, &priv_template),
            CKM_EC_KEY_PAIR_GEN => generate_ec_keypair(&hsm, &pub_template, &priv_template),
            CKM_EC_EDWARDS_KEY_PAIR_GEN | CKM_EDDSA => {
                generate_ed25519_keypair(&hsm, mechanism, &pub_template, &priv_template)
            }
            m if pqc::is_ml_kem_mechanism(m)
                || pqc::is_ml_dsa_mechanism(m)
                || pqc::is_slh_dsa_mechanism(m) =>
            {
                generate_pqc_keypair(&hsm, mechanism, &pub_template, &priv_template)
            }
            _ => return CKR_MECHANISM_INVALID,
        };
        let (pub_handle, priv_handle, key_length) = match result {
            Ok(r) => r,
            Err(rv) => return rv,
        };
        set_creator_session(&hsm, pub_handle, session);
        set_creator_session(&hsm, priv_handle, session);

        let _ = hsm.audit_log.record(
            session as u64,
            AuditOperation::GenerateKeyPair {
                mechanism: mechanism as u64,
                key_length,
                fips_approved: mechanisms::is_fips_approved(mechanism),
            },
            AuditResult::Success,
            None,
        );

        unsafe {
            *ph_public_key = pub_handle;
            *ph_private_key = priv_handle;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// RSA key pair generation helper
fn generate_rsa_keypair(
    hsm: &HsmCore,
    pub_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    priv_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, u32), CK_RV> {
    // Refuse the mechanism *before* generating anything when this build offers
    // no RSA private-key capability.
    //
    // Release builds refuse RustCrypto RSA private-key operations because of
    // RUSTSEC-2023-0071 (Marvin). Without this check the key pair is generated
    // and then fails its pairwise consistency test, which is treated as a
    // catastrophic cryptographic failure and latches the module error state --
    // so a single RSA keygen attempt bricked every subsequent operation,
    // including EC and AES. An unavailable mechanism is not a broken
    // implementation: report it as such and leave the module usable.
    if !hsm.crypto_backend.supports_rsa_private_ops() {
        tracing::warn!(
            "RSA key-pair generation refused: this build provides no RSA \
             private-key capability (RUSTSEC-2023-0071). Rebuild with the \
             aws-lc-rs backend to use RSA."
        );
        return Err(CKR_MECHANISM_INVALID);
    }

    let modulus_bits = read_ulong_attr(pub_template, CKA_MODULUS_BITS).unwrap_or(2048) as u32;

    let (private_key_der, modulus, pub_exp) = hsm
        .crypto_backend
        .generate_rsa_key_pair(modulus_bits, hsm.algorithm_config.fips_approved_only)
        .map_err(err_to_rv)?;

    // FIPS 140-3 §9.6: Pairwise consistency test
    if pairwise_test::rsa_pairwise_test(
        hsm.crypto_backend.as_ref(),
        &private_key_der,
        &modulus,
        &pub_exp,
    )
    .is_err()
    {
        tracing::error!("RSA pairwise consistency test failed — entering error state");
        POST_FAILED.store(true, Ordering::Release);
        return Err(CKR_GENERAL_ERROR);
    }

    let pub_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut pub_obj = StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
    pub_obj.key_type = Some(CKK_RSA);
    pub_obj.modulus = Some(modulus.clone());
    pub_obj.modulus_bits = Some(modulus_bits as CK_ULONG);
    pub_obj.public_exponent = Some(pub_exp.clone());
    pub_obj.can_verify = true;
    pub_obj.can_encrypt = true;
    pub_obj.private = false;
    pub_obj.sensitive = false;
    let rv = apply_pub_template(&mut pub_obj, pub_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    let priv_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut priv_obj = StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
    priv_obj.key_type = Some(CKK_RSA);
    priv_obj.key_material = Some(private_key_der);
    priv_obj.modulus = Some(modulus);
    priv_obj.modulus_bits = Some(modulus_bits as CK_ULONG);
    priv_obj.public_exponent = Some(pub_exp);
    priv_obj.can_sign = true;
    priv_obj.can_decrypt = true;
    priv_obj.sensitive = true;
    priv_obj.extractable = false;
    priv_obj.private = true;
    let rv = apply_priv_template(&mut priv_obj, priv_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    // Insert both halves under one store transaction: one fsync instead of
    // two, and a crash can no longer persist the public key without its
    // private half.
    pub_obj.mark_generated();
    priv_obj.mark_generated();
    hsm.object_store
        .insert_objects(vec![pub_obj, priv_obj])
        .map_err(err_to_rv)?;
    Ok((pub_handle, priv_handle, modulus_bits))
}

/// EC key pair generation helper (P-256 / P-384)
fn generate_ec_keypair(
    hsm: &HsmCore,
    pub_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    priv_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, u32), CK_RV> {
    // PKCS#11 v3.0 §2.3.4: CKA_EC_PARAMS must be specified in the public key template.
    let ec_params = pub_template
        .iter()
        .find(|(t, _)| *t == CKA_EC_PARAMS)
        .map(|(_, v)| v.clone())
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    if ec_params.is_empty() {
        return Err(CKR_TEMPLATE_INCOMPLETE);
    }
    if let Some((_, priv_params)) = priv_template.iter().find(|(t, _)| *t == CKA_EC_PARAMS) {
        if *priv_params != ec_params {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }

    let (private_key, public_key, key_bits, curve_id) = if is_p521_params(&ec_params) {
        let (priv_key, pub_key) = hsm
            .crypto_backend
            .generate_ec_p521_key_pair()
            .map_err(err_to_rv)?;
        (priv_key, pub_key, 521u32, 521)
    } else if is_p384_params(&ec_params) {
        let (priv_key, pub_key) = hsm
            .crypto_backend
            .generate_ec_p384_key_pair()
            .map_err(err_to_rv)?;
        (priv_key, pub_key, 384u32, 384)
    } else if is_p256_params(&ec_params) {
        let (priv_key, pub_key) = hsm
            .crypto_backend
            .generate_ec_p256_key_pair()
            .map_err(err_to_rv)?;
        (priv_key, pub_key, 256u32, 256)
    } else {
        return Err(CKR_CURVE_NOT_SUPPORTED);
    };

    // FIPS 140-3 §9.6: Pairwise consistency test
    let pairwise_result = match curve_id {
        521 => pairwise_test::ecdsa_p521_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
        ),
        384 => pairwise_test::ecdsa_p384_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
        ),
        _ => pairwise_test::ecdsa_p256_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
        ),
    };
    if pairwise_result.is_err() {
        tracing::error!("ECDSA pairwise consistency test failed — entering error state");
        POST_FAILED.store(true, Ordering::Release);
        return Err(CKR_GENERAL_ERROR);
    }

    let pub_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut pub_obj = StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
    pub_obj.key_type = Some(CKK_EC);
    pub_obj.ec_params = Some(ec_params.clone());
    pub_obj.ec_point = Some(public_key.clone());
    pub_obj.can_verify = true;
    pub_obj.private = false;
    pub_obj.sensitive = false;
    let rv = apply_pub_template(&mut pub_obj, pub_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    let priv_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut priv_obj = StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
    priv_obj.key_type = Some(CKK_EC);
    priv_obj.key_material = Some(private_key);
    priv_obj.ec_params = Some(ec_params);
    priv_obj.ec_point = Some(public_key);
    priv_obj.can_sign = true;
    priv_obj.can_derive = true;
    priv_obj.sensitive = true;
    priv_obj.extractable = false;
    priv_obj.private = true;
    let rv = apply_priv_template(&mut priv_obj, priv_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    // Insert both halves under one store transaction: one fsync instead of
    // two, and a crash can no longer persist the public key without its
    // private half.
    pub_obj.mark_generated();
    priv_obj.mark_generated();
    hsm.object_store
        .insert_objects(vec![pub_obj, priv_obj])
        .map_err(err_to_rv)?;
    Ok((pub_handle, priv_handle, key_bits))
}

/// Helper to check if EC params correspond to Ed25519 (id-Ed25519 OID 1.3.101.112
/// or PrintableString "edwards25519" per PKCS#11 v3.0 §2.3.12).
fn is_ed25519_params(ec_params: &[u8]) -> bool {
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    const ED25519_NAME: &[u8] = b"\x13\x0cedwards25519";
    ec_params == ED25519_OID || ec_params == ED25519_NAME
}

/// Helper to check if EC params correspond to X25519 (id-X25519 OID 1.3.101.110
/// or PrintableString "curve25519").
fn is_x25519_params(ec_params: &[u8]) -> bool {
    const X25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x6E];
    const X25519_NAME: &[u8] = b"
curve25519";
    ec_params == X25519_OID || ec_params == X25519_NAME
}

/// PKCS#11 v3.2 Edwards key objects: `CKA_EC_PARAMS` must name Ed25519, and
/// a private `CKA_VALUE` / public `CKA_EC_POINT` is the 32-byte RFC 8032 key.
/// Montgomery (X25519) keys are refused: no mechanism here can use them.
/// Checked at C_CreateObject instead of failing at first use.
fn check_curve25519_template(template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Result<(), CK_RV> {
    match read_ulong_attr(template, CKA_KEY_TYPE) {
        Some(CKK_EC_EDWARDS) => {}
        Some(CKK_EC_MONTGOMERY) => return Err(CKR_CURVE_NOT_SUPPORTED),
        _ => return Ok(()),
    }
    let attr = |t| {
        template
            .iter()
            .find(|(a, _)| *a == t)
            .map(|(_, v)| v.as_slice())
    };
    // CKA_EC_PARAMS must be given when the object is created.
    let params = attr(CKA_EC_PARAMS).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    if !is_ed25519_params(params) {
        // X25519 contradicts the key type; anything else (Ed448 included) is
        // a curve this token does not have.
        return Err(if is_x25519_params(params) {
            CKR_TEMPLATE_INCONSISTENT
        } else {
            CKR_CURVE_NOT_SUPPORTED
        });
    }
    // The private scalar and the public point (DER OCTET STRING or raw) are
    // both 32 bytes for Ed25519.
    let bad_len = match read_ulong_attr(template, CKA_CLASS) {
        Some(CKO_PRIVATE_KEY) => attr(CKA_VALUE).is_some_and(|v| v.len() != 32),
        Some(CKO_PUBLIC_KEY) => {
            attr(CKA_EC_POINT).is_some_and(|v| crate::store::ec_point::decode(v).len() != 32)
        }
        _ => false,
    };
    if bad_len {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID);
    }
    Ok(())
}

/// Ed25519 key pair generation helper
fn generate_ed25519_keypair(
    hsm: &HsmCore,
    mechanism: CK_MECHANISM_TYPE,
    pub_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    priv_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, u32), CK_RV> {
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    let ec_params = match pub_template.iter().find(|(t, _)| *t == CKA_EC_PARAMS) {
        Some((_, v)) => {
            if v.is_empty() {
                return Err(CKR_TEMPLATE_INCOMPLETE);
            }
            if !is_ed25519_params(v) {
                return Err(CKR_CURVE_NOT_SUPPORTED);
            }
            v.clone()
        }
        None => {
            // PKCS#11 v3.0 §2.3.12: CKM_EC_EDWARDS_KEY_PAIR_GEN requires CKA_EC_PARAMS;
            // legacy CKM_EDDSA keygen defaults to Ed25519 OID for backward compatibility.
            if mechanism == CKM_EC_EDWARDS_KEY_PAIR_GEN {
                return Err(CKR_TEMPLATE_INCOMPLETE);
            }
            ED25519_OID.to_vec()
        }
    };
    if let Some((_, priv_params)) = priv_template.iter().find(|(t, _)| *t == CKA_EC_PARAMS) {
        if *priv_params != ec_params {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }

    let (private_key, public_key) = hsm
        .crypto_backend
        .generate_ed25519_key_pair()
        .map_err(err_to_rv)?;

    // FIPS 140-3 §9.6: Pairwise consistency test
    if pairwise_test::ed25519_pairwise_test(hsm.crypto_backend.as_ref(), &private_key, &public_key)
        .is_err()
    {
        tracing::error!("Ed25519 pairwise consistency test failed — entering error state");
        POST_FAILED.store(true, Ordering::Release);
        return Err(CKR_GENERAL_ERROR);
    }

    let pub_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut pub_obj = StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
    pub_obj.key_type = Some(CKK_EC_EDWARDS);
    pub_obj.ec_params = Some(ec_params.clone());
    pub_obj.public_key_data = Some(public_key.clone());
    pub_obj.ec_point = Some(public_key.clone());
    pub_obj.can_verify = true;
    pub_obj.private = false;
    pub_obj.sensitive = false;
    let rv = apply_pub_template(&mut pub_obj, pub_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    let priv_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut priv_obj = StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
    priv_obj.key_type = Some(CKK_EC_EDWARDS);
    priv_obj.ec_params = Some(ec_params);
    priv_obj.key_material = Some(private_key);
    priv_obj.public_key_data = Some(public_key.clone());
    priv_obj.ec_point = Some(public_key);
    priv_obj.can_sign = true;
    priv_obj.sensitive = true;
    priv_obj.extractable = false;
    priv_obj.private = true;
    let rv = apply_priv_template(&mut priv_obj, priv_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    // Insert both halves under one store transaction: one fsync instead of
    // two, and a crash can no longer persist the public key without its
    // private half.
    pub_obj.mark_generated();
    priv_obj.mark_generated();
    hsm.object_store
        .insert_objects(vec![pub_obj, priv_obj])
        .map_err(err_to_rv)?;
    Ok((pub_handle, priv_handle, 256))
}

/// PQC key pair generation helper (ML-KEM, ML-DSA, SLH-DSA)
fn generate_pqc_keypair(
    hsm: &HsmCore,
    mechanism: CK_MECHANISM_TYPE,
    pub_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    priv_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, u32), CK_RV> {
    let (private_key, public_key, key_type, key_bits) =
        if let Some(variant) = pqc::mechanism_to_ml_kem_variant(mechanism) {
            let (dk_seed, ek_bytes) = hsm
                .crypto_backend
                .ml_kem_keygen(variant)
                .map_err(err_to_rv)?;
            let bits = match variant {
                pqc::MlKemVariant::MlKem512 => 512u32,
                pqc::MlKemVariant::MlKem768 => 768,
                pqc::MlKemVariant::MlKem1024 => 1024,
            };
            (dk_seed, ek_bytes, CKK_ML_KEM, bits)
        } else if let Some(variant) = pqc::mechanism_to_ml_dsa_variant(mechanism) {
            let (sk_seed, vk_bytes) = hsm
                .crypto_backend
                .ml_dsa_keygen(variant)
                .map_err(err_to_rv)?;
            let bits = match variant {
                pqc::MlDsaVariant::MlDsa44 => 44u32,
                pqc::MlDsaVariant::MlDsa65 => 65,
                pqc::MlDsaVariant::MlDsa87 => 87,
            };
            (sk_seed, vk_bytes, CKK_ML_DSA, bits)
        } else if let Some(variant) = pqc::mechanism_to_slh_dsa_variant(mechanism) {
            let (sk_bytes, vk_bytes) = hsm
                .crypto_backend
                .slh_dsa_keygen(variant)
                .map_err(err_to_rv)?;
            let bits = match variant {
                pqc::SlhDsaVariant::Sha2_128s => 128u32,
                pqc::SlhDsaVariant::Sha2_256s => 256,
            };
            (sk_bytes, vk_bytes, CKK_SLH_DSA, bits)
        } else {
            return Err(CKR_MECHANISM_INVALID);
        };

    // FIPS 140-3 §9.6: Pairwise consistency test for PQC key pairs
    let pairwise_result = if key_type == CKK_ML_KEM {
        let variant_name = match pqc::mechanism_to_ml_kem_variant(mechanism).unwrap() {
            pqc::MlKemVariant::MlKem512 => "ML-KEM-512",
            pqc::MlKemVariant::MlKem768 => "ML-KEM-768",
            pqc::MlKemVariant::MlKem1024 => "ML-KEM-1024",
        };
        pairwise_test::ml_kem_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
            variant_name,
        )
    } else if key_type == CKK_ML_DSA {
        let variant_name = match pqc::mechanism_to_ml_dsa_variant(mechanism).unwrap() {
            pqc::MlDsaVariant::MlDsa44 => "ML-DSA-44",
            pqc::MlDsaVariant::MlDsa65 => "ML-DSA-65",
            pqc::MlDsaVariant::MlDsa87 => "ML-DSA-87",
        };
        pairwise_test::ml_dsa_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
            variant_name,
        )
    } else if key_type == CKK_SLH_DSA {
        let variant_name = match pqc::mechanism_to_slh_dsa_variant(mechanism).unwrap() {
            pqc::SlhDsaVariant::Sha2_128s => "SLH-DSA-SHA2-128s",
            pqc::SlhDsaVariant::Sha2_256s => "SLH-DSA-SHA2-256s",
        };
        pairwise_test::slh_dsa_pairwise_test(
            hsm.crypto_backend.as_ref(),
            &private_key,
            &public_key,
            variant_name,
        )
    } else {
        Ok(())
    };
    if pairwise_result.is_err() {
        tracing::error!("PQC pairwise consistency test failed — entering error state");
        POST_FAILED.store(true, Ordering::Release);
        return Err(CKR_GENERAL_ERROR);
    }

    let pub_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut pub_obj = StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
    pub_obj.key_type = Some(key_type);
    pub_obj.public_key_data = Some(public_key.clone());
    pub_obj.can_verify = key_type != CKK_ML_KEM;
    pub_obj.can_derive = key_type == CKK_ML_KEM; // KEM uses derive for encapsulate
    pub_obj.private = false;
    pub_obj.sensitive = false;
    let rv = apply_pub_template(&mut pub_obj, pub_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    let priv_handle = hsm.object_store.next_handle().map_err(err_to_rv)?;
    let mut priv_obj = StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
    priv_obj.key_type = Some(key_type);
    priv_obj.key_material = Some(private_key);
    priv_obj.public_key_data = Some(public_key);
    priv_obj.can_sign = key_type != CKK_ML_KEM;
    priv_obj.can_derive = key_type == CKK_ML_KEM; // KEM uses derive for decapsulate
    priv_obj.sensitive = true;
    priv_obj.extractable = false;
    priv_obj.private = true;
    let rv = apply_priv_template(&mut priv_obj, priv_template);
    if rv != CKR_OK {
        return Err(rv);
    }

    // Insert both halves under one store transaction: one fsync instead of
    // two, and a crash can no longer persist the public key without its
    // private half.
    pub_obj.mark_generated();
    priv_obj.mark_generated();
    hsm.object_store
        .insert_objects(vec![pub_obj, priv_obj])
        .map_err(err_to_rv)?;
    Ok((pub_handle, priv_handle, key_bits))
}

fn read_ulong_attr(
    template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    attr: CK_ATTRIBUTE_TYPE,
) -> Option<CK_ULONG> {
    template
        .iter()
        .find(|(t, _)| *t == attr)
        .and_then(|(_, v)| {
            if v.len() >= std::mem::size_of::<CK_ULONG>() {
                let mut buf = [0u8; std::mem::size_of::<CK_ULONG>()];
                buf.copy_from_slice(&v[..std::mem::size_of::<CK_ULONG>()]);
                Some(CK_ULONG::from_ne_bytes(buf))
            } else {
                None
            }
        })
}

fn apply_pub_template(obj: &mut StoredObject, template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> CK_RV {
    for (attr_type, value) in template {
        match *attr_type {
            CKA_LABEL => obj.label = value.clone(),
            CKA_ID => obj.id = value.clone(),
            CKA_TOKEN => {
                obj.token_object = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_VERIFY => {
                obj.can_verify = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_ENCRYPT => {
                obj.can_encrypt = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_WRAP => {
                obj.can_wrap = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_START_DATE => {
                if value.len() == 8 {
                    let mut date = [0u8; 8];
                    date.copy_from_slice(value);
                    obj.start_date = Some(date);
                } else if value.is_empty() {
                    obj.start_date = None;
                }
            }
            CKA_END_DATE => {
                if value.len() == 8 {
                    let mut date = [0u8; 8];
                    date.copy_from_slice(value);
                    obj.end_date = Some(date);
                } else if value.is_empty() {
                    obj.end_date = None;
                }
            }
            CKA_WRAP_TEMPLATE | CKA_TRUSTED | CKA_VERIFY_RECOVER => {
                obj.extra_attributes.insert(*attr_type, value.clone());
            }
            _ => {}
        }
    }
    CKR_OK
}

fn apply_priv_template(obj: &mut StoredObject, template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> CK_RV {
    for (attr_type, value) in template {
        match *attr_type {
            CKA_LABEL => obj.label = value.clone(),
            CKA_ID => obj.id = value.clone(),
            CKA_TOKEN => {
                obj.token_object = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_SENSITIVE => {
                obj.sensitive = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_EXTRACTABLE => {
                obj.extractable = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_SIGN => {
                obj.can_sign = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_DECRYPT => {
                obj.can_decrypt = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_UNWRAP => {
                obj.can_unwrap = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_DERIVE => {
                obj.can_derive = match parse_ck_bbool(value) {
                    Ok(v) => v,
                    Err(rv) => return rv,
                }
            }
            CKA_START_DATE => {
                if value.len() == 8 {
                    let mut date = [0u8; 8];
                    date.copy_from_slice(value);
                    obj.start_date = Some(date);
                } else if value.is_empty() {
                    obj.start_date = None;
                }
            }
            CKA_END_DATE => {
                if value.len() == 8 {
                    let mut date = [0u8; 8];
                    date.copy_from_slice(value);
                    obj.end_date = Some(date);
                } else if value.is_empty() {
                    obj.end_date = None;
                }
            }
            CKA_UNWRAP_TEMPLATE | CKA_WRAP_WITH_TRUSTED | CKA_SIGN_RECOVER => {
                obj.extra_attributes.insert(*attr_type, value.clone());
            }
            CKA_ALWAYS_AUTHENTICATE => match parse_ck_bbool(value) {
                Ok(v) => {
                    obj.extra_attributes.insert(*attr_type, vec![v as u8]);
                }
                Err(rv) => return rv,
            },
            _ => {}
        }
    }
    CKR_OK
}

// ============================================================================
// Random generation
// ============================================================================

#[no_mangle]
pub extern "C" fn C_SeedRandom(
    session: CK_SESSION_HANDLE,
    _p_seed: CK_BYTE_PTR,
    _seed_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        let _ = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        // We use OsRng — seeding is not supported/needed
        CKR_RANDOM_SEED_NOT_SUPPORTED
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GenerateRandom(
    session: CK_SESSION_HANDLE,
    p_random_data: CK_BYTE_PTR,
    random_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_random_data.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if (random_len as usize) > MAX_SINGLE_BUFFER {
            return CKR_DATA_LEN_RANGE;
        }
        let _ = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };

        use rand::rngs::OsRng;
        use rand::RngCore;

        let data = unsafe { slice::from_raw_parts_mut(p_random_data, random_len as usize) };
        OsRng.fill_bytes(data);

        let _ = hsm.audit_log.record(
            session as u64,
            AuditOperation::GenerateRandom {
                length: random_len as u32,
            },
            AuditResult::Success,
            None,
        );

        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

// ============================================================================
// Stubs for unimplemented functions (return CKR_FUNCTION_NOT_SUPPORTED)
// ============================================================================

fn not_supported() -> CK_RV {
    catch_unwind(|| {
        if let Err(rv) = get_hsm() {
            return rv;
        }
        CKR_FUNCTION_NOT_SUPPORTED
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// C_GetOperationState saves the cryptographic operation state of a session.
/// Supports the two-call idiom: if pOperationState is NULL, only the length is returned.
#[no_mangle]
pub extern "C" fn C_GetOperationState(
    hSession: CK_SESSION_HANDLE,
    pOperationState: CK_BYTE_PTR,
    pulOperationStateLen: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pulOperationStateLen.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(hSession) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess = sess.read();

        // If concurrent dual-function operations are in progress, state cannot be saved
        if sess.active_digest.is_some() || sess.active_sign_verify.is_some() {
            return CKR_STATE_UNSAVEABLE;
        }

        let op = match &sess.active_operation {
            Some(op) => op,
            None => return CKR_OPERATION_NOT_INITIALIZED,
        };

        // Encrypt/Decrypt operations with key material are not saveable
        // (would require saving key handle binding which is session-specific)
        match op {
            ActiveOperation::Digest { .. } => {}
            ActiveOperation::Sign { .. } | ActiveOperation::Verify { .. } => {}
            ActiveOperation::Encrypt { .. }
            | ActiveOperation::Decrypt { .. }
            | ActiveOperation::SignRecover { .. }
            | ActiveOperation::VerifyRecover { .. } => {
                return CKR_STATE_UNSAVEABLE;
            }
        }

        let state_blob = match op.serialize_state(&hsm.state_hmac_key, hSession, sess.slot_id) {
            Ok(v) => v,
            Err(_) => return CKR_STATE_UNSAVEABLE,
        };

        if pOperationState.is_null() {
            // Length-only query
            unsafe {
                *pulOperationStateLen = state_blob.len() as CK_ULONG;
            }
            return CKR_OK;
        }

        let buf_len = unsafe { *pulOperationStateLen } as usize;
        if buf_len < state_blob.len() {
            unsafe {
                *pulOperationStateLen = state_blob.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let out = unsafe { slice::from_raw_parts_mut(pOperationState, state_blob.len()) };
        out.copy_from_slice(&state_blob);
        unsafe {
            *pulOperationStateLen = state_blob.len() as CK_ULONG;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// C_SetOperationState restores the cryptographic operation state of a session.
/// hEncryptionKey and hAuthenticationKey are used to supply key handles for
/// encrypt/decrypt and sign/verify operations respectively.
#[no_mangle]
pub extern "C" fn C_SetOperationState(
    hSession: CK_SESSION_HANDLE,
    pOperationState: CK_BYTE_PTR,
    ulOperationStateLen: CK_ULONG,
    _hEncryptionKey: CK_OBJECT_HANDLE,
    hAuthenticationKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pOperationState.is_null() || ulOperationStateLen == 0 {
            return CKR_ARGUMENTS_BAD;
        }
        // Defense-in-depth: cap caller-supplied length before constructing a
        // slice from raw parts. MAX_SINGLE_BUFFER mirrors the bound used by
        // encrypt/decrypt/sign/verify entry points; a serialized operation
        // state is far smaller than this in any realistic workload.
        if (ulOperationStateLen as usize) > MAX_SINGLE_BUFFER {
            return CKR_SAVED_STATE_INVALID;
        }

        let sess = match hsm.session_manager.get_session(hSession) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let slot_id = sess.read().slot_id;
        let is_user = sess.read().state.is_user();
        // A restored sign/verify keeps the key it started with, and a private
        // key still needs a user login.
        let restored_key = |saved: CK_OBJECT_HANDLE| -> Result<CK_OBJECT_HANDLE, CK_RV> {
            if hAuthenticationKey != 0 && hAuthenticationKey != saved {
                return Err(CKR_KEY_CHANGED);
            }
            let obj = hsm
                .object_store
                .get_object(saved)
                .map_err(|_| CKR_KEY_HANDLE_INVALID)?;
            if obj.read().private && !is_user {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
            Ok(saved)
        };

        let blob = unsafe { slice::from_raw_parts(pOperationState, ulOperationStateLen as usize) };

        let (op_type, mechanism, key_handle, _mechanism_param, data) =
            match ActiveOperation::deserialize_state(blob, &hsm.state_hmac_key, hSession, slot_id) {
                Ok(v) => v,
                Err(_) => return CKR_SAVED_STATE_INVALID,
            };

        // Reconstruct the ActiveOperation based on type
        let active_op = match op_type {
            // Digest: reconstruct hasher and re-feed accumulated data
            OP_TYPE_DIGEST => {
                let hasher = match hsm.crypto_backend.create_hasher(mechanism) {
                    Ok(mut h) => {
                        // Re-feed accumulated data to restore hasher state
                        if !data.is_empty() {
                            h.update(&data);
                        }
                        h
                    }
                    Err(_) => return CKR_SAVED_STATE_INVALID,
                };
                ActiveOperation::Digest {
                    mechanism,
                    hasher: Some(hasher),
                    accumulated_input: data,
                    key_digested: false,
                }
            }
            // Sign: reconstruct hasher (if hash-then-sign mechanism) and restore
            OP_TYPE_SIGN => {
                let resolved_key = match restored_key(key_handle) {
                    Ok(h) => h,
                    Err(rv) => return rv,
                };
                // Try to create a hasher for hash-then-sign mechanisms
                let hasher = hsm
                    .crypto_backend
                    .create_hasher(mechanism)
                    .ok()
                    .map(|mut h| {
                        if !data.is_empty() {
                            h.update(&data);
                        }
                        h
                    });
                ActiveOperation::Sign {
                    mechanism,
                    key_handle: resolved_key,
                    data,
                    hasher,
                    cached_object: None,
                }
            }
            // Verify: same as sign but uses hAuthenticationKey
            OP_TYPE_VERIFY => {
                let resolved_key = match restored_key(key_handle) {
                    Ok(h) => h,
                    Err(rv) => return rv,
                };
                let hasher = hsm
                    .crypto_backend
                    .create_hasher(mechanism)
                    .ok()
                    .map(|mut h| {
                        if !data.is_empty() {
                            h.update(&data);
                        }
                        h
                    });
                ActiveOperation::Verify {
                    mechanism,
                    key_handle: resolved_key,
                    data,
                    hasher,
                    cached_object: None,
                }
            }
            // Encrypt/Decrypt: not restorable
            OP_TYPE_ENCRYPT | OP_TYPE_DECRYPT => return CKR_SAVED_STATE_INVALID,
            _ => return CKR_SAVED_STATE_INVALID,
        };

        let mut sess = sess.write();
        sess.active_digest = None;
        sess.active_sign_verify = None;
        sess.active_operation = Some(active_op);
        // A restored operation has had no context-specific login.
        sess.context_authenticated = false;
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// C_CopyObject creates a deep copy of an existing object with optional
/// attribute modifications from the template.
///
/// PKCS#11 rules enforced:
/// - CKA_SENSITIVE can only be set to CK_TRUE (cannot decrease sensitivity)
/// - CKA_EXTRACTABLE can only be set to CK_FALSE (cannot increase extractability)
/// - CKA_CLASS and CKA_KEY_TYPE cannot be changed in the copy
/// - Session must be logged in for private objects
#[no_mangle]
pub extern "C" fn C_CopyObject(
    session: CK_SESSION_HANDLE,
    h_object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    ph_new_object: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if ph_new_object.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        // Verify session is valid
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess = sess.read();
        if !sess.is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        // Get source object
        let src_arc = match hsm.object_store.get_object(h_object) {
            Ok(o) => o,
            Err(_) => return CKR_OBJECT_HANDLE_INVALID,
        };
        let src_obj = src_arc.read();

        // Private objects require login
        if src_obj.private && !sess.state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }

        // PKCS#11: CKA_COPYABLE check — reject if object is not copyable
        if !src_obj.copyable {
            return CKR_ATTRIBUTE_READ_ONLY;
        }

        // Deep clone the source object
        let mut new_obj = src_obj.clone();
        drop(src_obj); // Release read lock

        // Assign a new handle
        let new_handle = match hsm.object_store.next_handle() {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };
        new_obj.handle = new_handle;

        // Parse and apply template modifications
        if !p_template.is_null() && count > 0 {
            // Defense-in-depth: clamp count to MAX_TEMPLATE_ATTRS to prevent
            // out-of-bounds reads from a malicious or bogus caller value,
            // matching the same limit used in parse_template().
            let clamped = (count as usize).min(MAX_TEMPLATE_ATTRS);
            let template = unsafe { slice::from_raw_parts(p_template, clamped) };

            for attr in template {
                let attr_type = attr.attr_type;
                let value = if attr.p_value.is_null() || attr.value_len == 0 {
                    &[] as &[u8]
                } else {
                    // Defense-in-depth: reject absurdly large attribute values
                    let len = attr.value_len as usize;
                    if len > MAX_ATTR_VALUE_LEN {
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    }
                    unsafe { slice::from_raw_parts(attr.p_value as *const u8, len) }
                };

                // Enforce PKCS#11 copy rules
                match attr_type {
                    // Cannot change object class
                    CKA_CLASS => {
                        let requested_class = if value.len() >= std::mem::size_of::<CK_ULONG>() {
                            CK_ULONG::from_ne_bytes(
                                value[..std::mem::size_of::<CK_ULONG>()]
                                    .try_into()
                                    .unwrap_or_default(),
                            )
                        } else {
                            return CKR_TEMPLATE_INCONSISTENT;
                        };
                        if requested_class != new_obj.class {
                            return CKR_TEMPLATE_INCONSISTENT;
                        }
                    }
                    // Cannot change key type
                    CKA_KEY_TYPE => {
                        if let Some(kt) = new_obj.key_type {
                            let requested_kt = if value.len() >= std::mem::size_of::<CK_ULONG>() {
                                CK_ULONG::from_ne_bytes(
                                    value[..std::mem::size_of::<CK_ULONG>()]
                                        .try_into()
                                        .unwrap_or_default(),
                                )
                            } else {
                                return CKR_TEMPLATE_INCONSISTENT;
                            };
                            if requested_kt != kt {
                                return CKR_TEMPLATE_INCONSISTENT;
                            }
                        }
                    }
                    // CKA_SENSITIVE can only increase (false → true OK, true → false ERROR)
                    CKA_SENSITIVE => {
                        let requested = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                        if new_obj.sensitive && !requested {
                            // Cannot decrease sensitivity
                            return CKR_TEMPLATE_INCONSISTENT;
                        }
                        new_obj.sensitive = requested;
                    }
                    // CKA_EXTRACTABLE can only decrease (true → false OK, false → true ERROR)
                    CKA_EXTRACTABLE => {
                        let requested = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                        if !new_obj.extractable && requested {
                            // Cannot increase extractability
                            return CKR_TEMPLATE_INCONSISTENT;
                        }
                        new_obj.extractable = requested;
                    }
                    // Other modifiable boolean attributes — validate CK_BBOOL length
                    CKA_LABEL => {
                        new_obj.label = value.to_vec();
                    }
                    CKA_ID => {
                        new_obj.id = value.to_vec();
                    }
                    CKA_TOKEN => {
                        new_obj.token_object = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_PRIVATE => {
                        new_obj.private = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_MODIFIABLE => {
                        let v = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                        // A read-only object must not yield a modifiable copy.
                        if v && !new_obj.modifiable {
                            return CKR_ATTRIBUTE_READ_ONLY;
                        }
                        new_obj.modifiable = v;
                    }
                    CKA_DESTROYABLE => {
                        new_obj.destroyable = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_ENCRYPT => {
                        new_obj.can_encrypt = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_DECRYPT => {
                        new_obj.can_decrypt = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_SIGN => {
                        new_obj.can_sign = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_VERIFY => {
                        new_obj.can_verify = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_WRAP => {
                        new_obj.can_wrap = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_UNWRAP => {
                        new_obj.can_unwrap = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    CKA_DERIVE => {
                        new_obj.can_derive = match parse_ck_bbool(value) {
                            Ok(v) => v,
                            Err(rv) => return rv,
                        };
                    }
                    // Reject security-relevant attributes that could be
                    // used to inject key material or bypass access controls
                    CKA_VALUE
                    | CKA_PRIVATE_EXPONENT
                    | CKA_PRIME_1
                    | CKA_PRIME_2
                    | CKA_EXPONENT_1
                    | CKA_EXPONENT_2
                    | CKA_COEFFICIENT
                    | CKA_PARAMETER_SET
                    | CKA_LOCAL
                    | CKA_ALWAYS_SENSITIVE
                    | CKA_NEVER_EXTRACTABLE
                    // A copy must not shed the trust and re-auth rules of
                    // its source (PKCS#11 §4.4).
                    | CKA_TRUSTED
                    | CKA_WRAP_WITH_TRUSTED
                    | CKA_ALWAYS_AUTHENTICATE => {
                        return CKR_ATTRIBUTE_READ_ONLY;
                    }
                    // Store other attributes as extra
                    _ => {
                        new_obj.extra_attributes.insert(attr_type, value.to_vec());
                    }
                }
            }
        }

        new_obj.session_handle = Some(session);
        // Insert the new object
        let result_handle = match hsm.object_store.insert_object(new_obj) {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };

        unsafe {
            *ph_new_object = result_handle;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// Check if an encrypt/decrypt mechanism supports multi-part operations.
/// AES-GCM and RSA-OAEP are single-shot only.
/// Estimate the maximum signature length for a given mechanism and key object.
/// Used by C_SignFinal size queries so we can report an upper-bound without
/// consuming the hasher or accumulated data.
fn estimated_signature_len(mechanism: CK_MECHANISM_TYPE, obj: &StoredObject) -> Option<usize> {
    if sign::is_pss_mechanism(mechanism)
        || mechanism == CKM_RSA_PKCS
        || mechanism == CKM_SHA256_RSA_PKCS
        || mechanism == CKM_SHA384_RSA_PKCS
        || mechanism == CKM_SHA512_RSA_PKCS
    {
        // RSA: signature length = modulus size in bytes
        if let Some(bits) = obj.modulus_bits {
            return Some((bits as usize).div_ceil(8));
        }
        if let Some(ref m) = obj.modulus {
            return Some(m.len());
        }
        // Fallback: derive from private key DER (conservative)
        obj.key_material.as_ref().map(|km| km.as_bytes().len())
    } else if sign::is_ecdsa_mechanism(mechanism) {
        let ec_params = obj.ec_params.as_deref().unwrap_or(&[]);
        if is_p521_params(ec_params) {
            Some(132) // PKCS#11 §2.3.1 raw r || s for P-521: 132 bytes (66 + 66)
        } else if is_p384_params(ec_params) {
            Some(96) // PKCS#11 §2.3.1 raw r || s for P-384: 96 bytes (48 + 48)
        } else {
            Some(64) // PKCS#11 §2.3.1 raw r || s for P-256: 64 bytes (32 + 32)
        }
    } else if sign::is_eddsa_mechanism(mechanism) {
        Some(64) // Ed25519
    } else if pqc::is_ml_dsa_mechanism(mechanism) {
        // ML-DSA signature size is determined by the variant (FIPS 204).
        Some(match mechanism {
            CKM_ML_DSA_44 => 2420,
            CKM_ML_DSA_65 => 3309,
            CKM_ML_DSA_87 => 4627,
            _ => 4672, // conservative fallback for unknown ML-DSA variant
        })
    } else if pqc::is_slh_dsa_mechanism(mechanism) {
        Some(49_856) // SLH-DSA-SHA2-256f max
    } else if pqc::is_hybrid_mechanism(mechanism) {
        Some(49_856 + 104) // hybrid: PQC + ECDSA
    } else {
        None
    }
}

fn encrypt_mechanism_supports_multipart(mechanism: CK_MECHANISM_TYPE) -> bool {
    matches!(mechanism, CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_CTR)
}

/// Multi-part CBC-PAD decrypt: joins the bytes held back by earlier parts
/// with `part` and splits off the last 1..=16 bytes, which may hold the
/// padding block and are left for C_DecryptFinal to decrypt and unpad.
/// Returns (whole blocks to decrypt now, bytes to keep).
fn cbc_pad_split_held_back(held: &[u8], part: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut all = Vec::with_capacity(held.len() + part.len());
    all.extend_from_slice(held);
    all.extend_from_slice(part);
    let keep = all.split_off(all.len().saturating_sub(1) / 16 * 16);
    (all, keep)
}

/// CBC-PAD part of C_DecryptDigestUpdate / C_DecryptVerifyUpdate: decrypts the
/// whole blocks that are safely before the end, without unpadding. Returns the
/// plaintext, the bytes to hold back, and the next IV (None if nothing was
/// decrypted).
fn cbc_pad_decrypt_part(
    backend: &dyn CryptoBackend,
    key: &[u8],
    iv: &[u8],
    held: &[u8],
    part: &[u8],
) -> HsmResult<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)> {
    let (now, keep) = cbc_pad_split_held_back(held, part);
    if now.is_empty() {
        return Ok((Vec::new(), keep, None));
    }
    let pt = backend.aes_cbc_decrypt_unpadded(key, iv, &now)?;
    Ok((pt, keep, Some(now[now.len() - 16..].to_vec())))
}

#[no_mangle]
pub extern "C" fn C_EncryptUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
    _p_encrypted_part: CK_BYTE_PTR,
    pul_encrypted_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_part.is_null() || pul_encrypted_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        match &mut sess.active_operation {
            Some(ActiveOperation::Encrypt {
                mechanism, data, ..
            }) => {
                if !encrypt_mechanism_supports_multipart(*mechanism) {
                    sess.active_operation = None;
                    return CKR_MECHANISM_INVALID;
                }

                let part_data = unsafe { slice::from_raw_parts(p_part, part_len as usize) };
                if data.len().saturating_add(part_data.len()) > MAX_MULTIPART_ACCUMULATION {
                    sess.active_operation = None;
                    return CKR_DATA_LEN_RANGE;
                }
                data.extend_from_slice(part_data);

                // Accumulation mode: output 0 bytes in Update, all output in Final
                unsafe {
                    *pul_encrypted_part_len = 0;
                }
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_EncryptFinal(
    session: CK_SESSION_HANDLE,
    p_last_encrypted_part: CK_BYTE_PTR,
    pul_last_encrypted_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_last_encrypted_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        // Length query: report a conservative upper-bound WITHOUT
        // consuming the operation state so subsequent Final call works.
        if p_last_encrypted_part.is_null() {
            let estimated_len = match &sess.active_operation {
                Some(ActiveOperation::Encrypt {
                    mechanism, data, ..
                }) => {
                    if !encrypt_mechanism_supports_multipart(*mechanism) {
                        sess.active_operation = None;
                        return CKR_MECHANISM_INVALID;
                    }
                    if *mechanism == CKM_AES_CBC_PAD {
                        data.len() + 16
                    } else {
                        data.len()
                    }
                }
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            unsafe {
                *pul_last_encrypted_part_len = estimated_len as CK_ULONG;
            }
            return CKR_OK;
        }

        // Pre-check: verify the caller's buffer can hold the conservative
        // estimate BEFORE consuming accumulated data, so the operation is
        // preserved on CKR_BUFFER_TOO_SMALL (PKCS#11 spec compliant).
        let buf_len = unsafe { *pul_last_encrypted_part_len } as usize;
        {
            let (mech, data_ref) = match &sess.active_operation {
                Some(ActiveOperation::Encrypt {
                    mechanism, data, ..
                }) => (*mechanism, data),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            if !encrypt_mechanism_supports_multipart(mech) {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
            let estimated = if mech == CKM_AES_CBC_PAD {
                data_ref.len() + 16
            } else {
                data_ref.len()
            };
            if buf_len < estimated {
                unsafe {
                    *pul_last_encrypted_part_len = estimated as CK_ULONG;
                }
                // Operation preserved — caller can retry with a larger buffer
                return CKR_BUFFER_TOO_SMALL;
            }
        }

        let (mechanism, key_handle, mech_param, data, cached_object) =
            match &mut sess.active_operation {
                Some(ActiveOperation::Encrypt {
                    mechanism,
                    key_handle,
                    mechanism_param,
                    data,
                    cached_object,
                }) => (
                    *mechanism,
                    *key_handle,
                    mechanism_param.clone(),
                    std::mem::take(data),
                    cached_object.take(),
                ),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let result = match mechanism {
            CKM_AES_CBC => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_encrypt_unpadded(key_bytes, &mech_param, &data)
                }
            }
            CKM_AES_CBC_PAD => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_encrypt(key_bytes, &mech_param, &data)
                }
            }
            CKM_AES_CTR => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_ctr_encrypt(key_bytes, &mech_param, &data)
                }
            }
            _ => {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        match result {
            Ok(encrypted) => {
                // Defense-in-depth: verify the crypto backend's actual output
                // did not exceed the caller's buffer. The pre-check bounds this
                // by `data.len() + 16`, which is a correct upper bound for every
                // multipart-capable encrypt mechanism currently dispatched above
                // (AES-CBC/CBC-PAD adds ≤ one block; AES-CTR preserves length).
                // This check ensures that assumption cannot be silently violated
                // by a future mechanism addition.
                if encrypted.len() > buf_len {
                    unsafe {
                        *pul_last_encrypted_part_len = encrypted.len() as CK_ULONG;
                    }
                    sess.active_operation = None;
                    return CKR_BUFFER_TOO_SMALL;
                }
                // SAFETY: p_last_encrypted_part non-null (checked at function
                // entry); encrypted.len() ≤ buf_len (just verified) ≤ caller's
                // allocation (PKCS#11 contract).
                let out =
                    unsafe { slice::from_raw_parts_mut(p_last_encrypted_part, encrypted.len()) };
                out.copy_from_slice(&encrypted);
                unsafe {
                    *pul_last_encrypted_part_len = encrypted.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Encrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                sess.active_operation = None;
                err_to_rv(e)
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DecryptUpdate(
    session: CK_SESSION_HANDLE,
    p_encrypted_part: CK_BYTE_PTR,
    encrypted_part_len: CK_ULONG,
    _p_part: CK_BYTE_PTR,
    pul_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_encrypted_part.is_null() || pul_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Decrypt { .. })
        }) {
            return rv;
        }

        match &mut sess.active_operation {
            Some(ActiveOperation::Decrypt {
                mechanism, data, ..
            }) => {
                if !encrypt_mechanism_supports_multipart(*mechanism) {
                    sess.active_operation = None;
                    return CKR_MECHANISM_INVALID;
                }

                let part_data =
                    unsafe { slice::from_raw_parts(p_encrypted_part, encrypted_part_len as usize) };
                if data.len().saturating_add(part_data.len()) > MAX_MULTIPART_ACCUMULATION {
                    sess.active_operation = None;
                    return CKR_DATA_LEN_RANGE;
                }
                data.extend_from_slice(part_data);

                // Accumulation mode: output 0 bytes in Update, all output in Final
                unsafe {
                    *pul_part_len = 0;
                }
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DecryptFinal(
    session: CK_SESSION_HANDLE,
    p_last_part: CK_BYTE_PTR,
    pul_last_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_last_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Decrypt { .. })
        }) {
            return rv;
        }

        // Length query: report a conservative upper-bound WITHOUT
        // consuming the operation state so subsequent Final call works.
        if p_last_part.is_null() {
            let estimated_len = match &sess.active_operation {
                Some(ActiveOperation::Decrypt {
                    mechanism, data, ..
                }) => {
                    if !encrypt_mechanism_supports_multipart(*mechanism) {
                        sess.active_operation = None;
                        return CKR_MECHANISM_INVALID;
                    }
                    // Decrypted output is at most the ciphertext length
                    data.len()
                }
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            unsafe {
                *pul_last_part_len = estimated_len as CK_ULONG;
            }
            return CKR_OK;
        }

        // Pre-check: verify the caller's buffer can hold the conservative
        // estimate BEFORE consuming accumulated data, so the operation is
        // preserved on CKR_BUFFER_TOO_SMALL (PKCS#11 spec compliant).
        {
            let (mech, data_ref) = match &sess.active_operation {
                Some(ActiveOperation::Decrypt {
                    mechanism, data, ..
                }) => (*mechanism, data),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            if !encrypt_mechanism_supports_multipart(mech) {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
            // Decrypted output is at most the ciphertext length
            let estimated = data_ref.len();
            let buf_len = unsafe { *pul_last_part_len } as usize;
            if buf_len < estimated {
                unsafe {
                    *pul_last_part_len = estimated as CK_ULONG;
                }
                // Operation preserved — caller can retry with a larger buffer
                return CKR_BUFFER_TOO_SMALL;
            }
        }

        let (mechanism, key_handle, mech_param, data, cached_object) =
            match &mut sess.active_operation {
                Some(ActiveOperation::Decrypt {
                    mechanism,
                    key_handle,
                    mechanism_param,
                    data,
                    cached_object,
                }) => (
                    *mechanism,
                    *key_handle,
                    mechanism_param.clone(),
                    std::mem::take(data),
                    cached_object.take(),
                ),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };

        if data.is_empty() {
            sess.active_operation = None;
            unsafe {
                *pul_last_part_len = 0;
            }
            return CKR_OK;
        }

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let result = match mechanism {
            CKM_AES_CBC => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_decrypt_unpadded(key_bytes, &mech_param, &data)
                }
            }
            CKM_AES_CBC_PAD => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_cbc_decrypt(key_bytes, &mech_param, &data)
                }
            }
            CKM_AES_CTR => {
                if mech_param.is_empty() {
                    Err(HsmError::MechanismParamInvalid)
                } else {
                    hsm.crypto_backend
                        .aes_ctr_decrypt(key_bytes, &mech_param, &data)
                }
            }
            _ => {
                sess.active_operation = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        match result {
            Ok(decrypted) => {
                let out = unsafe { slice::from_raw_parts_mut(p_last_part, decrypted.len()) };
                out.copy_from_slice(&decrypted);
                unsafe {
                    *pul_last_part_len = decrypted.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Decrypt {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                sess.active_operation = None;
                err_to_rv(e)
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DigestInit(session: CK_SESSION_HANDLE, p_mechanism: CK_MECHANISM_PTR) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if sess.active_digest.is_some()
            || matches!(&sess.active_operation, Some(ActiveOperation::Digest { .. }))
        {
            return CKR_OPERATION_ACTIVE;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_digest_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check (digest is not a signing context)
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let hasher = match hsm.crypto_backend.create_hasher(mechanism) {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };

        let op = ActiveOperation::Digest {
            mechanism,
            hasher: Some(hasher),
            accumulated_input: Zeroizing::new(Vec::new()),
            key_digested: false,
        };
        if sess.active_operation.is_none() {
            sess.active_operation = Some(op);
        } else {
            sess.active_digest = Some(op);
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_Digest(
    session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    data_len: CK_ULONG,
    p_digest: CK_BYTE_PTR,
    pul_digest_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_data.is_null() || pul_digest_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let mechanism = match &sess.active_operation {
            Some(ActiveOperation::Digest {
                accumulated_input,
                mechanism,
                ..
            }) => {
                // PKCS#11: C_Digest is single-shot; reject if DigestUpdate was already called
                if !accumulated_input.is_empty() {
                    sess.active_operation = None;
                    return CKR_OPERATION_ACTIVE;
                }
                *mechanism
            }
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        if (data_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            return CKR_DATA_LEN_RANGE;
        }
        let data = unsafe { slice::from_raw_parts(p_data, data_len as usize) };
        let result = hsm.crypto_backend.compute_digest(mechanism, data);

        match result {
            Ok(digest_out) => {
                if p_digest.is_null() {
                    unsafe {
                        *pul_digest_len = digest_out.len() as CK_ULONG;
                    }
                    return CKR_OK;
                }

                let buf_len = unsafe { *pul_digest_len } as usize;
                if buf_len < digest_out.len() {
                    unsafe {
                        *pul_digest_len = digest_out.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }

                let out = unsafe { slice::from_raw_parts_mut(p_digest, digest_out.len()) };
                out.copy_from_slice(&digest_out);
                unsafe {
                    *pul_digest_len = digest_out.len() as CK_ULONG;
                }

                sess.active_operation = None;
                CKR_OK
            }
            Err(e) => {
                sess.active_operation = None;
                err_to_rv(e)
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DigestUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let in_active_digest = sess.active_digest.is_some();
        let target = if in_active_digest {
            &mut sess.active_digest
        } else {
            &mut sess.active_operation
        };
        match target {
            Some(ActiveOperation::Digest {
                hasher,
                accumulated_input,
                ..
            }) => {
                let data = unsafe { slice::from_raw_parts(p_part, part_len as usize) };
                if accumulated_input.len().saturating_add(data.len()) > MAX_MULTIPART_ACCUMULATION {
                    *target = None;
                    return CKR_DATA_LEN_RANGE;
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(data);
                }
                accumulated_input.extend_from_slice(data);
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

/// C_DigestKey feeds the value of a secret key into an active digest
/// operation, as if C_DigestUpdate had been called with the key's value.
///
/// Only works for secret keys (CKO_SECRET_KEY). Asymmetric keys return
/// CKR_KEY_INDIGESTIBLE. The key must not be sensitive and non-extractable,
/// since we need to read the raw bytes.
#[no_mangle]
pub extern "C" fn C_DigestKey(session: CK_SESSION_HANDLE, key: CK_OBJECT_HANDLE) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };

        // Check active digest operation FIRST (per PKCS#11 spec)
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let in_active_digest = sess.read().active_digest.is_some();
        {
            let sess_read = sess.read();
            let target = if in_active_digest {
                &sess_read.active_digest
            } else {
                &sess_read.active_operation
            };
            match target {
                Some(ActiveOperation::Digest { .. }) => { /* OK, operation is active */ }
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            }
        }

        // Look up the key object
        let key_arc = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        let key_obj = key_arc.read();
        if key_obj.private && !sess.read().state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }

        // Only secret keys can be digested
        if key_obj.class != CKO_SECRET_KEY {
            return CKR_KEY_INDIGESTIBLE;
        }

        // Sensitive keys must not be digested — feeding raw key bytes into a
        // hash leaks the key material through the digest output.
        if key_obj.sensitive {
            return CKR_KEY_INDIGESTIBLE;
        }

        // Get key material bytes
        let key_bytes = match &key_obj.key_material {
            Some(km) => km.as_bytes().to_vec(),
            None => return CKR_KEY_INDIGESTIBLE,
        };
        drop(key_obj); // Release read lock

        // Feed key bytes into active digest operation
        let mut sess = sess.write();

        let target = if in_active_digest {
            &mut sess.active_digest
        } else {
            &mut sess.active_operation
        };
        match target {
            Some(ActiveOperation::Digest {
                hasher,
                accumulated_input,
                key_digested,
                ..
            }) => {
                if let Some(h) = hasher.as_mut() {
                    h.update(&key_bytes);
                }
                // Track digested key bytes so C_GetOperationState /
                // C_SetOperationState can reconstruct the hasher state.
                accumulated_input.extend_from_slice(&key_bytes);
                *key_digested = true;
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DigestFinal(
    session: CK_SESSION_HANDLE,
    p_digest: CK_BYTE_PTR,
    pul_digest_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_digest_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let in_active_digest = sess.active_digest.is_some();
        if p_digest.is_null() {
            let target = if in_active_digest {
                &sess.active_digest
            } else {
                &sess.active_operation
            };
            let out_len = match target {
                Some(ActiveOperation::Digest {
                    hasher: Some(h), ..
                }) => h.output_len(),
                Some(ActiveOperation::Digest { hasher: None, .. }) => {
                    if in_active_digest {
                        sess.active_digest = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return CKR_OPERATION_NOT_INITIALIZED;
                }
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            unsafe {
                *pul_digest_len = out_len as CK_ULONG;
            }
            return CKR_OK;
        }

        let target = if in_active_digest {
            &mut sess.active_digest
        } else {
            &mut sess.active_operation
        };
        let (_mechanism, hasher, _acc_input) = match target {
            Some(ActiveOperation::Digest {
                mechanism,
                hasher,
                accumulated_input,
                ..
            }) => (*mechanism, hasher.take(), accumulated_input.clone()),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let hasher = match hasher {
            Some(h) => h,
            None => {
                if in_active_digest {
                    sess.active_digest = None;
                } else {
                    sess.active_operation = None;
                }
                return CKR_OPERATION_NOT_INITIALIZED;
            }
        };

        let output_len = hasher.output_len();

        let buf_len = unsafe { *pul_digest_len } as usize;
        if buf_len < output_len {
            unsafe {
                *pul_digest_len = output_len as CK_ULONG;
            }
            if in_active_digest {
                sess.active_digest = None;
            } else {
                sess.active_operation = None;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let digest_out = hasher.finalize();
        let out = unsafe { slice::from_raw_parts_mut(p_digest, digest_out.len()) };
        out.copy_from_slice(&digest_out);
        unsafe {
            *pul_digest_len = digest_out.len() as CK_ULONG;
        }

        if in_active_digest {
            sess.active_digest = None;
        } else {
            sess.active_operation = None;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Sign { .. })
        }) {
            return rv;
        }

        let in_sign_verify = sess.active_sign_verify.is_some();
        let target = if in_sign_verify {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };

        match target {
            Some(ActiveOperation::Sign {
                mechanism,
                hasher,
                data,
                ..
            }) => {
                let part_data = unsafe { slice::from_raw_parts(p_part, part_len as usize) };

                if data.len().saturating_add(part_data.len()) > MAX_MULTIPART_ACCUMULATION {
                    *target = None;
                    return CKR_DATA_LEN_RANGE;
                }

                if let Some(h) = hasher.as_mut() {
                    // Multi-part with built-in hash: feed data to the hasher
                    h.update(part_data);
                } else if sign::sign_mechanism_supports_multipart(*mechanism) {
                    // Mechanism supports multi-part but hasher creation failed
                    *target = None;
                    return CKR_GENERAL_ERROR;
                } else {
                    // Mechanism without built-in hash (e.g., CKM_RSA_PKCS):
                    // accumulate raw data for final sign
                    data.extend_from_slice(part_data);
                }
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignFinal(
    session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Sign { .. })
        }) {
            return rv;
        }

        let in_sign_verify = sess.active_sign_verify.is_some();

        // Length query: estimate signature size WITHOUT consuming
        // the hasher or accumulated data so the operation stays intact.
        if p_signature.is_null() {
            let target = if in_sign_verify {
                &sess.active_sign_verify
            } else {
                &sess.active_operation
            };
            let (mech, kh) = match target {
                Some(ActiveOperation::Sign {
                    mechanism,
                    key_handle,
                    ..
                }) => (*mechanism, *key_handle),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            };
            let obj = match hsm.object_store.get_object(kh) {
                Ok(o) => o,
                Err(e) => {
                    if in_sign_verify {
                        sess.active_sign_verify = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return err_to_rv(e);
                }
            };
            let obj = obj.read();
            let est = match estimated_signature_len(mech, &obj) {
                Some(n) => n,
                None => {
                    if in_sign_verify {
                        sess.active_sign_verify = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return CKR_MECHANISM_INVALID;
                }
            };
            unsafe {
                *pul_signature_len = est as CK_ULONG;
            }
            return CKR_OK;
        }

        let target = if in_sign_verify {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };
        let (mechanism, key_handle, hasher, data, cached_object) = match target {
            Some(ActiveOperation::Sign {
                mechanism,
                key_handle,
                hasher,
                data,
                cached_object,
            }) => (
                *mechanism,
                *key_handle,
                hasher.take(),
                std::mem::take(data),
                cached_object.take(),
            ),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    if in_sign_verify {
                        sess.active_sign_verify = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                if in_sign_verify {
                    sess.active_sign_verify = None;
                } else {
                    sess.active_operation = None;
                }
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let slot_id = sess.slot_id;
        let result = if let Some(h) = hasher {
            // Multi-part with built-in hash: finalize hash, then prehash sign
            let digest = h.finalize();
            sign_prehashed(
                &*hsm.crypto_backend,
                slot_id as u64,
                key_handle as u64,
                mechanism,
                key_bytes,
                &digest,
                &obj,
            )
        } else {
            // Accumulated raw data: sign directly (same as C_Sign)
            sign_single_shot(
                &*hsm.crypto_backend,
                slot_id as u64,
                key_handle as u64,
                mechanism,
                key_bytes,
                &data,
                &obj,
            )
        };

        match result {
            Ok(signature) => {
                let buf_len = unsafe { *pul_signature_len } as usize;
                if buf_len < signature.len() {
                    unsafe {
                        *pul_signature_len = signature.len() as CK_ULONG;
                    }
                    if in_sign_verify {
                        sess.active_sign_verify = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }

                let out = unsafe { slice::from_raw_parts_mut(p_signature, signature.len()) };
                out.copy_from_slice(&signature);
                unsafe {
                    *pul_signature_len = signature.len() as CK_ULONG;
                }

                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Sign {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );

                if in_sign_verify {
                    sess.active_sign_verify = None;
                } else {
                    sess.active_operation = None;
                }
                CKR_OK
            }
            Err(e) => {
                if in_sign_verify {
                    sess.active_sign_verify = None;
                } else {
                    sess.active_operation = None;
                }
                err_to_rv(e)
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignRecoverInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if !sess.state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if sess.active_sign_verify.is_some()
            || matches!(
                &sess.active_operation,
                Some(
                    ActiveOperation::Sign { .. }
                        | ActiveOperation::Verify { .. }
                        | ActiveOperation::SignRecover { .. }
                        | ActiveOperation::VerifyRecover { .. },
                )
            )
        {
            return CKR_OPERATION_ACTIVE;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if mechanism != CKM_RSA_PKCS {
            return CKR_MECHANISM_INVALID;
        }

        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, true)
        {
            return rv;
        }

        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, true) {
                return rv;
            }
            let can_sign_recover = obj_read
                .extra_attributes
                .get(&CKA_SIGN_RECOVER)
                .map(|v| v.first() == Some(&1))
                .unwrap_or(obj_read.can_sign);
            if !can_sign_recover {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            if obj_read.check_lifecycle("sign").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        if obj.read().always_authenticate() {
            sess.context_authenticated = false;
        }
        let op = ActiveOperation::SignRecover {
            mechanism,
            key_handle: key,
            cached_object: Some(obj),
        };
        if sess.active_operation.is_none() {
            sess.active_operation = Some(op);
        } else {
            sess.active_sign_verify = Some(op);
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignRecover(
    session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_data.is_null() || pul_signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::SignRecover { .. })
        }) {
            return rv;
        }

        let (mechanism, key_handle, cached_object) = match &sess.active_operation {
            Some(ActiveOperation::SignRecover {
                mechanism,
                key_handle,
                cached_object,
            }) => (*mechanism, *key_handle, cached_object.clone()),
            _ => match &sess.active_sign_verify {
                Some(ActiveOperation::SignRecover {
                    mechanism,
                    key_handle,
                    cached_object,
                }) => (*mechanism, *key_handle, cached_object.clone()),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            },
        };

        if (data_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            sess.active_sign_verify = None;
            return CKR_DATA_LEN_RANGE;
        }

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    sess.active_sign_verify = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let est = match estimated_signature_len(mechanism, &obj) {
            Some(n) => n,
            None => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        if p_signature.is_null() {
            unsafe {
                *pul_signature_len = est as CK_ULONG;
            }
            return CKR_OK;
        }

        let buf_len = unsafe { *pul_signature_len } as usize;
        if buf_len < est {
            unsafe {
                *pul_signature_len = est as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let data = unsafe { slice::from_raw_parts(p_data, data_len as usize) };
        let result = hsm
            .crypto_backend
            .rsa_pkcs1v15_sign_recover(key_bytes, data);

        match result {
            Ok(signature) => {
                if signature.len() > buf_len {
                    unsafe {
                        *pul_signature_len = signature.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }
                if matches!(
                    &sess.active_operation,
                    Some(ActiveOperation::SignRecover { .. })
                ) {
                    sess.active_operation = None;
                }
                sess.active_sign_verify = None;

                let out = unsafe { slice::from_raw_parts_mut(p_signature, signature.len()) };
                out.copy_from_slice(&signature);
                unsafe {
                    *pul_signature_len = signature.len() as CK_ULONG;
                }
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Sign {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Err(e) => {
                if matches!(
                    &sess.active_operation,
                    Some(ActiveOperation::SignRecover { .. })
                ) {
                    sess.active_operation = None;
                }
                sess.active_sign_verify = None;

                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Sign {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_VerifyUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let in_sign_verify = sess.active_sign_verify.is_some();
        let target = if in_sign_verify {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };

        match target {
            Some(ActiveOperation::Verify {
                mechanism,
                hasher,
                data,
                ..
            }) => {
                let part_data = unsafe { slice::from_raw_parts(p_part, part_len as usize) };

                if data.len().saturating_add(part_data.len()) > MAX_MULTIPART_ACCUMULATION {
                    *target = None;
                    return CKR_DATA_LEN_RANGE;
                }

                if let Some(h) = hasher.as_mut() {
                    // Multi-part with built-in hash: feed data to the hasher
                    h.update(part_data);
                } else if sign::sign_mechanism_supports_multipart(*mechanism) {
                    // Mechanism supports multi-part but hasher creation failed
                    *target = None;
                    return CKR_GENERAL_ERROR;
                } else {
                    // Mechanism without built-in hash (e.g., CKM_RSA_PKCS):
                    // accumulate raw data for final verify
                    data.extend_from_slice(part_data);
                }
                CKR_OK
            }
            _ => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_VerifyFinal(
    session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    signature_len: CK_ULONG,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_signature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let in_sign_verify = sess.active_sign_verify.is_some();

        {
            let target = if in_sign_verify {
                &sess.active_sign_verify
            } else {
                &sess.active_operation
            };
            match target {
                Some(ActiveOperation::Verify { .. }) => {}
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            }
        }

        if (signature_len as usize) > MAX_SINGLE_BUFFER {
            if in_sign_verify {
                sess.active_sign_verify = None;
            } else {
                sess.active_operation = None;
            }
            return CKR_DATA_LEN_RANGE;
        }

        let target = if in_sign_verify {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };
        let (mechanism, key_handle, hasher, data, cached_object) = match target {
            Some(ActiveOperation::Verify {
                mechanism,
                key_handle,
                hasher,
                data,
                cached_object,
            }) => (
                *mechanism,
                *key_handle,
                hasher.take(),
                std::mem::take(data),
                cached_object.take(),
            ),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let signature = unsafe { slice::from_raw_parts(p_signature, signature_len as usize) };

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    if in_sign_verify {
                        sess.active_sign_verify = None;
                    } else {
                        sess.active_operation = None;
                    }
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();

        let slot_id = sess.slot_id;
        let result = if let Some(h) = hasher {
            // Multi-part with built-in hash: finalize hash, then prehash verify
            let digest = h.finalize();
            verify_prehashed(
                &*hsm.crypto_backend,
                slot_id as u64,
                key_handle as u64,
                mechanism,
                &digest,
                signature,
                &obj,
            )
        } else {
            // Accumulated raw data: verify directly (same as C_Verify)
            verify_single_shot(
                &*hsm.crypto_backend,
                slot_id as u64,
                key_handle as u64,
                mechanism,
                &data,
                signature,
                &obj,
            )
        };

        if in_sign_verify {
            sess.active_sign_verify = None;
        } else {
            sess.active_operation = None;
        }

        match result {
            Ok(true) => {
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Success,
                    None,
                );
                CKR_OK
            }
            Ok(false) => {
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(CKR_SIGNATURE_INVALID as u64),
                    None,
                );
                CKR_SIGNATURE_INVALID
            }
            Err(e) => {
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                rv
            }
        }
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_VerifyRecoverInit(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        if sess.active_sign_verify.is_some()
            || matches!(
                &sess.active_operation,
                Some(
                    ActiveOperation::Sign { .. }
                        | ActiveOperation::Verify { .. }
                        | ActiveOperation::SignRecover { .. }
                        | ActiveOperation::VerifyRecover { .. },
                )
            )
        {
            return CKR_OPERATION_ACTIVE;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if mechanism != CKM_RSA_PKCS {
            return CKR_MECHANISM_INVALID;
        }

        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        let obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(_) => return CKR_KEY_HANDLE_INVALID,
        };
        {
            let obj_read = obj.read();
            if let Err(rv) = check_key_for_mechanism(mechanism, &obj_read, false) {
                return rv;
            }
            let can_verify_recover = obj_read
                .extra_attributes
                .get(&CKA_VERIFY_RECOVER)
                .map(|v| v.first() == Some(&1))
                .unwrap_or(obj_read.can_verify);
            if !can_verify_recover {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            if obj_read.check_lifecycle("verify").is_err() {
                return CKR_KEY_FUNCTION_NOT_PERMITTED;
            }
            if let Err(e) = approved_services::enforce(
                mechanism,
                &hsm.algorithm_config,
                stored_key_bits(&obj_read),
            ) {
                return err_to_rv(e);
            }
        }

        let op = ActiveOperation::VerifyRecover {
            mechanism,
            key_handle: key,
            cached_object: Some(obj),
        };
        if sess.active_operation.is_none() {
            sess.active_operation = Some(op);
        } else {
            sess.active_sign_verify = Some(op);
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_VerifyRecover(
    session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    signature_len: CK_ULONG,
    p_data: CK_BYTE_PTR,
    pul_data_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_signature.is_null() || pul_data_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let (mechanism, key_handle, cached_object) = match &sess.active_operation {
            Some(ActiveOperation::VerifyRecover {
                mechanism,
                key_handle,
                cached_object,
            }) => (*mechanism, *key_handle, cached_object.clone()),
            _ => match &sess.active_sign_verify {
                Some(ActiveOperation::VerifyRecover {
                    mechanism,
                    key_handle,
                    cached_object,
                }) => (*mechanism, *key_handle, cached_object.clone()),
                _ => return CKR_OPERATION_NOT_INITIALIZED,
            },
        };

        if (signature_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            sess.active_sign_verify = None;
            return CKR_DATA_LEN_RANGE;
        }

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    sess.active_sign_verify = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let modulus = match &obj.modulus {
            Some(m) => m.as_slice(),
            None => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };
        let public_exponent = match &obj.public_exponent {
            Some(e) => e.as_slice(),
            None => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let signature = unsafe { slice::from_raw_parts(p_signature, signature_len as usize) };
        let recovered = match hsm.crypto_backend.rsa_pkcs1v15_verify_recover(
            modulus,
            public_exponent,
            signature,
        ) {
            Ok(d) => d,
            Err(e) => {
                if matches!(
                    &sess.active_operation,
                    Some(ActiveOperation::VerifyRecover { .. })
                ) {
                    sess.active_operation = None;
                }
                sess.active_sign_verify = None;
                let rv = err_to_rv(e);
                let _ = hsm.audit_log.record(
                    session as u64,
                    AuditOperation::Verify {
                        mechanism: mechanism as u64,
                        fips_approved: mechanisms::is_fips_approved(mechanism),
                    },
                    AuditResult::Failure(rv as u64),
                    None,
                );
                return rv;
            }
        };

        if p_data.is_null() {
            unsafe {
                *pul_data_len = recovered.len() as CK_ULONG;
            }
            return CKR_OK;
        }

        let buf_len = unsafe { *pul_data_len } as usize;
        if buf_len < recovered.len() {
            unsafe {
                *pul_data_len = recovered.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        if matches!(
            &sess.active_operation,
            Some(ActiveOperation::VerifyRecover { .. })
        ) {
            sess.active_operation = None;
        }
        sess.active_sign_verify = None;

        let out = unsafe { slice::from_raw_parts_mut(p_data, recovered.len()) };
        out.copy_from_slice(&recovered);
        unsafe {
            *pul_data_len = recovered.len() as CK_ULONG;
        }

        let _ = hsm.audit_log.record(
            session as u64,
            AuditOperation::Verify {
                mechanism: mechanism as u64,
                fips_approved: mechanisms::is_fips_approved(mechanism),
            },
            AuditResult::Success,
            None,
        );
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DigestEncryptUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
    p_encrypted_part: CK_BYTE_PTR,
    pul_encrypted_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_encrypted_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();

        let has_encrypt = matches!(
            &sess.active_operation,
            Some(ActiveOperation::Encrypt { .. })
        );
        let has_digest = sess.active_digest.is_some()
            || matches!(&sess.active_operation, Some(ActiveOperation::Digest { .. }));
        if !has_encrypt || !has_digest {
            return CKR_OPERATION_NOT_INITIALIZED;
        }

        if p_encrypted_part.is_null() {
            unsafe {
                *pul_encrypted_part_len = 0;
            }
            return CKR_OK;
        }
        if p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let part = unsafe { slice::from_raw_parts(p_part, part_len as usize) };

        // 1. Digest the part
        let digest_target = if sess.active_digest.is_some() {
            &mut sess.active_digest
        } else {
            &mut sess.active_operation
        };
        if let Some(ActiveOperation::Digest {
            hasher,
            accumulated_input,
            ..
        }) = digest_target
        {
            if accumulated_input.len().saturating_add(part.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_digest = None;
                sess.active_operation = None;
                return CKR_DATA_LEN_RANGE;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(part);
            }
            accumulated_input.extend_from_slice(part);
        }

        // 2. Encrypt the part (accumulation mode, matching C_EncryptUpdate)
        if let Some(ActiveOperation::Encrypt {
            mechanism, data, ..
        }) = &mut sess.active_operation
        {
            if !encrypt_mechanism_supports_multipart(*mechanism) {
                sess.active_operation = None;
                sess.active_digest = None;
                return CKR_MECHANISM_INVALID;
            }
            if data.len().saturating_add(part.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_operation = None;
                sess.active_digest = None;
                return CKR_DATA_LEN_RANGE;
            }
            data.extend_from_slice(part);
        }

        unsafe {
            *pul_encrypted_part_len = 0;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DecryptDigestUpdate(
    session: CK_SESSION_HANDLE,
    p_encrypted_part: CK_BYTE_PTR,
    encrypted_part_len: CK_ULONG,
    p_part: CK_BYTE_PTR,
    pul_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Decrypt { .. })
        }) {
            return rv;
        }

        let has_decrypt = matches!(
            &sess.active_operation,
            Some(ActiveOperation::Decrypt { .. })
        );
        let has_digest = sess.active_digest.is_some()
            || matches!(&sess.active_operation, Some(ActiveOperation::Digest { .. }));
        if !has_decrypt || !has_digest {
            return CKR_OPERATION_NOT_INITIALIZED;
        }

        if p_part.is_null() {
            // Upper bound: CBC-PAD may also release bytes held back by earlier parts.
            let held_len = match &sess.active_operation {
                Some(ActiveOperation::Decrypt { data, .. }) => data.len() as CK_ULONG,
                _ => 0,
            };
            unsafe {
                *pul_part_len = encrypted_part_len.saturating_add(held_len);
            }
            return CKR_OK;
        }
        if p_encrypted_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let enc_part =
            unsafe { slice::from_raw_parts(p_encrypted_part, encrypted_part_len as usize) };
        if (encrypted_part_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            sess.active_digest = None;
            return CKR_DATA_LEN_RANGE;
        }

        let (mechanism, key_handle, mech_param, held, cached_object) = match &sess.active_operation
        {
            Some(ActiveOperation::Decrypt {
                mechanism,
                key_handle,
                mechanism_param,
                data,
                cached_object,
            }) => (
                *mechanism,
                *key_handle,
                mechanism_param.clone(),
                data.clone(),
                cached_object.clone(),
            ),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    sess.active_digest = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                sess.active_digest = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let mut cbc_pad_next: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        let decrypted = match mechanism {
            CKM_AES_CBC => {
                hsm.crypto_backend
                    .aes_cbc_decrypt_unpadded(key_bytes, &mech_param, enc_part)
            }
            // Padding exists only at the end of the whole message: hold back the
            // last block for C_DecryptFinal instead of unpadding every part.
            CKM_AES_CBC_PAD => cbc_pad_decrypt_part(
                &*hsm.crypto_backend,
                key_bytes,
                &mech_param,
                &held,
                enc_part,
            )
            .map(|(pt, keep, iv)| {
                cbc_pad_next = Some((keep, iv));
                pt
            }),
            CKM_AES_CTR => hsm
                .crypto_backend
                .aes_ctr_decrypt(key_bytes, &mech_param, enc_part),
            _ => {
                sess.active_operation = None;
                sess.active_digest = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        let pt = match decrypted {
            Ok(d) => d,
            Err(e) => {
                sess.active_operation = None;
                sess.active_digest = None;
                return err_to_rv(e);
            }
        };

        let buf_len = unsafe { *pul_part_len } as usize;
        if buf_len < pt.len() {
            unsafe {
                *pul_part_len = pt.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let out = unsafe { slice::from_raw_parts_mut(p_part, pt.len()) };
        out.copy_from_slice(&pt);
        unsafe {
            *pul_part_len = pt.len() as CK_ULONG;
        }

        if let Some(ActiveOperation::Decrypt {
            mechanism_param,
            data,
            ..
        }) = &mut sess.active_operation
        {
            match mechanism {
                CKM_AES_CBC_PAD => {
                    if let Some((keep, iv)) = cbc_pad_next {
                        if let Some(iv) = iv {
                            mechanism_param.clear();
                            mechanism_param.extend_from_slice(&iv);
                        }
                        data.clear();
                        data.extend_from_slice(&keep);
                    }
                }
                CKM_AES_CBC => {
                    if enc_part.len() >= 16 {
                        mechanism_param.clear();
                        mechanism_param.extend_from_slice(&enc_part[enc_part.len() - 16..]);
                    }
                }
                CKM_AES_CTR => {
                    if mechanism_param.len() == 16 {
                        let blocks = ((enc_part.len() + 15) / 16) as u128;
                        let mut ctr_bytes = [0u8; 16];
                        ctr_bytes.copy_from_slice(mechanism_param);
                        let val = u128::from_be_bytes(ctr_bytes).wrapping_add(blocks);
                        mechanism_param.clear();
                        mechanism_param.extend_from_slice(&val.to_be_bytes());
                    }
                }
                _ => {}
            }
        }

        let digest_target = if sess.active_digest.is_some() {
            &mut sess.active_digest
        } else {
            &mut sess.active_operation
        };
        if let Some(ActiveOperation::Digest {
            hasher,
            accumulated_input,
            ..
        }) = digest_target
        {
            if accumulated_input.len().saturating_add(pt.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_digest = None;
                sess.active_operation = None;
                return CKR_DATA_LEN_RANGE;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&pt);
            }
            accumulated_input.extend_from_slice(&pt);
        }

        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_SignEncryptUpdate(
    session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    part_len: CK_ULONG,
    p_encrypted_part: CK_BYTE_PTR,
    pul_encrypted_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_encrypted_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Sign { .. })
        }) {
            return rv;
        }

        let has_encrypt = matches!(
            &sess.active_operation,
            Some(ActiveOperation::Encrypt { .. })
        );
        let has_sign = sess
            .active_sign_verify
            .as_ref()
            .map_or(false, |op| matches!(op, ActiveOperation::Sign { .. }))
            || matches!(&sess.active_operation, Some(ActiveOperation::Sign { .. }));
        if !has_encrypt || !has_sign {
            return CKR_OPERATION_NOT_INITIALIZED;
        }

        if p_encrypted_part.is_null() {
            unsafe {
                *pul_encrypted_part_len = 0;
            }
            return CKR_OK;
        }
        if p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let part = unsafe { slice::from_raw_parts(p_part, part_len as usize) };

        // 1. Submit part to sign
        let sign_target = if sess.active_sign_verify.is_some() {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };
        if let Some(ActiveOperation::Sign { hasher, data, .. }) = sign_target {
            if data.len().saturating_add(part.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_sign_verify = None;
                sess.active_operation = None;
                return CKR_DATA_LEN_RANGE;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(part);
            } else {
                data.extend_from_slice(part);
            }
        }

        // 2. Encrypt part (accumulation mode)
        if let Some(ActiveOperation::Encrypt {
            mechanism, data, ..
        }) = &mut sess.active_operation
        {
            if !encrypt_mechanism_supports_multipart(*mechanism) {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_MECHANISM_INVALID;
            }
            if data.len().saturating_add(part.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_DATA_LEN_RANGE;
            }
            data.extend_from_slice(part);
        }

        unsafe {
            *pul_encrypted_part_len = 0;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DecryptVerifyUpdate(
    session: CK_SESSION_HANDLE,
    p_encrypted_part: CK_BYTE_PTR,
    encrypted_part_len: CK_ULONG,
    p_part: CK_BYTE_PTR,
    pul_part_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if pul_part_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let mut sess = sess.write();
        if let Err(rv) = enforce_context_login(&hsm, &mut sess, |op| {
            matches!(op, ActiveOperation::Decrypt { .. })
        }) {
            return rv;
        }

        let has_decrypt = matches!(
            &sess.active_operation,
            Some(ActiveOperation::Decrypt { .. })
        );
        let has_verify = sess
            .active_sign_verify
            .as_ref()
            .map_or(false, |op| matches!(op, ActiveOperation::Verify { .. }))
            || matches!(&sess.active_operation, Some(ActiveOperation::Verify { .. }));
        if !has_decrypt || !has_verify {
            return CKR_OPERATION_NOT_INITIALIZED;
        }

        if p_part.is_null() {
            // Upper bound: CBC-PAD may also release bytes held back by earlier parts.
            let held_len = match &sess.active_operation {
                Some(ActiveOperation::Decrypt { data, .. }) => data.len() as CK_ULONG,
                _ => 0,
            };
            unsafe {
                *pul_part_len = encrypted_part_len.saturating_add(held_len);
            }
            return CKR_OK;
        }
        if p_encrypted_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let enc_part =
            unsafe { slice::from_raw_parts(p_encrypted_part, encrypted_part_len as usize) };
        if (encrypted_part_len as usize) > MAX_SINGLE_BUFFER {
            sess.active_operation = None;
            sess.active_sign_verify = None;
            return CKR_DATA_LEN_RANGE;
        }

        let (mechanism, key_handle, mech_param, held, cached_object) = match &sess.active_operation
        {
            Some(ActiveOperation::Decrypt {
                mechanism,
                key_handle,
                mechanism_param,
                data,
                cached_object,
            }) => (
                *mechanism,
                *key_handle,
                mechanism_param.clone(),
                data.clone(),
                cached_object.clone(),
            ),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let obj = if let Some(cached) = cached_object {
            cached
        } else {
            match hsm.object_store.get_object(key_handle) {
                Ok(o) => o,
                Err(e) => {
                    sess.active_operation = None;
                    sess.active_sign_verify = None;
                    return err_to_rv(e);
                }
            }
        };
        let obj = obj.read();
        let key_bytes = match &obj.key_material {
            Some(km) => km.as_bytes(),
            None => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_KEY_HANDLE_INVALID;
            }
        };

        let mut cbc_pad_next: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        let decrypted = match mechanism {
            CKM_AES_CBC => {
                hsm.crypto_backend
                    .aes_cbc_decrypt_unpadded(key_bytes, &mech_param, enc_part)
            }
            // Padding exists only at the end of the whole message: hold back the
            // last block for C_DecryptFinal instead of unpadding every part.
            CKM_AES_CBC_PAD => cbc_pad_decrypt_part(
                &*hsm.crypto_backend,
                key_bytes,
                &mech_param,
                &held,
                enc_part,
            )
            .map(|(pt, keep, iv)| {
                cbc_pad_next = Some((keep, iv));
                pt
            }),
            CKM_AES_CTR => hsm
                .crypto_backend
                .aes_ctr_decrypt(key_bytes, &mech_param, enc_part),
            _ => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return CKR_MECHANISM_INVALID;
            }
        };

        let pt = match decrypted {
            Ok(d) => d,
            Err(e) => {
                sess.active_operation = None;
                sess.active_sign_verify = None;
                return err_to_rv(e);
            }
        };

        let buf_len = unsafe { *pul_part_len } as usize;
        if buf_len < pt.len() {
            unsafe {
                *pul_part_len = pt.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let out = unsafe { slice::from_raw_parts_mut(p_part, pt.len()) };
        out.copy_from_slice(&pt);
        unsafe {
            *pul_part_len = pt.len() as CK_ULONG;
        }

        if let Some(ActiveOperation::Decrypt {
            mechanism_param,
            data,
            ..
        }) = &mut sess.active_operation
        {
            match mechanism {
                CKM_AES_CBC_PAD => {
                    if let Some((keep, iv)) = cbc_pad_next {
                        if let Some(iv) = iv {
                            mechanism_param.clear();
                            mechanism_param.extend_from_slice(&iv);
                        }
                        data.clear();
                        data.extend_from_slice(&keep);
                    }
                }
                CKM_AES_CBC => {
                    if enc_part.len() >= 16 {
                        mechanism_param.clear();
                        mechanism_param.extend_from_slice(&enc_part[enc_part.len() - 16..]);
                    }
                }
                CKM_AES_CTR => {
                    if mechanism_param.len() == 16 {
                        let blocks = ((enc_part.len() + 15) / 16) as u128;
                        let mut ctr_bytes = [0u8; 16];
                        ctr_bytes.copy_from_slice(mechanism_param);
                        let val = u128::from_be_bytes(ctr_bytes).wrapping_add(blocks);
                        mechanism_param.clear();
                        mechanism_param.extend_from_slice(&val.to_be_bytes());
                    }
                }
                _ => {}
            }
        }

        let verify_target = if sess.active_sign_verify.is_some() {
            &mut sess.active_sign_verify
        } else {
            &mut sess.active_operation
        };
        if let Some(ActiveOperation::Verify { hasher, data, .. }) = verify_target {
            if data.len().saturating_add(pt.len()) > MAX_MULTIPART_ACCUMULATION {
                sess.active_sign_verify = None;
                sess.active_operation = None;
                return CKR_DATA_LEN_RANGE;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&pt);
            } else {
                data.extend_from_slice(&pt);
            }
        }

        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_WrapKey(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    wrapping_key: CK_OBJECT_HANDLE,
    key: CK_OBJECT_HANDLE,
    p_wrapped_key: CK_BYTE_PTR,
    pul_wrapped_key_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() || pul_wrapped_key_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        // Capture login state once under lock to avoid TOCTOU races
        let is_logged_in = sess.read().state.is_user();

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_wrap_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        // Get wrapping key material
        let wk_obj = match hsm.object_store.get_object(wrapping_key) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let wk_obj = wk_obj.read();
        if let Err(rv) = check_key_for_mechanism(mechanism, &wk_obj, false) {
            return rv;
        }
        // Private wrapping keys require login
        if wk_obj.private && !is_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if !wk_obj.can_wrap {
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        }
        // FIPS approved-services key-size enforcement (wrapping key size)
        if let Err(e) =
            approved_services::enforce(mechanism, &hsm.algorithm_config, stored_key_bits(&wk_obj))
        {
            return err_to_rv(e);
        }
        // Check if wrapping key is trusted (for CKA_WRAP_WITH_TRUSTED enforcement)
        let wk_is_trusted = wk_obj
            .extra_attributes
            .get(&CKA_TRUSTED)
            .map(|v| v.first().copied().unwrap_or(0) != 0)
            .unwrap_or(false);
        let wk_wrap_template = wk_obj.extra_attributes.get(&CKA_WRAP_TEMPLATE).cloned();
        let wk_bytes = match &wk_obj.key_material {
            Some(km) => km.as_bytes().to_vec(),
            None => return CKR_KEY_HANDLE_INVALID,
        };
        drop(wk_obj);

        // Get key to wrap
        let key_obj = match hsm.object_store.get_object(key) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let key_obj = key_obj.read();
        if key_obj.private && !is_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if !key_obj.extractable {
            return err_to_rv(HsmError::KeyFunctionNotPermitted);
        }
        // PKCS#11: CKA_WRAP_WITH_TRUSTED — key requires a trusted wrapping key
        let requires_trusted = key_obj
            .extra_attributes
            .get(&CKA_WRAP_WITH_TRUSTED)
            .map(|v| v.first().copied().unwrap_or(0) != 0)
            .unwrap_or(false);
        if requires_trusted && !wk_is_trusted {
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        }
        // PKCS#11 v3.0 §4.10 / §5.18: if the wrapping key has a CKA_WRAP_TEMPLATE,
        // the target key must match all attributes in that template.
        if let Some(ref encoded_tpl) = wk_wrap_template {
            match decode_nested_template(encoded_tpl) {
                Some(ref wrap_tpl) => {
                    if !key_obj.matches_template(wrap_tpl) {
                        return CKR_KEY_HANDLE_INVALID;
                    }
                }
                None => return CKR_GENERAL_ERROR,
            }
        }
        let key_bytes = match &key_obj.key_material {
            Some(km) => km.as_bytes().to_vec(),
            None => return CKR_KEY_HANDLE_INVALID,
        };
        drop(key_obj);

        let wrapped = match hsm.crypto_backend.aes_key_wrap(
            &wk_bytes,
            &key_bytes,
            hsm.algorithm_config.fips_approved_only,
        ) {
            Ok(w) => w,
            Err(e) => return err_to_rv(e),
        };

        if p_wrapped_key.is_null() {
            unsafe {
                *pul_wrapped_key_len = wrapped.len() as CK_ULONG;
            }
            return CKR_OK;
        }

        let buf_len = unsafe { *pul_wrapped_key_len } as usize;
        if buf_len < wrapped.len() {
            unsafe {
                *pul_wrapped_key_len = wrapped.len() as CK_ULONG;
            }
            return CKR_BUFFER_TOO_SMALL;
        }

        let out = unsafe { slice::from_raw_parts_mut(p_wrapped_key, wrapped.len()) };
        out.copy_from_slice(&wrapped);
        unsafe {
            *pul_wrapped_key_len = wrapped.len() as CK_ULONG;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_UnwrapKey(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    unwrapping_key: CK_OBJECT_HANDLE,
    p_wrapped_key: CK_BYTE_PTR,
    wrapped_key_len: CK_ULONG,
    p_template: CK_ATTRIBUTE_PTR,
    attr_count: CK_ULONG,
    ph_key: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() || p_wrapped_key.is_null() || ph_key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        let sess_read = sess.read();
        if !sess_read.is_rw() {
            return CKR_SESSION_READ_ONLY;
        }
        // Capture login state once under lock to avoid TOCTOU races
        let is_logged_in = sess_read.state.is_user();
        drop(sess_read);

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_wrap_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        // Get unwrapping key
        let uk_obj = match hsm.object_store.get_object(unwrapping_key) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let uk_obj = uk_obj.read();
        if let Err(rv) = check_key_for_mechanism(mechanism, &uk_obj, true) {
            return rv;
        }
        // Private unwrapping keys require login
        if uk_obj.private && !is_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if !uk_obj.can_unwrap {
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        }
        // Single-call function: no *Init to follow with a context-specific login.
        if uk_obj.always_authenticate() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        // FIPS approved-services key-size enforcement (unwrapping key size)
        if let Err(e) =
            approved_services::enforce(mechanism, &hsm.algorithm_config, stored_key_bits(&uk_obj))
        {
            return err_to_rv(e);
        }
        let uk_unwrap_template = uk_obj.extra_attributes.get(&CKA_UNWRAP_TEMPLATE).cloned();
        let uk_bytes = match &uk_obj.key_material {
            Some(km) => km.as_bytes().to_vec(),
            None => return CKR_KEY_HANDLE_INVALID,
        };
        drop(uk_obj);

        // Defense-in-depth: bound wrapped_key_len before slice construction
        if (wrapped_key_len as usize) > MAX_SINGLE_BUFFER {
            return CKR_WRAPPED_KEY_LEN_RANGE;
        }
        let wrapped_data =
            unsafe { slice::from_raw_parts(p_wrapped_key, wrapped_key_len as usize) };

        let unwrapped = match hsm.crypto_backend.aes_key_unwrap(
            &uk_bytes,
            wrapped_data,
            hsm.algorithm_config.fips_approved_only,
        ) {
            Ok(u) => u,
            Err(e) => return err_to_rv(e),
        };

        let template = if p_template.is_null() {
            vec![]
        } else {
            match parse_template(p_template, attr_count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };
        if let Err(rv) = check_trusted_attr(&template, &sess.read().state) {
            return rv;
        }

        // PKCS#11 v3.0 §4.10 / §5.18: if the unwrapping key has a CKA_UNWRAP_TEMPLATE,
        // check for conflicts with the caller's template (CKR_TEMPLATE_INCONSISTENT)
        // and apply both templates to the unwrapped key.
        let unwrap_tpl = match uk_unwrap_template {
            Some(ref encoded_tpl) => match decode_nested_template(encoded_tpl) {
                Some(tpl) => {
                    for (u_type, u_val) in &tpl {
                        for (t_type, t_val) in &template {
                            if u_type == t_type {
                                let conflict = if is_bool_attribute(*u_type) {
                                    match (parse_ck_bbool(u_val), parse_ck_bbool(t_val)) {
                                        (Ok(a), Ok(b)) => a != b,
                                        _ => true,
                                    }
                                } else if *u_type == CKA_KEY_TYPE {
                                    match (
                                        crate::store::attributes::read_ck_ulong(u_val),
                                        crate::store::attributes::read_ck_ulong(t_val),
                                    ) {
                                        (Some(a), Some(b)) => {
                                            normalize_key_type(a) != normalize_key_type(b)
                                        }
                                        _ => true,
                                    }
                                } else {
                                    u_val != t_val
                                };
                                if conflict {
                                    return CKR_TEMPLATE_INCONSISTENT;
                                }
                            }
                        }
                    }
                    tpl
                }
                None => return CKR_GENERAL_ERROR,
            },
            None => Vec::new(),
        };

        let handle = match hsm.object_store.next_handle() {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };
        let mut obj = StoredObject::new(handle, CKO_SECRET_KEY);
        obj.key_type = Some(CKK_AES);
        obj.key_material = Some(RawKeyMaterial::new(unwrapped.clone()));
        obj.value_len = Some(unwrapped.len() as CK_ULONG);
        obj.sensitive = true;
        obj.extractable = false; // default if omitted by template
        obj.can_encrypt = true;
        obj.can_decrypt = true;

        for (attr_type, value) in unwrap_tpl.iter().chain(template.iter()) {
            match *attr_type {
                CKA_CLASS => {
                    // Unwrapped material is always raw secret-key bytes. Allowing
                    // any other class (e.g. CKO_DATA, whose CKA_VALUE is never
                    // treated as sensitive) would let a caller unwrap a key and
                    // read the plaintext back via C_GetAttributeValue.
                    match crate::store::attributes::read_ck_ulong(value) {
                        Some(CKO_SECRET_KEY) => {}
                        Some(_) => return CKR_TEMPLATE_INCONSISTENT,
                        None => return CKR_ATTRIBUTE_VALUE_INVALID,
                    }
                }
                CKA_KEY_TYPE => {
                    if let Some(kt) = crate::store::attributes::read_ck_ulong(value) {
                        obj.key_type = Some(normalize_key_type(kt));
                    } else {
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    }
                }
                CKA_LABEL => obj.label = value.clone(),
                CKA_ID => obj.id = value.clone(),
                CKA_TOKEN => {
                    obj.token_object = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_PRIVATE => {
                    obj.private = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_SENSITIVE => {
                    obj.sensitive = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                }
                CKA_EXTRACTABLE => {
                    obj.extractable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                }
                CKA_MODIFIABLE => {
                    obj.modifiable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                }
                CKA_DESTROYABLE => {
                    obj.destroyable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                }
                CKA_COPYABLE => {
                    obj.copyable = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    };
                }
                CKA_ENCRYPT => {
                    obj.can_encrypt = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_DECRYPT => {
                    obj.can_decrypt = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_SIGN => {
                    obj.can_sign = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_VERIFY => {
                    obj.can_verify = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_WRAP => {
                    obj.can_wrap = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_UNWRAP => {
                    obj.can_unwrap = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_DERIVE => {
                    obj.can_derive = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                CKA_WRAP_TEMPLATE
                | CKA_UNWRAP_TEMPLATE
                | CKA_WRAP_WITH_TRUSTED
                | CKA_TRUSTED
                | CKA_SIGN_RECOVER
                | CKA_VERIFY_RECOVER => {
                    obj.extra_attributes.insert(*attr_type, value.clone());
                }
                _ => {}
            }
        }

        obj.session_handle = Some(session);
        if let Err(e) = hsm.object_store.insert_object(obj) {
            return err_to_rv(e);
        }
        unsafe {
            *ph_key = handle;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_DeriveKey(
    session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    base_key: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    attr_count: CK_ULONG,
    ph_key: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    catch_unwind(|| {
        let _scrub = ScrubOnDrop;
        let hsm = match get_hsm() {
            Ok(h) => h,
            Err(rv) => return rv,
        };
        if p_mechanism.is_null() || ph_key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let sess = match hsm.session_manager.get_session(session) {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        if !sess.read().is_rw() {
            return CKR_SESSION_READ_ONLY;
        }

        let mechanism = unsafe { (*p_mechanism).mechanism };
        if !mechanisms::is_derive_mechanism(mechanism) && !mechanisms::is_kem_mechanism(mechanism) {
            return CKR_MECHANISM_INVALID;
        }
        // FIPS algorithm policy check
        if let Err(rv) =
            mechanisms::validate_mechanism_for_policy(mechanism, &hsm.algorithm_config, false)
        {
            return rv;
        }

        // Get base key
        let bk_obj = match hsm.object_store.get_object(base_key) {
            Ok(o) => o,
            Err(e) => return err_to_rv(e),
        };
        let bk_obj = bk_obj.read();
        if bk_obj.private && !sess.read().state.is_user() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        if let Err(rv) = check_key_for_mechanism(mechanism, &bk_obj, true) {
            return rv;
        }
        if !bk_obj.can_derive {
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        }
        // Single-call function: no *Init to follow with a context-specific login.
        if bk_obj.always_authenticate() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        // FIPS approved-services key-size enforcement (base key size)
        if let Err(e) =
            approved_services::enforce(mechanism, &hsm.algorithm_config, stored_key_bits(&bk_obj))
        {
            return err_to_rv(e);
        }
        let bk_bytes = match &bk_obj.key_material {
            Some(km) => km.as_bytes().to_vec(),
            None => return CKR_KEY_HANDLE_INVALID,
        };
        let ec_params = bk_obj.ec_params.as_deref().unwrap_or(&[]).to_vec();
        drop(bk_obj);

        // The mechanism parameter carries the ML-KEM ciphertext, or the
        // CK_ECDH1_DERIVE_PARAMS (peer public key + KDF) for ECDH.
        let kem_ciphertext = if pqc::mechanism_to_ml_kem_variant(mechanism).is_some() {
            let ct = extract_mechanism_param(p_mechanism);
            if ct.is_empty() {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            Some(ct)
        } else {
            None
        };
        let ecdh_params = if kem_ciphertext.is_none() {
            match parse_ecdh1_derive_params(p_mechanism) {
                Ok(p) => Some(p),
                Err(rv) => return rv,
            }
        } else {
            None
        };

        let template = if p_template.is_null() {
            vec![]
        } else {
            match parse_template(p_template, attr_count) {
                Ok(t) => t,
                Err(rv) => return rv,
            }
        };
        if let Err(rv) = check_trusted_attr(&template, &sess.read().state) {
            return rv;
        }

        // Key type (AES unless the template asks for CKK_GENERIC_SECRET),
        // requested length and protection of the derived key.
        let derived_tpl =
            match derive::DerivedKeyTemplate::resolve(&template, CKK_AES, &hsm.algorithm_config) {
                Ok(t) => t,
                Err(e) => return err_to_rv(e),
            };
        let is_aes = derived_tpl.key_type == CKK_AES;

        let backend = hsm.crypto_backend.as_ref();
        let is_p521 = is_p521_params(&ec_params);
        let is_p384 = is_p384_params(&ec_params);
        let derived = match (kem_ciphertext, ecdh_params) {
            (Some(ct), _) => {
                // ML-KEM decapsulation: base key is dk seed, param is ciphertext
                let variant = match pqc::mechanism_to_ml_kem_variant(mechanism) {
                    Some(v) => v,
                    None => return CKR_MECHANISM_INVALID,
                };
                backend
                    .ml_kem_decapsulate(&bk_bytes, &ct, variant)
                    .map(RawKeyMaterial::new)
            }
            (None, Some(params)) => match params.kdf {
                Some(kdf) => {
                    let z = if is_p521 {
                        backend.ecdh_p521_shared_secret(&bk_bytes, &params.public_data)
                    } else if is_p384 {
                        backend.ecdh_p384_shared_secret(&bk_bytes, &params.public_data)
                    } else {
                        backend.ecdh_p256_shared_secret(&bk_bytes, &params.public_data)
                    };
                    match z {
                        Ok(z) => {
                            // An AES key defaults to 256 bits; a generic
                            // secret defaults to the full shared secret, which
                            // is what callers such as SunPKCS11 expect.
                            let key_len =
                                derived_tpl
                                    .value_len
                                    .unwrap_or(if is_aes { 32 } else { z.len() });
                            derive::apply_ec_kdf(
                                backend,
                                kdf,
                                &z,
                                &params.shared_data,
                                key_len,
                                hsm.algorithm_config.fips_approved_only,
                            )
                        }
                        // An unparseable or off-curve peer point is a bad
                        // mechanism parameter, not a bad function argument.
                        Err(HsmError::ArgumentsBad) => Err(HsmError::MechanismParamInvalid),
                        Err(e) => Err(e),
                    }
                }
                None => {
                    // Legacy bare-point parameter: the backend's own derivation.
                    let okm_len = if is_aes {
                        Some(derived_tpl.value_len.unwrap_or(32))
                    } else {
                        derived_tpl.value_len
                    };
                    if is_p521 {
                        backend.ecdh_p521(&bk_bytes, &params.public_data, okm_len)
                    } else if is_p384 {
                        backend.ecdh_p384(&bk_bytes, &params.public_data, okm_len)
                    } else {
                        backend.ecdh_p256(&bk_bytes, &params.public_data, okm_len)
                    }
                }
            },
            (None, None) => Err(HsmError::MechanismParamInvalid),
        };
        let shared_secret = match derived {
            Ok(s) => s,
            Err(e) => return err_to_rv(e),
        };
        if let Err(e) = derived_tpl.check_len(shared_secret.len()) {
            return err_to_rv(e);
        }

        let handle = match hsm.object_store.next_handle() {
            Ok(h) => h,
            Err(e) => return err_to_rv(e),
        };
        let secret_len = shared_secret.len();
        let mut obj = StoredObject::new(handle, CKO_SECRET_KEY);
        obj.key_type = Some(derived_tpl.key_type);
        obj.key_material = Some(shared_secret);
        obj.value_len = Some(secret_len as CK_ULONG);
        // PKCS#11 lets the template choose the derived key's protection; the
        // base key's CKA_SENSITIVE does not constrain it.
        obj.sensitive = derived_tpl.sensitive;
        obj.extractable = derived_tpl.extractable;
        obj.can_encrypt = is_aes;
        obj.can_decrypt = is_aes;

        for (attr_type, value) in &template {
            match *attr_type {
                CKA_LABEL => obj.label = value.clone(),
                CKA_ID => obj.id = value.clone(),
                CKA_TOKEN => {
                    obj.token_object = match parse_ck_bbool(value) {
                        Ok(v) => v,
                        Err(rv) => return rv,
                    }
                }
                _ => {}
            }
        }

        obj.session_handle = Some(session);
        if let Err(e) = hsm.object_store.insert_object(obj) {
            return err_to_rv(e);
        }
        unsafe {
            *ph_key = handle;
        }
        CKR_OK
    })
    .unwrap_or(CKR_GENERAL_ERROR)
}

#[no_mangle]
pub extern "C" fn C_GetFunctionStatus(_s: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}

#[no_mangle]
pub extern "C" fn C_CancelFunction(_s: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}

/// C_WaitForSlotEvent waits for a slot event (token insertion/removal).
/// Software HSM has no physical slots, so no slot insertion/removal
/// events ever occur, so we always return CKR_NO_EVENT.
#[no_mangle]
pub extern "C" fn C_WaitForSlotEvent(
    _flags: CK_FLAGS,
    _slot: CK_SLOT_ID_PTR,
    _reserved: CK_VOID_PTR,
) -> CK_RV {
    // Return CKR_NO_EVENT regardless of whether CKF_DONT_BLOCK is set,
    // since a software HSM never has physical slot events.
    CKR_NO_EVENT
}

// ============================================================================
// Static function list
// ============================================================================

// `CK_FUNCTION_LIST` is the v2.40 table. It must report 2.40: a caller that
// sees 3.x casts it to `CK_FUNCTION_LIST_3_0` and reads `C_GetInterface` and
// the other 3.0 entries past the end of this struct (pkcs11-provider does).
static FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize,
    C_Finalize,
    C_GetInfo,
    C_GetFunctionList,
    C_GetSlotList,
    C_GetSlotInfo,
    C_GetTokenInfo,
    C_GetMechanismList,
    C_GetMechanismInfo,
    C_InitToken,
    C_InitPIN,
    C_SetPIN,
    C_OpenSession,
    C_CloseSession,
    C_CloseAllSessions,
    C_GetSessionInfo,
    C_GetOperationState,
    C_SetOperationState,
    C_Login,
    C_Logout,
    C_CreateObject,
    C_CopyObject,
    C_DestroyObject,
    C_GetObjectSize,
    C_GetAttributeValue,
    C_SetAttributeValue,
    C_FindObjectsInit,
    C_FindObjects,
    C_FindObjectsFinal,
    C_EncryptInit,
    C_Encrypt,
    C_EncryptUpdate,
    C_EncryptFinal,
    C_DecryptInit,
    C_Decrypt,
    C_DecryptUpdate,
    C_DecryptFinal,
    C_DigestInit,
    C_Digest,
    C_DigestUpdate,
    C_DigestKey,
    C_DigestFinal,
    C_SignInit,
    C_Sign,
    C_SignUpdate,
    C_SignFinal,
    C_SignRecoverInit,
    C_SignRecover,
    C_VerifyInit,
    C_Verify,
    C_VerifyUpdate,
    C_VerifyFinal,
    C_VerifyRecoverInit,
    C_VerifyRecover,
    C_DigestEncryptUpdate,
    C_DecryptDigestUpdate,
    C_SignEncryptUpdate,
    C_DecryptVerifyUpdate,
    C_GenerateKey,
    C_GenerateKeyPair,
    C_WrapKey,
    C_UnwrapKey,
    C_DeriveKey,
    C_SeedRandom,
    C_GenerateRandom,
    C_GetFunctionStatus,
    C_CancelFunction,
    C_WaitForSlotEvent,
};

// ============================================================================
// Helpers
// ============================================================================

/// This crate's major.minor version, reported as the library and firmware
/// version so it cannot drift from Cargo.toml.
const CRATE_VERSION: CK_VERSION = CK_VERSION {
    major: parse_version_part(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: parse_version_part(env!("CARGO_PKG_VERSION_MINOR")),
};

const fn parse_version_part(s: &str) -> u8 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut n: u8 = 0;
    while i < b.len() {
        n = n * 10 + (b[i] - b'0');
        i += 1;
    }
    n
}

/// Returns `true` if `attr_type` is a CK_BBOOL attribute per PKCS#11.
#[allow(dead_code)]
fn is_bool_attribute(attr_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attr_type,
        CKA_TOKEN
            | CKA_PRIVATE
            | CKA_SENSITIVE
            | CKA_EXTRACTABLE
            | CKA_ENCRYPT
            | CKA_DECRYPT
            | CKA_SIGN
            | CKA_VERIFY
            | CKA_WRAP
            | CKA_UNWRAP
            | CKA_DERIVE
            | CKA_MODIFIABLE
            | CKA_DESTROYABLE
            | CKA_COPYABLE
            | CKA_TRUSTED
            | CKA_LOCAL
            | CKA_ALWAYS_SENSITIVE
            | CKA_NEVER_EXTRACTABLE
            | CKA_WRAP_WITH_TRUSTED
    )
}

/// Parse a CK_BBOOL value from attribute bytes.
/// Returns `CKR_ATTRIBUTE_VALUE_INVALID` if `value.len()` is not exactly
/// `std::mem::size_of::<CK_BBOOL>()` (1 byte), per PKCS#11 spec.
fn parse_ck_bbool(value: &[u8]) -> Result<bool, CK_RV> {
    if value.len() != std::mem::size_of::<CK_BBOOL>() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID);
    }
    Ok(value[0] != 0)
}

/// Encode a nested attribute template (`CKA_WRAP_TEMPLATE` / `CKA_UNWRAP_TEMPLATE`)
/// into a self-contained binary representation so inner pointers are resolved at
/// template-parse time.
fn encode_nested_template(attrs: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(attrs.len() as u32).to_le_bytes());
    for (t, v) in attrs {
        out.extend_from_slice(&(*t as u64).to_le_bytes());
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Decode a nested attribute template previously encoded by [`encode_nested_template`].
fn decode_nested_template(bytes: &[u8]) -> Option<Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>> {
    if bytes.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    let mut offset = 4;
    let mut out = Vec::with_capacity(count.min(MAX_TEMPLATE_ATTRS));
    for _ in 0..count {
        if offset + 12 > bytes.len() {
            return None;
        }
        let t = u64::from_le_bytes(bytes[offset..offset + 8].try_into().ok()?) as CK_ATTRIBUTE_TYPE;
        let len = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().ok()?) as usize;
        offset += 12;
        if offset + len > bytes.len() {
            return None;
        }
        out.push((t, bytes[offset..offset + len].to_vec()));
        offset += len;
    }
    if offset == bytes.len() {
        Some(out)
    } else {
        None
    }
}

/// Parse a PKCS#11 attribute template from C pointers into safe Rust types.
///
/// Returns `Err(CKR_ATTRIBUTE_VALUE_INVALID)` if any attribute value exceeds
/// `MAX_ATTR_VALUE_LEN`, or if `count` exceeds `MAX_TEMPLATE_ATTRS`.
/// PKCS#11 requires atomic template validation — partial templates must not
/// be silently accepted.
///
/// SAFETY: Caller must ensure p_template points to `count` valid CK_ATTRIBUTE structs.
/// Each attribute's p_value must point to value_len valid bytes (or be null).
/// PKCS#11 §4.4: only the SO may mark a key CKA_TRUSTED. A user-made trusted
/// key would unlock CKA_WRAP_WITH_TRUSTED keys for export.
fn check_trusted_attr(
    template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    state: &crate::session::session::SessionState,
) -> Result<(), CK_RV> {
    let wants_trusted = template
        .iter()
        .any(|(t, v)| *t == CKA_TRUSTED && v.first().is_some_and(|b| *b != 0));
    if wants_trusted && !state.is_so() {
        return Err(CKR_ATTRIBUTE_READ_ONLY);
    }
    Ok(())
}

fn parse_template(
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>, CK_RV> {
    parse_template_inner(p_template, count, true)
}

fn parse_template_inner(
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    allow_nested: bool,
) -> Result<Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>, CK_RV> {
    let count_usize = count as usize;

    // Reject template counts exceeding the safety limit rather than silently
    // clamping — the caller must know their template was not fully processed.
    if count_usize > MAX_TEMPLATE_ATTRS {
        tracing::error!(
            "parse_template: count {} exceeds MAX_TEMPLATE_ATTRS ({})",
            count_usize,
            MAX_TEMPLATE_ATTRS
        );
        return Err(CKR_ARGUMENTS_BAD);
    }

    // SAFETY: p_template validated by caller, count matches array length. (Pattern 2)
    let attrs = unsafe { slice::from_raw_parts(p_template, count_usize) };
    let mut result = Vec::with_capacity(count_usize);
    for attr in attrs {
        let attr_type = attr.attr_type;
        let value = if attr_type == CKA_WRAP_TEMPLATE || attr_type == CKA_UNWRAP_TEMPLATE {
            if !allow_nested {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            if attr.p_value.is_null() || attr.value_len == 0 {
                encode_nested_template(&[])
            } else {
                let len = attr.value_len as usize;
                let elem_size = std::mem::size_of::<CK_ATTRIBUTE>();
                if !len.is_multiple_of(elem_size) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
                let sub_count = (len / elem_size) as CK_ULONG;
                let sub_attrs =
                    parse_template_inner(attr.p_value as CK_ATTRIBUTE_PTR, sub_count, false)?;
                encode_nested_template(&sub_attrs)
            }
        } else if attr.p_value.is_null() || attr.value_len == 0 {
            vec![]
        } else {
            // Reject absurdly large attribute values to prevent out-of-bounds
            // reads from a malicious or buggy C caller.
            let len = attr.value_len as usize;
            if len > MAX_ATTR_VALUE_LEN {
                tracing::error!(
                    "parse_template: attribute 0x{:08X} value_len {} exceeds MAX_ATTR_VALUE_LEN",
                    attr_type,
                    len
                );
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            unsafe { slice::from_raw_parts(attr.p_value as *const u8, len) }.to_vec()
        };
        result.push((attr_type, value));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(class: CK_OBJECT_CLASS, key_type: CK_KEY_TYPE) -> StoredObject {
        let mut obj = StoredObject::new(1, class);
        obj.key_type = Some(key_type);
        obj
    }

    #[test]
    fn check_key_for_mechanism_refuses_wrong_type_or_class() {
        let aes = key(CKO_SECRET_KEY, CKK_AES);
        let ec_priv = key(CKO_PRIVATE_KEY, CKK_EC);
        let ed_priv = key(CKO_PRIVATE_KEY, CKK_EC_EDWARDS);
        let ec_pub = key(CKO_PUBLIC_KEY, CKK_EC);

        assert_eq!(check_key_for_mechanism(CKM_AES_CBC, &aes, true), Ok(()));
        assert_eq!(check_key_for_mechanism(CKM_ECDSA, &ec_priv, true), Ok(()));
        assert_eq!(check_key_for_mechanism(CKM_ECDSA, &ec_pub, false), Ok(()));
        assert_eq!(check_key_for_mechanism(CKM_EDDSA, &ed_priv, true), Ok(()));

        let inconsistent = Err(CKR_KEY_TYPE_INCONSISTENT);
        assert_eq!(check_key_for_mechanism(CKM_EDDSA, &aes, true), inconsistent);
        assert_eq!(
            check_key_for_mechanism(CKM_ML_DSA_44, &aes, true),
            inconsistent
        );
        assert_eq!(
            check_key_for_mechanism(CKM_EDDSA, &ec_priv, true),
            inconsistent
        );
        assert_eq!(
            check_key_for_mechanism(CKM_AES_CBC, &ec_priv, true),
            inconsistent
        );
        assert_eq!(
            check_key_for_mechanism(CKM_AES_KEY_WRAP, &ed_priv, false),
            inconsistent
        );
        // Right type, wrong class: a public key cannot sign.
        assert_eq!(
            check_key_for_mechanism(CKM_ECDSA, &ec_pub, true),
            inconsistent
        );
    }

    #[test]
    fn check_key_for_mechanism_derive_base_key() {
        let ec_priv = key(CKO_PRIVATE_KEY, CKK_EC);
        let kem_priv = key(CKO_PRIVATE_KEY, CKK_ML_KEM);
        let inconsistent = Err(CKR_KEY_TYPE_INCONSISTENT);
        for m in [CKM_ECDH1_DERIVE, CKM_ECDH1_COFACTOR_DERIVE] {
            assert_eq!(check_key_for_mechanism(m, &ec_priv, true), Ok(()));
            assert_eq!(
                check_key_for_mechanism(m, &key(CKO_SECRET_KEY, CKK_AES), true),
                inconsistent
            );
            assert_eq!(
                check_key_for_mechanism(m, &key(CKO_PRIVATE_KEY, CKK_EC_EDWARDS), true),
                inconsistent
            );
        }
        assert_eq!(
            check_key_for_mechanism(CKM_ML_KEM_768, &kem_priv, true),
            Ok(())
        );
        assert_eq!(
            check_key_for_mechanism(
                CKM_ML_KEM_768,
                &key(CKO_SECRET_KEY, CKK_GENERIC_SECRET),
                true
            ),
            inconsistent
        );
    }
}
