// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
//! gRPC HsmService implementation.
//!
//! All mutating operations require a valid session handle and appropriate
//! login state, mirroring the PKCS#11 access control model.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::{Request, Response, Status};
use zeroize::Zeroize;

use craton_hsm::audit::log::{AuditOperation, AuditResult};
use craton_hsm::core::HsmCore;
use craton_hsm::pkcs11_abi::constants::*;
use craton_hsm::pkcs11_abi::types::CK_ULONG;
use craton_hsm::token::token::LoginState;
use sha2::{Digest, Sha256};

/// (#5-fix) Maximum number of distinct (slot_id, client_id) entries in
/// throttle maps before oldest entries are evicted. Prevents memory
/// exhaustion from attackers probing thousands of distinct slot IDs and/or
/// rotating client identities.
const MAX_THROTTLE_ENTRIES: usize = 1024;

/// Stable, opaque per-client identifier used as part of the login throttle
/// key and emitted into audit records.
///
/// Derived from the verified TLS client certificate when mTLS is configured.
/// Falls back to the peer IP address when the connection is plaintext or
/// authenticated only at the server side (`allow_unauthenticated_tls = true`).
/// The fallback is materially weaker — any source able to reach the daemon
/// can keep failing PINs against any slot without ever locking out a
/// well-behaved peer — but it is still better than a slot-only key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ClientId(String);

impl ClientId {
    /// Hex prefix length for the cert thumbprint when used as an opaque
    /// client identifier. 16 hex chars = 8 bytes of SHA-256, which gives
    /// 2^64 collision resistance — adequate for an attribution / throttle
    /// identifier and short enough to keep audit lines readable.
    const CERT_HEX_PREFIX_LEN: usize = 16;

    /// Construct a `ClientId` from the leaf TLS certificate DER.
    /// Uses a SHA-256 hex prefix of the entire cert as a stable opaque ID
    /// (the cert's "thumbprint"). Stable across daemon restarts, rotates
    /// naturally on cert renewal — which is the desired semantics for a
    /// throttle key tied to a specific issued credential.
    fn from_cert_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut s = String::with_capacity(5 + Self::CERT_HEX_PREFIX_LEN);
        s.push_str("cert:");
        for byte in digest.iter().take(Self::CERT_HEX_PREFIX_LEN / 2) {
            use std::fmt::Write;
            let _ = write!(&mut s, "{:02x}", byte);
        }
        ClientId(s)
    }

    /// Construct a `ClientId` from a peer IP/socket address string.
    /// Used as a fallback when there is no verified client certificate.
    fn from_peer_ip(ip: &str) -> Self {
        ClientId(format!("ip:{}", ip))
    }

    /// Marker for connections where neither a verified cert nor a peer
    /// address can be recovered. All such requests collapse to a single
    /// throttle bucket — failing PINs from "unknown" attackers will lock
    /// out other "unknown" attackers but cannot affect identified peers.
    fn unknown() -> Self {
        ClientId("unknown".to_string())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Extract a `ClientId` from a tonic request.
///
/// Priority:
///   1. Verified TLS client certificate (mTLS) — hashed to a thumbprint.
///   2. Peer IP / socket address from the TCP connect info.
///   3. `"unknown"` sentinel (should be unreachable in practice).
fn client_id_from_request<T>(req: &Request<T>) -> ClientId {
    let exts = req.extensions();
    if let Some(tls_info) = exts.get::<TlsConnectInfo<TcpConnectInfo>>() {
        if let Some(certs) = tls_info.peer_certs() {
            if let Some(leaf) = certs.first() {
                return ClientId::from_cert_der(leaf.as_ref());
            }
        }
        if let Some(remote) = tls_info.get_ref().remote_addr() {
            return ClientId::from_peer_ip(&remote.ip().to_string());
        }
        return ClientId::unknown();
    }
    if let Some(tcp) = exts.get::<TcpConnectInfo>() {
        if let Some(remote) = tcp.remote_addr() {
            return ClientId::from_peer_ip(&remote.ip().to_string());
        }
    }
    ClientId::unknown()
}

/// Composite key for login throttling. Binding the client identity into
/// the key prevents one source from locking out another source on the
/// same slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ThrottleKey {
    slot_id: CK_ULONG,
    client_id: ClientId,
}

impl ThrottleKey {
    pub(crate) fn new(slot_id: CK_ULONG, client_id: ClientId) -> Self {
        Self { slot_id, client_id }
    }
}

use crate::proto::hsm_service_server::HsmService;
use crate::proto::*;

/// Per-slot rate-limiting state for login attempts (#5).
struct LoginThrottle {
    failed_attempts: u32,
    lockout_until: Option<Instant>,
}

pub struct HsmServiceImpl {
    pub hsm: Arc<HsmCore>,
    pub max_random_length: u32,
    /// Maximum data payload for digest requests (#13).
    pub max_digest_length: u32,
    /// Brute-force protection (#5): per-(slot, client) login attempt tracking.
    ///
    /// The key is `(slot_id, client_id)` where `client_id` is derived from
    /// the verified TLS client certificate (or peer IP for unauthenticated
    /// connections). Keying on slot alone would let one source lock out
    /// every other source on the same slot by burning failed PIN attempts.
    ///
    /// NOTE: This state is in-memory only and resets on daemon restart.
    /// THREAT MODEL ASSUMPTION: Token-level PIN retry counters (in the core
    /// crate) provide persistent lockout that survives daemon restarts.
    /// If tokens are purely RAM-backed (no persistent storage), an attacker
    /// who can restart the daemon gets unlimited PIN attempts. Deployments
    /// using RAM-only tokens should configure an external rate limiter or
    /// use OS-level restart throttling (e.g., systemd RestartSec).
    login_attempts: std::sync::Mutex<HashMap<ThrottleKey, LoginThrottle>>,
    /// (#21) Brute-force protection for InitToken SO PIN attempts.
    /// Separate from login_attempts because InitToken does not require a session
    /// and a successful attack reinitializes the token, destroying all keys.
    /// Also keyed on `(slot_id, client_id)` to prevent cross-client lockout.
    init_token_attempts: std::sync::Mutex<HashMap<ThrottleKey, LoginThrottle>>,
    max_login_attempts: u32,
    login_cooldown: std::time::Duration,
    /// Timestamp when the daemon was started, used for HealthCheck uptime reporting.
    started_at: Instant,
    /// Sessions opened through this daemon: owner and last use. Ownership
    /// keeps one client off another's session; last use drives the idle sweep.
    sessions: std::sync::Mutex<HashMap<CK_ULONG, OwnedSession>>,
    /// The client that logged in on each slot. Login state is token-wide in
    /// PKCS#11, so only this client may use it.
    slot_logins: std::sync::Mutex<HashMap<CK_ULONG, ClientId>>,
}

/// Sessions one client may hold open at once, so a single client cannot use
/// up the token's session limit for everybody else.
pub(crate) const MAX_SESSIONS_PER_CLIENT: usize = 32;

struct OwnedSession {
    owner: ClientId,
    last_used: Instant,
}

/// Lock a daemon bookkeeping map, recovering from a poisoned lock: the maps
/// hold no invariant a panic could break halfway.
fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl HsmServiceImpl {
    pub fn new(
        hsm: Arc<HsmCore>,
        max_random_length: u32,
        max_digest_length: u32,
        max_login_attempts: u32,
        login_cooldown_secs: u64,
    ) -> Self {
        if max_login_attempts > 0 {
            tracing::warn!(
                "Login throttle is in-memory only — state resets on daemon restart. \
                 Token-level PIN retry counters provide persistent lockout."
            );
        }
        Self {
            hsm,
            max_random_length,
            max_digest_length,
            login_attempts: std::sync::Mutex::new(HashMap::new()),
            init_token_attempts: std::sync::Mutex::new(HashMap::new()),
            max_login_attempts,
            login_cooldown: std::time::Duration::from_secs(login_cooldown_secs),
            started_at: Instant::now(),
            sessions: std::sync::Mutex::new(HashMap::new()),
            slot_logins: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// A session `client` opened through this daemon. Returns its slot.
    fn require_session(&self, client: &ClientId, session_handle: u64) -> Result<CK_ULONG, Status> {
        let handle = to_ck_ulong(session_handle, "session_handle")?;
        match lock(&self.sessions).get_mut(&handle) {
            Some(s) if &s.owner == client => s.last_used = Instant::now(),
            // Same answer as a closed handle: do not confirm other clients' handles.
            _ => return Err(Status::not_found("Session not found")),
        }
        session_slot(&self.hsm, session_handle)
    }

    /// The token on `slot_id` is logged in, by `client`.
    fn require_logged_in(&self, client: &ClientId, slot_id: CK_ULONG) -> Result<(), Status> {
        token_logged_in(&self.hsm, slot_id)?;
        if lock(&self.slot_logins).get(&slot_id) != Some(client) {
            return Err(Status::permission_denied(
                "Not logged in — call Login first",
            ));
        }
        Ok(())
    }

    /// A session of `client` on a slot `client` logged in. Returns the slot.
    fn require_authenticated_session(
        &self,
        client: &ClientId,
        session_handle: u64,
    ) -> Result<CK_ULONG, Status> {
        let slot_id = self.require_session(client, session_handle)?;
        self.require_logged_in(client, slot_id)?;
        Ok(slot_id)
    }

    /// An authenticated session that may write objects (PKCS#11 refuses
    /// object creation and destruction from read-only sessions).
    fn require_rw_session(
        &self,
        client: &ClientId,
        session_handle: u64,
    ) -> Result<CK_ULONG, Status> {
        let slot_id = self.require_authenticated_session(client, session_handle)?;
        let handle = to_ck_ulong(session_handle, "session_handle")?;
        let sess = self
            .hsm
            .session_manager()
            .get_session(handle)
            .map_err(hsm_err_to_status)?;
        if !sess.read().is_rw() {
            return Err(Status::permission_denied("Session is read-only"));
        }
        Ok(slot_id)
    }

    /// Close every session unused for `idle` or longer. Clients that vanish
    /// without CloseSession would otherwise hold their sessions forever.
    pub fn close_idle_sessions(&self, idle: std::time::Duration) {
        let stale: Vec<CK_ULONG> = {
            let mut sessions = lock(&self.sessions);
            let stale: Vec<CK_ULONG> = sessions
                .iter()
                .filter(|(_, s)| s.last_used.elapsed() >= idle)
                .map(|(h, _)| *h)
                .collect();
            for h in &stale {
                sessions.remove(h);
            }
            stale
        };
        for handle in stale {
            let Ok(sess) = self.hsm.session_manager().get_session(handle) else {
                continue;
            };
            let slot_id = sess.read().slot_id;
            if let Ok(token) = self.hsm.slot_manager().get_token(slot_id) {
                let _ = self.hsm.session_manager().close_session(handle, &token);
            }
        }
    }

    /// (#3) Acquire the login_attempts lock, recovering from poisoned state.
    /// A poisoned mutex means a thread panicked while holding the lock.
    /// We recover by taking the inner data — the HashMap may be inconsistent
    /// but that's better than crashing the entire daemon (DoS).
    fn lock_login_attempts(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<ThrottleKey, LoginThrottle>> {
        self.login_attempts.lock().unwrap_or_else(|poisoned| {
            tracing::error!(
                "Login attempts mutex was poisoned — recovering. \
                 Throttle state may be inconsistent."
            );
            poisoned.into_inner()
        })
    }

    /// Check and enforce login rate limiting for a (slot, client) pair (#5).
    /// (#28) Always acquires the lock and performs a lookup to avoid timing
    /// side-channels that could distinguish first-attempt vs subsequent-attempt slots.
    fn check_login_throttle(&self, key: &ThrottleKey) -> Result<(), Status> {
        if self.max_login_attempts == 0 {
            return Ok(()); // Disabled, rely on token-level lockout
        }
        let mut attempts = self.lock_login_attempts();
        // Always do a lookup (even if entry doesn't exist) to keep timing consistent
        let throttle = attempts.get_mut(key);
        let is_locked = match throttle {
            Some(t) => match t.lockout_until {
                Some(until) if Instant::now() < until => {
                    let remaining = until.duration_since(Instant::now());
                    Some(remaining.as_secs() + 1)
                }
                Some(_) => {
                    // (#8) Cooldown has expired — reset the counter so the user
                    // gets a fresh set of attempts rather than immediately re-locking.
                    t.failed_attempts = 0;
                    t.lockout_until = None;
                    None
                }
                None => None,
            },
            None => None,
        };
        // Release lock before returning error to keep critical section short
        drop(attempts);

        if let Some(retry_secs) = is_locked {
            return Err(Status::resource_exhausted(format!(
                "Too many failed login attempts. Retry after {} seconds.",
                retry_secs
            )));
        }
        Ok(())
    }

    /// Record a failed login attempt for a (slot, client) pair (#5).
    fn record_login_failure(&self, key: &ThrottleKey) {
        if self.max_login_attempts == 0 {
            return;
        }
        let mut attempts = self.lock_login_attempts();
        // (#5-fix) Evict expired entries to bound memory growth
        evict_expired_throttle_entries(&mut attempts);
        let throttle = attempts.entry(key.clone()).or_insert(LoginThrottle {
            failed_attempts: 0,
            lockout_until: None,
        });
        // (#9-fix) Use saturating_add to prevent u32 overflow
        throttle.failed_attempts = throttle.failed_attempts.saturating_add(1);
        if throttle.failed_attempts >= self.max_login_attempts {
            throttle.lockout_until = Some(Instant::now() + self.login_cooldown);
            tracing::warn!(
                slot_id = key.slot_id,
                client_id = key.client_id.as_str(),
                "Login lockout triggered after {} failed attempts",
                throttle.failed_attempts
            );
        }
    }

    /// (#21) Acquire the init_token_attempts lock, recovering from poisoned state.
    fn lock_init_token_attempts(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<ThrottleKey, LoginThrottle>> {
        self.init_token_attempts.lock().unwrap_or_else(|poisoned| {
            tracing::error!(
                "InitToken attempts mutex was poisoned — recovering. \
                 Throttle state may be inconsistent."
            );
            poisoned.into_inner()
        })
    }

    /// (#21) Check and enforce rate limiting for InitToken SO PIN attempts.
    /// (#4-fix) Always acquires the lock and performs a lookup to keep timing
    /// consistent, mirroring check_login_throttle (#28).
    fn check_init_token_throttle(&self, key: &ThrottleKey) -> Result<(), Status> {
        if self.max_login_attempts == 0 {
            return Ok(()); // Disabled, rely on token-level lockout
        }
        let mut attempts = self.lock_init_token_attempts();
        // Always do a lookup (even if entry doesn't exist) to keep timing consistent
        let throttle = attempts.get_mut(key);
        let is_locked = match throttle {
            Some(t) => match t.lockout_until {
                Some(until) if Instant::now() < until => {
                    let remaining = until.duration_since(Instant::now());
                    Some(remaining.as_secs() + 1)
                }
                Some(_) => {
                    // Cooldown has expired — reset the counter
                    t.failed_attempts = 0;
                    t.lockout_until = None;
                    None
                }
                None => None,
            },
            None => None,
        };
        // Release lock before returning error to keep critical section short
        drop(attempts);

        if let Some(retry_secs) = is_locked {
            return Err(Status::resource_exhausted(format!(
                "Too many failed InitToken attempts. Retry after {} seconds.",
                retry_secs
            )));
        }
        Ok(())
    }

    /// (#21) Record a failed InitToken attempt for a (slot, client) pair.
    fn record_init_token_failure(&self, key: &ThrottleKey) {
        if self.max_login_attempts == 0 {
            return;
        }
        let mut attempts = self.lock_init_token_attempts();
        // (#5-fix) Evict expired entries to bound memory growth
        evict_expired_throttle_entries(&mut attempts);
        let throttle = attempts.entry(key.clone()).or_insert(LoginThrottle {
            failed_attempts: 0,
            lockout_until: None,
        });
        // (#9-fix) Use saturating_add to prevent u32 overflow
        throttle.failed_attempts = throttle.failed_attempts.saturating_add(1);
        if throttle.failed_attempts >= self.max_login_attempts {
            throttle.lockout_until = Some(Instant::now() + self.login_cooldown);
            tracing::warn!(
                slot_id = key.slot_id,
                client_id = key.client_id.as_str(),
                "InitToken lockout triggered after {} failed attempts",
                throttle.failed_attempts
            );
        }
    }

    /// (#21) Clear InitToken attempt counter on success.
    fn clear_init_token_attempts(&self, key: &ThrottleKey) {
        if self.max_login_attempts == 0 {
            return;
        }
        let mut attempts = self.lock_init_token_attempts();
        attempts.remove(key);
    }

    /// Clear login attempt counter on successful login (#5).
    fn clear_login_attempts(&self, key: &ThrottleKey) {
        if self.max_login_attempts == 0 {
            return;
        }
        let mut attempts = self.lock_login_attempts();
        attempts.remove(key);
    }

    /// Record an audit event and propagate failures as gRPC errors.
    /// FIPS 140-3 requires that security-relevant events are recorded; if the
    /// audit log cannot write, the operation must be blocked.
    ///
    /// `client_id` is the verified TLS client identity (or peer-IP fallback).
    /// It is folded into the `key_id` field of the audit record because the
    /// upstream `AuditOperation` enum lives in the `craton-hsm` crate and
    /// cannot be extended from the daemon. Format:
    /// `client=<client_id>[; <existing_key_id>]`.
    fn audit(
        &self,
        session_handle: u64,
        operation: AuditOperation,
        result: AuditResult,
        key_id: Option<String>,
        client_id: &ClientId,
    ) -> Result<(), Status> {
        let combined = match key_id {
            Some(existing) => Some(format!("client={}; {}", client_id.as_str(), existing)),
            None => Some(format!("client={}", client_id.as_str())),
        };
        self.hsm
            .audit_log()
            .record(session_handle, operation, result, combined)
            .map_err(|e| {
                tracing::error!("Audit log write failed: {:?}", e);
                Status::internal("Audit system failure")
            })
    }
}

/// Run a synchronous HSM operation without stalling the async reactor.
///
/// Every RPC handler in this file is internally synchronous, and several of
/// them are synchronous for a *long* time:
///
/// * `login` / `init_pin` / `set_pin` derive a key with 600,000 PBKDF2-HMAC-
///   SHA256 iterations — deliberately expensive, on the order of hundreds of
///   milliseconds of pure CPU.
/// * `generate_key_pair` runs RSA key generation, hundreds of milliseconds.
/// * `sign` / `verify` / `decrypt` run multi-millisecond public-key arithmetic.
/// * Object creation commits to redb, which `fsync`s.
///
/// Running that directly inside `async fn` occupies a Tokio worker thread for
/// the whole operation, so a handful of concurrent logins could stall every
/// other connection served by the same workers — including health checks and
/// TLS handshakes.
///
/// [`tokio::task::block_in_place`] tells the multi-threaded runtime to move the
/// remaining tasks off this worker and treat it as a blocking thread for the
/// duration, which keeps the reactor responsive. It is preferred over
/// `spawn_blocking` here because the handler bodies borrow `&self` and hold
/// non-`Send` `parking_lot` guards across the work; `block_in_place` runs the
/// closure on the current thread and so imposes no `Send`/`'static` bound.
///
/// `block_in_place` panics on a current-thread runtime, and tonic's own unit
/// tests use one, so this falls back to calling the closure directly whenever
/// the multi-threaded runtime is not what is actually running us. The daemon
/// itself uses `#[tokio::main]`, which is multi-threaded.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// (#12) Safely convert a u64 (from protobuf) to CK_ULONG without silent truncation.
fn to_ck_ulong(value: u64, field_name: &str) -> Result<CK_ULONG, Status> {
    value.try_into().map_err(|_| {
        Status::invalid_argument(format!(
            "{} value {} exceeds platform maximum",
            field_name, value
        ))
    })
}

/// Verify that a valid session exists.
/// Returns the session's slot_id on success.
fn session_slot(hsm: &HsmCore, session_handle: u64) -> Result<CK_ULONG, Status> {
    let handle = to_ck_ulong(session_handle, "session_handle")?;
    let sess = hsm
        .session_manager()
        .get_session(handle)
        .map_err(hsm_err_to_status)?;
    let slot_id = sess.read().slot_id;
    Ok(slot_id)
}

/// Verify that the token is logged in (user or SO).
///
/// Uses the atomic `require_login` method instead of the snapshot-based
/// `login_state()` to prevent TOCTOU races where a concurrent `logout()`
/// could occur between the check and the protected operation.
fn token_logged_in(hsm: &HsmCore, slot_id: CK_ULONG) -> Result<(), Status> {
    let token = hsm
        .slot_manager()
        .get_token(slot_id)
        .map_err(hsm_err_to_status)?;
    // Try user login first; if SO is logged in instead, that's also acceptable
    match token.require_login(&LoginState::UserLoggedIn) {
        Ok(()) => Ok(()),
        Err(craton_hsm::error::HsmError::UserAnotherAlreadyLoggedIn) => {
            // SO is logged in — also acceptable for general "logged in" check
            Ok(())
        }
        Err(_) => Err(Status::permission_denied(
            "Not logged in — call Login first",
        )),
    }
}

/// (#24) Slot isolation: `StoredObject` now carries a `slot_id` field.
/// The daemon enforces slot-scoping in find_objects, get_attribute_value,
/// and destroy_object. Objects created on one slot are not visible or
/// accessible from sessions on another slot.
///
/// (#4) Attributes that callers must NOT set directly via GenerateKey.
/// These security-critical attributes must be derived from the mechanism
/// or enforced by policy, not supplied by the caller.
/// Retained for use when mechanism dispatch is implemented (#20).
#[allow(dead_code)]
const FORBIDDEN_TEMPLATE_ATTRS: &[u64] = &[
    CKA_SENSITIVE as u64,
    CKA_EXTRACTABLE as u64,
    CKA_ALWAYS_SENSITIVE as u64,
    CKA_NEVER_EXTRACTABLE as u64,
    CKA_TRUSTED as u64,
];

fn store_derived_key(
    hsm: &HsmCore,
    slot_id: CK_ULONG,
    derived_tpl: &craton_hsm::crypto::derive::DerivedKeyTemplate,
    derived_material: craton_hsm::store::key_material::RawKeyMaterial,
    template: &[(craton_hsm::pkcs11_abi::types::CK_ATTRIBUTE_TYPE, Vec<u8>)],
) -> Result<u64, Status> {
    derived_tpl
        .check_len(derived_material.as_bytes().len())
        .map_err(hsm_err_to_status)?;

    let handle = hsm
        .object_store()
        .next_handle()
        .map_err(hsm_err_to_status)?;

    let derived_len_actual = derived_material.as_bytes().len();
    let mut obj = craton_hsm::store::object::StoredObject::new(handle, CKO_SECRET_KEY);
    obj.slot_id = slot_id;
    obj.key_type = Some(derived_tpl.key_type);
    obj.value_len = Some(derived_len_actual as CK_ULONG);
    obj.key_material = Some(derived_material);
    obj.sensitive = derived_tpl.sensitive;
    obj.extractable = derived_tpl.extractable;

    for (attr_type, value) in template {
        if matches!(
            *attr_type,
            CKA_VALUE_LEN | CKA_KEY_TYPE | CKA_SENSITIVE | CKA_EXTRACTABLE
        ) {
            continue;
        }
        craton_hsm::store::attributes::apply_attribute(&mut obj, *attr_type, value)
            .map_err(hsm_err_to_status)?;
    }

    let new_handle = hsm
        .object_store()
        .insert_object(obj)
        .map_err(hsm_err_to_status)?;

    Ok(new_handle as u64)
}

#[tonic::async_trait]
impl HsmService for HsmServiceImpl {
    async fn open_session(
        &self,
        request: Request<OpenSessionRequest>,
    ) -> Result<Response<OpenSessionResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = to_ck_ulong(req.slot_id, "slot_id")?;
            let flags = if req.read_write {
                CKF_SERIAL_SESSION | CKF_RW_SESSION
            } else {
                CKF_SERIAL_SESSION
            };

            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;
            // Hold the map lock across open + insert so concurrent opens
            // cannot slip past the per-client cap.
            let mut sessions = lock(&self.sessions);
            let owned = sessions.values().filter(|s| s.owner == client_id).count();
            if owned >= MAX_SESSIONS_PER_CLIENT {
                return Err(Status::resource_exhausted(
                    "Too many open sessions for this client",
                ));
            }
            let handle = self
                .hsm
                .session_manager()
                .open_session(slot_id, flags as CK_ULONG, &token)
                .map_err(hsm_err_to_status)?;
            sessions.insert(
                handle,
                OwnedSession {
                    owner: client_id.clone(),
                    last_used: Instant::now(),
                },
            );
            drop(sessions);

            // (#18) Audit session open
            self.audit(
                handle as u64,
                AuditOperation::OpenSession {
                    slot_id: slot_id as u64,
                },
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(OpenSessionResponse {
                session_handle: handle as u64,
            }))
        })
    }

    async fn close_session(
        &self,
        request: Request<CloseSessionRequest>,
    ) -> Result<Response<CloseSessionResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let session_handle = to_ck_ulong(req.session_handle, "session_handle")?;
            // (#2) Derive slot_id from session, not hardcoded 0
            let slot_id = self.require_session(&client_id, req.session_handle)?;
            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;
            self.hsm
                .session_manager()
                .close_session(session_handle, &token)
                .map_err(hsm_err_to_status)?;
            lock(&self.sessions).remove(&session_handle);

            // (#18) Audit session close
            self.audit(
                req.session_handle,
                AuditOperation::CloseSession,
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(CloseSessionResponse {}))
        })
    }

    async fn login(
        &self,
        request: Request<LoginRequest>,
    ) -> Result<Response<LoginResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let mut req = request.into_inner();

            // (#11-fix) Validate user_type against PKCS#11 constants before passing to core.
            let user_type_ck = to_ck_ulong(req.user_type, "user_type")?;
            if user_type_ck != CKU_USER
                && user_type_ck != CKU_SO
                && user_type_ck != CKU_CONTEXT_SPECIFIC
            {
                return Err(Status::invalid_argument(format!(
                    "Invalid user_type {}. Expected CKU_USER (1), CKU_SO (0), or CKU_CONTEXT_SPECIFIC (2)",
                    req.user_type
                )));
            }

            // (#3) Validate the session handle — login requires a valid session per PKCS#11
            let slot_id = self.require_session(&client_id, req.session_handle)?;

            // (#5) Check brute-force throttle on (slot_id, client_id) — keying on
            // slot alone would let any source lock out every other source.
            let throttle_key = ThrottleKey::new(slot_id, client_id.clone());
            self.check_login_throttle(&throttle_key)?;

            // (#2) Use slot from session, not hardcoded 0
            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            // PKCS#11 (as C_Login): SO login is not allowed while a
            // read-only session is open on the slot.
            if user_type_ck == CKU_SO && self.hsm.session_manager().has_ro_sessions(slot_id) {
                req.pin.zeroize();
                return Err(hsm_err_to_status(
                    craton_hsm::error::HsmError::SessionReadOnlyExists,
                ));
            }

            // (#2) PIN is now `bytes` in proto — use directly, then zeroize
            let result = token.login(user_type_ck, &req.pin);

            // Zeroize PIN material immediately after use, regardless of outcome
            req.pin.zeroize();

            match result {
                Ok(()) => {
                    // Move every session on this slot to the logged-in state,
                    // as C_Login does. Without this the token is logged in
                    // but session-level checks (e.g. InitPIN's SO check) still
                    // see a public session.
                    let _ = self.hsm.session_manager().login_all(slot_id, user_type_ck);
                    lock(&self.slot_logins).insert(slot_id, client_id.clone());

                    // (#5) Clear failed attempts on success
                    self.clear_login_attempts(&throttle_key);

                    // (#18) Audit successful login
                    self.audit(
                        req.session_handle,
                        AuditOperation::Login {
                            user_type: req.user_type,
                        },
                        AuditResult::Success,
                        None,
                        &client_id,
                    )?;

                    Ok(Response::new(LoginResponse {}))
                }
                Err(e) => {
                    // (#5) Record failed attempt against (slot_id, client_id)
                    self.record_login_failure(&throttle_key);

                    // (#18) Audit failed login — convert to status (which also logs server-side)
                    let status = hsm_err_to_status(e);

                    // (#30) Log audit failure but return the original login error to the
                    // client — otherwise an audit failure would mask the real error and
                    // leak internal state (audit failures return a different error code).
                    if let Err(audit_err) = self.audit(
                        req.session_handle,
                        AuditOperation::Login {
                            user_type: req.user_type,
                        },
                        AuditResult::Failure(0),
                        None,
                        &client_id,
                    ) {
                        tracing::error!("Audit write failed for login failure: {:?}", audit_err);
                    }

                    Err(status)
                }
            }
        })
    }

    async fn logout(
        &self,
        request: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            // Only the client that logged in may log the token out.
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            // (#2) Use slot from session, not hardcoded 0
            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            token.logout().map_err(hsm_err_to_status)?;
            lock(&self.slot_logins).remove(&slot_id);

            // As C_Logout: reset every session on this slot to the public
            // state and zeroize any in-flight operation or find context, so
            // nothing authenticated outlives the token-level logout.
            self.hsm.session_manager().cancel_sessions_for_slot(slot_id);

            // (#18) Audit logout
            self.audit(
                req.session_handle,
                AuditOperation::Logout,
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(LogoutResponse {}))
        })
    }

    async fn get_token_info(
        &self,
        request: Request<GetTokenInfoRequest>,
    ) -> Result<Response<GetTokenInfoResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = to_ck_ulong(req.slot_id, "slot_id")?;

            // (#26) Require a valid session to prevent unauthenticated slot enumeration.
            // Callers must supply a session_handle to prove they have an open session
            // on this slot. This prevents reconnaissance of token state (login_state,
            // session counts, initialized status) by unauthenticated callers.
            if req.session_handle != 0 {
                let session_slot = self.require_session(&client_id, req.session_handle)?;
                if session_slot != slot_id {
                    return Err(Status::permission_denied(
                        "Session does not belong to the requested slot",
                    ));
                }
            } else {
                return Err(Status::invalid_argument(
                    "session_handle is required — open a session first",
                ));
            }

            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            // Only expose non-sensitive fields to unauthenticated callers
            let is_logged_in = !matches!(token.login_state(), LoginState::Public);

            let mut response = GetTokenInfoResponse {
                label: String::new(),
                initialized: token.is_initialized(),
                user_pin_initialized: token.is_user_pin_initialized(),
                // (#5) Redact login state for unauthenticated callers
                login_state: if is_logged_in {
                    format!("{:?}", token.login_state())
                } else {
                    "Restricted".to_string()
                },
                // (#5) Redact session counts for unauthenticated callers
                session_count: 0,
                max_sessions: token.max_sessions(),
                rw_session_count: 0,
                max_rw_sessions: token.max_rw_sessions(),
            };

            if is_logged_in {
                response.session_count = token.session_count();
                response.rw_session_count = token.rw_session_count();
            }

            Ok(Response::new(response))
        })
    }

    async fn init_token(
        &self,
        request: Request<InitTokenRequest>,
    ) -> Result<Response<InitTokenResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let mut req = request.into_inner();
            let slot_id = to_ck_ulong(req.slot_id, "slot_id")?;

            // (#21) Check brute-force throttle keyed on (slot_id, client_id)
            // before attempting InitToken. A successful SO PIN brute-force
            // reinitializes the token, destroying all keys, so the per-client
            // key is essential to prevent cross-client lockout.
            let throttle_key = ThrottleKey::new(slot_id, client_id.clone());
            self.check_init_token_throttle(&throttle_key)?;

            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;
            // PKCS#11 CKR_SESSION_EXISTS: a remote caller must not re-initialize
            // the token under other clients' open sessions.
            if token.session_count() > 0 {
                req.so_pin.zeroize();
                return Err(Status::failed_precondition(
                    "Sessions are open on this token; close them before InitToken",
                ));
            }

            let mut label_bytes = [b' '; 32];
            let copy_len = req.label.len().min(32);
            label_bytes[..copy_len].copy_from_slice(&req.label.as_bytes()[..copy_len]);

            // (#2) SO PIN is now `bytes` in proto — use directly, then zeroize
            let result = token.init_token(&req.so_pin, &label_bytes);

            // Zeroize SO PIN material immediately after use
            req.so_pin.zeroize();

            match result {
                Ok(()) => {
                    // (#21) Clear failed attempts on success
                    self.clear_init_token_attempts(&throttle_key);

                    // (#18) Audit token initialization
                    self.audit(
                        0, // No session for InitToken
                        AuditOperation::InitToken {
                            slot_id: slot_id as u64,
                        },
                        AuditResult::Success,
                        None,
                        &client_id,
                    )?;
                    tracing::warn!(
                        slot_id,
                        client_id = client_id.as_str(),
                        "Token initialized via gRPC"
                    );
                    Ok(Response::new(InitTokenResponse {}))
                }
                Err(e) => {
                    // (#21) Record failed attempt against (slot_id, client_id)
                    self.record_init_token_failure(&throttle_key);

                    // (#18) Audit failed init attempt
                    let status = hsm_err_to_status(e);
                    // (#30) Log audit failure but return the original error
                    if let Err(audit_err) = self.audit(
                        0,
                        AuditOperation::InitToken {
                            slot_id: slot_id as u64,
                        },
                        AuditResult::Failure(0),
                        None,
                        &client_id,
                    ) {
                        tracing::error!(
                            "Audit write failed for InitToken failure: {:?}",
                            audit_err
                        );
                    }
                    Err(status)
                }
            }
        })
    }

    async fn generate_key(
        &self,
        request: Request<GenerateKeyRequest>,
    ) -> Result<Response<GenerateKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_keygen_mechanism(mech_type) {
                return Err(Status::invalid_argument(
                    "Unsupported key generation mechanism",
                ));
            }

            // Validate algorithm policy
            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_mode = self.hsm.algorithm_config().fips_approved_only;
            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            // Parse template for CKA_VALUE_LEN (key size in bytes)
            let template = proto_attrs_to_template(&req.template)?;
            let key_len = template
                .iter()
                .find(|(t, _)| *t == CKA_VALUE_LEN)
                .and_then(|(_, v)| craton_hsm::store::attributes::read_ck_ulong(v))
                .ok_or_else(|| {
                    Status::invalid_argument(
                        "CKA_VALUE_LEN required in template for key generation",
                    )
                })? as usize;

            // Generate key material based on mechanism
            let key_material = match mech_type {
                CKM_AES_KEY_GEN => craton_hsm::crypto::keygen::generate_aes_key(key_len, fips_mode)
                    .map_err(hsm_err_to_status)?,
                _ => return Err(Status::invalid_argument("Unsupported keygen mechanism")),
            };

            // Build StoredObject
            let handle = self
                .hsm
                .object_store()
                .next_handle()
                .map_err(hsm_err_to_status)?;
            let mut obj = craton_hsm::store::object::StoredObject::new(handle, CKO_SECRET_KEY);
            obj.slot_id = slot_id;
            obj.key_type = Some(CKK_AES);
            obj.value_len = Some(key_len as CK_ULONG);
            obj.key_material = Some(key_material);
            obj.can_encrypt = true;
            obj.can_decrypt = true;
            obj.sensitive = true;
            obj.extractable = false;

            // Apply template attributes (label, token, private, etc.)
            for (attr_type, value) in &template {
                if *attr_type == CKA_VALUE_LEN {
                    continue; // already handled
                }
                craton_hsm::store::attributes::apply_attribute(&mut obj, *attr_type, value)
                    .map_err(hsm_err_to_status)?;
            }

            obj.mark_generated();
            let key_handle = self
                .hsm
                .object_store()
                .insert_object(obj)
                .map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::GenerateKey {
                    mechanism: mech_type as u64,
                    key_length: key_len as u32,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("handle={}", key_handle)),
                &client_id,
            )?;

            Ok(Response::new(GenerateKeyResponse {
                key_handle: key_handle as u64,
            }))
        })
    }

    async fn generate_key_pair(
        &self,
        request: Request<GenerateKeyPairRequest>,
    ) -> Result<Response<GenerateKeyPairResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_keypair_gen_mechanism(mech_type) {
                return Err(Status::invalid_argument(
                    "Unsupported key pair generation mechanism",
                ));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_mode = self.hsm.algorithm_config().fips_approved_only;
            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);
            let pub_template = proto_attrs_to_template(&req.public_template)?;
            let priv_template = proto_attrs_to_template(&req.private_template)?;

            // Allocate handles upfront
            let pub_handle = self
                .hsm
                .object_store()
                .next_handle()
                .map_err(hsm_err_to_status)?;
            let priv_handle = self
                .hsm
                .object_store()
                .next_handle()
                .map_err(hsm_err_to_status)?;

            let mut pub_obj;
            let mut priv_obj;
            let key_length: u32;

            match mech_type {
                CKM_RSA_PKCS_KEY_PAIR_GEN => {
                    // Parse CKA_MODULUS_BITS from public template
                    #[allow(clippy::unnecessary_cast)]
                    let modulus_bits = pub_template
                        .iter()
                        .find(|(t, _)| *t == CKA_MODULUS_BITS)
                        .and_then(|(_, v)| craton_hsm::store::attributes::read_ck_ulong(v))
                        .ok_or_else(|| {
                            Status::invalid_argument("CKA_MODULUS_BITS required in public template")
                        })? as u32;

                    key_length = modulus_bits;

                    let (private_key_der, modulus, pub_exponent) =
                        craton_hsm::crypto::keygen::generate_rsa_key_pair(modulus_bits, fips_mode)
                            .map_err(hsm_err_to_status)?;

                    pub_obj =
                        craton_hsm::store::object::StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
                    pub_obj.slot_id = slot_id;
                    pub_obj.key_type = Some(CKK_RSA);
                    pub_obj.modulus = Some(modulus.clone());
                    pub_obj.modulus_bits = Some(modulus_bits as CK_ULONG);
                    pub_obj.public_exponent = Some(pub_exponent.clone());
                    pub_obj.can_verify = true;
                    pub_obj.can_encrypt = true;

                    priv_obj =
                        craton_hsm::store::object::StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
                    priv_obj.slot_id = slot_id;
                    priv_obj.key_type = Some(CKK_RSA);
                    priv_obj.modulus = Some(modulus);
                    priv_obj.modulus_bits = Some(modulus_bits as CK_ULONG);
                    priv_obj.public_exponent = Some(pub_exponent);
                    priv_obj.key_material = Some(private_key_der);
                    priv_obj.can_sign = true;
                    priv_obj.can_decrypt = true;
                    priv_obj.sensitive = true;
                    priv_obj.extractable = false;
                    priv_obj.private = true;
                }
                CKM_EC_KEY_PAIR_GEN => {
                    // Parse CKA_EC_PARAMS from public template to determine curve
                    let ec_params_bytes = pub_template
                        .iter()
                        .find(|(t, _)| *t == CKA_EC_PARAMS)
                        .map(|(_, v)| v.clone())
                        .ok_or_else(|| {
                            Status::invalid_argument("CKA_EC_PARAMS required in public template")
                        })?;

                    let (private_key_material, public_point) =
                        if is_p384_ec_params(&ec_params_bytes) {
                            key_length = 384;
                            craton_hsm::crypto::keygen::generate_ec_p384_key_pair()
                                .map_err(hsm_err_to_status)?
                        } else {
                            key_length = 256;
                            craton_hsm::crypto::keygen::generate_ec_p256_key_pair()
                                .map_err(hsm_err_to_status)?
                        };

                    pub_obj =
                        craton_hsm::store::object::StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
                    pub_obj.slot_id = slot_id;
                    pub_obj.key_type = Some(CKK_EC);
                    pub_obj.ec_params = Some(ec_params_bytes.clone());
                    pub_obj.ec_point = Some(public_point.clone());
                    pub_obj.can_verify = true;

                    priv_obj =
                        craton_hsm::store::object::StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
                    priv_obj.slot_id = slot_id;
                    priv_obj.key_type = Some(CKK_EC);
                    priv_obj.ec_params = Some(ec_params_bytes);
                    priv_obj.ec_point = Some(public_point);
                    priv_obj.key_material = Some(private_key_material);
                    priv_obj.can_sign = true;
                    priv_obj.sensitive = true;
                    priv_obj.extractable = false;
                    priv_obj.private = true;
                }
                CKM_EDDSA => {
                    key_length = 255; // Ed25519

                    let (private_key_material, public_key_bytes) =
                        craton_hsm::crypto::keygen::generate_ed25519_key_pair()
                            .map_err(hsm_err_to_status)?;

                    pub_obj =
                        craton_hsm::store::object::StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
                    pub_obj.slot_id = slot_id;
                    pub_obj.key_type = Some(CKK_EC_EDWARDS);
                    pub_obj.ec_point = Some(public_key_bytes.clone());
                    pub_obj.can_verify = true;

                    priv_obj =
                        craton_hsm::store::object::StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
                    priv_obj.slot_id = slot_id;
                    priv_obj.key_type = Some(CKK_EC_EDWARDS);
                    priv_obj.ec_point = Some(public_key_bytes);
                    priv_obj.key_material = Some(private_key_material);
                    priv_obj.can_sign = true;
                    priv_obj.sensitive = true;
                    priv_obj.extractable = false;
                    priv_obj.private = true;
                }
                m if craton_hsm::crypto::pqc::is_ml_dsa_mechanism(m)
                    || m == CKM_ML_DSA_KEY_PAIR_GEN =>
                {
                    let variant = if m == CKM_ML_DSA_KEY_PAIR_GEN {
                        let param_set = pub_template
                            .iter()
                            .find(|(t, _)| *t == CKA_PARAMETER_SET)
                            .or_else(|| priv_template.iter().find(|(t, _)| *t == CKA_PARAMETER_SET))
                            .and_then(|(_, v)| craton_hsm::store::attributes::read_ck_ulong(v))
                            .ok_or_else(|| {
                                Status::invalid_argument(
                                    "CKA_PARAMETER_SET required for CKM_ML_DSA_KEY_PAIR_GEN",
                                )
                            })?;
                        craton_hsm::crypto::pqc::mechanism_for_parameter_set(m, param_set)
                            .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant)
                            .ok_or_else(|| {
                                Status::invalid_argument("Invalid CKA_PARAMETER_SET for ML-DSA")
                            })?
                    } else {
                        craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant(m)
                            .ok_or_else(|| Status::invalid_argument("Invalid ML-DSA mechanism"))?
                    };

                    let (sk_seed, vk_bytes) = self
                        .hsm
                        .crypto_backend()
                        .ml_dsa_keygen(variant)
                        .map_err(hsm_err_to_status)?;

                    let variant_name = match variant {
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa44 => "ML-DSA-44",
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa65 => "ML-DSA-65",
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa87 => "ML-DSA-87",
                    };
                    craton_hsm::crypto::pairwise_test::ml_dsa_pairwise_test(
                        self.hsm.crypto_backend().as_ref(),
                        &sk_seed,
                        &vk_bytes,
                        variant_name,
                    )
                    .map_err(hsm_err_to_status)?;

                    key_length = match variant {
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa44 => 44,
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa65 => 65,
                        craton_hsm::crypto::pqc::MlDsaVariant::MlDsa87 => 87,
                    };

                    pub_obj =
                        craton_hsm::store::object::StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
                    pub_obj.slot_id = slot_id;
                    pub_obj.key_type = Some(CKK_ML_DSA);
                    pub_obj.public_key_data = Some(vk_bytes.clone());
                    pub_obj.can_verify = true;

                    priv_obj =
                        craton_hsm::store::object::StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
                    priv_obj.slot_id = slot_id;
                    priv_obj.key_type = Some(CKK_ML_DSA);
                    priv_obj.key_material = Some(sk_seed);
                    priv_obj.public_key_data = Some(vk_bytes);
                    priv_obj.can_sign = true;
                    priv_obj.sensitive = true;
                    priv_obj.extractable = false;
                    priv_obj.private = true;
                }
                m if craton_hsm::crypto::pqc::is_ml_kem_mechanism(m)
                    || m == CKM_ML_KEM_KEY_PAIR_GEN =>
                {
                    let variant = if m == CKM_ML_KEM_KEY_PAIR_GEN {
                        let param_set = pub_template
                            .iter()
                            .find(|(t, _)| *t == CKA_PARAMETER_SET)
                            .or_else(|| priv_template.iter().find(|(t, _)| *t == CKA_PARAMETER_SET))
                            .and_then(|(_, v)| craton_hsm::store::attributes::read_ck_ulong(v))
                            .ok_or_else(|| {
                                Status::invalid_argument(
                                    "CKA_PARAMETER_SET required for CKM_ML_KEM_KEY_PAIR_GEN",
                                )
                            })?;
                        craton_hsm::crypto::pqc::mechanism_for_parameter_set(m, param_set)
                            .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant)
                            .ok_or_else(|| {
                                Status::invalid_argument("Invalid CKA_PARAMETER_SET for ML-KEM")
                            })?
                    } else {
                        craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant(m)
                            .ok_or_else(|| Status::invalid_argument("Invalid ML-KEM mechanism"))?
                    };

                    let (dk_seed, ek_bytes) = self
                        .hsm
                        .crypto_backend()
                        .ml_kem_keygen(variant)
                        .map_err(hsm_err_to_status)?;

                    let variant_name = match variant {
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem512 => "ML-KEM-512",
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem768 => "ML-KEM-768",
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem1024 => "ML-KEM-1024",
                    };
                    craton_hsm::crypto::pairwise_test::ml_kem_pairwise_test(
                        self.hsm.crypto_backend().as_ref(),
                        &dk_seed,
                        &ek_bytes,
                        variant_name,
                    )
                    .map_err(hsm_err_to_status)?;

                    key_length = match variant {
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem512 => 512,
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem768 => 768,
                        craton_hsm::crypto::pqc::MlKemVariant::MlKem1024 => 1024,
                    };

                    pub_obj =
                        craton_hsm::store::object::StoredObject::new(pub_handle, CKO_PUBLIC_KEY);
                    pub_obj.slot_id = slot_id;
                    pub_obj.key_type = Some(CKK_ML_KEM);
                    pub_obj.public_key_data = Some(ek_bytes.clone());
                    pub_obj.can_derive = true;

                    priv_obj =
                        craton_hsm::store::object::StoredObject::new(priv_handle, CKO_PRIVATE_KEY);
                    priv_obj.slot_id = slot_id;
                    priv_obj.key_type = Some(CKK_ML_KEM);
                    priv_obj.key_material = Some(dk_seed);
                    priv_obj.public_key_data = Some(ek_bytes);
                    priv_obj.can_derive = true;
                    priv_obj.sensitive = true;
                    priv_obj.extractable = false;
                    priv_obj.private = true;
                }
                _ => {
                    return Err(Status::invalid_argument(
                        "Unsupported key pair generation mechanism",
                    ));
                }
            }

            // Apply template attributes to public key
            for (attr_type, value) in &pub_template {
                if *attr_type == CKA_MODULUS_BITS
                    || *attr_type == CKA_EC_PARAMS
                    || *attr_type == CKA_PARAMETER_SET
                {
                    continue; // already handled
                }
                craton_hsm::store::attributes::apply_attribute(&mut pub_obj, *attr_type, value)
                    .map_err(hsm_err_to_status)?;
            }

            // Apply template attributes to private key
            for (attr_type, value) in &priv_template {
                if *attr_type == CKA_PARAMETER_SET {
                    continue; // already handled
                }
                craton_hsm::store::attributes::apply_attribute(&mut priv_obj, *attr_type, value)
                    .map_err(hsm_err_to_status)?;
            }

            pub_obj.mark_generated();
            priv_obj.mark_generated();
            let pub_h = self
                .hsm
                .object_store()
                .insert_object(pub_obj)
                .map_err(hsm_err_to_status)?;
            let priv_h = self
                .hsm
                .object_store()
                .insert_object(priv_obj)
                .map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::GenerateKeyPair {
                    mechanism: mech_type as u64,
                    key_length,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("pub={}, priv={}", pub_h, priv_h)),
                &client_id,
            )?;

            Ok(Response::new(GenerateKeyPairResponse {
                public_key_handle: pub_h as u64,
                private_key_handle: priv_h as u64,
            }))
        })
    }

    async fn destroy_object(
        &self,
        request: Request<DestroyObjectRequest>,
    ) -> Result<Response<DestroyObjectResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let object_handle = to_ck_ulong(req.object_handle, "object_handle")?;

            // Require a valid, authenticated session
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            // Enforce slot isolation: verify object belongs to this session's slot
            {
                let obj_lock = self
                    .hsm
                    .object_store()
                    .get_object(object_handle)
                    .map_err(hsm_err_to_status)?;
                let obj = obj_lock.read();
                if obj.slot_id != slot_id {
                    return Err(Status::not_found("Object not found"));
                }
            }

            self.hsm
                .object_store()
                .destroy_object(object_handle)
                .map_err(hsm_err_to_status)?;

            // (#18) Audit object destruction
            self.audit(
                req.session_handle,
                AuditOperation::DestroyObject,
                AuditResult::Success,
                Some(format!("handle={}", req.object_handle)),
                &client_id,
            )?;

            Ok(Response::new(DestroyObjectResponse {}))
        })
    }

    async fn find_objects(
        &self,
        request: Request<FindObjectsRequest>,
    ) -> Result<Response<FindObjectsResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            // (#9) Require a valid, authenticated session for FindObjects.
            // Previously only required a session (not login), which could leak
            // private object handles to unauthenticated callers via TOCTOU races.
            // Per PKCS#11, FindObjects with CKA_PRIVATE=true filtering depends on
            // login state — requiring authentication eliminates the race entirely.
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let template = proto_attrs_to_template(&req.template)?;
            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            // Since we require authentication above, is_logged_in is always true here.
            // We keep the check for defense-in-depth in case the requirement is relaxed.
            let is_logged_in = !matches!(token.login_state(), LoginState::Public);

            // Scope to the session's slot to prevent cross-slot object access
            let handles = self.hsm.object_store().find_objects_for_slot(
                &template,
                is_logged_in,
                Some(slot_id),
            );
            let max = if req.max_count > 0 {
                req.max_count as usize
            } else {
                handles.len()
            };

            let result_handles: Vec<u64> =
                handles.into_iter().take(max).map(|h| h as u64).collect();

            // (#7-fix) Audit FindObjects for FIPS 140-3 compliance
            self.audit(
                req.session_handle,
                AuditOperation::FindObjects {
                    result_count: result_handles.len() as u32,
                },
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(FindObjectsResponse {
                object_handles: result_handles,
            }))
        })
    }

    async fn get_attribute_value(
        &self,
        request: Request<GetAttributeValueRequest>,
    ) -> Result<Response<GetAttributeValueResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let object_handle = to_ck_ulong(req.object_handle, "object_handle")?;

            // (#8) Require a valid session
            let slot_id = self.require_session(&client_id, req.session_handle)?;

            let obj_lock = self
                .hsm
                .object_store()
                .get_object(object_handle)
                .map_err(hsm_err_to_status)?;

            let obj = obj_lock.read();

            // Enforce slot isolation: reject access to objects from a different slot
            if obj.slot_id != slot_id {
                return Err(Status::not_found("Object not found"));
            }

            // (#8) Check if object is private; if so, require login.
            // Per PKCS#11, private object attributes are only visible to logged-in sessions.
            let is_private =
                craton_hsm::store::attributes::read_attribute(&obj, CKA_PRIVATE as CK_ULONG, true)
                    .ok()
                    .flatten()
                    .map(|v| !v.is_empty() && v[0] != 0)
                    .unwrap_or(false);

            if is_private {
                self.require_logged_in(&client_id, slot_id)?;
            }

            let mut attrs = Vec::new();

            for attr_type in &req.attribute_types {
                let attr_ck = to_ck_ulong(*attr_type, "attribute_type")?;
                match craton_hsm::store::attributes::read_attribute(&obj, attr_ck, true) {
                    Ok(Some(value)) => {
                        attrs.push(Attribute {
                            attr_type: *attr_type,
                            value,
                        });
                    }
                    Ok(None) => {
                        attrs.push(Attribute {
                            attr_type: *attr_type,
                            value: Vec::new(),
                        });
                    }
                    Err(_) => {
                        // Sensitive attribute — return empty
                        attrs.push(Attribute {
                            attr_type: *attr_type,
                            value: Vec::new(),
                        });
                    }
                }
            }

            // (#7-fix) Audit attribute reads for FIPS 140-3 compliance
            self.audit(
                req.session_handle,
                AuditOperation::GetAttributeValue,
                AuditResult::Success,
                Some(format!("handle={}", req.object_handle)),
                &client_id,
            )?;

            Ok(Response::new(GetAttributeValueResponse {
                attributes: attrs,
            }))
        })
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_sign_mechanism(mech_type) {
                return Err(Status::invalid_argument("Unsupported signing mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                true, // signing context
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let key_handle = to_ck_ulong(req.key_handle, "key_handle")?;
            let key_obj = self
                .hsm
                .object_store()
                .get_object(key_handle)
                .map_err(hsm_err_to_status)?;
            let key = key_obj.read();

            if key.slot_id != slot_id {
                return Err(Status::not_found("Key not found"));
            }
            if !key.can_sign {
                return Err(Status::permission_denied("Key cannot be used for signing"));
            }
            check_key_use(&key, mech_type, true, "sign")?;

            let key_material = key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Key has no material"))?;
            let key_bytes = key_material.as_bytes();

            let signature = match key.key_type {
                Some(CKK_RSA) => {
                    if craton_hsm::crypto::sign::is_pss_mechanism(mech_type) {
                        let hash_alg = craton_hsm::crypto::sign::pss_mechanism_to_hash(mech_type)
                            .map_err(hsm_err_to_status)?;
                        craton_hsm::crypto::sign::rsa_pss_sign(key_bytes, &req.data, hash_alg)
                            .map_err(hsm_err_to_status)?
                    } else {
                        let hash_alg = craton_hsm::crypto::sign::mechanism_to_hash(mech_type);
                        craton_hsm::crypto::sign::rsa_pkcs1v15_sign(key_bytes, &req.data, hash_alg)
                            .map_err(hsm_err_to_status)?
                    }
                }
                Some(CKK_EC) => {
                    let ec_params = key.ec_params.as_deref().unwrap_or(&[]);
                    if is_p384_ec_params(ec_params) {
                        craton_hsm::crypto::sign::ecdsa_p384_sign(key_bytes, &req.data)
                            .map_err(hsm_err_to_status)?
                    } else {
                        craton_hsm::crypto::sign::ecdsa_p256_sign(key_bytes, &req.data)
                            .map_err(hsm_err_to_status)?
                    }
                }
                Some(CKK_EC_EDWARDS) => {
                    craton_hsm::crypto::sign::ed25519_sign(key_bytes, &req.data)
                        .map_err(hsm_err_to_status)?
                }
                Some(CKK_ML_DSA) => {
                    let variant = if let Some(v) =
                        craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant(mech_type)
                    {
                        v
                    } else if mech_type == CKM_ML_DSA {
                        key.parameter_set()
                            .and_then(|ps| {
                                craton_hsm::crypto::pqc::mechanism_for_parameter_set(mech_type, ps)
                            })
                            .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant)
                            .ok_or_else(|| {
                                Status::invalid_argument("Cannot determine ML-DSA variant from key")
                            })?
                    } else {
                        return Err(Status::invalid_argument(
                            "Mechanism incompatible with ML-DSA key",
                        ));
                    };
                    self.hsm
                        .crypto_backend()
                        .ml_dsa_sign(key_bytes, &req.data, variant)
                        .map_err(hsm_err_to_status)?
                }
                _ => {
                    return Err(Status::invalid_argument(
                        "Key type does not support signing",
                    ));
                }
            };

            // Release the read lock before audit (audit may also take locks)
            drop(key);

            self.audit(
                req.session_handle,
                AuditOperation::Sign {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("key={}", req.key_handle)),
                &client_id,
            )?;

            Ok(Response::new(SignResponse { signature }))
        })
    }

    async fn verify(
        &self,
        request: Request<VerifyRequest>,
    ) -> Result<Response<VerifyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_sign_mechanism(mech_type) {
                return Err(Status::invalid_argument(
                    "Unsupported verification mechanism",
                ));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                true,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let key_handle = to_ck_ulong(req.key_handle, "key_handle")?;
            let key_obj = self
                .hsm
                .object_store()
                .get_object(key_handle)
                .map_err(hsm_err_to_status)?;
            let key = key_obj.read();

            if key.slot_id != slot_id {
                return Err(Status::not_found("Key not found"));
            }
            if !key.can_verify {
                return Err(Status::permission_denied(
                    "Key cannot be used for verification",
                ));
            }
            check_key_use(&key, mech_type, false, "verify")?;

            let valid = match key.key_type {
                Some(CKK_RSA) => {
                    let modulus = key
                        .modulus
                        .as_ref()
                        .ok_or_else(|| Status::internal("RSA key missing modulus"))?;
                    let pub_exp = key
                        .public_exponent
                        .as_ref()
                        .ok_or_else(|| Status::internal("RSA key missing public exponent"))?;

                    if craton_hsm::crypto::sign::is_pss_mechanism(mech_type) {
                        let hash_alg = craton_hsm::crypto::sign::pss_mechanism_to_hash(mech_type)
                            .map_err(hsm_err_to_status)?;
                        craton_hsm::crypto::sign::rsa_pss_verify(
                            modulus,
                            pub_exp,
                            &req.data,
                            &req.signature,
                            hash_alg,
                        )
                        .map_err(hsm_err_to_status)?
                    } else {
                        let hash_alg = craton_hsm::crypto::sign::mechanism_to_hash(mech_type);
                        craton_hsm::crypto::sign::rsa_pkcs1v15_verify(
                            modulus,
                            pub_exp,
                            &req.data,
                            &req.signature,
                            hash_alg,
                        )
                        .map_err(hsm_err_to_status)?
                    }
                }
                Some(CKK_EC) => {
                    let ec_point = key
                        .ec_point
                        .as_ref()
                        .ok_or_else(|| Status::internal("EC key missing public point"))?;
                    let ec_params = key.ec_params.as_deref().unwrap_or(&[]);
                    if is_p384_ec_params(ec_params) {
                        craton_hsm::crypto::sign::ecdsa_p384_verify(
                            ec_point,
                            &req.data,
                            &req.signature,
                        )
                        .map_err(hsm_err_to_status)?
                    } else {
                        craton_hsm::crypto::sign::ecdsa_p256_verify(
                            ec_point,
                            &req.data,
                            &req.signature,
                        )
                        .map_err(hsm_err_to_status)?
                    }
                }
                Some(CKK_EC_EDWARDS) => {
                    let pub_key = key
                        .ec_point
                        .as_ref()
                        .ok_or_else(|| Status::internal("Ed25519 key missing public key"))?;
                    craton_hsm::crypto::sign::ed25519_verify(pub_key, &req.data, &req.signature)
                        .map_err(hsm_err_to_status)?
                }
                Some(CKK_ML_DSA) => {
                    let variant = if let Some(v) =
                        craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant(mech_type)
                    {
                        v
                    } else if mech_type == CKM_ML_DSA {
                        key.parameter_set()
                            .and_then(|ps| {
                                craton_hsm::crypto::pqc::mechanism_for_parameter_set(mech_type, ps)
                            })
                            .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_dsa_variant)
                            .ok_or_else(|| {
                                Status::invalid_argument("Cannot determine ML-DSA variant from key")
                            })?
                    } else {
                        return Err(Status::invalid_argument(
                            "Mechanism incompatible with ML-DSA key",
                        ));
                    };
                    let pub_key_bytes = key
                        .public_key_data
                        .as_deref()
                        .or_else(|| key.key_material.as_ref().map(|k| k.as_bytes()))
                        .ok_or_else(|| Status::internal("ML-DSA key missing public key data"))?;
                    self.hsm
                        .crypto_backend()
                        .ml_dsa_verify(pub_key_bytes, &req.data, &req.signature, variant)
                        .map_err(hsm_err_to_status)?
                }
                _ => {
                    return Err(Status::invalid_argument(
                        "Key type does not support verification",
                    ));
                }
            };

            drop(key);

            self.audit(
                req.session_handle,
                AuditOperation::Verify {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("key={}", req.key_handle)),
                &client_id,
            )?;

            Ok(Response::new(VerifyResponse { valid }))
        })
    }

    async fn encrypt(
        &self,
        request: Request<EncryptRequest>,
    ) -> Result<Response<EncryptResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_encrypt_mechanism(mech_type) {
                return Err(Status::invalid_argument("Unsupported encryption mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let key_handle = to_ck_ulong(req.key_handle, "key_handle")?;
            let key_obj = self
                .hsm
                .object_store()
                .get_object(key_handle)
                .map_err(hsm_err_to_status)?;
            let key = key_obj.read();

            if key.slot_id != slot_id {
                return Err(Status::not_found("Key not found"));
            }
            if !key.can_encrypt {
                return Err(Status::permission_denied(
                    "Key cannot be used for encryption",
                ));
            }
            check_key_use(&key, mech_type, false, "encrypt")?;

            let encrypted_data = match mech_type {
                CKM_AES_GCM => {
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_256_gcm_encrypt(key_bytes, &req.data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_AES_CBC | CKM_AES_CBC_PAD => {
                    let iv = &mech.parameter;
                    if iv.len() != 16 {
                        return Err(Status::invalid_argument(
                            "AES-CBC requires 16-byte IV in mechanism parameter",
                        ));
                    }
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_cbc_encrypt(key_bytes, iv, &req.data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_AES_CTR => {
                    let iv = &mech.parameter;
                    if iv.len() != 16 {
                        return Err(Status::invalid_argument(
                            "AES-CTR requires 16-byte IV in mechanism parameter",
                        ));
                    }
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_ctr_encrypt(key_bytes, iv, &req.data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_RSA_PKCS_OAEP => {
                    let modulus = key
                        .modulus
                        .as_ref()
                        .ok_or_else(|| Status::internal("RSA key missing modulus"))?;
                    let pub_exp = key
                        .public_exponent
                        .as_ref()
                        .ok_or_else(|| Status::internal("RSA key missing public exponent"))?;
                    craton_hsm::crypto::sign::rsa_oaep_encrypt(
                        modulus,
                        pub_exp,
                        &req.data,
                        craton_hsm::crypto::sign::OaepHash::Sha256,
                        &[],
                    )
                    .map_err(hsm_err_to_status)?
                }
                _ => {
                    return Err(Status::invalid_argument("Unsupported encryption mechanism"));
                }
            };

            drop(key);

            self.audit(
                req.session_handle,
                AuditOperation::Encrypt {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("key={}", req.key_handle)),
                &client_id,
            )?;

            Ok(Response::new(EncryptResponse { encrypted_data }))
        })
    }

    async fn decrypt(
        &self,
        request: Request<DecryptRequest>,
    ) -> Result<Response<DecryptResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_encrypt_mechanism(mech_type) {
                return Err(Status::invalid_argument("Unsupported decryption mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let key_handle = to_ck_ulong(req.key_handle, "key_handle")?;
            let key_obj = self
                .hsm
                .object_store()
                .get_object(key_handle)
                .map_err(hsm_err_to_status)?;
            let key = key_obj.read();

            if key.slot_id != slot_id {
                return Err(Status::not_found("Key not found"));
            }
            if !key.can_decrypt {
                return Err(Status::permission_denied(
                    "Key cannot be used for decryption",
                ));
            }
            check_key_use(&key, mech_type, true, "decrypt")?;

            let data = match mech_type {
                CKM_AES_GCM => {
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_256_gcm_decrypt(key_bytes, &req.encrypted_data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_AES_CBC | CKM_AES_CBC_PAD => {
                    let iv = &mech.parameter;
                    if iv.len() != 16 {
                        return Err(Status::invalid_argument(
                            "AES-CBC requires 16-byte IV in mechanism parameter",
                        ));
                    }
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_cbc_decrypt(key_bytes, iv, &req.encrypted_data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_AES_CTR => {
                    let iv = &mech.parameter;
                    if iv.len() != 16 {
                        return Err(Status::invalid_argument(
                            "AES-CTR requires 16-byte IV in mechanism parameter",
                        ));
                    }
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::encrypt::aes_ctr_decrypt(key_bytes, iv, &req.encrypted_data)
                        .map_err(hsm_err_to_status)?
                }
                CKM_RSA_PKCS_OAEP => {
                    let key_bytes = key
                        .key_material
                        .as_ref()
                        .ok_or_else(|| Status::internal("Key has no material"))?
                        .as_bytes();
                    craton_hsm::crypto::sign::rsa_oaep_decrypt(
                        key_bytes,
                        &req.encrypted_data,
                        craton_hsm::crypto::sign::OaepHash::Sha256,
                        &[],
                    )
                    .map_err(hsm_err_to_status)?
                }
                _ => {
                    return Err(Status::invalid_argument("Unsupported decryption mechanism"));
                }
            };

            drop(key);

            self.audit(
                req.session_handle,
                AuditOperation::Decrypt {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!("key={}", req.key_handle)),
                &client_id,
            )?;

            Ok(Response::new(DecryptResponse { data }))
        })
    }

    async fn digest(
        &self,
        request: Request<DigestRequest>,
    ) -> Result<Response<DigestResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            // (#29) Require authentication for digest to prevent CPU exhaustion by
            // unauthenticated callers. While PKCS#11 only requires a session for C_Digest,
            // the daemon enforces login to limit the attack surface for DoS via large
            // hash payloads (up to max_digest_length).
            self.require_authenticated_session(&client_id, req.session_handle)?;

            // (#13) Bound digest data size to prevent CPU exhaustion
            if req.data.len() > self.max_digest_length as usize {
                return Err(Status::invalid_argument(format!(
                    "Digest data size {} bytes exceeds maximum {} bytes",
                    req.data.len(),
                    self.max_digest_length
                )));
            }

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;

            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;
            let result = craton_hsm::crypto::digest::compute_digest(mech_type, &req.data)
                .map_err(hsm_err_to_status)?;

            Ok(Response::new(DigestResponse { digest: result }))
        })
    }

    async fn generate_random(
        &self,
        request: Request<GenerateRandomRequest>,
    ) -> Result<Response<GenerateRandomResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();

            // (#3-fix) Require authentication to prevent DRBG exhaustion by
            // unauthenticated callers, consistent with digest() (#29).
            self.require_authenticated_session(&client_id, req.session_handle)?;

            // (#19) Validate length fits in u32 before comparison to prevent truncation
            let length: u32 = req.length.try_into().map_err(|_| {
                Status::invalid_argument(format!(
                    "Requested length {} exceeds maximum representable size",
                    req.length
                ))
            })?;

            // Bound the allocation to prevent DoS
            if length > self.max_random_length {
                return Err(Status::invalid_argument(format!(
                    "Requested {} bytes exceeds maximum {} bytes",
                    length, self.max_random_length
                )));
            }

            let mut buf = vec![0u8; length as usize];

            // (#25) Use the FIPS-compliant HMAC_DRBG — refuse to serve random data
            // if the DRBG mutex is poisoned. A poisoned mutex means a thread panicked
            // mid-DRBG operation, leaving internal state potentially corrupted.
            // For an HSM, using a corrupted DRBG could produce predictable output.
            // parking_lot::Mutex::lock() does not poison — it always returns a guard.
            let mut drbg = self.hsm.drbg().lock();
            drbg.generate(&mut buf)
                .map_err(|_| Status::internal("DRBG generation failed — health test failure"))?;
            drop(drbg);

            self.audit(
                req.session_handle,
                AuditOperation::GenerateRandom { length },
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(GenerateRandomResponse { random_data: buf }))
        })
    }

    async fn wrap_key(
        &self,
        request: Request<WrapKeyRequest>,
    ) -> Result<Response<WrapKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_wrap_mechanism(mech_type) {
                return Err(Status::invalid_argument("Unsupported wrapping mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_mode = self.hsm.algorithm_config().fips_approved_only;
            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let wrapping_handle = to_ck_ulong(req.wrapping_key_handle, "wrapping_key_handle")?;
            let key_handle = to_ck_ulong(req.key_handle, "key_handle")?;

            // Get wrapping key
            let wrap_obj = self
                .hsm
                .object_store()
                .get_object(wrapping_handle)
                .map_err(hsm_err_to_status)?;
            let wrap_key = wrap_obj.read();
            if wrap_key.slot_id != slot_id {
                return Err(Status::not_found("Wrapping key not found"));
            }
            if !wrap_key.can_wrap {
                return Err(Status::permission_denied("Key cannot be used for wrapping"));
            }
            check_key_use(&wrap_key, mech_type, false, "wrap")?;

            // Get key to wrap
            let target_obj = self
                .hsm
                .object_store()
                .get_object(key_handle)
                .map_err(hsm_err_to_status)?;
            let target_key = target_obj.read();
            if target_key.slot_id != slot_id {
                return Err(Status::not_found("Key not found"));
            }
            if !target_key.extractable {
                return Err(Status::permission_denied(
                    "Key is not extractable — cannot wrap",
                ));
            }

            let wrapping_material = wrap_key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Wrapping key has no material"))?
                .as_bytes();
            let key_material = target_key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Key has no material"))?
                .as_bytes();

            let wrapped_key = match mech_type {
                CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_KWP => craton_hsm::crypto::wrap::aes_key_wrap(
                    wrapping_material,
                    key_material,
                    fips_mode,
                )
                .map_err(hsm_err_to_status)?,
                _ => return Err(Status::invalid_argument("Unsupported wrapping mechanism")),
            };

            drop(wrap_key);
            drop(target_key);

            self.audit(
                req.session_handle,
                AuditOperation::WrapKey {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!(
                    "wrapping_key={}, wrapped_key={}",
                    req.wrapping_key_handle, req.key_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(WrapKeyResponse { wrapped_key }))
        })
    }

    async fn unwrap_key(
        &self,
        request: Request<UnwrapKeyRequest>,
    ) -> Result<Response<UnwrapKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_wrap_mechanism(mech_type) {
                return Err(Status::invalid_argument("Unsupported unwrapping mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_mode = self.hsm.algorithm_config().fips_approved_only;
            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let unwrapping_handle =
                to_ck_ulong(req.unwrapping_key_handle, "unwrapping_key_handle")?;

            // Get unwrapping key
            let unwrap_obj = self
                .hsm
                .object_store()
                .get_object(unwrapping_handle)
                .map_err(hsm_err_to_status)?;
            let unwrap_key = unwrap_obj.read();
            if unwrap_key.slot_id != slot_id {
                return Err(Status::not_found("Unwrapping key not found"));
            }
            if !unwrap_key.can_unwrap {
                return Err(Status::permission_denied(
                    "Key cannot be used for unwrapping",
                ));
            }
            check_key_use(&unwrap_key, mech_type, true, "unwrap")?;

            let unwrapping_material = unwrap_key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Unwrapping key has no material"))?
                .as_bytes();

            let key_material = match mech_type {
                CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_KWP => {
                    craton_hsm::crypto::wrap::aes_key_unwrap(
                        unwrapping_material,
                        &req.wrapped_key,
                        fips_mode,
                    )
                    .map_err(hsm_err_to_status)?
                }
                _ => return Err(Status::invalid_argument("Unsupported unwrapping mechanism")),
            };

            drop(unwrap_key);

            // Build a new secret key object from the unwrapped material
            let template = proto_attrs_to_template(&req.template)?;
            let handle = self
                .hsm
                .object_store()
                .next_handle()
                .map_err(hsm_err_to_status)?;

            let mut obj = craton_hsm::store::object::StoredObject::new(handle, CKO_SECRET_KEY);
            obj.slot_id = slot_id;
            // Use key type from template if specified, default to CKK_GENERIC_SECRET
            let key_type = template
                .iter()
                .find(|(attr_type, _)| *attr_type == CKA_KEY_TYPE)
                .and_then(|(_, value)| {
                    if value.len() >= std::mem::size_of::<CK_ULONG>() {
                        Some(CK_ULONG::from_ne_bytes(
                            value[..std::mem::size_of::<CK_ULONG>()].try_into().ok()?,
                        ))
                    } else {
                        None
                    }
                })
                .unwrap_or(CKK_GENERIC_SECRET);
            obj.key_type = Some(key_type);
            obj.value_len = Some(key_material.len() as CK_ULONG);
            obj.key_material = Some(craton_hsm::store::key_material::RawKeyMaterial::new(
                key_material,
            ));
            obj.sensitive = true;
            obj.extractable = false;

            // Apply template attributes
            for (attr_type, value) in &template {
                craton_hsm::store::attributes::apply_attribute(&mut obj, *attr_type, value)
                    .map_err(hsm_err_to_status)?;
            }

            let new_handle = self
                .hsm
                .object_store()
                .insert_object(obj)
                .map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::UnwrapKey {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!(
                    "unwrapping_key={}, new_key={}",
                    req.unwrapping_key_handle, new_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(UnwrapKeyResponse {
                key_handle: new_handle as u64,
            }))
        })
    }

    async fn derive_key(
        &self,
        request: Request<DeriveKeyRequest>,
    ) -> Result<Response<DeriveKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            let is_kem = craton_hsm::crypto::mechanisms::is_kem_mechanism(mech_type)
                || mech_type == CKM_ML_KEM_KEY_PAIR_GEN;

            if !craton_hsm::crypto::mechanisms::is_derive_mechanism(mech_type) && !is_kem {
                return Err(Status::invalid_argument("Unsupported derivation mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let base_handle = to_ck_ulong(req.base_key_handle, "base_key_handle")?;

            // Get base key
            let base_obj = self
                .hsm
                .object_store()
                .get_object(base_handle)
                .map_err(hsm_err_to_status)?;
            let base_key = base_obj.read();
            if base_key.slot_id != slot_id {
                return Err(Status::not_found("Base key not found"));
            }
            if !base_key.can_derive {
                return Err(Status::permission_denied(
                    "Key cannot be used for derivation",
                ));
            }

            let base_material = base_key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Base key has no material"))?
                .as_bytes();

            // Key type (generic secret unless the template asks for AES),
            // requested length and protection of the derived key.
            let template = proto_attrs_to_template(&req.template)?;
            let derived_tpl = craton_hsm::crypto::derive::DerivedKeyTemplate::resolve(
                &template,
                CKK_GENERIC_SECRET,
                self.hsm.algorithm_config(),
            )
            .map_err(hsm_err_to_status)?;
            let is_aes = derived_tpl.key_type == CKK_AES;

            let derived_material = if is_kem {
                if base_key.key_type != Some(CKK_ML_KEM) {
                    return Err(Status::invalid_argument(
                        "Key type does not match KEM mechanism",
                    ));
                }
                let variant = craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant(mech_type)
                    .or_else(|| {
                        base_key
                            .parameter_set()
                            .and_then(|ps| {
                                craton_hsm::crypto::pqc::mechanism_for_parameter_set(
                                    CKM_ML_KEM_KEY_PAIR_GEN,
                                    ps,
                                )
                            })
                            .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant)
                    })
                    .ok_or_else(|| {
                        Status::invalid_argument("Unsupported or invalid ML-KEM mechanism")
                    })?;

                if mech.parameter.is_empty() {
                    return Err(Status::invalid_argument(
                        "Mechanism parameter must contain the ML-KEM ciphertext",
                    ));
                }
                let backend = self.hsm.crypto_backend();
                let shared_secret = backend
                    .ml_kem_decapsulate(base_material, &mech.parameter, variant)
                    .map_err(hsm_err_to_status)?;
                let key_len =
                    derived_tpl
                        .value_len
                        .unwrap_or(if is_aes { 32 } else { shared_secret.len() });
                if shared_secret.len() < key_len {
                    return Err(Status::invalid_argument(
                        "Derived key length exceeds shared secret length",
                    ));
                }
                craton_hsm::store::key_material::RawKeyMaterial::new(
                    shared_secret[..key_len].to_vec(),
                )
            } else {
                let ec_params = base_key.ec_params.as_deref().unwrap_or(&[]);
                let is_p384 = is_p384_ec_params(ec_params);
                if !is_p384 && !is_p256_ec_params(ec_params) {
                    return Err(Status::invalid_argument(
                        "Unsupported EC parameters — only P-256 and P-384 are supported",
                    ));
                }
                if !matches!(mech_type, CKM_ECDH1_DERIVE | CKM_ECDH1_COFACTOR_DERIVE) {
                    return Err(Status::invalid_argument("Unsupported derivation mechanism"));
                }

                if let Some(params) = &req.ecdh_params {
                    // Standard CK_ECDH1_DERIVE_PARAMS: raw shared secret from the
                    // configured backend, then the requested PKCS#11 KDF.
                    let kdf = to_ck_ulong(params.kdf, "ecdh_params.kdf")?;
                    let peer = craton_hsm::store::ec_point::decode(&params.public_data);
                    if peer.is_empty() {
                        return Err(Status::invalid_argument(
                            "ecdh_params.public_data must contain the peer public key",
                        ));
                    }
                    let backend = self.hsm.crypto_backend();
                    let z = if is_p384 {
                        backend.ecdh_p384_shared_secret(base_material, peer)
                    } else {
                        backend.ecdh_p256_shared_secret(base_material, peer)
                    }
                    .map_err(|e| match e {
                        craton_hsm::error::HsmError::ArgumentsBad => {
                            Status::invalid_argument("Invalid peer public key")
                        }
                        e => hsm_err_to_status(e),
                    })?;
                    // AES defaults to 256 bits; a generic secret defaults to the
                    // full shared secret.
                    let key_len =
                        derived_tpl
                            .value_len
                            .unwrap_or(if is_aes { 32 } else { z.len() });
                    craton_hsm::crypto::derive::apply_ec_kdf(
                        backend.as_ref(),
                        kdf,
                        &z,
                        &params.shared_data,
                        key_len,
                        self.hsm.algorithm_config().fips_approved_only,
                    )
                    .map_err(hsm_err_to_status)?
                } else {
                    // Legacy form: the mechanism parameter is the peer public key.
                    let peer = craton_hsm::store::ec_point::decode(&mech.parameter);
                    if peer.is_empty() {
                        return Err(Status::invalid_argument(
                            "Mechanism parameter must contain the peer public key",
                        ));
                    }
                    let okm_len = if is_aes {
                        Some(derived_tpl.value_len.unwrap_or(32))
                    } else {
                        derived_tpl.value_len
                    };
                    if is_p384 {
                        craton_hsm::crypto::derive::ecdh_p384(base_material, peer, okm_len)
                    } else {
                        craton_hsm::crypto::derive::ecdh_p256(base_material, peer, okm_len)
                    }
                    .map_err(hsm_err_to_status)?
                }
            };

            drop(base_key);

            let new_handle = store_derived_key(
                &self.hsm,
                slot_id,
                &derived_tpl,
                derived_material,
                &template,
            )?;

            self.audit(
                req.session_handle,
                AuditOperation::DeriveKey {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!(
                    "base_key={}, derived_key={}",
                    req.base_key_handle, new_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(DeriveKeyResponse {
                key_handle: new_handle,
            }))
        })
    }

    async fn encapsulate_key(
        &self,
        request: Request<EncapsulateKeyRequest>,
    ) -> Result<Response<EncapsulateKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_kem_mechanism(mech_type)
                && mech_type != CKM_ML_KEM_KEY_PAIR_GEN
            {
                return Err(Status::invalid_argument("Unsupported KEM mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let pub_handle = to_ck_ulong(req.public_key_handle, "public_key_handle")?;
            let pub_obj = self
                .hsm
                .object_store()
                .get_object(pub_handle)
                .map_err(hsm_err_to_status)?;
            let pub_key = pub_obj.read();

            if pub_key.slot_id != slot_id {
                return Err(Status::not_found("Public key not found"));
            }
            if !pub_key.can_derive {
                return Err(Status::permission_denied(
                    "Key cannot be used for encapsulation (derivation)",
                ));
            }
            if pub_key.key_type != Some(CKK_ML_KEM) {
                return Err(Status::invalid_argument("Key is not an ML-KEM key"));
            }

            let variant = craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant(mech_type)
                .or_else(|| {
                    pub_key
                        .parameter_set()
                        .and_then(|ps| {
                            craton_hsm::crypto::pqc::mechanism_for_parameter_set(
                                CKM_ML_KEM_KEY_PAIR_GEN,
                                ps,
                            )
                        })
                        .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant)
                })
                .ok_or_else(|| {
                    Status::invalid_argument(
                        "Cannot determine ML-KEM variant from mechanism and key",
                    )
                })?;

            let ek_bytes = pub_key
                .public_key_data
                .as_deref()
                .or_else(|| pub_key.key_material.as_ref().map(|k| k.as_bytes()))
                .ok_or_else(|| Status::internal("ML-KEM key missing encapsulation key material"))?;

            let (ciphertext, shared_secret) = self
                .hsm
                .crypto_backend()
                .ml_kem_encapsulate(ek_bytes, variant)
                .map_err(hsm_err_to_status)?;

            drop(pub_key);

            let template = proto_attrs_to_template(&req.template)?;
            let derived_tpl = craton_hsm::crypto::derive::DerivedKeyTemplate::resolve(
                &template,
                CKK_GENERIC_SECRET,
                self.hsm.algorithm_config(),
            )
            .map_err(hsm_err_to_status)?;
            let is_aes = derived_tpl.key_type == CKK_AES;
            let key_len =
                derived_tpl
                    .value_len
                    .unwrap_or(if is_aes { 32 } else { shared_secret.len() });
            if shared_secret.len() < key_len {
                return Err(Status::invalid_argument(
                    "Derived key length exceeds shared secret length",
                ));
            }
            let derived_material = craton_hsm::store::key_material::RawKeyMaterial::new(
                shared_secret[..key_len].to_vec(),
            );

            let new_handle = store_derived_key(
                &self.hsm,
                slot_id,
                &derived_tpl,
                derived_material,
                &template,
            )?;

            self.audit(
                req.session_handle,
                AuditOperation::DeriveKey {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!(
                    "public_key={}, derived_key={}",
                    req.public_key_handle, new_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(EncapsulateKeyResponse {
                ciphertext,
                key_handle: new_handle,
            }))
        })
    }

    async fn decapsulate_key(
        &self,
        request: Request<DecapsulateKeyRequest>,
    ) -> Result<Response<DecapsulateKeyResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let mech = req
                .mechanism
                .ok_or_else(|| Status::invalid_argument("mechanism required"))?;
            let mech_type = to_ck_ulong(mech.mechanism_type, "mechanism_type")?;

            if !craton_hsm::crypto::mechanisms::is_kem_mechanism(mech_type)
                && mech_type != CKM_ML_KEM_KEY_PAIR_GEN
            {
                return Err(Status::invalid_argument("Unsupported KEM mechanism"));
            }

            craton_hsm::crypto::mechanisms::validate_mechanism_for_policy(
                mech_type,
                self.hsm.algorithm_config(),
                false,
            )
            .map_err(|_| Status::permission_denied("Mechanism blocked by algorithm policy"))?;

            let fips_approved = craton_hsm::crypto::mechanisms::is_fips_approved(mech_type);

            let priv_handle = to_ck_ulong(req.private_key_handle, "private_key_handle")?;
            let priv_obj = self
                .hsm
                .object_store()
                .get_object(priv_handle)
                .map_err(hsm_err_to_status)?;
            let priv_key = priv_obj.read();

            if priv_key.slot_id != slot_id {
                return Err(Status::not_found("Private key not found"));
            }
            if !priv_key.can_derive {
                return Err(Status::permission_denied(
                    "Key cannot be used for decapsulation (derivation)",
                ));
            }
            if priv_key.key_type != Some(CKK_ML_KEM) {
                return Err(Status::invalid_argument("Key is not an ML-KEM key"));
            }

            let variant = craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant(mech_type)
                .or_else(|| {
                    priv_key
                        .parameter_set()
                        .and_then(|ps| {
                            craton_hsm::crypto::pqc::mechanism_for_parameter_set(
                                CKM_ML_KEM_KEY_PAIR_GEN,
                                ps,
                            )
                        })
                        .and_then(craton_hsm::crypto::pqc::mechanism_to_ml_kem_variant)
                })
                .ok_or_else(|| {
                    Status::invalid_argument(
                        "Cannot determine ML-KEM variant from mechanism and key",
                    )
                })?;

            if req.ciphertext.is_empty() {
                return Err(Status::invalid_argument(
                    "Ciphertext is required for decapsulation",
                ));
            }

            let dk_material = priv_key
                .key_material
                .as_ref()
                .ok_or_else(|| Status::internal("Private key has no material"))?
                .as_bytes();

            let shared_secret = self
                .hsm
                .crypto_backend()
                .ml_kem_decapsulate(dk_material, &req.ciphertext, variant)
                .map_err(hsm_err_to_status)?;

            drop(priv_key);

            let template = proto_attrs_to_template(&req.template)?;
            let derived_tpl = craton_hsm::crypto::derive::DerivedKeyTemplate::resolve(
                &template,
                CKK_GENERIC_SECRET,
                self.hsm.algorithm_config(),
            )
            .map_err(hsm_err_to_status)?;
            let is_aes = derived_tpl.key_type == CKK_AES;
            let key_len =
                derived_tpl
                    .value_len
                    .unwrap_or(if is_aes { 32 } else { shared_secret.len() });
            if shared_secret.len() < key_len {
                return Err(Status::invalid_argument(
                    "Derived key length exceeds shared secret length",
                ));
            }
            let derived_material = craton_hsm::store::key_material::RawKeyMaterial::new(
                shared_secret[..key_len].to_vec(),
            );

            let new_handle = store_derived_key(
                &self.hsm,
                slot_id,
                &derived_tpl,
                derived_material,
                &template,
            )?;

            self.audit(
                req.session_handle,
                AuditOperation::DeriveKey {
                    mechanism: mech_type as u64,
                    fips_approved,
                },
                AuditResult::Success,
                Some(format!(
                    "private_key={}, derived_key={}",
                    req.private_key_handle, new_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(DecapsulateKeyResponse {
                key_handle: new_handle,
            }))
        })
    }

    async fn copy_object(
        &self,
        request: Request<CopyObjectRequest>,
    ) -> Result<Response<CopyObjectResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let req = request.into_inner();
            let slot_id = self.require_rw_session(&client_id, req.session_handle)?;

            let object_handle = to_ck_ulong(req.object_handle, "object_handle")?;

            // Get the source object
            let src_obj = self
                .hsm
                .object_store()
                .get_object(object_handle)
                .map_err(hsm_err_to_status)?;
            let src = src_obj.read();

            if src.slot_id != slot_id {
                return Err(Status::not_found("Object not found"));
            }

            // Clone the object
            let new_handle_val = self
                .hsm
                .object_store()
                .next_handle()
                .map_err(hsm_err_to_status)?;

            // PKCS#11: CKA_COPYABLE must be true to allow copying
            if !src.copyable {
                return Err(Status::permission_denied("Object is not copyable"));
            }

            // Clone everything (lifecycle state, dates, trust flags) and change
            // only what a copy must: its handle.
            let mut new_obj = src.clone();
            new_obj.handle = new_handle_val;

            // Save source security attributes before releasing the read lock
            let src_sensitive = src.sensitive;
            let src_extractable = src.extractable;
            let src_modifiable = src.modifiable;

            drop(src);

            // Apply template overrides
            let template = proto_attrs_to_template(&req.template)?;
            for (attr_type, value) in &template {
                // Same copy rules as C_CopyObject: identity and trust stay as they are.
                if matches!(
                    *attr_type,
                    CKA_CLASS
                        | CKA_KEY_TYPE
                        | CKA_VALUE
                        | CKA_TRUSTED
                        | CKA_WRAP_WITH_TRUSTED
                        | CKA_ALWAYS_AUTHENTICATE
                ) {
                    return Err(Status::permission_denied(
                        "Attribute cannot be changed on copy",
                    ));
                }
                craton_hsm::store::attributes::apply_attribute(&mut new_obj, *attr_type, value)
                    .map_err(hsm_err_to_status)?;
            }

            // PKCS#11 §5.7: CKA_SENSITIVE can only be set to TRUE, never weakened
            if src_sensitive && !new_obj.sensitive {
                return Err(Status::permission_denied(
                    "Cannot weaken CKA_SENSITIVE on copy",
                ));
            }
            if !src_modifiable && new_obj.modifiable {
                return Err(Status::permission_denied(
                    "Cannot weaken CKA_MODIFIABLE on copy",
                ));
            }
            // PKCS#11 §5.7: CKA_EXTRACTABLE can only be set to FALSE, never weakened
            if !src_extractable && new_obj.extractable {
                return Err(Status::permission_denied(
                    "Cannot weaken CKA_EXTRACTABLE on copy",
                ));
            }

            let inserted_handle = self
                .hsm
                .object_store()
                .insert_object(new_obj)
                .map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::CreateObject,
                AuditResult::Success,
                Some(format!(
                    "copied from={}, new={}",
                    req.object_handle, inserted_handle
                )),
                &client_id,
            )?;

            Ok(Response::new(CopyObjectResponse {
                new_object_handle: inserted_handle as u64,
            }))
        })
    }

    async fn init_pin(
        &self,
        request: Request<InitPinRequest>,
    ) -> Result<Response<InitPinResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let mut req = request.into_inner();

            // InitPIN requires SO to be logged in — the session must exist and be authenticated
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            // C_InitPIN requires SO login — verify session state
            let session = self
                .hsm
                .session_manager()
                .get_session(
                    req.session_handle
                        .try_into()
                        .map_err(|_| Status::invalid_argument("bad handle"))?,
                )
                .map_err(hsm_err_to_status)?;
            {
                let s = session.read();
                if !s.state.is_so() {
                    return Err(Status::permission_denied("C_InitPIN requires SO login"));
                }
            }

            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            let result = token.init_pin(&req.pin);

            // Zeroize PIN material immediately after use, regardless of outcome
            req.pin.zeroize();

            result.map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::InitPIN {
                    slot_id: slot_id as u64,
                },
                AuditResult::Success,
                None,
                &client_id,
            )?;

            Ok(Response::new(InitPinResponse {}))
        })
    }

    async fn set_pin(
        &self,
        request: Request<SetPinRequest>,
    ) -> Result<Response<SetPinResponse>, Status> {
        blocking(|| {
            let client_id = client_id_from_request(&request);
            let mut req = request.into_inner();

            // SetPIN requires the user (or SO) to be logged in
            let slot_id = self.require_authenticated_session(&client_id, req.session_handle)?;

            let token = self
                .hsm
                .slot_manager()
                .get_token(slot_id)
                .map_err(hsm_err_to_status)?;

            let result = token.set_pin(&req.old_pin, &req.new_pin);

            // Zeroize PIN material immediately after use, regardless of outcome
            req.old_pin.zeroize();
            req.new_pin.zeroize();

            result.map_err(hsm_err_to_status)?;

            self.audit(
                req.session_handle,
                AuditOperation::SetPIN,
                AuditResult::Success,
                Some("set_pin".to_string()),
                &client_id,
            )?;

            Ok(Response::new(SetPinResponse {}))
        })
    }

    async fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        // health_check is intentionally unauthenticated for load balancer probes.
        // Only expose non-sensitive information (healthy status, version, uptime).
        // Operational state (active_sessions, total_objects) is set to 0 to avoid
        // leaking internal state to unauthenticated callers.
        let uptime = self.started_at.elapsed().as_secs();

        // Use actual crypto backend from configuration instead of hardcoded string
        let crypto_backend = self.hsm.algorithm_config().crypto_backend.clone();
        let fips_mode = self.hsm.algorithm_config().fips_approved_only;

        Ok(Response::new(HealthCheckResponse {
            healthy: true,
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: uptime,
            active_sessions: 0,
            total_objects: 0,
            crypto_backend,
            fips_mode,
        }))
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// (#31) Uses try_into instead of `as` to prevent silent truncation of attribute
/// types on 32-bit platforms, consistent with `to_ck_ulong()`.
fn proto_attrs_to_template(attrs: &[Attribute]) -> Result<Vec<(CK_ULONG, Vec<u8>)>, Status> {
    attrs
        .iter()
        .map(|a| {
            let attr_type: CK_ULONG = a.attr_type.try_into().map_err(|_| {
                Status::invalid_argument(format!(
                    "attribute type 0x{:016X} exceeds platform maximum",
                    a.attr_type
                ))
            })?;
            Ok((attr_type, a.value.clone()))
        })
        .collect()
}

/// (#5-fix) Evict expired throttle entries to bound HashMap memory growth.
/// Removes entries whose lockout has expired and caps total entries at MAX_THROTTLE_ENTRIES
/// by evicting the oldest expired entries first.
fn evict_expired_throttle_entries(map: &mut HashMap<ThrottleKey, LoginThrottle>) {
    let now = Instant::now();
    // Remove entries whose lockout has expired
    map.retain(|_, throttle| {
        match throttle.lockout_until {
            Some(until) if now >= until => false, // Expired lockout — evict
            _ => true,
        }
    });
    // If still over capacity (entries without lockout), evict oldest by lowest attempt count
    while map.len() > MAX_THROTTLE_ENTRIES {
        if let Some(key) = map
            .iter()
            .min_by_key(|(_, t)| t.failed_attempts)
            .map(|(k, _)| k.clone())
        {
            map.remove(&key);
        } else {
            break;
        }
    }
}

/// Check if EC params correspond to P-256 (secp256r1 / prime256v1).
/// OID for secp256r1: 1.2.840.10045.3.1.7 = 06 08 2A 86 48 CE 3D 03 01 07
fn is_p256_ec_params(ec_params: &[u8]) -> bool {
    const P256_OID: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    ec_params == P256_OID || ec_params.windows(P256_OID.len()).any(|w| w == P256_OID)
}

/// Check if EC params correspond to P-384 (secp384r1).
/// OID for secp384r1: 1.3.132.0.34 = 06 05 2B 81 04 00 22
fn is_p384_ec_params(ec_params: &[u8]) -> bool {
    const P384_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    ec_params == P384_OID || ec_params.windows(P384_OID.len()).any(|w| w == P384_OID)
}

/// (#6, #16) Convert HSM errors to gRPC Status without leaking internal details.
/// Raw CK_RV codes and enum variant names are logged server-side but NOT sent to clients.
///
/// Security principle: PIN/auth errors are deliberately vague to prevent oracle attacks.
/// Operational errors (bad mechanism, invalid template, etc.) are descriptive so clients
/// can diagnose and fix their requests.
/// The key checks `C_*Init` runs, shared by every daemon crypto handler:
/// the key type fits the mechanism and its lifecycle allows the operation.
fn check_key_use(
    key: &craton_hsm::store::object::StoredObject,
    mechanism: CK_ULONG,
    private_side: bool,
    operation: &str,
) -> Result<(), Status> {
    craton_hsm::pkcs11_abi::functions::check_key_for_mechanism(mechanism, key, private_side)
        .map_err(|_| Status::invalid_argument("Key type does not fit the mechanism"))?;
    key.check_lifecycle(operation).map_err(hsm_err_to_status)
}

fn hsm_err_to_status(e: craton_hsm::error::HsmError) -> Status {
    // Log the full detail server-side for debugging (before moving e)
    tracing::debug!(error = ?e, "HSM operation failed");

    use craton_hsm::error::HsmError;

    // Return sanitized messages to the client
    match e {
        // ── Authentication errors (deliberately vague per #6) ───────────────
        HsmError::PinIncorrect | HsmError::PinLocked => {
            Status::unauthenticated("Authentication failed")
        }
        HsmError::PinInvalid => {
            Status::invalid_argument("PIN does not meet complexity requirements")
        }
        HsmError::PinLenRange => Status::invalid_argument("PIN length out of range"),
        HsmError::PinRateLimited => {
            Status::resource_exhausted("Too many attempts — try again later")
        }
        HsmError::UserNotLoggedIn => Status::permission_denied("Login required"),
        HsmError::UserAlreadyLoggedIn => Status::already_exists("Already logged in"),
        HsmError::UserAnotherAlreadyLoggedIn => {
            Status::failed_precondition("Another user already logged in")
        }
        HsmError::UserTypeInvalid => Status::invalid_argument("Invalid user type"),
        HsmError::UserPinNotInitialized => {
            Status::failed_precondition("User PIN not initialized — SO must call InitPIN first")
        }

        // ── Session errors ──────────────────────────────────────────────────
        HsmError::SessionHandleInvalid => Status::not_found("Session not found"),
        HsmError::SessionCount => Status::resource_exhausted("Session limit reached"),
        HsmError::SessionReadOnly => Status::permission_denied("Session is read-only"),
        HsmError::SessionParallelNotSupported => {
            Status::invalid_argument("Parallel sessions not supported")
        }
        HsmError::SessionExists => Status::already_exists("Session already exists"),
        HsmError::SessionReadOnlyExists => Status::failed_precondition("Read-only session exists"),
        HsmError::SessionReadWriteSoExists => {
            Status::failed_precondition("R/W SO session already exists")
        }

        // ── Token/slot errors ───────────────────────────────────────────────
        HsmError::SlotIdInvalid => Status::not_found("Slot not found"),
        HsmError::TokenNotPresent => Status::not_found("Token not present"),
        HsmError::TokenNotInitialized => {
            Status::failed_precondition("Token not initialized — call InitToken first")
        }
        HsmError::TokenWriteProtected => Status::permission_denied("Token is write-protected"),

        // ── Object/attribute errors ─────────────────────────────────────────
        HsmError::ObjectHandleInvalid => Status::not_found("Object not found"),
        HsmError::AttributeTypeInvalid => Status::invalid_argument("Invalid attribute type"),
        HsmError::AttributeValueInvalid => Status::invalid_argument("Invalid attribute value"),
        HsmError::AttributeReadOnly => Status::permission_denied("Attribute is read-only"),
        HsmError::AttributeSensitive => {
            Status::permission_denied("Attribute is sensitive — cannot read")
        }
        HsmError::TemplateIncomplete => Status::invalid_argument("Template is incomplete"),
        HsmError::TemplateInconsistent => Status::invalid_argument("Template is inconsistent"),

        // ── Crypto/mechanism errors ─────────────────────────────────────────
        HsmError::MechanismInvalid => Status::invalid_argument("Unsupported mechanism"),
        HsmError::MechanismParamInvalid => Status::invalid_argument("Invalid mechanism parameters"),
        HsmError::KeyHandleInvalid => Status::not_found("Key not found"),
        HsmError::KeyTypeInconsistent => {
            Status::invalid_argument("Key type does not match mechanism")
        }
        HsmError::KeySizeRange => Status::invalid_argument("Key size out of range"),
        HsmError::KeyFunctionNotPermitted => {
            Status::permission_denied("Key not permitted for this operation")
        }
        HsmError::OperationActive => {
            Status::failed_precondition("Another operation is already active")
        }
        HsmError::OperationNotInitialized => {
            Status::failed_precondition("No operation initialized — call *Init first")
        }

        // ── Data errors ─────────────────────────────────────────────────────
        HsmError::ArgumentsBad => Status::invalid_argument("Invalid argument"),
        HsmError::DataInvalid => Status::invalid_argument("Invalid input data"),
        HsmError::DataLenRange => Status::invalid_argument("Input data length out of range"),
        HsmError::EncryptedDataInvalid => Status::invalid_argument("Invalid encrypted data"),
        HsmError::EncryptedDataLenRange => {
            Status::invalid_argument("Encrypted data length out of range")
        }
        HsmError::SignatureInvalid => Status::invalid_argument("Signature verification failed"),
        HsmError::SignatureLenRange => Status::invalid_argument("Signature length out of range"),
        HsmError::BufferTooSmall => Status::internal("Buffer too small"),

        // ── Capability errors ───────────────────────────────────────────────
        HsmError::FunctionNotSupported => Status::unimplemented("Operation not supported"),
        HsmError::RandomSeedNotSupported => Status::unimplemented("Random seed not supported"),

        // ── System errors (intentionally vague) ─────────────────────────────
        HsmError::NotInitialized => Status::failed_precondition("Cryptoki not initialized"),
        HsmError::AlreadyInitialized => Status::already_exists("Already initialized"),
        HsmError::GeneralError
        | HsmError::HostMemory
        | HsmError::DeviceMemory
        | HsmError::ConfigError(_)
        | HsmError::AuditChainBroken(_) => Status::internal("Internal error"),

        HsmError::SessionClosed => Status::aborted("Session closed"),
        HsmError::StateUnsaveable => Status::failed_precondition("Operation state cannot be saved"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craton_hsm::config::config::HsmConfig;
    use craton_hsm::core::HsmCore;

    fn make_service(fips_approved_only: bool) -> HsmServiceImpl {
        let mut config = HsmConfig::default();
        // Keep the audit log in-memory so the test doesn't write to disk.
        config.audit.enabled = false;
        config.algorithms.fips_approved_only = fips_approved_only;
        let hsm = Arc::new(HsmCore::new(&config));
        HsmServiceImpl::new(hsm, 1024, 1024, 0, 0)
    }

    #[tokio::test]
    async fn health_check_reports_fips_mode_true_when_configured() {
        let service = make_service(true);
        let response = service
            .health_check(Request::new(HealthCheckRequest {}))
            .await
            .expect("health_check should succeed");
        let body = response.into_inner();
        assert!(body.healthy, "health_check should report healthy");
        assert!(
            body.fips_mode,
            "fips_mode must mirror algorithm_config().fips_approved_only"
        );
    }

    #[tokio::test]
    async fn health_check_reports_fips_mode_false_by_default() {
        let service = make_service(false);
        let response = service
            .health_check(Request::new(HealthCheckRequest {}))
            .await
            .expect("health_check should succeed");
        let body = response.into_inner();
        assert!(body.healthy, "health_check should report healthy");
        assert!(
            !body.fips_mode,
            "fips_mode must be false when fips_approved_only is false"
        );
    }

    // ── Login / Logout session state ────────────────────────────────────────

    fn session_state(service: &HsmServiceImpl, session: u64) -> (bool, bool) {
        let s = service
            .hsm
            .session_manager()
            .get_session(session as CK_ULONG)
            .expect("session");
        let s = s.read();
        (s.state.is_logged_in(), s.state.is_so())
    }

    async fn open(service: &HsmServiceImpl, read_write: bool) -> u64 {
        service
            .open_session(Request::new(OpenSessionRequest {
                slot_id: 0,
                read_write,
            }))
            .await
            .expect("open_session")
            .into_inner()
            .session_handle
    }

    async fn login_rpc(
        service: &HsmServiceImpl,
        session: u64,
        user_type: CK_ULONG,
        pin: &[u8],
    ) -> Result<Response<LoginResponse>, Status> {
        service
            .login(Request::new(LoginRequest {
                session_handle: session,
                user_type: user_type as u64,
                pin: pin.to_vec(),
            }))
            .await
    }

    async fn init_token(service: &HsmServiceImpl) {
        service
            .init_token(Request::new(InitTokenRequest {
                slot_id: 0,
                so_pin: b"sopin123".to_vec(),
                label: "LoginTest".into(),
            }))
            .await
            .expect("init_token");
    }

    #[tokio::test]
    async fn login_so_init_pin_logout_login_user() {
        let service = make_derive_service(false);
        init_token(&service).await;
        let session = open(&service, true).await;
        assert_eq!(session_state(&service, session), (false, false));

        login_rpc(&service, session, CKU_SO, b"sopin123")
            .await
            .expect("SO login");
        assert_eq!(session_state(&service, session), (true, true));

        service
            .init_pin(Request::new(InitPinRequest {
                session_handle: session,
                pin: b"userpin1".to_vec(),
            }))
            .await
            .expect("InitPIN must succeed after an SO Login RPC");

        service
            .logout(Request::new(LogoutRequest {
                session_handle: session,
            }))
            .await
            .expect("logout");
        assert_eq!(
            session_state(&service, session),
            (false, false),
            "logout must reset session state"
        );
        let err = service
            .init_pin(Request::new(InitPinRequest {
                session_handle: session,
                pin: b"userpin2".to_vec(),
            }))
            .await
            .expect_err("InitPIN must fail after logout");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        login_rpc(&service, session, CKU_USER, b"userpin1")
            .await
            .expect("user login");
        assert_eq!(session_state(&service, session), (true, false));
    }

    #[tokio::test]
    async fn login_updates_every_session_on_the_slot() {
        let service = make_derive_service(false);
        init_token(&service).await;
        let first = open(&service, true).await;
        let second = open(&service, true).await;

        login_rpc(&service, first, CKU_SO, b"sopin123")
            .await
            .expect("SO login");
        assert_eq!(session_state(&service, second), (true, true));

        service
            .logout(Request::new(LogoutRequest {
                session_handle: second,
            }))
            .await
            .expect("logout");
        assert_eq!(session_state(&service, first), (false, false));
    }

    #[tokio::test]
    async fn so_login_rejected_while_read_only_session_open() {
        let service = make_derive_service(false);
        init_token(&service).await;
        let _ro = open(&service, false).await;
        let rw = open(&service, true).await;

        let err = login_rpc(&service, rw, CKU_SO, b"sopin123")
            .await
            .expect_err("SO login must be refused while an RO session exists");
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_eq!(session_state(&service, rw), (false, false));
        assert_ne!(
            service
                .hsm
                .slot_manager()
                .get_token(0)
                .expect("token")
                .login_state(),
            LoginState::SoLoggedIn,
            "the token must not be logged in either"
        );
    }

    // ── DeriveKey (ECDH) ────────────────────────────────────────────────────

    const P384_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

    fn ulong(v: CK_ULONG) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    fn attr(attr_type: CK_ULONG, value: Vec<u8>) -> Attribute {
        Attribute {
            attr_type: attr_type as u64,
            value,
        }
    }

    fn make_derive_service(derived_keys_extractable_by_default: bool) -> HsmServiceImpl {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);

        let mut config = HsmConfig::default();
        config.audit.enabled = false;
        // A private storage dir per service: tests run in parallel and would
        // otherwise race on the shared lockout-state file.
        config.token.storage_path = std::env::temp_dir().join(format!(
            "craton-hsm-daemon-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        config.security.pbkdf2_iterations = 1_000;
        config.algorithms.derived_keys_extractable_by_default = derived_keys_extractable_by_default;
        HsmServiceImpl::new(Arc::new(HsmCore::new(&config)), 1024, 1024, 0, 0)
    }

    async fn user_session(service: &HsmServiceImpl) -> u64 {
        service
            .init_token(Request::new(InitTokenRequest {
                slot_id: 0,
                so_pin: b"sopin123".to_vec(),
                label: "DeriveTest".into(),
            }))
            .await
            .expect("init_token");
        let session = service
            .open_session(Request::new(OpenSessionRequest {
                slot_id: 0,
                read_write: true,
            }))
            .await
            .expect("open_session")
            .into_inner()
            .session_handle;
        let login = |user_type: CK_ULONG, pin: &[u8]| {
            Request::new(LoginRequest {
                session_handle: session,
                user_type: user_type as u64,
                pin: pin.to_vec(),
            })
        };
        service
            .login(login(CKU_SO, b"sopin123"))
            .await
            .expect("SO login");
        service
            .init_pin(Request::new(InitPinRequest {
                session_handle: session,
                pin: b"userpin1".to_vec(),
            }))
            .await
            .expect("init_pin");
        service
            .logout(Request::new(LogoutRequest {
                session_handle: session,
            }))
            .await
            .expect("logout");
        service
            .login(login(CKU_USER, b"userpin1"))
            .await
            .expect("user login");
        session
    }

    /// Generate a P-384 key pair with default (sensitive) private key.
    async fn p384_key_pair(service: &HsmServiceImpl, session: u64) -> (u64, u64) {
        let resp = service
            .generate_key_pair(Request::new(GenerateKeyPairRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_EC_KEY_PAIR_GEN as u64,
                    parameter: Vec::new(),
                }),
                public_template: vec![attr(CKA_EC_PARAMS, P384_OID.to_vec())],
                private_template: vec![attr(CKA_DERIVE, vec![1])],
            }))
            .await
            .expect("generate_key_pair")
            .into_inner();
        (resp.public_key_handle, resp.private_key_handle)
    }

    async fn read_attr(
        service: &HsmServiceImpl,
        session: u64,
        object: u64,
        t: CK_ULONG,
    ) -> Vec<u8> {
        service
            .get_attribute_value(Request::new(GetAttributeValueRequest {
                session_handle: session,
                object_handle: object,
                attribute_types: vec![t as u64],
            }))
            .await
            .expect("get_attribute_value")
            .into_inner()
            .attributes
            .remove(0)
            .value
    }

    /// SunPKCS11-style derivation: CKD_NULL, CKK_GENERIC_SECRET, no length.
    async fn derive_generic(
        service: &HsmServiceImpl,
        session: u64,
        base: u64,
        peer_point: Vec<u8>,
        extra_template: Vec<Attribute>,
    ) -> Result<u64, Status> {
        let mut template = vec![
            attr(CKA_CLASS, ulong(CKO_SECRET_KEY)),
            attr(CKA_KEY_TYPE, ulong(CKK_GENERIC_SECRET)),
        ];
        template.extend(extra_template);
        service
            .derive_key(Request::new(DeriveKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ECDH1_DERIVE as u64,
                    parameter: Vec::new(),
                }),
                base_key_handle: base,
                template,
                ecdh_params: Some(EcdhDeriveParams {
                    kdf: CKD_NULL as u64,
                    shared_data: Vec::new(),
                    public_data: peer_point,
                }),
            }))
            .await
            .map(|r| r.into_inner().key_handle)
    }

    #[tokio::test]
    async fn derive_key_ecdh_params_readable_with_config_flag() {
        let service = make_derive_service(true);
        let session = user_session(&service).await;
        let (pub_a, priv_a) = p384_key_pair(&service, session).await;
        let (pub_b, priv_b) = p384_key_pair(&service, session).await;
        let point_a = read_attr(&service, session, pub_a, CKA_EC_POINT).await;
        let point_b = read_attr(&service, session, pub_b, CKA_EC_POINT).await;
        assert_eq!(&point_a[..3], &[0x04, 0x61, 0x04], "EC_POINT is DER");

        let ab = derive_generic(&service, session, priv_a, point_b, vec![])
            .await
            .expect("derive A");
        let ba = derive_generic(&service, session, priv_b, point_a, vec![])
            .await
            .expect("derive B");
        let secret_ab = read_attr(&service, session, ab, CKA_VALUE).await;
        let secret_ba = read_attr(&service, session, ba, CKA_VALUE).await;
        assert_eq!(secret_ab.len(), 48, "full P-384 shared secret by default");
        assert_eq!(secret_ab, secret_ba, "both parties derive the same secret");
    }

    #[tokio::test]
    async fn derive_key_is_sensitive_by_default_unless_template_says_otherwise() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let (_pub_a, priv_a) = p384_key_pair(&service, session).await;
        let (pub_b, _priv_b) = p384_key_pair(&service, session).await;
        let point_b = read_attr(&service, session, pub_b, CKA_EC_POINT).await;

        let default_key = derive_generic(&service, session, priv_a, point_b.clone(), vec![])
            .await
            .expect("derive with defaults");
        assert!(
            read_attr(&service, session, default_key, CKA_VALUE)
                .await
                .is_empty(),
            "derived key must be sensitive by default"
        );

        // The base key is sensitive, but the template may still ask for a
        // readable derived key, as PKCS#11 permits.
        let readable = derive_generic(
            &service,
            session,
            priv_a,
            point_b,
            vec![attr(CKA_SENSITIVE, vec![0]), attr(CKA_EXTRACTABLE, vec![1])],
        )
        .await
        .expect("derive non-sensitive");
        assert_eq!(
            read_attr(&service, session, readable, CKA_VALUE)
                .await
                .len(),
            48
        );
    }

    #[tokio::test]
    async fn derive_key_legacy_parameter_still_supported() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let (_pub_a, priv_a) = p384_key_pair(&service, session).await;
        let (pub_b, _priv_b) = p384_key_pair(&service, session).await;
        let point_b = read_attr(&service, session, pub_b, CKA_EC_POINT).await;

        let handle = service
            .derive_key(Request::new(DeriveKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ECDH1_DERIVE as u64,
                    parameter: point_b,
                }),
                base_key_handle: priv_a,
                template: vec![attr(CKA_VALUE_LEN, ulong(32))],
                ecdh_params: None,
            }))
            .await
            .expect("legacy derive")
            .into_inner()
            .key_handle;
        assert_ne!(handle, 0);
    }

    #[tokio::test]
    async fn derive_key_rejects_ckd_null_with_shared_data() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let (_pub_a, priv_a) = p384_key_pair(&service, session).await;
        let (pub_b, _priv_b) = p384_key_pair(&service, session).await;
        let point_b = read_attr(&service, session, pub_b, CKA_EC_POINT).await;

        let err = service
            .derive_key(Request::new(DeriveKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ECDH1_DERIVE as u64,
                    parameter: Vec::new(),
                }),
                base_key_handle: priv_a,
                template: vec![],
                ecdh_params: Some(EcdhDeriveParams {
                    kdf: CKD_NULL as u64,
                    shared_data: b"info".to_vec(),
                    public_data: point_b,
                }),
            }))
            .await
            .expect_err("CKD_NULL with shared data must fail");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn ml_dsa_keygen_sign_verify_roundtrip() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;

        // 1. Generate ML-DSA keypair using PKCS#11 v3.2 CKM_ML_DSA_KEY_PAIR_GEN + CKP_ML_DSA_44
        let keypair_resp = service
            .generate_key_pair(Request::new(GenerateKeyPairRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_DSA_KEY_PAIR_GEN as u64,
                    parameter: Vec::new(),
                }),
                public_template: vec![attr(CKA_PARAMETER_SET, ulong(CKP_ML_DSA_44))],
                private_template: vec![],
            }))
            .await
            .expect("generate ML-DSA keypair")
            .into_inner();

        let pub_key = keypair_resp.public_key_handle;
        let priv_key = keypair_resp.private_key_handle;
        assert_ne!(pub_key, 0);
        assert_ne!(priv_key, 0);

        // 2. Sign with CKM_ML_DSA
        let msg = b"Post-quantum message to sign with ML-DSA";
        let sign_resp = service
            .sign(Request::new(SignRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_DSA as u64,
                    parameter: Vec::new(),
                }),
                key_handle: priv_key,
                data: msg.to_vec(),
            }))
            .await
            .expect("sign ML-DSA")
            .into_inner();

        assert_eq!(sign_resp.signature.len(), 2420); // ML-DSA-44 sig length

        // 3. Verify signature
        let verify_resp = service
            .verify(Request::new(VerifyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_DSA as u64,
                    parameter: Vec::new(),
                }),
                key_handle: pub_key,
                data: msg.to_vec(),
                signature: sign_resp.signature.clone(),
            }))
            .await
            .expect("verify ML-DSA")
            .into_inner();

        assert!(
            verify_resp.valid,
            "ML-DSA signature must verify successfully"
        );

        // 4. Verify with tampered message fails
        let tampered_msg = b"Tampered message";
        let verify_bad = service
            .verify(Request::new(VerifyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_DSA as u64,
                    parameter: Vec::new(),
                }),
                key_handle: pub_key,
                data: tampered_msg.to_vec(),
                signature: sign_resp.signature,
            }))
            .await
            .expect("verify tampered ML-DSA")
            .into_inner();

        assert!(
            !verify_bad.valid,
            "Tampered ML-DSA message must fail verification"
        );
    }

    #[tokio::test]
    async fn ml_kem_encapsulate_decapsulate_and_derive_roundtrip() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;

        // 1. Generate ML-KEM-768 keypair
        let keypair_resp = service
            .generate_key_pair(Request::new(GenerateKeyPairRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_KEM_KEY_PAIR_GEN as u64,
                    parameter: Vec::new(),
                }),
                public_template: vec![attr(CKA_PARAMETER_SET, ulong(CKP_ML_KEM_768))],
                private_template: vec![],
            }))
            .await
            .expect("generate ML-KEM keypair")
            .into_inner();

        let pub_key = keypair_resp.public_key_handle;
        let priv_key = keypair_resp.private_key_handle;

        // 2. EncapsulateKey with public key handle
        let encap_resp = service
            .encapsulate_key(Request::new(EncapsulateKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_KEM_768 as u64,
                    parameter: Vec::new(),
                }),
                public_key_handle: pub_key,
                template: vec![attr(CKA_SENSITIVE, vec![0]), attr(CKA_EXTRACTABLE, vec![1])],
            }))
            .await
            .expect("encapsulate_key")
            .into_inner();

        assert_eq!(encap_resp.ciphertext.len(), 1088); // ML-KEM-768 ciphertext size
        assert_ne!(encap_resp.key_handle, 0);

        let encap_secret = read_attr(&service, session, encap_resp.key_handle, CKA_VALUE).await;
        assert_eq!(encap_secret.len(), 32);

        // 3. DecapsulateKey with private key handle and ciphertext
        let decap_resp = service
            .decapsulate_key(Request::new(DecapsulateKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_KEM_768 as u64,
                    parameter: Vec::new(),
                }),
                private_key_handle: priv_key,
                ciphertext: encap_resp.ciphertext.clone(),
                template: vec![attr(CKA_SENSITIVE, vec![0]), attr(CKA_EXTRACTABLE, vec![1])],
            }))
            .await
            .expect("decapsulate_key")
            .into_inner();

        assert_ne!(decap_resp.key_handle, 0);
        let decap_secret = read_attr(&service, session, decap_resp.key_handle, CKA_VALUE).await;
        assert_eq!(decap_secret.len(), 32);

        // Shared secrets must match
        assert_eq!(
            encap_secret, decap_secret,
            "Decapsulated secret must match encapsulated secret"
        );

        // 4. Decapsulate via DeriveKey (standard PKCS#11 C_DeriveKey translation)
        let derive_resp = service
            .derive_key(Request::new(DeriveKeyRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_ML_KEM_768 as u64,
                    parameter: encap_resp.ciphertext,
                }),
                base_key_handle: priv_key,
                template: vec![attr(CKA_SENSITIVE, vec![0]), attr(CKA_EXTRACTABLE, vec![1])],
                ecdh_params: None,
            }))
            .await
            .expect("derive_key via ML-KEM")
            .into_inner();

        assert_ne!(derive_resp.key_handle, 0);
        let derive_secret = read_attr(&service, session, derive_resp.key_handle, CKA_VALUE).await;
        assert_eq!(
            decap_secret, derive_secret,
            "DeriveKey secret must match DecapsulateKey secret"
        );
    }

    // ── Client binding, session limits (security audit 2026-12) ─────────────

    /// A request as it arrives from another peer address.
    fn from_peer<T>(msg: T, last_octet: u8) -> Request<T> {
        let mut req = Request::new(msg);
        req.extensions_mut()
            .insert(tonic::transport::server::TcpConnectInfo {
                local_addr: None,
                remote_addr: Some(std::net::SocketAddr::from(([10, 0, 0, last_octet], 40000))),
            });
        req
    }

    fn find_req(session_handle: u64) -> FindObjectsRequest {
        FindObjectsRequest {
            session_handle,
            template: vec![],
            max_count: 10,
        }
    }

    #[tokio::test]
    async fn other_client_cannot_ride_a_login() {
        let service = make_derive_service(false);
        let _owner = user_session(&service).await;
        let other = service
            .open_session(from_peer(
                OpenSessionRequest {
                    slot_id: 0,
                    read_write: true,
                },
                2,
            ))
            .await
            .expect("open_session")
            .into_inner()
            .session_handle;
        let err = service
            .find_objects(from_peer(find_req(other), 2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn other_client_cannot_use_or_log_out_a_session() {
        let service = make_derive_service(false);
        let owned = user_session(&service).await;
        let err = service
            .logout(from_peer(
                LogoutRequest {
                    session_handle: owned,
                },
                3,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        let err = service
            .find_objects(from_peer(find_req(owned), 3))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn init_token_refused_while_sessions_are_open() {
        let service = make_derive_service(false);
        let _owner = user_session(&service).await;
        let err = service
            .init_token(from_peer(
                InitTokenRequest {
                    slot_id: 0,
                    so_pin: b"sopin123".to_vec(),
                    label: "Taken".into(),
                },
                4,
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn one_client_cannot_take_every_session() {
        let service = make_derive_service(false);
        init_token(&service).await;
        for _ in 0..MAX_SESSIONS_PER_CLIENT {
            open(&service, false).await;
        }
        let err = service
            .open_session(Request::new(OpenSessionRequest {
                slot_id: 0,
                read_write: false,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    }

    #[tokio::test]
    async fn idle_sessions_are_closed() {
        let service = make_derive_service(false);
        init_token(&service).await;
        let session = open(&service, false).await;
        service.close_idle_sessions(std::time::Duration::ZERO);
        assert!(service
            .hsm
            .session_manager()
            .get_session(session as CK_ULONG)
            .is_err());
    }

    fn sign_req(session: u64, mechanism: CK_ULONG, key: u64) -> Request<SignRequest> {
        Request::new(SignRequest {
            session_handle: session,
            mechanism: Some(Mechanism {
                mechanism_type: mechanism as u64,
                parameter: Vec::new(),
            }),
            key_handle: key,
            data: b"message".to_vec(),
        })
    }

    #[tokio::test]
    async fn sign_refuses_a_key_of_the_wrong_type() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let (_, ec_priv) = p384_key_pair(&service, session).await;
        let err = service
            .sign(sign_req(session, CKM_SHA256_RSA_PKCS, ec_priv))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn expired_key_cannot_sign() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let resp = service
            .generate_key_pair(Request::new(GenerateKeyPairRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_EC_KEY_PAIR_GEN as u64,
                    parameter: Vec::new(),
                }),
                public_template: vec![attr(CKA_EC_PARAMS, P384_OID.to_vec())],
                private_template: vec![attr(CKA_END_DATE, b"20000101".to_vec())],
            }))
            .await
            .expect("generate_key_pair")
            .into_inner();
        let err = service
            .sign(sign_req(session, CKM_ECDSA, resp.private_key_handle))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn copy_keeps_the_source_lifecycle() {
        let service = make_derive_service(false);
        let session = user_session(&service).await;
        let resp = service
            .generate_key_pair(Request::new(GenerateKeyPairRequest {
                session_handle: session,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_EC_KEY_PAIR_GEN as u64,
                    parameter: Vec::new(),
                }),
                public_template: vec![attr(CKA_EC_PARAMS, P384_OID.to_vec())],
                private_template: vec![attr(CKA_END_DATE, b"20000101".to_vec())],
            }))
            .await
            .expect("generate_key_pair")
            .into_inner();
        let copy = service
            .copy_object(Request::new(CopyObjectRequest {
                session_handle: session,
                object_handle: resp.private_key_handle,
                template: vec![],
            }))
            .await
            .expect("copy_object")
            .into_inner()
            .new_object_handle;
        let err = service
            .sign(sign_req(session, CKM_ECDSA, copy))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn read_only_session_cannot_create_keys() {
        let service = make_derive_service(false);
        let _rw = user_session(&service).await;
        let ro = service
            .open_session(Request::new(OpenSessionRequest {
                slot_id: 0,
                read_write: false,
            }))
            .await
            .expect("open_session")
            .into_inner()
            .session_handle;
        let err = service
            .generate_key(Request::new(GenerateKeyRequest {
                session_handle: ro,
                mechanism: Some(Mechanism {
                    mechanism_type: CKM_AES_KEY_GEN as u64,
                    parameter: Vec::new(),
                }),
                template: vec![attr(CKA_VALUE_LEN, ulong(32))],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }
}
