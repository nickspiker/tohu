//! tohu — device identity for the TOKEN/FGTW app stack. The sign (Māori *tohu*) drawn from the formless (Hebrew *tohu*): a stable, device-bound secret read from the platform, then frozen v0 key derivation on top.
//!
//! Two layers:
//!   * [`device`] (std only) — the per-platform device oracle. Reads the strongest device-bound fact each platform allows and returns it as `device_secret`. Desktop reads a firmware/install fact directly; Android reads the Widevine device ID and the APK signing certificate itself via a JavaVM the app hands in once ([`device::android_init`]), after the app selects the root ([`device::android_select_root`]). No networking on any platform — auditable by inspection. This is the seam PIPE slots into later: swap the source, the derivation below is untouched.
//!   * the frozen derivation primitives ([`handle_seed`], [`vault_path_name`], [`vault_anchor_key`], [`attest_with`]) — pure, `no_std`. Every app in the stack (Photon, Lumis, ...) derives its own per-user per-device material from these. [`pipe`] is the bitwise 256-in / 256-out interface that mirrors the PIPE wire and that hardware later replaces verbatim: a non-zero challenge attests (binds the input to the device), and the all-zeros [`HEALTH_CHALLENGE`] returns a [`HealthState`] (`hardware: false` under software emulation). The version suffix (`v0`) is baked into every context string; bumping requires a coordinated stack migration.
//!
//! # Pipeline
//!
//! ```text
//!   handle (plaintext String, any Unicode)
//!     │  VSF x encode (NFC + full-codespace Huffman) → BLAKE3
//!     ▼
//!   handle_seed (32 bytes)
//!     │
//!     ├─→ vault_path_name(app_id, handle_seed, device_secret) → base64url filename
//!     └─→ vault_anchor_key(app_id, handle_seed, device_secret) → 32-byte key
//! ```
//!
//! `handle_seed` is the cheap deterministic root of all local derivation. Anyone with the handle string can recompute it; not safe to publish. `device_secret` is the 32-byte hash of [`device::machine_fingerprint`] — produced here in [`device`], never leaving the device.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::string::String;

/// The handle-slot wire: `Get`/`Set`/`Clear`/`Health` as framed VSF, shared verbatim by the desktop socket agent and the Android broker service (`docs/handle.md`). Moves an already-derived seed between processes; touches no derivation.
#[cfg(feature = "std")]
pub mod agent;

/// Frozen version suffix. Every context string in this crate ends with this. Bumping to `v1` means a coordinated migration across all stack apps.
pub const VERSION: &str = "v0";

/// Cheap, deterministic 32-byte seed derived from a handle string. VSF x-encodes the handle (NFC normalization + full-codespace Huffman) then BLAKE3-hashes the resulting bytes — identical canonicalization to `ihi::handle_to_hash`, so vault_seed and identity_seed share one pre-image contract. The VSF frozen encoder lane (vsf "0.6") is pinned so the byte stream can never shift under this derivation.
///
/// **Not** the public network identity — that's `handle_proof` (the memory-hard PoW). This is the cheap derivation root for local material only.
pub fn handle_seed(handle: &str) -> [u8; 32] {
    let vsf_bytes = vsf::types::VsfType::x(String::from(handle)).flatten();
    *blake3::hash(&vsf_bytes).as_bytes()
}

/// Per-app per-handle per-device opaque vault filename. Output is a 43-character base64url string (no padding). `app_id` is a constant string the calling app embeds at build time (e.g. `"photon"`, `"lumis"`).
///
/// Anyone with all three inputs can recompute the filename. Anyone missing any one of them cannot — including someone with the handle but on a different device, or on the same device but probing for a different app.
pub fn vault_path_name(
    app_id: &str,
    handle_seed: &[u8; 32],
    device_secret: &[u8; 32],
) -> String {
    let context = derive_context("vault-path", app_id);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(handle_seed);
    ikm[32..].copy_from_slice(device_secret);
    let addr: [u8; 32] = blake3::derive_key(&context, &ikm);
    base64url_encode(&addr)
}

/// Per-app per-DEVICE opaque vault filename — the identity-free variant (2026-08-20, the one-device-vault consolidation): the vault exists from FIRST LAUNCH, before any handle is typed, so its name can only derive from what the device already holds. Same output shape as [`vault_path_name`]; a distinct context string keeps the two namespaces disjoint forever.
pub fn device_vault_path_name(app_id: &str, device_secret: &[u8; 32]) -> String {
    let context = derive_context("vault-path-device", app_id);
    let addr: [u8; 32] = blake3::derive_key(&context, device_secret);
    base64url_encode(&addr)
}

/// Per-app per-handle per-device anchor key. Used as the root for vault encryption keys / record-level AEAD keys.
pub fn vault_anchor_key(
    app_id: &str,
    handle_seed: &[u8; 32],
    device_secret: &[u8; 32],
) -> [u8; 32] {
    let context = derive_context("vault-anchor", app_id);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(handle_seed);
    ikm[32..].copy_from_slice(device_secret);
    blake3::derive_key(&context, &ikm)
}

/// Device-bound attestation — the bitwise **256-in / 256-out** transform that mirrors the PIPE wire exactly. `input` is a 256-bit value the caller has already assembled (domain, pubkey, payload — whatever it wants bound — hashed to 32 bytes *before* it gets here). tohu only appends `device_secret`; it never inspects `input`, does no domain handling of its own (that's the caller's job), and holds no key. Because the shape is identical to PIPE's, a hardware root drops in with **no translation**: the same 32 bytes go to silicon and 32 come back.
///
/// Today (software emulation) the response is `BLAKE3.derive_key("tohu-attest-v0", input ‖ device_secret)` — the fixed context separates attestations from vault keys; the secret's 32-byte tail keeps the split unambiguous. With PIPE present this becomes a pass-through to the chip. See [`attest`] for the std form that reads `device_secret` from the platform oracle.
pub fn attest_with(input: &[u8; 32], device_secret: &[u8; 32]) -> [u8; 32] {
    let context = derive_context("attest", "tohu"); // "tohu-attest-v0"
    let mut hasher = blake3::Hasher::new_derive_key(&context);
    hasher.update(input);
    hasher.update(device_secret);
    *hasher.finalize().as_bytes()
}

/// The reserved HEALTH challenge: passing all-zeros to [`pipe`] requests a health report instead of an attestation. A real challenge is a BLAKE3 output, so it equals this sentinel only at probability 2^-256 — i.e. never — which is what makes overloading the single 256→256 function safe. Health touches no secret and reveals no identity; it only reports what kind of pipe is answering.
pub const HEALTH_CHALLENGE: [u8; 32] = [0u8; 32];

const HEALTH_VERSION: u8 = 0;
const HEALTH_FLAG_READY: u8 = 0b0000_0001;
const HEALTH_FLAG_HARDWARE: u8 = 0b0000_0010;

/// Chip vitality on PIPE's two-bit redundancy scale (see ferros `GLOSSARY.md`), the value rising with attesting capability. NGARO — silent failure — has no code here: a NGARO chip does not transmit, so the caller infers it from [`pipe`] returning no response (`Err` / timeout), never from a decoded vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChipState {
    /// KORE (`00`) — pre-provisioning void: no *ira* burned, no identity.
    Kore = 0b00,
    /// WHARA (`01`) — two redundancy pairs valid, two invalid: minimum byzantine quorum.
    Whara = 0b01,
    /// HARA (`10`) — three pairs valid, one invalid: single-fault tolerated.
    Hara = 0b10,
    /// ORA (`11`) — all four pairs valid: fully operational. Software emulation reports ORA with `hardware: false` — operational, but no silicon redundancy (see `slots` / `rings_online`).
    Ora = 0b11,
}

impl ChipState {
    fn from_code(code: u8) -> Self {
        match code & 0b11 {
            0b00 => ChipState::Kore,
            0b01 => ChipState::Whara,
            0b10 => ChipState::Hara,
            _ => ChipState::Ora,
        }
    }
}

/// What a [`pipe`] health report decodes to. The software emulator reports the silicon as absent — "operational but emulated": [`ChipState::Ora`] (it answers attestations) yet `hardware: false`, a single slot, no redundancy, zero rings online. Real PIPE fills these from the chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthState {
    /// The pipe is responsive and will answer attestations. `false` paired with no wire response is NGARO (see [`ChipState`]).
    pub ready: bool,
    /// `true` = backed by real PIPE silicon; `false` = software emulation (tohu). This is the bit an app keys its "Security" posture on: hardware root vs software root.
    pub hardware: bool,
    /// The chip's vitality on the [`ChipState`] scale. Software emulation reports [`ChipState::Ora`].
    pub state: ChipState,
    /// Redundancy slots: 1 in software; the chip's slot count in hardware.
    pub slots: u8,
    /// Rings currently online: 0 in software (no rings); the chip's live-ring count in hardware.
    pub rings_online: u8,
}

/// The emulated software health vector — a fixed 32-byte packed state ([`decode_health`] reads it back), the same layout real PIPE fills from the chip. Byte 0 is the version; byte 1 the flags (READY, HARDWARE); byte 2 the slot count; byte 3 the live-ring count; byte 4 the [`ChipState`] code. Identical on every software install: it describes the *kind* of pipe (software, ready, ORA-but-emulated), never the device.
pub fn health_vector() -> [u8; 32] {
    let mut v = [0u8; 32];
    v[0] = HEALTH_VERSION;
    v[1] = HEALTH_FLAG_READY; // ready; hardware bit clear = software emulation
    v[2] = 1; // one slot
    v[3] = 0; // zero rings online
    v[4] = ChipState::Ora as u8; // operational (no silicon redundancy; hardware bit clear says so)
    v
}

/// Decode a health response (from [`pipe`] with [`HEALTH_CHALLENGE`]) into a [`HealthState`].
pub fn decode_health(resp: &[u8; 32]) -> HealthState {
    HealthState {
        ready: resp[1] & HEALTH_FLAG_READY != 0,
        hardware: resp[1] & HEALTH_FLAG_HARDWARE != 0,
        state: ChipState::from_code(resp[4]),
        slots: resp[2],
        rings_online: resp[3],
    }
}

/// The PIPE interface — a bitwise 256-in / 256-out transform, and **the one function hardware replaces**: swap this body for a real PIPE transaction and every caller (Photon, ...) is unchanged.
///
/// `challenge` == [`HEALTH_CHALLENGE`] (all zeros) → a health report ([`decode_health`]); the device secret is not touched. Any other `challenge` → an attestation: `device_secret` is appended ([`attest_with`]) and 256 bits come back. Reads the secret from the platform oracle ([`device::device_secret`]) today; from the kernel / silicon under ferros / PIPE.
#[cfg(feature = "std")]
pub fn pipe(challenge: &[u8; 32]) -> std::io::Result<[u8; 32]> {
    if *challenge == HEALTH_CHALLENGE {
        return Ok(health_vector());
    }
    Ok(attest_with(challenge, &device::device_secret()?))
}

// ── Session handle — the device's one handle, shared in RAM (std) ─────────────────────────
//
// The SESSION backend from `docs/handle.md`: the device's single identity, held in the per-login RAM-backed runtime dir so every app the user runs reads the same one, it survives an app restart, and it dies at logout — never on durable disk.
//
// It stores fixed-size DERIVED ROOTS, never the handle string. The string is variable-length (no register holds it) and the user's plaintext handle need never live anywhere; an app computes the roots from the typed handle once, at first attest, and drops the string. See [`SessionIdentity`].
//
// First cut: an `$XDG_RUNTIME_DIR` (tmpfs) file — shared across the user's session, gone at logout. Honest wart: tmpfs can swap, so it's RAM-but-not-swap-proof; the swap-resistant upgrade is the kernel session keyring (no daemon). There is deliberately no agent daemon — on a shared-UID OS a daemon adds nothing over the keyring (a same-UID process reads either), and hardware (PIPE) is the only same-UID-proof store. Non-unix falls back to the temp dir (functional, not RAM) until each platform's native session store lands.

/// The device's session identity — fixed-size derived roots, register-shaped. The handle string is never stored: it is variable-length (no register would hold it) and the plaintext need not exist outside the moment of first attest. All three are 256-bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SessionIdentity {
    /// The network/contacts/avatar root — the app's pre-PoW handle hash (e.g. `ihi::handle_to_hash`). Secret.
    pub identity_seed: [u8; 32],
    /// The local-vault root — [`handle_seed`], kept on a SEPARATE pre-image from `identity_seed` so a `handle_proof` observed on the wire has no derivation path (not even one-way) to the vault key. Secret.
    pub vault_seed: [u8; 32],
    /// The public memory-hard proof (`spaghettify(identity_seed)`). Safe on the wire; cached here so resume skips the ~1s recompute.
    pub handle_proof: [u8; 32],
}

/// The device's remembered session identity for this login, or `None` (first run, after logout, or [`clear_session`]). Every app the user runs reads this, so they share one identity without each re-prompting — and without the handle string ever touching the store.
#[cfg(feature = "std")]
pub fn session() -> Option<SessionIdentity> {
    // Android (session dirs set): the boot-locked capsule in the local file tiers — survives an app restart on every device (the tmpfs path below is wiped on Android), dies on reboot via the wairua. Try each tier; first that opens under the current wairua wins.
    if let Some(paths) = session_capsule_paths() {
        let mut present: Option<std::path::PathBuf> = None;
        for p in &paths {
            if let Ok(bytes) = std::fs::read(p) {
                if let Some(s) = open_session(&bytes, SealMode::Local) {
                    *LAST_MISS.lock().unwrap() = None;
                    return Some(s);
                }
                present.get_or_insert_with(|| p.clone());
            }
        }
        // MIGRATION-EXPIRES: 2027-02-01 — a Local capsule an earlier build sealed under the boot secret ALONE (before device_secret joined the key on 2026-11-03) opens once and is re-sealed under the current key, so that update costs nobody a re-attest; a reboot kills it like any other capsule.
        if let Some(boot) = boot_secret() {
            for p in &paths {
                if let Ok(bytes) = std::fs::read(p) {
                    if let Some(s) = open_session_boot_only(&bytes, &boot) {
                        let _ = set_session(&s);
                        *LAST_MISS.lock().unwrap() = None;
                        return Some(s);
                    }
                }
            }
        }
        // A capsule an earlier build sealed under the LEGACY boot secret (set_boot_secret_legacy) opens once and is re-sealed under the current secret on the spot, so moving the boot-secret source costs nobody a re-attest. A real reboot changes the legacy value too, so this never reopens a capsule across a power cycle.
        if let Some(legacy) = BOOT_SECRET_LEGACY.lock().unwrap().clone() {
            for p in &paths {
                if let Ok(bytes) = std::fs::read(p) {
                    if let Some(s) = open_session_under(&bytes, SealMode::Local, &legacy) {
                        let _ = set_session(&s);
                        *LAST_MISS.lock().unwrap() = None;
                        return Some(s);
                    }
                }
            }
        }
        // WINDOWS RAW SESSION, MIGRATION-EXPIRES: 2027-02-01: the raw 96 bytes a build before 2026-12-03 left under %TEMP% are read ONCE, sealed into the capsule under this boot's secret, and deleted, so the update costs nobody a re-attest; from the date a raw file is ignored like any other stale store.
        #[cfg(target_os = "windows")]
        if let Some(raw_path) = session_dir(false).map(|d| d.join(SESSION_FILE)) {
            if let Ok(bytes) = read_private(&raw_path) {
                if bytes.len() == 96 {
                    let mut s = SessionIdentity::default();
                    s.identity_seed.copy_from_slice(&bytes[0..32]);
                    s.vault_seed.copy_from_slice(&bytes[32..64]);
                    s.handle_proof.copy_from_slice(&bytes[64..96]);
                    if set_session(&s).is_ok() {
                        let _ = std::fs::remove_file(&raw_path);
                        *LAST_MISS.lock().unwrap() = None;
                        return Some(s);
                    }
                }
            }
        }
        *LAST_MISS.lock().unwrap() = Some(diagnose_miss(present.as_deref()));
        // A capsule miss is FINAL on every capsule platform (Android's session dirs, macOS's Application Support): falling to the tmp path would resurrect exactly the store the capsule design retired. The macOS one-time upgrade read of the old tmp file is gone (Nick 2026-10-17, "Ditch the old!") — a Mac still on it re-attests once. Test-pinned.
        return None;
    }
    // Desktop: the raw 96 bytes in the XDG_RUNTIME_DIR tmpfs, which already dies at logout/reboot.
    let bytes = read_private(&session_dir(false)?.join(SESSION_FILE)).ok()?;
    if bytes.len() != 96 {
        return None;
    }
    let mut s = SessionIdentity::default();
    s.identity_seed.copy_from_slice(&bytes[0..32]);
    s.vault_seed.copy_from_slice(&bytes[32..64]);
    s.handle_proof.copy_from_slice(&bytes[64..96]);
    Some(s)
}

/// Remember the session identity. Overwrites any prior value. No handle string is written, only the three roots (96 bytes).
/// Linux: the raw bytes in the runtime dir (RAM, `0600`, gone at logout). Android (the dirs from [`set_session_dir`]), macOS and Windows: the boot-locked capsule ([`seal_session`], [`SealMode::Local`]), which the next boot cannot open.
#[cfg(feature = "std")]
pub fn set_session(s: &SessionIdentity) -> std::io::Result<()> {
    set_session_sealed(s, None)
}

/// [`set_session`] with the Android capsule sealed under `device_secret` instead of this process's own: a device moving onto a new root (photon root_conversion) seals the live session for the root it starts again on, so nobody types the handle for a key move (Nick 2026-11-08). Where the session is the raw file (Linux), nothing is sealed, so there it is [`set_session`].
#[cfg(feature = "std")]
pub fn set_session_under(s: &SessionIdentity, device_secret: &[u8; 32]) -> std::io::Result<()> {
    set_session_sealed(s, Some(device_secret))
}

#[cfg(feature = "std")]
fn set_session_sealed(s: &SessionIdentity, under: Option<&[u8; 32]>) -> std::io::Result<()> {
    // Android (session dirs set): seal the boot-locked capsule and write it to every local file tier — the primary (filesDir) is authoritative and must succeed; the shadow is best-effort.
    if let Some(paths) = session_capsule_paths() {
        let cap = seal_session_with(s, SealMode::Local, under).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "no wairua to seal the session")
        })?;
        let mut iter = paths.iter();
        let primary = iter
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no session dir"))?;
        if let Some(parent) = primary.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_private(primary, &cap)?;
        let tag = boot_tag();
        if let Some(t) = tag {
            let _ = write_private(&primary.with_file_name(BOOT_TAG_FILE), &t);
        }
        for shadow in iter {
            if let Some(parent) = shadow.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = write_private(shadow, &cap);
            if let Some(t) = tag {
                let _ = write_private(&shadow.with_file_name(BOOT_TAG_FILE), &t);
            }
        }
        return Ok(());
    }
    // Desktop: the raw 96 bytes into the session dir, by the private writer (temp name, O_NOFOLLOW, 0600 forced, rename).
    let dir = session_dir(true)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no session runtime dir"))?;
    let mut raw = Vec::with_capacity(96);
    raw.extend_from_slice(&s.identity_seed);
    raw.extend_from_slice(&s.vault_seed);
    raw.extend_from_slice(&s.handle_proof);
    write_private(&dir.join(SESSION_FILE), &raw)
}

/// Forget the session identity (logout / drop). The runtime dir is wiped by the OS at logout regardless.
#[cfg(feature = "std")]
pub fn clear_session() {
    if let Some(paths) = session_capsule_paths() {
        for p in paths {
            let _ = std::fs::remove_file(p.with_file_name(BOOT_TAG_FILE));
            let _ = std::fs::remove_file(p);
        }
        // A raw session a build before 2026-12-03 left under %TEMP% goes with it (Windows; the same pin as its read in `session()`).
        if cfg!(target_os = "windows") {
            if let Some(p) = session_dir(false).map(|d| d.join(SESSION_FILE)) {
                let _ = std::fs::remove_file(p);
            }
        }
        return;
    }
    if let Some(p) = session_dir(false).map(|d| d.join(SESSION_FILE)) {
        let _ = std::fs::remove_file(p);
    }
}

/// The device-rooted address of the one handle slot (`docs/handle.md`).
///
/// `vault_path_name("tohu", handle_seed("handle"), device_secret)` — every app computes the same
/// 43-char base64url string with no negotiation, which is the point: the slot needs no registry
/// and no agreed constant beyond this one line. `"tohu"` as the app_id keeps it in tohu's own
/// namespace, disjoint from every app's vault by the same `app_id` domain separation that keeps
/// apps disjoint from each other.
///
/// Device-rooted, so the address differs per machine even for the same user — a slot id observed
/// on one device says nothing about where the slot lives on another.
#[cfg(feature = "std")]
pub fn handle_slot_id() -> std::io::Result<String> {
    let device = device::device_secret()?;
    Ok(vault_path_name("tohu", &handle_seed("handle"), &device))
}

/// The raw session file's name inside [`session_dir`].
#[cfg(feature = "std")]
const SESSION_FILE: &str = "session";

/// The directory the raw session file lives in: `$XDG_RUNTIME_DIR/tohu` (the per-login tmpfs, `0700` and ours by logind's contract), else a private `tohu-<uid>` directory under the shared temp dir that this process creates `0700` and refuses to use unless it is exactly that — see [`private_dir`] (security audit LIB-08). The uid comes from the kernel, not `$USER`, which the environment can set to anything.
/// `create` makes the directory for a write; a read with no directory is simply no session.
#[cfg(feature = "std")]
fn session_dir(create: bool) -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    // ferros keeps no session file: there is no filesystem, and the session will live in the vault (STD-TARGET.md in the ferros repo).
    if cfg!(target_os = "ferros") {
        return None;
    }
    let tag = SESSION_TAG.lock().unwrap().clone();
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| !p.as_os_str().is_empty()) {
        let dir = xdg.join(match &tag {
            Some(t) => format!("tohu-{t}"),
            None => String::from("tohu"),
        });
        if create {
            std::fs::create_dir_all(&dir).ok()?;
        }
        return Some(dir);
    }
    let dir = std::env::temp_dir().join(match &tag {
        Some(t) => format!("tohu-{}-{t}", owner_tag()),
        None => format!("tohu-{}", owner_tag()),
    });
    private_dir(&dir, create).ok()?;
    Some(dir)
}

#[cfg(feature = "std")]
static SESSION_TAG: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Give this process a raw session file of its own, in a directory named with `tag`, beside the one every other process of the login shares.
/// For a development stand-in device (a second instance of an app on one machine, as another device of another identity): without it the stand-in reads the real instance's session and writes its own over it.
/// Called once, before the first session read; the capsule platforms ([`set_session_dir`], macOS, Windows) keep their one capsule and are not told apart by it.
#[cfg(feature = "std")]
pub fn set_session_tag(tag: &str) {
    *SESSION_TAG.lock().unwrap() = Some(tag.to_string());
}

/// What names our private temp-dir fallback: the real uid on unix (the kernel's word, like `/run/user/<uid>`), the login name elsewhere.
#[cfg(feature = "std")]
fn owner_tag() -> String {
    #[cfg(unix)]
    {
        unsafe { libc::getuid() }.to_string()
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| String::from("user"))
    }
}

// ============================================================================ Reboot-surviving capsule (UNATTENDED MODE ONLY) ==========================
//
// DELIBERATELY DEFEATS the reboot-death property below. The boot-locked capsule dies on reboot BY DESIGN (fresh boot_id → undecryptable) so a stolen/seized powered-off device can't auto-attest. This capsule is the opposite: it seals the 96-byte roots under `device_secret()` (BLAKE3 of the stable hardware fingerprint — survives reboot, never on the wire), so a reboot on THIS hardware re-derives the session with no handle typed. That is a real security downgrade: a powered-off device that reboots comes back as YOU, unattended. It exists only for remote failsafe boxes the operator physically controls; photon gates it behind an off-by-default toggle + a big disclaimer, and this module refuses to make it the default (no auto-write; the caller opts in per store call).
//
// Bound to `device_secret` NOT the wairua, so copying the file to another machine is useless (wrong fingerprint → open fails), but on the SAME machine no user secret is required — that's the whole (dangerous) point.

/// Seal the session roots for reboot survival, returned as opaque capsule BYTES — the caller owns placement (photon stores them as a device-scope vault entry). Sealed under `device_secret()` — opens after a reboot on this hardware, useless if copied elsewhere. UNATTENDED MODE: the caller must gate this behind explicit opt-in.
#[cfg(feature = "std")]
pub fn seal_reboot_capsule(s: &SessionIdentity) -> std::io::Result<Vec<u8>> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit},
    };
    use rand::RngCore;
    let key = crate::device::device_secret()?;
    let mut roots = [0u8; 96];
    roots[0..32].copy_from_slice(&s.identity_seed);
    roots[32..64].copy_from_slice(&s.vault_seed);
    roots[64..96].copy_from_slice(&s.handle_proof);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher.encrypt(&XNonce::from(nonce_bytes), roots.as_ref()).ok();
    roots.iter_mut().for_each(|b| *b = 0);
    let ct = ct.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "reboot-capsule seal failed"))?;
    let mut out = Vec::with_capacity(8 + 24 + ct.len());
    out.extend_from_slice(REBOOT_CAPSULE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// File-placement wrapper over [`seal_reboot_capsule`] — kept for callers that still park the capsule as a loose file.
#[cfg(feature = "std")]
pub fn store_reboot_capsule(s: &SessionIdentity, path: &std::path::Path) -> std::io::Result<()> {
    let out = seal_reboot_capsule(s)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_private(path, &out)
}

/// Open reboot-capsule BYTES (the counterpart of [`seal_reboot_capsule`]). `None` on wrong hardware (`device_secret` mismatch → AEAD fail), tamper, or corruption — so the caller's "None → typed attest" path fires untouched.
#[cfg(feature = "std")]
pub fn open_reboot_capsule(bytes: &[u8]) -> Option<SessionIdentity> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit},
    };
    // TOHUREB2 only (24-byte XChaCha nonce). A capsule is a re-derivable per-hardware cache, so any other magic is None → re-attest.
    if bytes.len() < 8 + 24 || &bytes[0..8] != REBOOT_CAPSULE_MAGIC {
        return None;
    }
    let key = crate::device::device_secret().ok()?;
    let nonce = XNonce::try_from(&bytes[8..32]).ok()?;
    let pt = XChaCha20Poly1305::new((&key).into()).decrypt(&nonce, &bytes[32..]).ok()?;
    if pt.len() != 96 {
        return None;
    }
    let mut id = [0u8; 32];
    let mut vs = [0u8; 32];
    let mut hp = [0u8; 32];
    id.copy_from_slice(&pt[0..32]);
    vs.copy_from_slice(&pt[32..64]);
    hp.copy_from_slice(&pt[64..96]);
    Some(SessionIdentity { identity_seed: id, vault_seed: vs, handle_proof: hp })
}

/// File-reading wrapper over [`open_reboot_capsule`] — kept for callers that still park the capsule as a loose file.
#[cfg(feature = "std")]
pub fn load_reboot_capsule(path: &std::path::Path) -> Option<SessionIdentity> {
    open_reboot_capsule(&std::fs::read(path).ok()?)
}

/// Remove the reboot capsule (unattended mode turned off, or logout). Best-effort.
#[cfg(feature = "std")]
pub fn clear_reboot_capsule(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(feature = "std")]
const REBOOT_CAPSULE_MAGIC: &[u8; 8] = b"TOHUREB2";

// ============================================================================ Boot-locked session capsule ================================================
//
// The Android session that survives an app restart but dies on reboot, without a durable-disk secret or a (Samsung-flaky) sticky broadcast holding the raw roots.
// The 96-byte SessionIdentity is sealed under the *wairua* — a per-boot key derived from `/proc/sys/kernel/random/boot_id`, which is fresh each boot and gone on reboot — so the same boot decrypts it (seamless restart) while a reboot's fresh boot_id leaves it undecryptable (re-attest).
// The capsule is inert boot-locked ciphertext, so photon can write it to every storage tier (app-private for restart, sticky broadcast / SAF for reinstall) and just try each on launch; the crypto, not the storage location, enforces "dies on reboot".
// See photon's docs/android-session-persistence.md for the tier list and flows; this module owns only the capsule crypto and the wairua.

/// Which tier the capsule is written to; both seal under the boot secret AND `device_secret`.
/// `Local` (filesDir, external shadow, macOS Application Support) once sealed under the public `boot_id` alone on the argument that the sandbox protects the file; but the boot id is written to journald and the unified log, so a disk image plus its logs rebuilt the key (security audit LIB-09, fixed 2026-11-03).
/// With `device_secret` in the mix the image attacker needs the device root too: on Android the Widevine root only the live TEE hands over, on Linux the machine root, on macOS the hardware fingerprint, which narrows rather than closes it there until a Mac plate exists.
/// `Shared` (sticky broadcast, SAF) can outlive the app and be more exposed, so it also carries a `device_secret` MAC — a leaked capsule then can't be forged without the device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealMode {
    Local,
    Shared,
}

/// 8-byte capsule magic; the trailing digit is the format version. Bumped to `TOHUSES2` in the 2026-08-18 XChaCha migration (24-byte nonce); `open_session` reads only TOHUSES2 (the TOHUSES1 reader was dropped 2026-10-17 — an old capsule is a miss, i.e. one re-attest).
///
/// INTERIM FORMAT — the envelope (`MAGIC ‖ mode ‖ [MAC] ‖ nonce ‖ ct+tag`) is a plain versioned binary, fine for testing but NOT final: before finalization the capsule MUST become a full spec-compliant VSF document (for tooling/self-description/forward-compat reasons).
/// The whole format is contained in `seal_session`/`open_session` and callers only pass opaque bytes, so that swap is localized here and touches nothing built on top.
const CAPSULE_MAGIC: &[u8; 8] = b"TOHUSES2";

#[cfg(feature = "std")]
static BOOT_SECRET_OVERRIDE: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

/// Fallback boot-secret source for ROMs whose SELinux policy blocks reading `/proc/sys/kernel/random/boot_id` from the `untrusted_app` domain.
/// The platform layer hands in a per-boot value (the boot_id read in Kotlin, or a random 32-byte secret held in the sticky broadcast for the boot) and it overrides the `/proc` read for the rest of the process.
/// On-device probing (2026-07-06) found the direct read works, so this is a dormant safety valve, not the primary path.
#[cfg(feature = "std")]
pub fn set_boot_secret_override(secret: &[u8]) {
    *BOOT_SECRET_OVERRIDE.lock().unwrap() = Some(secret.to_vec());
}

#[cfg(feature = "std")]
static BOOT_SECRET_LEGACY: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

/// A boot secret an EARLIER build sealed capsules under, tried only when the current one opens nothing — the capsule that opens is re-sealed under the current secret at once.
/// Android 2026-10-21: the platform moved from `Settings.Global.BOOT_COUNT` (which a userspace restart bumps without a power cycle — Jeff re-attested on a phone 14 days up) to the kernel `boot_id`; the count, still per-boot, is the legacy secret for one hop.
#[cfg(feature = "std")]
pub fn set_boot_secret_legacy(secret: &[u8]) {
    *BOOT_SECRET_LEGACY.lock().unwrap() = Some(secret.to_vec());
}

/// Local-tier capsule filename, placed under each session dir.
const CAPSULE_FILE: &str = "tohu.session.cap";

/// Beside each local capsule: a ONE-WAY tag of the boot secret it was sealed under — never the secret itself, which would let a stale capsule open after a reboot. Read only to say WHY a launch's capsule did not open (field 2026-10-14, Jeff: "got kicked off again and did not reboot" — the log could not tell a restart the phone made on its own from a session that broke).
const BOOT_TAG_FILE: &str = "tohu.session.boot";

#[cfg(feature = "std")]
static LAST_MISS: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Why the last [`session`] call found no session in the capsule tiers, in words for a log — `None` when it found one, or has not looked. Never contains a secret.
#[cfg(feature = "std")]
pub fn session_miss() -> Option<String> {
    LAST_MISS.lock().unwrap().clone()
}

#[cfg(feature = "std")]
fn boot_tag() -> Option<[u8; 16]> {
    let b = boot_secret()?;
    let h = blake3::derive_key("tohu session boot tag v0", &b);
    let mut t = [0u8; 16];
    t.copy_from_slice(&h[..16]);
    Some(t)
}

/// The miss, explained: no capsule at all, or one sealed under another boot (the device restarted since — the boot-lock working as designed), or one sealed under THIS boot that still would not open (damage), with the capsule's age.
#[cfg(feature = "std")]
fn diagnose_miss(present: Option<&std::path::Path>) -> String {
    let Some(p) = present else {
        return "no saved session in any tier (never saved on this install, or cleared by a logout / lockout)".into();
    };
    let age = std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| {
            let s = d.as_secs();
            if s >= 86_400 { format!("{}d {}h", s / 86_400, s % 86_400 / 3600) } else { format!("{}h {}m", s / 3600, s % 3600 / 60) }
        })
        .unwrap_or_else(|| "unknown".into());
    let saved = std::fs::read(p.with_file_name(BOOT_TAG_FILE)).ok();
    match (saved, boot_tag()) {
        (_, None) => format!("a saved session (written {age} ago) but no boot secret this launch — cannot derive its key"),
        (None, Some(_)) => format!("a saved session (written {age} ago) that will not open; it predates the boot tag, so a restart cannot be told from damage"),
        (Some(t), Some(now)) if t.as_slice() == now.as_slice() => format!("a saved session (written {age} ago) under THIS boot that will not open — damaged or tampered"),
        (Some(_), Some(_)) => format!("a saved session (written {age} ago) under a DIFFERENT boot — the device restarted since it was saved"),
    }
}

#[cfg(feature = "std")]
static SESSION_DIRS: std::sync::Mutex<Option<(std::path::PathBuf, Option<std::path::PathBuf>)>> =
    std::sync::Mutex::new(None);

/// Point the local session tiers at the app's storage dirs (Android: `filesDir` primary + external shadow, handed in from JNI).
/// Once set, `session`/`set_session`/`clear_session` store the boot-locked capsule here instead of the desktop tmpfs path — which is what makes an app restart survive on Android (`filesDir` persists across restart on every device; the tmpfs fallback did not).
/// Desktop never calls this, so it stays on the tmpfs path.
#[cfg(feature = "std")]
pub fn set_session_dir(primary: &std::path::Path, shadow: Option<&std::path::Path>) {
    *SESSION_DIRS.lock().unwrap() =
        Some((primary.to_path_buf(), shadow.map(|p| p.to_path_buf())));
}

/// The capsule file path(s) — primary first, then shadow — or `None` on desktop (no dirs set → the tmpfs path is used instead).
#[cfg(feature = "std")]
fn session_capsule_paths() -> Option<Vec<std::path::PathBuf>> {
    if let Some((primary, shadow)) = SESSION_DIRS.lock().unwrap().clone() {
        let mut v = vec![primary.join(CAPSULE_FILE)];
        if let Some(sh) = shadow {
            v.push(sh.join(CAPSULE_FILE));
        }
        return Some(v);
    }
    // macOS: the tmp-dir fallback lived in DARWIN_USER_TEMP_DIR, which the OS's periodic maintenance PURGES (files untouched ~3 days, plus low-disk sweeps) — the session vanished with no reboot and the user was told to re-attest out of nowhere. Same cure as Android: a boot-locked capsule in DURABLE Application Support — the crypto enforces "dies on reboot" (kern.bootsessionuuid is fresh each boot), so the storage no longer has to be volatile, and nothing the cleaner does can log the user out.
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())?;
        return Some(vec![home
            .join("Library/Application Support/tohu")
            .join(CAPSULE_FILE)]);
    }
    // Windows: the sealed capsule under the user's local app data (the macOS cure, by Windows' name for that place); the raw session a build before 2026-12-03 left under %TEMP% is read once by `session()` and re-sealed into it.
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())?;
        return Some(vec![local.join("tohu").join(CAPSULE_FILE)]);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    None
}

/// Write `bytes` to `path` as a fresh `0600` file of ours (unix): the bytes go to a sibling temp name opened `O_NOFOLLOW | O_CREAT | O_EXCL`, the mode is forced to `0600` after the open (umask or not, create or not), and the temp is renamed over `path` — so a symlink or a pre-made world-readable file planted at either name is replaced, never followed or truncated, and no reader sees a half-written file (security audit LIB-08).
#[cfg(all(unix, feature = "std"))]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    // A stale temp from a write this process never finished; remove_file unlinks a symlink itself, never its target.
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let done = f
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .and_then(|_| f.write_all(bytes))
        .and_then(|_| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Write `bytes` to `path`, truncating (non-unix: no symlink or mode contract to enforce; each platform's native session store replaces this).
#[cfg(all(not(unix), feature = "std"))]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(path)?.write_all(bytes)
}

/// Read `path` without following a symlink at it (unix), so a link planted at the session name can never make us read another file as our session (security audit LIB-08).
#[cfg(all(unix, feature = "std"))]
fn read_private(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(all(not(unix), feature = "std"))]
fn read_private(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// Create `dir` as a `0700` directory of ours, or accept an existing one only when it is exactly that: a real directory (a symlink is refused), owned by our uid, mode `0700`. Anything else is refused — a co-resident user who pre-created the name in the shared temp dir must never have our session written into a directory they can read, nor plant a session for us to trust (security audit LIB-08).
/// `create` makes the directory when it is missing; without it a missing directory is `NotFound`.
#[cfg(all(unix, feature = "std"))]
fn private_dir(dir: &std::path::Path, create: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if create {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let meta = std::fs::symlink_metadata(dir)?;
    // The three facts that make the directory ours alone: not a link (symlink_metadata sees the link itself), our uid, and no bit granted to group or other.
    let ours = meta.is_dir() && meta.uid() == unsafe { libc::getuid() } && meta.mode() & 0o777 == 0o700;
    if !ours {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "session dir exists and is not a private 0700 directory of ours"));
    }
    Ok(())
}

#[cfg(all(not(unix), feature = "std"))]
fn private_dir(dir: &std::path::Path, create: bool) -> std::io::Result<()> {
    if create {
        std::fs::create_dir_all(dir)
    } else if dir.is_dir() {
        Ok(())
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no session dir"))
    }
}

/// THE WINDOWS BOOT SECRET (owner 2026-12-03, photon docs/one-identity.md "Decisions": the session dies when the kernel dies, and only then): 32 random bytes in a VOLATILE registry key under HKEY_CURRENT_USER, which Windows keeps in memory and never writes to the hive, so it is gone with the kernel (Restart, power loss, a crash, a true shutdown) and kept thru sleep, hibernate and a Fast Startup shutdown, exactly like the Linux boot_id and the macOS boot session UUID.
/// Windows had no boot secret until 2026-12-03: `session()` fell to the raw 96 bytes under %TEMP%, which nothing clears at reboot, so a Windows device attested itself after a reboot with the unattended toggle off (Brittany's log).
/// The first process after a boot mints the bytes; every later one reads them (a read after the write, so two processes racing the first launch both end on what the key holds). advapi32 is bound directly: it is in every process already.
#[cfg(all(feature = "std", target_os = "windows"))]
mod winboot {
    type Hkey = isize;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as i32 as isize;
    const REG_OPTION_VOLATILE: u32 = 1;
    const KEY_READ_WRITE: u32 = 0x2_0019 | 0x2_0006;
    const REG_BINARY: u32 = 3;
    const ERROR_SUCCESS: i32 = 0;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(key: Hkey, sub_key: *const u16, reserved: u32, class: *const u16, options: u32, sam: u32, security: *const core::ffi::c_void, result: *mut Hkey, disposition: *mut u32) -> i32;
        fn RegQueryValueExW(key: Hkey, name: *const u16, reserved: *const u32, kind: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegSetValueExW(key: Hkey, name: *const u16, reserved: u32, kind: u32, data: *const u8, len: u32) -> i32;
        fn RegCloseKey(key: Hkey) -> i32;
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }
    /// The 32 bytes of this boot, minted here when the key holds none; once per process.
    pub fn boot_secret() -> Option<[u8; 32]> {
        static SEEN: std::sync::OnceLock<Option<[u8; 32]>> = std::sync::OnceLock::new();
        *SEEN.get_or_init(|| {
            let path = wide("Software\\tohu\\boot");
            let name = wide("secret");
            let mut key: Hkey = 0;
            let mut disposition: u32 = 0;
            // SAFETY: every pointer is to a live local or a NUL-terminated buffer this function owns; advapi32 writes only thru the out-pointers it is given.
            let rc = unsafe { RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, core::ptr::null(), REG_OPTION_VOLATILE, KEY_READ_WRITE, core::ptr::null(), &mut key, &mut disposition) };
            if rc != ERROR_SUCCESS {
                return None;
            }
            let read = |key: Hkey| -> Option<[u8; 32]> {
                let mut kind: u32 = 0;
                let mut buf = [0u8; 32];
                let mut len: u32 = buf.len() as u32;
                // SAFETY: `buf` is 32 bytes and `len` says so; a longer value answers ERROR_MORE_DATA and writes nothing past it.
                let rc = unsafe { RegQueryValueExW(key, name.as_ptr(), core::ptr::null(), &mut kind, buf.as_mut_ptr(), &mut len) };
                (rc == ERROR_SUCCESS && kind == REG_BINARY && len == 32).then_some(buf)
            };
            let found = read(key).or_else(|| {
                let mut fresh = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut fresh);
                // SAFETY: `fresh` is 32 bytes and the length passed is 32.
                let rc = unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_BINARY, fresh.as_ptr(), fresh.len() as u32) };
                // What the key holds after the write, not the bytes minted here: a second first-launch racing this one ends on the same secret.
                (rc == ERROR_SUCCESS).then(|| read(key)).flatten()
            });
            // SAFETY: the handle came from RegCreateKeyExW above and is closed once.
            unsafe { RegCloseKey(key) };
            found
        })
    }
}

/// The per-boot secret: the override if one was set, else the trimmed `/proc/sys/kernel/random/boot_id` UUID string bytes (fed straight into the derivation — it is a KDF input, no hex-parse needed); on macOS the boot session UUID, on Windows the volatile registry key ([`winboot`]).
/// `None` only when no source is available (a blocked `/proc` with no override set, a registry that refuses).
#[cfg(feature = "std")]
fn boot_secret() -> Option<Vec<u8>> {
    if let Some(o) = BOOT_SECRET_OVERRIDE.lock().unwrap().clone() {
        return Some(o);
    }
    #[cfg(target_os = "windows")]
    {
        return winboot::boot_secret().map(|s| s.to_vec());
    }
    // macOS has no /proc; kern.bootsessionuuid is the same fact by another name — fresh every boot, stable within one.
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "kern.bootsessionuuid"])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            return None;
        }
        return Some(s.into_bytes());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed.as_bytes().to_vec())
    }
}

/// The *wairua* — the per-boot key the capsule is sealed under.
/// `ihi::spaghettify` (fast, ~ms) of a domain tag ‖ the boot secret ‖ `device_secret`, for both modes since 2026-11-03 (LIB-09; the mode byte still names the tier).
/// Dies on reboot because the boot secret does; `None` if there is no boot-secret source or no `device_secret`.
#[cfg(feature = "std")]
fn wairua(mode: SealMode) -> Option<[u8; 32]> {
    wairua_for(&boot_secret()?, mode)
}

/// The *wairua* under an explicit boot secret — the current one, or the legacy one a capsule from an earlier build may still be sealed under ([`set_boot_secret_legacy`]).
#[cfg(feature = "std")]
fn wairua_for(boot: &[u8], _mode: SealMode) -> Option<[u8; 32]> {
    Some(wairua_under(boot, &crate::device::device_secret().ok()?))
}

/// The *wairua* under an explicit device secret: this process's own ([`wairua_for`]), or the root a device is moving onto ([`set_session_under`]).
#[cfg(feature = "std")]
fn wairua_under(boot: &[u8], device_secret: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(16 + boot.len() + 32);
    input.extend_from_slice(b"tohu-wairua-v0:");
    input.extend_from_slice(boot);
    input.extend_from_slice(device_secret);
    ihi::spaghettify(&input)
}

/// MIGRATION-EXPIRES: 2027-02-01 — the key a `Local` capsule was sealed under before 2026-11-03, the boot secret alone, read once so that update costs nobody a re-attest; a capsule is per boot, so after that date every one of these has died with its boot anyway.
#[cfg(feature = "std")]
fn wairua_boot_only(boot: &[u8]) -> Option<[u8; 32]> {
    let mut input = Vec::with_capacity(16 + boot.len());
    input.extend_from_slice(b"tohu-wairua-v0:");
    input.extend_from_slice(boot);
    Some(ihi::spaghettify(&input))
}

/// Seal the 96-byte session roots (`identity_seed ‖ vault_seed ‖ handle_proof`, proof included so a same-boot resume skips the ~1s recompute) into a boot-locked capsule.
/// Layout: `MAGIC(8) ‖ mode(1) ‖ [device_secret MAC(32) if Shared] ‖ nonce(24) ‖ ct+tag`.
/// `None` if the *wairua* (or, for `Shared`, `device_secret`) is unavailable.
#[cfg(feature = "std")]
pub fn seal_session(s: &SessionIdentity, mode: SealMode) -> Option<Vec<u8>> {
    seal_session_with(s, mode, None)
}

/// [`seal_session`] under `under`'s device secret when one is named, this process's own otherwise.
#[cfg(feature = "std")]
fn seal_session_with(s: &SessionIdentity, mode: SealMode, under: Option<&[u8; 32]>) -> Option<Vec<u8>> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit},
    };
    use rand::RngCore;

    let key = match under {
        Some(ds) => wairua_under(&boot_secret()?, ds),
        None => wairua(mode)?,
    };
    let mut roots = [0u8; 96];
    roots[0..32].copy_from_slice(&s.identity_seed);
    roots[32..64].copy_from_slice(&s.vault_seed);
    roots[64..96].copy_from_slice(&s.handle_proof);

    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher.encrypt(&XNonce::from(nonce_bytes), roots.as_ref()).ok();
    roots.iter_mut().for_each(|b| *b = 0); // don't leave plaintext roots in the stack buffer
    let ct = ct?;

    let mut blob = Vec::with_capacity(24 + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    let mut out = Vec::with_capacity(8 + 1 + 32 + blob.len());
    out.extend_from_slice(CAPSULE_MAGIC);
    out.push(mode as u8);
    if mode == SealMode::Shared {
        let ds = match under {
            Some(ds) => *ds,
            None => crate::device::device_secret().ok()?,
        };
        out.extend_from_slice(blake3::keyed_hash(&ds, &blob).as_bytes());
    }
    out.extend_from_slice(&blob);
    Some(out)
}

/// Open a capsule sealed by [`seal_session`] under the current *wairua*.
/// `None` on any failure — bad magic/version, mode mismatch, `device_secret` MAC mismatch (`Shared`), or AEAD auth failure (a wrong *wairua* = reboot, or tamper, or corruption) — so the caller's existing "`None` → attest" path fires untouched.
/// TOHUSES2 only: 24-byte XChaCha nonce; the MAC (Shared mode) covers the nonce‖ct blob.
#[cfg(feature = "std")]
pub fn open_session(bytes: &[u8], mode: SealMode) -> Option<SessionIdentity> {
    open_session_under(bytes, mode, &boot_secret()?)
}

/// [`open_session`] under an explicit boot secret.
#[cfg(feature = "std")]
fn open_session_under(bytes: &[u8], mode: SealMode, boot: &[u8]) -> Option<SessionIdentity> {
    open_session_with_key(bytes, mode, &wairua_for(boot, mode)?)
}

/// MIGRATION-EXPIRES: 2027-02-01 — [`open_session`] under the pre-2026-11-03 `Local` key (the boot secret alone); delete with [`wairua_boot_only`] and the loop in [`session`] that calls this.
#[cfg(feature = "std")]
fn open_session_boot_only(bytes: &[u8], boot: &[u8]) -> Option<SessionIdentity> {
    open_session_with_key(bytes, SealMode::Local, &wairua_boot_only(boot)?)
}

/// [`open_session`] under an explicit *wairua*.
#[cfg(feature = "std")]
fn open_session_with_key(bytes: &[u8], mode: SealMode, key: &[u8; 32]) -> Option<SessionIdentity> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit},
    };

    if bytes.len() < 9 || bytes[8] != mode as u8 {
        return None;
    }
    if &bytes[0..8] != CAPSULE_MAGIC {
        return None;
    }
    let body = &bytes[9..];

    let blob = if mode == SealMode::Shared {
        if body.len() < 32 {
            return None;
        }
        let (mac, blob) = body.split_at(32);
        let ds = crate::device::device_secret().ok()?;
        let mac_arr: [u8; 32] = mac.try_into().ok()?;
        // blake3::Hash's PartialEq is constant-time.
        if blake3::Hash::from(mac_arr) != blake3::keyed_hash(&ds, blob) {
            return None;
        }
        blob
    } else {
        body
    };

    if blob.len() < 24 + 16 {
        return None;
    }
    let (nonce_bytes, ct) = blob.split_at(24);
    let nonce = XNonce::try_from(nonce_bytes).ok()?;
    let pt = XChaCha20Poly1305::new(key.into()).decrypt(&nonce, ct).ok()?;
    if pt.len() != 96 {
        return None;
    }
    let mut out = SessionIdentity::default();
    out.identity_seed.copy_from_slice(&pt[0..32]);
    out.vault_seed.copy_from_slice(&pt[32..64]);
    out.handle_proof.copy_from_slice(&pt[64..96]);
    Some(out)
}

#[cfg(all(test, feature = "std"))]
mod capsule_tests {
    use super::*;


    /// Security audit LIB-08: the temp-dir fallback is a 0700 directory of ours or nothing — a pre-made open or zero-permission directory, a symlink, or a planted symlink at the session name is refused or replaced, never written into or followed.
    #[cfg(unix)]
    #[test]
    fn fallback_session_dir_is_private_or_refused() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let base = std::env::temp_dir().join(format!("tohu-lib08-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // A missing directory is created 0700, and then accepted again without create.
        let fresh = base.join("fresh");
        assert!(private_dir(&fresh, false).is_err(), "missing dir is not a session");
        private_dir(&fresh, true).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().mode() & 0o777, 0o700);
        private_dir(&fresh, false).unwrap();
        // A pre-made world-open directory and a zero-permission one are refused, create or not.
        for (name, mode) in [("open", 0o777), ("zero", 0o000)] {
            let d = base.join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(private_dir(&d, true).is_err(), "{name} dir accepted");
            assert!(private_dir(&d, false).is_err(), "{name} dir accepted on read");
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // A symlink to a perfectly good 0700 directory is still refused.
        let link = base.join("link");
        symlink(&fresh, &link).unwrap();
        assert!(private_dir(&link, true).is_err());
        assert!(private_dir(&link, false).is_err());
        // A symlink planted at the session name is replaced, its target untouched, and the result is a 0600 regular file we can read back without following anything.
        let victim = base.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let session = fresh.join(SESSION_FILE);
        symlink(&victim, &session).unwrap();
        assert!(read_private(&session).is_err(), "a link at the session name must not be read");
        write_private(&session, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let meta = std::fs::symlink_metadata(&session).unwrap();
        assert!(meta.is_file() && meta.mode() & 0o777 == 0o600);
        assert_eq!(read_private(&session).unwrap(), b"new");
        // Overwriting goes through the same path and leaves no temp behind.
        write_private(&session, b"newer").unwrap();
        assert_eq!(read_private(&session).unwrap(), b"newer");
        assert_eq!(std::fs::read_dir(&fresh).unwrap().count(), 1);
        std::fs::remove_dir_all(&base).unwrap();
    }
    #[test]
    fn a_miss_says_whether_the_device_restarted() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("tohu-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_session_dir(&dir, None);
        set_boot_secret_override(b"bootcount:41");
        clear_session();
        assert!(session().is_none());
        assert!(session_miss().unwrap().starts_with("no saved session"));
        set_session(&sample()).unwrap();
        assert!(session().is_some());
        assert!(session_miss().is_none());
        set_boot_secret_override(b"bootcount:42");
        assert!(session().is_none());
        assert!(session_miss().unwrap().contains("DIFFERENT boot"), "{:?}", session_miss());
        set_boot_secret_override(b"bootcount:41");
        std::fs::write(dir.join(CAPSULE_FILE), b"TOHUSES2 garbage").unwrap();
        assert!(session().is_none());
        assert!(session_miss().unwrap().contains("THIS boot"), "{:?}", session_miss());
        *SESSION_DIRS.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Moving the boot-secret source costs no re-attest: a capsule sealed under the old secret opens through the legacy secret and is re-sealed under the new one, after which it opens without it; a legacy value from another boot opens nothing.
    #[test]
    fn a_legacy_boot_secret_opens_once_and_reseals() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("tohu-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_session_dir(&dir, None);
        set_boot_secret_override(b"bootcount:7");
        set_session(&sample()).unwrap();
        // The new source: the kernel boot_id.
        set_boot_secret_override(b"0b9cfa1e-5d3a-4c2e-9f0a-2b7e6c1d8a44");
        *BOOT_SECRET_LEGACY.lock().unwrap() = None;
        assert!(session().is_none(), "without the legacy secret the old capsule stays shut");
        set_boot_secret_legacy(b"bootcount:8");
        assert!(session().is_none(), "a count from another boot (a real reboot) opens nothing");
        set_boot_secret_legacy(b"bootcount:7");
        assert_eq!(session(), Some(sample()), "the old capsule opens through the legacy secret");
        *BOOT_SECRET_LEGACY.lock().unwrap() = None;
        assert_eq!(session(), Some(sample()), "and was re-sealed under the current secret");
        *SESSION_DIRS.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The wairua override is process-global, so serialize the tests that set it.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn sample() -> SessionIdentity {
        SessionIdentity {
            identity_seed: [1u8; 32],
            vault_seed: [2u8; 32],
            handle_proof: [3u8; 32],
        }
    }

    #[test]
    fn local_round_trips() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let cap = seal_session(&sample(), SealMode::Local).expect("seal");
        assert_eq!(open_session(&cap, SealMode::Local).expect("open"), sample());
    }

    #[test]
    fn shared_round_trips() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let cap = seal_session(&sample(), SealMode::Shared).expect("seal");
        assert_eq!(open_session(&cap, SealMode::Shared).expect("open"), sample());
    }

    /// A key move (photon root_conversion): a capsule sealed under the root a device moves onto opens for a process running on that root, and only for it, so the move costs no handle (Nick 2026-11-08).
    #[test]
    fn sealed_under_a_named_root_opens_only_there() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let ours = device::device_secret().expect("device secret");
        let cap = seal_session_with(&sample(), SealMode::Local, Some(&ours)).expect("seal");
        assert_eq!(open_session(&cap, SealMode::Local).expect("open"), sample());
        let elsewhere = seal_session_with(&sample(), SealMode::Local, Some(&[0x5Au8; 32])).expect("seal");
        assert!(open_session(&elsewhere, SealMode::Local).is_none());
    }

    #[test]
    fn wrong_wairua_fails() {
        // A reboot changes the boot secret → the old capsule must not open.
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let cap = seal_session(&sample(), SealMode::Local).expect("seal");
        set_boot_secret_override(b"boot-B");
        assert!(open_session(&cap, SealMode::Local).is_none());
    }

    /// A legacy TOHUSES1 (12-byte ChaCha nonce) capsule is a MISS now (the read-both was dropped 2026-10-17): the caller re-attests rather than this crate keeping a second parser alive.
    /// Synthesized directly under the same wairua the sealer uses, so only the format can be what refuses it.
    #[test]
    fn refuses_legacy_tohuses1_capsule() {
        use chacha20poly1305::{ChaCha20Poly1305, Nonce, aead::{Aead, KeyInit}};
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-legacy");
        let key = wairua(SealMode::Local).expect("wairua");
        let s = sample();
        let mut roots = [0u8; 96];
        roots[0..32].copy_from_slice(&s.identity_seed);
        roots[32..64].copy_from_slice(&s.vault_seed);
        roots[64..96].copy_from_slice(&s.handle_proof);
        let nonce = [0x55u8; 12];
        let ct = ChaCha20Poly1305::new((&key).into())
            .encrypt(&Nonce::from(nonce), roots.as_ref())
            .unwrap();
        let mut cap = Vec::new();
        cap.extend_from_slice(b"TOHUSES1");
        cap.push(SealMode::Local as u8);
        cap.extend_from_slice(&nonce);
        cap.extend_from_slice(&ct);
        assert!(open_session(&cap, SealMode::Local).is_none());
        let _ = s;
    }

    #[test]
    fn tampered_shared_fails() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let mut cap = seal_session(&sample(), SealMode::Shared).expect("seal");
        let n = cap.len();
        cap[n - 1] ^= 0xff; // flip a ciphertext byte
        assert!(open_session(&cap, SealMode::Shared).is_none());
    }

    #[test]
    fn bad_magic_fails() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let mut cap = seal_session(&sample(), SealMode::Local).expect("seal");
        cap[0] ^= 0xff;
        assert!(open_session(&cap, SealMode::Local).is_none());
    }

    #[test]
    fn mode_mismatch_fails() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let cap = seal_session(&sample(), SealMode::Local).expect("seal");
        assert!(open_session(&cap, SealMode::Shared).is_none());
    }

    // Through the actual session()/set_session() file-tier path (the Android local tiers).
    #[test]
    fn session_dir_round_trips() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let dir = std::env::temp_dir().join("tohu-step2-roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        set_session_dir(&dir, None);
        set_session(&sample()).expect("set_session");
        assert_eq!(session().expect("session"), sample());
        clear_session();
        assert!(session().is_none());
        *SESSION_DIRS.lock().unwrap() = None; // restore global state for the desktop-path tests
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_dir_reboot_de_attests() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let dir = std::env::temp_dir().join("tohu-step2-reboot");
        let _ = std::fs::remove_dir_all(&dir);
        set_session_dir(&dir, None);
        set_session(&sample()).expect("set_session");
        set_boot_secret_override(b"boot-B"); // reboot → fresh boot_id
        assert!(
            session().is_none(),
            "capsule on disk must be undecryptable after a reboot"
        );
        *SESSION_DIRS.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_dir_shadow_fallback() {
        let _g = TEST_LOCK.lock().unwrap();
        set_boot_secret_override(b"boot-A");
        let base = std::env::temp_dir().join("tohu-step2-shadow");
        let (primary, shadow) = (base.join("primary"), base.join("shadow"));
        let _ = std::fs::remove_dir_all(&base);
        set_session_dir(&primary, Some(&shadow));
        set_session(&sample()).expect("set_session");
        let _ = std::fs::remove_file(primary.join(CAPSULE_FILE)); // lose the primary tier
        assert_eq!(session().expect("shadow fallback"), sample());
        *SESSION_DIRS.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&base);
    }
}

fn derive_context(role: &str, app_id: &str) -> String {
    let mut s = String::with_capacity(app_id.len() + role.len() + VERSION.len() + 2);
    s.push_str(app_id);
    s.push('-');
    s.push_str(role);
    s.push('-');
    s.push_str(VERSION);
    s
}

fn base64url_encode(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The per-platform device oracle and `device_secret` (std only). The source of the device fact is the only thing that varies by platform — and the only thing PIPE later replaces; the derivation above is identical everywhere.
///
/// Nothing here opens a socket. Desktop reads a file / firmware fact; Android reads the Widevine device ID from the TEE over JNI, with no DRM session and so no provisioning round trip. Both local. The crate's deps (blake3, base64, vsf, ihi, chacha20poly1305 and rand for the session capsule, libc on unix, and jni on Android only) contain nothing that can reach the network, so "tohu cannot exfiltrate your identity" is verifiable from the dependency list, not asserted.
///
/// UNIQUENESS — `device_secret` carries the oracle's entropy. The Widevine device ID is 256-bit; the legacy `ANDROID_ID` was 64-bit, so an accidental two-device collision there is birthday-bound at ~5 billion installs — past every Android device on Earth. And the provided derivations ([`vault_path_name`] / [`vault_anchor_key`]) fold `handle_seed` in regardless, so identities separate by handle even then. Not a concern at realistic scale; the collision-free root is hardware (PIPE).
#[cfg(feature = "std")]
pub mod device {
    use std::io;
    use std::vec::Vec;

    /// 32-byte device-bound secret: `BLAKE3(machine_fingerprint())`. The root every stack app feeds to [`super::vault_path_name`] / [`super::vault_anchor_key`] (and, in photon, the FGTW device-keypair seed).
    pub fn device_secret() -> io::Result<[u8; 32]> {
        Ok(*blake3::hash(&machine_fingerprint()?).as_bytes())
    }

    /// `BLAKE3(raw)` — for callers that obtain the device fact another way (PIPE hardware, an injected value, tests). Same hash step as [`device_secret`].
    pub fn device_secret_from(raw: &[u8]) -> [u8; 32] {
        *blake3::hash(raw).as_bytes()
    }

    /// This hardware's PLATE: a stable public name that survives a wipe where the key does not, and from which the key cannot be computed (docs/oracle-hardening.md).
    /// Android: `BLAKE3(Widevine id ‖ signing certificate)`; Linux and Windows: `BLAKE3` of the TPM endorsement key, when the user may open the chip.
    /// Every other platform answers `None`: there the only stable fact is the root itself, and publishing its hash would publish the device secret.
    /// Read fresh each call and never stored; the Linux and Windows read asks the chip, which takes up to a second, so callers run it off the UI thread.
    pub fn plate() -> Option<[u8; 32]> {
        plate_with_source().0
    }

    /// What this device's root and plate come from: the device's own statement of its hardware, which a reader turns into an assurance level. A statement, never a proof.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum PlateSource {
        /// No plate; the root is a file any local code can read (`machine-id`, `MachineGuid`, `hostid`).
        File,
        /// A firmware fact any local code can read (`IOPlatformUUID`): the root, and since 2026-12-15 the plate too, hashed from it under a context of its own ([`plate_with_source`]).
        Firmware,
        /// The Widevine plate with a per-signer key.
        Widevine,
        /// The TPM endorsement key as the plate, with the HMAC primary as the key.
        Tpm,
    }

    /// [`plate`] with its source. Linux is `Tpm` only when the chip answered; a machine without one, or whose user cannot open it, is `File` like any other.
    pub fn plate_with_source() -> (Option<[u8; 32]>, PlateSource) {
        #[cfg(target_os = "android")]
        {
            (android_plate().ok(), PlateSource::Widevine)
        }
        #[cfg(target_os = "linux")]
        {
            match tpm_plate() {
                Ok(p) => (Some(p), PlateSource::Tpm),
                Err(_) => (None, PlateSource::File),
            }
        }
        // A Mac's hardware UUID is set at the factory and outlives a reinstall and an erase, so it names the hardware as a plate does (the owner, 2026-12-14: "macs do have an actual plate"; photon docs/identity-anchor.md). Any local code can read it and a virtual machine has one of its own, which is why its source stays Firmware: a statement, priced low, never a proof.
        // Hashed under a context of its own, so the plate published in a fleet chain is not the UUID and gives nothing toward the device secret, which is hashed from the same UUID another way.
        #[cfg(target_os = "macos")]
        {
            (machine_fingerprint().ok().filter(|u| !u.is_empty()).map(|u| blake3::derive_key("tohu 2026-12-15 mac plate from the hardware UUID v0", &u)), PlateSource::Firmware)
        }
        #[cfg(target_os = "windows")]
        {
            // TBS needs no elevation, so the chip answers for an ordinary user, or Windows has put an authorization on the endorsement hierarchy and it does not.
            match tpm_plate() {
                Ok(p) => (Some(p), PlateSource::Tpm),
                Err(_) => (None, PlateSource::File),
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            (None, PlateSource::File)
        }
    }

    /// The raw platform device fact (hashed into [`device_secret`]):
    /// Linux `/etc/machine-id` · Windows registry `MachineGuid` (on both, the papers instead once [`desktop_select_root`] names them) · macOS `IOPlatformUUID` (firmware, survives reinstall) · Android Widevine `deviceUniqueId` ‖ APK signing certificate via JNI (needs [`android_init`] and [`android_select_root`]; legacy `ANDROID_ID` under the conversion pin, MIGRATION-EXPIRES: 2027-02-01) · other: `/etc/hostid` then `/etc/hostname`.
    #[cfg(target_os = "linux")]
    pub fn machine_identity() -> io::Result<Vec<u8>> {
        std::fs::read("/etc/machine-id")
    }

    /// Linux and Windows: the root the selection names ([`desktop_select_root`]); unselected, the machine identity, today's root.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn machine_fingerprint() -> io::Result<Vec<u8>> {
        match desktop_root() {
            DesktopRoot::Papers => papers_root(),
            DesktopRoot::Legacy => machine_identity(),
        }
    }

    /// Which root a Linux or Windows device secret comes from (photon docs/lifecycle.md, "The move to papers").
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum DesktopRoot {
        /// The papers: the TPM's keyed-hash primary over a fixed label and the machine identity ([`papers_root`]). Only this chip can answer, and a reinstalled OS has a new machine identity, so a reset leaves the plate and takes the papers.
        Papers,
        /// The machine identity itself (`/etc/machine-id`, `MachineGuid`), which any local code can read: a machine without a TPM, or whose user may not open it, and every device not yet moved.
        Legacy,
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    static DESKTOP_ROOT: std::sync::OnceLock<DesktopRoot> = std::sync::OnceLock::new();

    /// Name the root for this process, once, before anything derives from it; the first call wins and a later one is refused (false), so the device secret cannot change under a running process.
    /// Never called, the root is [`DesktopRoot::Legacy`], so an app that does not take part keeps its keys.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn desktop_select_root(root: DesktopRoot) -> bool {
        DESKTOP_ROOT.set(root).is_ok()
    }

    /// The root this process derives from.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn desktop_root() -> DesktopRoot {
        DESKTOP_ROOT.get().copied().unwrap_or(DesktopRoot::Legacy)
    }

    /// The papers' root bytes: the chip's HMAC over [`PAPERS_LABEL`] and the machine identity. Read fresh, never stored; the chip takes up to a second.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn papers_root() -> io::Result<Vec<u8>> {
        let mut message = PAPERS_LABEL.to_vec();
        message.extend_from_slice(&machine_identity()?);
        Ok(tpm_hmac(&message)?.to_vec())
    }

    /// What the papers' HMAC is asked, ahead of the machine identity; versioned like every context in the crate.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub const PAPERS_LABEL: &[u8] = b"tohu.device-papers.v0:";

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub use tpm::{tpm_hmac, tpm_nv_define, tpm_nv_probe, tpm_nv_read, tpm_nv_undefine, tpm_nv_write, tpm_plate, tpm_random, tpm_root, NV_PROBE_INDEX, NV_SALT_INDEX, NV_SALT_INDEX_SECOND};

    /// The device's CHIP-HELD VAULT SALT (photon docs/global-vault.md "Per-domain separation", the 2026-11-24 decision): 32 bytes only this chip produces, minted at the first ask, destroyed by [`chip_salt_destroy`] (the shred: the sealed values on disk are dead without it).
    /// Linux: 32 chip-random bytes in an owner-defined NV index ([`tpm::NV_SALT_INDEX`]). Windows: the hash of a Platform Crypto Provider RSA key's deterministic signature over a fixed label, since TBS blocks `NV_DefineSpace` to a user process (TBS_E_COMMAND_BLOCKED, measured 2026-12-02).
    /// KEPT TWICE (owner, 2026-12-22): everything else a device holds is redundant, so the salt is too. Linux holds the same 32 bytes in a second index ([`tpm::NV_SALT_INDEX_SECOND`]); Windows makes a second key, and each key unlocks the salt thru a 32-byte wrap (the salt XOR that key's secret) the caller keeps.
    /// The caller keeps a [`SaltKept`] beside its vault: the salt's mark, which tells a good copy from a damaged one, and the two wraps. A copy found lost or damaged is made again from the other in the same ask.
    /// A chip clear takes both copies: they share the chip, and the redundancy is against one slot's damage, not against the chip's loss.
    /// macOS (owner, 2026-12-22): a Mac has no slot an app can write and later destroy, but on Apple silicon every APFS volume has a key of its own that the Secure Enclave keeps, and deleting the volume erases it. So the salt is 32 random bytes on each of two small volumes the user makes without elevation ([`apfs`]), and the shred deletes both.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "android", target_os = "macos", test))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SaltKept {
        /// The salt's mark ([`chip_salt_mark`]).
        pub mark: [u8; 32],
        /// Per copy, what XORs with the copy's secret to give the salt: zeros on Linux, where the index holds the salt itself.
        pub wraps: [[u8; 32]; 2],
    }

    /// What one ask of the chip gave: the salt, what the caller now keeps, which copies gave the salt before any mending, which were made again, and why a mend failed.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "android", target_os = "macos", test))]
    #[derive(Debug)]
    pub struct ChipSalt {
        pub salt: [u8; 32],
        pub kept: SaltKept,
        pub good: [bool; 2],
        pub mended: [bool; 2],
        pub fault: Option<io::Error>,
    }

    /// A salt's mark: a one-way hash under a context of its own, so the mark at rest gives nothing of the salt.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "android", target_os = "macos", test))]
    pub fn chip_salt_mark(salt: &[u8; 32]) -> [u8; 32] {
        blake3::derive_key("tohu vault salt mark v0", salt)
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "android", target_os = "macos", test))]
    fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        core::array::from_fn(|i| a[i] ^ b[i])
    }

    /// The one decision both platforms share, over whatever holds the two copies.
    /// `held(copy)` is the copy's secret as it stands (None when lost), `mend(copy, salt)` makes that copy give `salt` again and answers its wrap, `mint()` makes the first copy on a device that never had a salt.
    /// `bare` says a copy's secret IS the salt (Linux), so the second copy stands in when no record is kept; on Windows a key without its wrap gives nothing.
    /// With a record, a salt is only ever one whose mark matches: where neither copy gives it the ask is refused and NOTHING is minted, since a fresh salt opens nothing and its vault's loaders would write empty lists over the sealed ones.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "android", target_os = "macos", test))]
    fn settle_salt(kept: Option<&SaltKept>, bare: bool, held: &mut dyn FnMut(usize) -> Option<[u8; 32]>, mend: &mut dyn FnMut(usize, &[u8; 32]) -> io::Result<[u8; 32]>, mint: &mut dyn FnMut() -> io::Result<[u8; 32]>) -> io::Result<ChipSalt> {
        let secrets = [held(0), held(1)];
        let (salt, mut wraps, good) = match kept {
            Some(k) => {
                let open = |copy: usize| secrets[copy].map(|s| xor32(&s, &k.wraps[copy])).filter(|c| chip_salt_mark(c) == k.mark);
                let opened = [open(0), open(1)];
                let salt = opened[0].or(opened[1]).ok_or_else(|| io::Error::other("the vault salt's two copies are both lost or damaged"))?;
                (salt, k.wraps, [opened[0].is_some(), opened[1].is_some()])
            }
            // No record: the device of before the second copy, or a first ask. The first copy is the salt, as it always was.
            None => match (secrets[0], secrets[1]) {
                (Some(first), second) => (first, [[0u8; 32]; 2], [true, bare && second == Some(first)]),
                (None, Some(second)) if bare => (second, [[0u8; 32]; 2], [false, true]),
                _ => (mint()?, [[0u8; 32]; 2], [true, false]),
            },
        };
        let mut mended = [false; 2];
        let mut fault = None;
        for copy in 0..2 {
            if !good[copy] {
                match mend(copy, &salt) {
                    Ok(wrap) => {
                        wraps[copy] = wrap;
                        mended[copy] = true;
                    }
                    Err(e) => fault = Some(e),
                }
            }
        }
        Ok(ChipSalt { salt, kept: SaltKept { mark: chip_salt_mark(&salt), wraps }, good, mended, fault })
    }

    /// The chip's salt, both copies checked against what the caller keeps and a lost one made again; the caller stores the returned [`SaltKept`] when it differs from what it passed.
    /// Err when the machine has no chip this process may use (the caller then keeps its salt in the vault's device scope), or when a record is kept and neither copy matches it.
    #[cfg(target_os = "linux")]
    pub fn chip_salt_kept(kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
        const INDEXES: [u32; 2] = [tpm::NV_SALT_INDEX, tpm::NV_SALT_INDEX_SECOND];
        settle_salt(kept, true, &mut |copy| tpm::nv_salt_held(INDEXES[copy]), &mut |copy, salt| tpm::nv_salt_mend(INDEXES[copy], salt).map(|()| [0u8; 32]), &mut tpm::nv_salt_mint)
    }

    /// Destroy the chip-held salt: both indexes undefined. Every value sealed with it is unreadable from here on.
    #[cfg(target_os = "linux")]
    pub fn chip_salt_destroy() -> io::Result<()> {
        // A device of before the second copy has no second index, and undefining what is not there is an error that says nothing; one that reads must go.
        let second_held = tpm::nv_salt_held(tpm::NV_SALT_INDEX_SECOND).is_some();
        let second = tpm::tpm_nv_undefine(tpm::NV_SALT_INDEX_SECOND);
        tpm::tpm_nv_undefine(tpm::NV_SALT_INDEX)?;
        if second_held {
            second?;
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub fn chip_salt_kept(kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
        const KEYS: [&str; 2] = [pcp::SALT_KEY, pcp::SALT_KEY_SECOND];
        // A key made again has a new secret, so its mend is a new wrap; a key that stands but whose wrap was lost is wrapped again as it is.
        settle_salt(kept, false, &mut |copy| pcp::pcp_salt_held(KEYS[copy]), &mut |copy, salt| pcp::pcp_salt(KEYS[copy]).map(|secret| xor32(salt, &secret)), &mut || pcp::pcp_salt(pcp::SALT_KEY))
    }

    /// Destroy the chip-held salt: both keys deleted from the provider. Every value sealed with it is unreadable from here on.
    #[cfg(target_os = "windows")]
    pub fn chip_salt_destroy() -> io::Result<()> {
        let second = pcp::pcp_salt_destroy(pcp::SALT_KEY_SECOND);
        pcp::pcp_salt_destroy(pcp::SALT_KEY)?;
        second
    }

    /// Android: two keys in the Android Keystore (StrongBox where the device has one, else the TEE), each an HMAC-SHA256 key that never leaves the chip; a key's secret is the hash of its HMAC over a fixed label, and each unlocks the salt thru the wrap the caller keeps, as on Windows.
    /// The keys are the app's: an uninstall or a clear of its data deletes them with the vault they open.
    #[cfg(target_os = "android")]
    pub fn chip_salt_kept(kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
        const KEYS: [&str; 2] = [android::SALT_KEY, android::SALT_KEY_SECOND];
        settle_salt(kept, false, &mut |copy| android::keystore_salt_held(KEYS[copy]), &mut |copy, salt| android::keystore_salt(KEYS[copy]).map(|secret| xor32(salt, &secret)), &mut || android::keystore_salt(android::SALT_KEY))
    }

    /// Destroy the chip-held salt: both keys deleted from the Android Keystore. Every value sealed with it is unreadable from here on.
    #[cfg(target_os = "android")]
    pub fn chip_salt_destroy() -> io::Result<()> {
        let second = android::keystore_salt_destroy(android::SALT_KEY_SECOND);
        android::keystore_salt_destroy(android::SALT_KEY)?;
        second
    }

    /// macOS, Apple silicon only: the salt itself on each of two APFS volumes of this user's ([`apfs`]), mounted for the read and unmounted after.
    /// Err where the volumes cannot be made (an Intel Mac, a user `diskutil` refuses, a managed machine); the caller then keeps its salt in the vault's device scope and says its vault cannot be destroyed in the chip.
    #[cfg(target_os = "macos")]
    pub fn chip_salt_kept(kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
        apfs::silicon()?;
        apfs_salt(&apfs::names(), kept)
    }

    #[cfg(target_os = "macos")]
    fn apfs_salt(names: &[String; 2], kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
        // A mount and an unmount take about half a second a volume (measured 2026-12-22), and this is asked at every launch: the two volumes are read side by side.
        let secrets = std::thread::scope(|s| {
            let first = s.spawn(|| apfs::held(&names[0]));
            let second = apfs::held(&names[1]);
            [first.join().ok().flatten(), second]
        });
        settle_salt(kept, true, &mut |copy| secrets[copy], &mut |copy, salt| apfs::keep(&names[copy], salt).map(|()| [0u8; 32]), &mut || apfs::mint(&names[0]))
    }

    /// The salt's whole life on two volumes of the probe's own names, run by hand on a Mac before any vault depends on it: a first ask, a second, one volume deleted and made again, both destroyed. Nothing of it stays; the real salt's volumes are never touched.
    #[cfg(target_os = "macos")]
    pub fn apfs_salt_probe() -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let names = apfs::names().map(|n| n.replacen("tohu-salt", "tohu-salt-probe", 1));
        let _ = writeln!(out, "Apple silicon: {:?}", apfs::silicon());
        if names.iter().any(|n| apfs::exists(n)) {
            let _ = writeln!(out, "a probe volume stands already ({} or {}); delete it in Disk Utility and run again", names[0], names[1]);
            return out;
        }
        let started = std::time::Instant::now();
        let first = match apfs_salt(&names, None) {
            Ok(got) => got,
            Err(e) => {
                let _ = writeln!(out, "first ask REFUSED: {e}");
                let _ = writeln!(out, "cleanup: {:?} {:?}", apfs::exists(&names[0]).then(|| apfs::destroy(&names[0])), apfs::exists(&names[1]).then(|| apfs::destroy(&names[1])));
                return out;
            }
        };
        let _ = writeln!(out, "first ask: good {:?} mended {:?} fault {:?} after {:?}", first.good, first.mended, first.fault, started.elapsed());
        let started = std::time::Instant::now();
        let again = apfs_salt(&names, Some(&first.kept));
        let _ = writeln!(out, "second ask: same salt {:?}, good {:?} after {:?}", again.as_ref().map(|g| g.salt == first.salt).map_err(|e| e.to_string()), again.as_ref().map(|g| g.good).ok(), started.elapsed());
        let _ = writeln!(out, "first volume deleted: {:?}", apfs::destroy(&names[0]));
        let healed = apfs_salt(&names, Some(&first.kept));
        let _ = writeln!(out, "ask with the first gone: same salt {:?}, good {:?} mended {:?}", healed.as_ref().map(|g| g.salt == first.salt).map_err(|e| e.to_string()), healed.as_ref().map(|g| g.good).ok(), healed.as_ref().map(|g| g.mended).ok());
        let _ = writeln!(out, "destroyed: second {:?}, first {:?}", apfs::destroy(&names[1]), apfs::destroy(&names[0]));
        let _ = writeln!(out, "after the destroy: an ask with the record is refused: {}; volumes standing: {} {}", apfs_salt(&names, Some(&first.kept)).is_err(), apfs::exists(&names[0]), apfs::exists(&names[1]));
        out
    }

    /// Destroy the chip-held salt: both volumes deleted, and with each the key the enclave kept for it. Every value sealed with the salt is unreadable from here on.
    #[cfg(target_os = "macos")]
    pub fn chip_salt_destroy() -> io::Result<()> {
        let names = apfs::names();
        // A second volume that is not there has nothing to destroy; a first that is not there is said, as the other platforms say it.
        let second = if apfs::exists(&names[1]) { apfs::destroy(&names[1]) } else { Ok(()) };
        apfs::destroy(&names[0])?;
        second
    }

    /// The salt's volumes on a Mac, thru `diskutil` as an ordinary user (measured 2026-12-22 on macOS 26.5.2, an M1, an administrator's account: add, mount, unmount and delete with no prompt and no elevation; the new volume listed "Encrypted at rest"; the delete printed "Erasing any xART session").
    /// Not measured: a standard (non-administrator) account, and whether the enclave's key is truly gone after the delete, which nothing an app can run will show.
    /// A volume is known as ours by where the kernel says it is mounted, never by text `diskutil` printed.
    #[cfg(target_os = "macos")]
    mod apfs {
        use std::ffi::{CStr, CString};
        use std::io::{self, Read, Write};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        use std::path::{Path, PathBuf};
        use std::process::Command;

        /// The one file a salt volume holds.
        const FILE: &str = "salt";

        /// The two volumes of this user: a volume is the machine's, its files are their maker's, so each account has its own pair.
        pub fn names() -> [String; 2] {
            // SAFETY: getuid takes nothing and cannot fail.
            let uid = unsafe { libc::getuid() };
            [format!("tohu-salt-{uid:x}"), format!("tohu-salt-{uid:x}-second")]
        }

        /// Ok on Apple silicon, where every volume of the internal disk is encrypted under a key of its own.
        /// An Intel Mac is refused: one without a T2 encrypts nothing, so deleting a volume there destroys no key, and the two are not told apart without reading a tool's text.
        pub fn silicon() -> io::Result<()> {
            let mut value: i32 = 0;
            let mut len = core::mem::size_of::<i32>();
            // SAFETY: the name is NUL-terminated, and `value` with `len` is a buffer of exactly the four bytes the kernel writes for this integer.
            let got = unsafe { libc::sysctlbyname(c"hw.optional.arm64".as_ptr(), (&mut value as *mut i32).cast(), &mut len, core::ptr::null_mut(), 0) };
            if got == 0 && value == 1 {
                Ok(())
            } else {
                Err(io::Error::other("not Apple silicon: a volume of this Mac may have no key of its own"))
            }
        }

        fn diskutil(args: &[&str]) -> io::Result<()> {
            let out = Command::new("diskutil").args(args).output()?;
            if out.status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("diskutil {} failed: {}", args[0], String::from_utf8_lossy(&out.stderr).trim())))
            }
        }

        /// Where `path` is mounted from and at, and as what, as the kernel says.
        fn mounted(path: &Path) -> Option<(String, PathBuf, String)> {
            let c = CString::new(path.as_os_str().as_bytes()).ok()?;
            // SAFETY: statfs is plain data, and all zeros is a value of it.
            let mut s: libc::statfs = unsafe { core::mem::zeroed() };
            // SAFETY: `c` is a NUL-terminated path and `s` is a statfs the call fills.
            if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
                return None;
            }
            // SAFETY: the kernel NUL-terminates each of the three names inside its fixed array.
            let text = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
            Some((text(s.f_mntfromname.as_ptr()), PathBuf::from(text(s.f_mntonname.as_ptr())), text(s.f_fstypename.as_ptr())))
        }

        fn at(name: &str) -> PathBuf {
            Path::new("/Volumes").join(name)
        }

        /// The device of the volume mounted exactly at this name's place, when it is an APFS volume other than the one `/` is on.
        fn ours(name: &str) -> Option<String> {
            let root = mounted(Path::new("/"))?.0;
            let place = at(name);
            mounted(&place).filter(|(dev, on, fs)| *on == place && fs == "apfs" && *dev != root).map(|(dev, ..)| dev)
        }

        /// Whether a volume of this name stands, mounted or not.
        pub fn exists(name: &str) -> bool {
            ours(name).is_some() || diskutil(&["info", name]).is_ok()
        }

        /// The volume mounted, and its device. Kept out of the Finder where this `diskutil` knows how.
        fn open(name: &str) -> io::Result<String> {
            if let Some(dev) = ours(name) {
                return Ok(dev);
            }
            diskutil(&["mount", "nobrowse", name]).or_else(|_| diskutil(&["mount", name]))?;
            ours(name).ok_or_else(|| io::Error::other("the salt volume mounted somewhere other than its own place"))
        }

        /// Unmounted again: it is mounted only while read. A refusal (another process reading it) leaves it mounted, which costs nothing.
        fn close(dev: &str) {
            let _ = diskutil(&["unmount", dev]);
        }

        /// A new volume in the container `/` is in, mounted by the system at its name's place.
        fn add(name: &str) -> io::Result<String> {
            if at(name).exists() {
                return Err(io::Error::other("something that is not the salt volume stands at its place"));
            }
            let root = mounted(Path::new("/")).ok_or_else(|| io::Error::other("statfs of / failed"))?.0;
            // `/` is a snapshot of a volume (`/dev/disk3s3s1`) and addVolume takes the container alone: the device name up to its first slice mark.
            let whole: String = root.strip_prefix("/dev/disk").ok_or_else(|| io::Error::other("/ is not on a /dev/disk device"))?.chars().take_while(char::is_ascii_digit).collect();
            let container = format!("/dev/disk{whole}");
            // The quota keeps the volume from ever growing into the container; a diskutil that refuses the option is asked again without it.
            diskutil(&["apfs", "addVolume", &container, "APFS", name, "-quota", "64m"]).or_else(|_| diskutil(&["apfs", "addVolume", &container, "APFS", name]))?;
            ours(name).ok_or_else(|| io::Error::other("the new salt volume is not mounted at its place"))
        }

        fn read(name: &str) -> Option<[u8; 32]> {
            let dev = open(name).ok()?;
            let bytes = std::fs::read(at(name).join(FILE));
            close(&dev);
            // WHY try_from: the file is read from disk, and one of another length is no salt.
            <[u8; 32]>::try_from(bytes.ok()?.as_slice()).ok()
        }

        /// The salt this volume holds; None when the volume or its file is gone.
        /// Asked twice: another process of this user may unmount the volume between this one's mount and its read.
        pub fn held(name: &str) -> Option<[u8; 32]> {
            read(name).or_else(|| read(name))
        }

        /// Make this volume hold `salt`, making the volume where it is gone; read back before it is believed.
        pub fn keep(name: &str, salt: &[u8; 32]) -> io::Result<()> {
            let dev = match open(name) {
                Ok(dev) => dev,
                Err(_) => add(name)?,
            };
            let path = at(name).join(FILE);
            let wrote = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&path).and_then(|mut f| {
                f.write_all(salt)?;
                f.sync_all()
            });
            let back = std::fs::read(&path);
            close(&dev);
            wrote?;
            if back?.as_slice() == salt {
                Ok(())
            } else {
                Err(io::Error::other("the salt volume did not give back what was written"))
            }
        }

        /// A first salt: 32 bytes from the system's generator, kept on this volume.
        pub fn mint(name: &str) -> io::Result<[u8; 32]> {
            let mut salt = [0u8; 32];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut salt)?;
            keep(name, &salt)?;
            Ok(salt)
        }

        /// Delete this volume, and with it the key the enclave kept for it.
        pub fn destroy(name: &str) -> io::Result<()> {
            if !exists(name) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no salt volume"));
            }
            let dev = open(name)?;
            diskutil(&["apfs", "deleteVolume", &dev])
        }
    }

    #[cfg(test)]
    mod salt_tests {
        use super::*;

        /// Two copies in memory, held bare (Linux's shape) or behind a secret each (Windows's), with the counts of what was asked of them.
        struct Copies {
            bare: bool,
            secrets: [Option<[u8; 32]>; 2],
            minted: u8,
            made: u8,
        }

        impl Copies {
            fn ask(&mut self, kept: Option<&SaltKept>) -> io::Result<ChipSalt> {
                let bare = self.bare;
                let cell = core::cell::RefCell::new(self);
                settle_salt(
                    kept,
                    bare,
                    &mut |copy| cell.borrow().secrets[copy],
                    &mut |copy, salt| {
                        let mut c = cell.borrow_mut();
                        if c.bare {
                            c.secrets[copy] = Some(*salt);
                            return Ok([0u8; 32]);
                        }
                        // A key that stands keeps its secret; one that is gone is made with a new one.
                        if c.secrets[copy].is_none() {
                            c.made += 1;
                            c.secrets[copy] = Some([0xa0 + c.made; 32]);
                        }
                        Ok(xor32(salt, &c.secrets[copy].unwrap()))
                    },
                    &mut || {
                        let mut c = cell.borrow_mut();
                        c.minted += 1;
                        c.secrets[0] = Some([0x51; 32]);
                        Ok([0x51; 32])
                    },
                )
            }
        }

        fn both_shapes(run: impl Fn(Copies)) {
            run(Copies { bare: true, secrets: [None, None], minted: 0, made: 0 });
            run(Copies { bare: false, secrets: [None, None], minted: 0, made: 0 });
        }

        /// A first ask mints once, makes the second copy in the same ask, and every later ask gives the same salt with nothing to mend.
        #[test]
        fn a_first_ask_mints_and_keeps_two_copies() {
            both_shapes(|mut c| {
                let first = c.ask(None).unwrap();
                assert_eq!((first.good, first.mended, c.minted), ([true, false], [false, true], 1));
                assert_eq!(first.kept.mark, chip_salt_mark(&first.salt));
                let again = c.ask(Some(&first.kept)).unwrap();
                assert_eq!((again.salt, again.kept, again.good, again.mended, c.minted), (first.salt, first.kept, [true, true], [false, false], 1));
            });
        }

        /// A device of before the second copy (one copy, no record) keeps the salt it had.
        #[test]
        fn the_salt_of_before_the_second_copy_stands() {
            both_shapes(|mut c| {
                c.secrets[0] = Some([7; 32]);
                let got = c.ask(None).unwrap();
                assert_eq!((got.salt, got.mended, c.minted), ([7; 32], [false, true], 0));
            });
        }

        /// Either copy lost, or damaged where it stands, leaves the salt readable and is made again from the other.
        #[test]
        fn either_copy_alone_gives_the_salt_and_mends_the_other() {
            both_shapes(|mut c| {
                let first = c.ask(None).unwrap();
                let mut kept = first.kept;
                for lost in 0..2 {
                    for damage in [None, Some([0xee; 32])] {
                        c.secrets[lost] = damage;
                        let got = c.ask(Some(&kept)).unwrap();
                        assert_eq!(got.salt, first.salt);
                        assert!(!got.good[lost] && got.good[lost ^ 1] && got.mended[lost] && got.fault.is_none());
                        kept = got.kept;
                        let healed = c.ask(Some(&kept)).unwrap();
                        assert_eq!((healed.salt, healed.good, healed.kept), (first.salt, [true, true], kept));
                    }
                }
                assert_eq!(c.minted, 1);
            });
        }

        /// With a record kept and neither copy matching it, the ask is refused and nothing is minted or written.
        #[test]
        fn both_copies_lost_refuses_and_mints_nothing() {
            both_shapes(|mut c| {
                let first = c.ask(None).unwrap();
                c.secrets = [None, Some([0xee; 32])];
                assert!(c.ask(Some(&first.kept)).is_err());
                assert_eq!((c.minted, c.secrets), (1, [None, Some([0xee; 32])]));
            });
        }

        /// A wrap lost from the record (zeros where a wrap stood) is one copy's damage, not the salt's.
        #[test]
        fn a_lost_wrap_is_made_again() {
            let mut c = Copies { bare: false, secrets: [None, None], minted: 0, made: 0 };
            let first = c.ask(None).unwrap();
            let mut kept = first.kept;
            kept.wraps[1] = [0; 32];
            let got = c.ask(Some(&kept)).unwrap();
            assert_eq!((got.salt, got.kept, got.mended), (first.salt, first.kept, [false, true]));
        }

        /// No record and the first index gone: Linux's second index holds the salt itself and stands in.
        #[test]
        fn a_bare_second_copy_stands_in_without_a_record() {
            let mut c = Copies { bare: true, secrets: [None, Some([9; 32])], minted: 0, made: 0 };
            let got = c.ask(None).unwrap();
            assert_eq!((got.salt, got.good, got.mended, c.minted), ([9; 32], [false, true], [true, false], 0));
        }

        /// A mend that fails leaves the salt answered and the fault said, and the next ask tries again.
        #[test]
        fn a_failed_mend_still_answers() {
            let got = settle_salt(None, true, &mut |copy| [Some([3; 32]), None][copy], &mut |_, _| Err(io::Error::other("no room")), &mut || unreachable!()).unwrap();
            assert_eq!((got.salt, got.good, got.mended), ([3; 32], [true, false], [false, false]));
            assert!(got.fault.is_some());
        }
    }

    #[cfg(target_os = "windows")]
    pub use pcp::pcp_probe;

    /// The Platform Crypto Provider (CNG, `ncrypt.dll` loaded at run time like `tbs.dll`): a TPM-backed RSA key a user process may create, use and delete without elevation, which is what Windows leaves open where it blocks NV storage.
    /// The salt is the hash of the key's PKCS#1 v1.5 signature over a fixed label: deterministic for RSA with that padding (ECDSA and PSS are not), so the same salt comes back while the key exists, and none after it is deleted. The key is the user's (its wrapped blob lives in the profile), so the salt is per Windows user, as the device vault is.
    #[cfg(target_os = "windows")]
    mod pcp {
        use std::io;

        type Module = *mut core::ffi::c_void;
        /// NCRYPT_HANDLE, a ULONG_PTR.
        type Handle = usize;
        /// SECURITY_STATUS, an HRESULT-shaped LONG; zero is success.
        type Status = i32;
        type OpenStorageProvider = unsafe extern "system" fn(*mut Handle, *const u16, u32) -> Status;
        type CreatePersistedKey = unsafe extern "system" fn(Handle, *mut Handle, *const u16, *const u16, u32, u32) -> Status;
        type SetProperty = unsafe extern "system" fn(Handle, *const u16, *const u8, u32, u32) -> Status;
        type FinalizeKey = unsafe extern "system" fn(Handle, u32) -> Status;
        type OpenKey = unsafe extern "system" fn(Handle, *mut Handle, *const u16, u32, u32) -> Status;
        type SignHash = unsafe extern "system" fn(Handle, *const Pkcs1PaddingInfo, *const u8, u32, *mut u8, u32, *mut u32, u32) -> Status;
        type DeleteKey = unsafe extern "system" fn(Handle, u32) -> Status;
        type FreeObject = unsafe extern "system" fn(Handle) -> Status;

        /// BCRYPT_PKCS1_PADDING_INFO: the digest algorithm named in the DigestInfo the padding prepends.
        #[repr(C)]
        struct Pkcs1PaddingInfo {
            alg_id: *const u16,
        }
        const BCRYPT_PAD_PKCS1: u32 = 0x0000_0002;
        /// NTE_BAD_KEYSET: no key of that name for this user.
        const NTE_BAD_KEYSET: Status = 0x8009_0016u32 as Status;
        const PROVIDER: &str = "Microsoft Platform Crypto Provider";
        /// The salt key's name in the user's key store; versioned like every context in the crate.
        pub(super) const SALT_KEY: &str = "tohu.vault-salt.v0";
        /// The second copy's key ([`super::chip_salt_kept`]).
        pub(super) const SALT_KEY_SECOND: &str = "tohu.vault-salt.second.v0";
        /// The probe's key: made, used and deleted in one run, never the salt's.
        pub(super) const PROBE_KEY: &str = "tohu.vault-salt.probe";
        /// What the key signs: a fixed label, pre-hashed here; the padding names SHA-256 for the DigestInfo and the chip pads whatever 32 bytes it is handed.
        const LABEL: &[u8] = b"tohu.vault-salt.v0:label";
        /// NCRYPT_ALLOW_SIGNING_FLAG for the "Key Usage" property: the key signs and does nothing else.
        const ALLOW_SIGNING: u32 = 0x0000_0002;
        const RSA_BITS: u32 = 2048;

        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(name: *const u16) -> Module;
            fn GetProcAddress(module: Module, name: *const u8) -> *const core::ffi::c_void;
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(core::iter::once(0)).collect()
        }

        fn status(what: &str, rc: Status) -> io::Result<()> {
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::other(format!("pcp: {what} refused ({:#010x})", rc as u32)))
            }
        }

        struct Ncrypt {
            open_provider: OpenStorageProvider,
            create: CreatePersistedKey,
            set_property: SetProperty,
            finalize: FinalizeKey,
            open_key: OpenKey,
            sign: SignHash,
            delete: DeleteKey,
            free: FreeObject,
        }

        impl Ncrypt {
            fn load() -> io::Result<Ncrypt> {
                let name = wide("ncrypt.dll");
                // SAFETY: a NUL-terminated wide string; a null module means CNG is absent, reported as an error.
                let module = unsafe { LoadLibraryW(name.as_ptr()) };
                if module.is_null() {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "pcp: ncrypt.dll is not present"));
                }
                // SAFETY: the names are NUL-terminated byte strings and the module is live; the function types are the documented CNG signatures.
                unsafe {
                    let get = |n: &[u8]| GetProcAddress(module, n.as_ptr());
                    let entries = [
                        get(b"NCryptOpenStorageProvider\0"),
                        get(b"NCryptCreatePersistedKey\0"),
                        get(b"NCryptSetProperty\0"),
                        get(b"NCryptFinalizeKey\0"),
                        get(b"NCryptOpenKey\0"),
                        get(b"NCryptSignHash\0"),
                        get(b"NCryptDeleteKey\0"),
                        get(b"NCryptFreeObject\0"),
                    ];
                    if entries.iter().any(|e| e.is_null()) {
                        return Err(io::Error::new(io::ErrorKind::NotFound, "pcp: ncrypt.dll lacks a CNG entry point"));
                    }
                    Ok(Ncrypt {
                        open_provider: core::mem::transmute::<*const core::ffi::c_void, OpenStorageProvider>(entries[0]),
                        create: core::mem::transmute::<*const core::ffi::c_void, CreatePersistedKey>(entries[1]),
                        set_property: core::mem::transmute::<*const core::ffi::c_void, SetProperty>(entries[2]),
                        finalize: core::mem::transmute::<*const core::ffi::c_void, FinalizeKey>(entries[3]),
                        open_key: core::mem::transmute::<*const core::ffi::c_void, OpenKey>(entries[4]),
                        sign: core::mem::transmute::<*const core::ffi::c_void, SignHash>(entries[5]),
                        delete: core::mem::transmute::<*const core::ffi::c_void, DeleteKey>(entries[6]),
                        free: core::mem::transmute::<*const core::ffi::c_void, FreeObject>(entries[7]),
                    })
                }
            }

            fn provider(&self) -> io::Result<Handle> {
                let mut h: Handle = 0;
                let name = wide(PROVIDER);
                // SAFETY: the out-pointer and the wide string are valid for the call.
                status("OpenStorageProvider", unsafe { (self.open_provider)(&mut h, name.as_ptr(), 0) })?;
                Ok(h)
            }

            /// The named key for this user, or None when there is none.
            fn open(&self, provider: Handle, key_name: &str) -> io::Result<Option<Handle>> {
                let mut h: Handle = 0;
                let name = wide(key_name);
                // SAFETY: valid handles and a NUL-terminated wide name.
                let rc = unsafe { (self.open_key)(provider, &mut h, name.as_ptr(), 0, 0) };
                if rc == NTE_BAD_KEYSET {
                    return Ok(None);
                }
                status("OpenKey", rc)?;
                Ok(Some(h))
            }

            /// A fresh RSA-2048 signing key of that name, made in the chip (the slow step, seconds on some TPMs).
            fn create(&self, provider: Handle, key_name: &str) -> io::Result<Handle> {
                let mut h: Handle = 0;
                let (alg, name) = (wide("RSA"), wide(key_name));
                // SAFETY: valid handles and NUL-terminated wide strings; the property values are the documented DWORDs.
                unsafe {
                    status("CreatePersistedKey", (self.create)(provider, &mut h, alg.as_ptr(), name.as_ptr(), 0, 0))?;
                    let length = wide("Length");
                    status("SetProperty Length", (self.set_property)(h, length.as_ptr(), RSA_BITS.to_le_bytes().as_ptr(), 4, 0))?;
                    let usage = wide("Key Usage");
                    status("SetProperty Key Usage", (self.set_property)(h, usage.as_ptr(), ALLOW_SIGNING.to_le_bytes().as_ptr(), 4, 0))?;
                    status("FinalizeKey", (self.finalize)(h, 0))?;
                }
                Ok(h)
            }

            /// The salt from a key: blake3 of its PKCS#1 v1.5 signature over blake3(LABEL).
            fn salt_of(&self, key: Handle) -> io::Result<[u8; 32]> {
                let digest = blake3::hash(LABEL);
                let alg = wide("SHA256");
                let padding = Pkcs1PaddingInfo { alg_id: alg.as_ptr() };
                let mut len: u32 = 0;
                // SAFETY: a null signature buffer with length 0 asks for the size, as documented; the second call hands a buffer of that size.
                unsafe {
                    status("SignHash (size)", (self.sign)(key, &padding, digest.as_bytes().as_ptr(), 32, core::ptr::null_mut(), 0, &mut len, BCRYPT_PAD_PKCS1))?;
                    let mut sig = vec![0u8; len as usize];
                    let mut written: u32 = 0;
                    status("SignHash", (self.sign)(key, &padding, digest.as_bytes().as_ptr(), 32, sig.as_mut_ptr(), len, &mut written, BCRYPT_PAD_PKCS1))?;
                    sig.truncate(written as usize);
                    Ok(*blake3::hash(&sig).as_bytes())
                }
            }

            fn free(&self, h: Handle) {
                // SAFETY: a handle this module obtained and has not freed.
                unsafe {
                    (self.free)(h);
                }
            }
        }

        /// The salt for `key_name`: the key opened, or made when this user has none, then asked once.
        pub(super) fn pcp_salt(key_name: &str) -> io::Result<[u8; 32]> {
            let n = Ncrypt::load()?;
            let provider = n.provider()?;
            let result = (|| {
                let key = match n.open(provider, key_name)? {
                    Some(k) => k,
                    None => n.create(provider, key_name)?,
                };
                let salt = n.salt_of(key);
                n.free(key);
                salt
            })();
            n.free(provider);
            result
        }

        /// The secret of `key_name` as it stands, or None when this user has no such key or it does not answer; never makes one.
        pub(super) fn pcp_salt_held(key_name: &str) -> Option<[u8; 32]> {
            let n = Ncrypt::load().ok()?;
            let provider = n.provider().ok()?;
            let result = match n.open(provider, key_name) {
                Ok(Some(key)) => {
                    let salt = n.salt_of(key).ok();
                    n.free(key);
                    salt
                }
                _ => None,
            };
            n.free(provider);
            result
        }

        /// The key deleted; a user with none is already there.
        pub(super) fn pcp_salt_destroy(key_name: &str) -> io::Result<()> {
            let n = Ncrypt::load()?;
            let provider = n.provider()?;
            let result = match n.open(provider, key_name) {
                // DeleteKey frees the handle too.
                // SAFETY: a key handle this module opened.
                Ok(Some(key)) => status("DeleteKey", unsafe { (n.delete)(key, 0) }),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            };
            n.free(provider);
            result
        }

        /// THE PCP PROBE (2026-12-02): may this user keep a destroyable salt as a Platform Crypto Provider key? Make the probe key, ask it twice (the same answer both times, or the salt is no salt), delete it, ask again (no key), and report each step. The real salt's key is never touched.
        pub fn pcp_probe() -> String {
            let mut out = String::new();
            let mut say = |line: String| {
                out.push_str(&line);
                out.push('\n');
            };
            let n = match Ncrypt::load() {
                Ok(n) => n,
                Err(e) => {
                    say(format!("{e}"));
                    return out;
                }
            };
            say("ncrypt.dll loads with its CNG entry points".to_string());
            let provider = match n.provider() {
                Ok(p) => p,
                Err(e) => {
                    say(format!("{e}"));
                    say("verdict: the Platform Crypto Provider is not open to this process".to_string());
                    return out;
                }
            };
            say("the Platform Crypto Provider opens".to_string());
            if let Err(e) = pcp_salt_destroy(PROBE_KEY) {
                say(format!("delete of a leftover probe key: {e}"));
            }
            let t = std::time::Instant::now();
            let first = pcp_salt(PROBE_KEY);
            match &first {
                Ok(_) => say(format!("probe key made in the chip and asked: ok ({} ms)", t.elapsed().as_millis())),
                Err(e) => {
                    say(format!("probe key: {e}"));
                    say("verdict: this user cannot make a TPM-backed key; the salt on this machine stays in the vault's device scope".to_string());
                    n.free(provider);
                    return out;
                }
            }
            let t = std::time::Instant::now();
            match (pcp_salt(PROBE_KEY), first) {
                (Ok(second), Ok(first)) if second == first => say(format!("asked again: the same 32 bytes ({} ms), deterministic as required", t.elapsed().as_millis())),
                (Ok(_), Ok(_)) => say("asked again: DIFFERENT bytes — the signature is not deterministic, this cannot be a salt".to_string()),
                (Err(e), _) => say(format!("asked again: {e}")),
                _ => {}
            }
            match pcp_salt_destroy(PROBE_KEY) {
                Ok(()) => say("probe key deleted".to_string()),
                Err(e) => say(format!("probe key delete: {e}")),
            }
            match n.open(provider, PROBE_KEY) {
                Ok(None) => say("opened after delete: no such key (expected: destroyed)".to_string()),
                Ok(Some(k)) => {
                    n.free(k);
                    say("opened after delete: the key is STILL there (unexpected)".to_string());
                }
                Err(e) => say(format!("opened after delete: {e}")),
            }
            n.free(provider);
            say("verdict: a Platform Crypto Provider key holds a destroyable salt for this user on this machine".to_string());
            out
        }
    }

    /// The TPM 2.0 plate on Linux (docs/oracle-hardening.md): the endorsement key's public half, derived by the chip from its endorsement seed every time it is asked, so nothing is stored anywhere; hashed into 32 bytes.
    /// It survives an OS reinstall and a TPM clear, and only a firmware TPM reset or a logic board swap changes it. It is reported, not answered: a plate, not a proof.
    /// Raw TPM 2.0 commands over `/dev/tpmrm0`, the kernel's resource manager, with no C library, so the crate's "nothing here can reach the network" claim stays checkable from its dependency list.
    /// The device is `root:tss` mode 0660 on every major distribution, so the plate is absent until the user is in `tss`; absent means the machine keeps its `machine-id` posture exactly as before.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    mod tpm {
        use std::io;
        #[cfg(target_os = "linux")]
        use std::io::{Read, Write};

        #[cfg(target_os = "linux")]
        const DEVICE: &str = "/dev/tpmrm0";
        const ST_SESSIONS: u16 = 0x8002;
        const ST_NO_SESSIONS: u16 = 0x8001;
        const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
        const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
        const RH_ENDORSEMENT: u32 = 0x4000_000B;
        const RS_PW: u32 = 0x4000_0009;
        const ALG_RSA: u16 = 0x0001;
        const ALG_SHA256: u16 = 0x000B;
        const ALG_AES: u16 = 0x0006;
        const ALG_CFB: u16 = 0x0043;
        const ALG_NULL: u16 = 0x0010;
        /// fixedTPM | fixedParent | sensitiveDataOrigin | adminWithPolicy | restricted | decrypt: the TCG EK Credential Profile's RSA-2048 template, the same one `tpm2_createek -G rsa` sends, so its `-u` output hashes to this plate.
        const EK_ATTRIBUTES: u32 = 0x0003_00B2;
        /// The profile's fixed authorization policy for the EK (PolicySecret under the endorsement authorization).
        const EK_POLICY: [u8; 32] = [
            0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
            0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
        ];
        /// A response is read whole in one call; the EK response is under a kilobyte, this leaves room for any creation data a chip adds.
        const RESPONSE_CAPACITY: usize = 1 << 12;

        /// `TPM2_CreatePrimary` under the endorsement hierarchy with the EK template, marshalled by hand (TPM 2.0 Library Part 3 §24.1), password session with an empty password.
        pub(super) fn create_primary_ek_command() -> Vec<u8> {
            let mut public = Vec::new();
            public.extend_from_slice(&ALG_RSA.to_be_bytes());
            public.extend_from_slice(&ALG_SHA256.to_be_bytes());
            public.extend_from_slice(&EK_ATTRIBUTES.to_be_bytes());
            public.extend_from_slice(&(EK_POLICY.len() as u16).to_be_bytes());
            public.extend_from_slice(&EK_POLICY);
            // TPMS_RSA_PARMS: AES-128-CFB symmetric, null scheme, 2048 bits, default exponent.
            public.extend_from_slice(&ALG_AES.to_be_bytes());
            public.extend_from_slice(&128u16.to_be_bytes());
            public.extend_from_slice(&ALG_CFB.to_be_bytes());
            public.extend_from_slice(&ALG_NULL.to_be_bytes());
            public.extend_from_slice(&2048u16.to_be_bytes());
            public.extend_from_slice(&0u32.to_be_bytes());
            // unique: a 256-byte zero modulus, which the profile requires so the derived key is the standard EK.
            public.extend_from_slice(&256u16.to_be_bytes());
            public.extend_from_slice(&[0u8; 256]);

            let mut body = Vec::new();
            body.extend_from_slice(&RH_ENDORSEMENT.to_be_bytes());
            // Authorization area: one password session, empty nonce, no attributes, empty password.
            let auth: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];
            debug_assert_eq!(&auth[..4], &RS_PW.to_be_bytes());
            body.extend_from_slice(&(auth.len() as u32).to_be_bytes());
            body.extend_from_slice(&auth);
            // inSensitive: empty userAuth, empty data.
            body.extend_from_slice(&4u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 4]);
            // inPublic.
            body.extend_from_slice(&(public.len() as u16).to_be_bytes());
            body.extend_from_slice(&public);
            // outsideInfo empty, creationPCR none.
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());

            let mut cmd = Vec::with_capacity(10 + body.len());
            cmd.extend_from_slice(&ST_SESSIONS.to_be_bytes());
            cmd.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            cmd.extend_from_slice(&CC_CREATE_PRIMARY.to_be_bytes());
            cmd.extend_from_slice(&body);
            cmd
        }

        fn flush_context_command(handle: u32) -> [u8; 14] {
            let mut cmd = [0u8; 14];
            cmd[..2].copy_from_slice(&ST_NO_SESSIONS.to_be_bytes());
            cmd[2..6].copy_from_slice(&14u32.to_be_bytes());
            cmd[6..10].copy_from_slice(&CC_FLUSH_CONTEXT.to_be_bytes());
            cmd[10..].copy_from_slice(&handle.to_be_bytes());
            cmd
        }

        /// One command, one whole response (the resource manager answers a write with one read).
        /// One open path to the chip: Linux talks to the kernel's resource manager device, Windows to TBS, the base service every Windows since 8 runs for ordinary users with no elevation. Same commands, same answers.
        struct Chip {
            #[cfg(target_os = "linux")]
            dev: std::fs::File,
            #[cfg(target_os = "windows")]
            tbs: tbs::Context,
        }

        impl Chip {
            #[cfg(target_os = "linux")]
            fn open() -> io::Result<Chip> {
                Ok(Chip { dev: std::fs::OpenOptions::new().read(true).write(true).open(DEVICE)? })
            }

            #[cfg(target_os = "windows")]
            fn open() -> io::Result<Chip> {
                Ok(Chip { tbs: tbs::Context::open()? })
            }

            /// One command, one whole response; the chip's response code must be zero.
            fn transact(&mut self, cmd: &[u8]) -> io::Result<Vec<u8>> {
                let mut buf = vec![0u8; RESPONSE_CAPACITY];
                #[cfg(target_os = "linux")]
                let n = {
                    self.dev.write_all(cmd)?;
                    self.dev.read(&mut buf)?
                };
                #[cfg(target_os = "windows")]
                let n = self.tbs.submit(cmd, &mut buf)?;
                // WHY: the header is ten bytes and the chip's response code sits in it; anything shorter is a transport fault, not a TPM answer.
                if n < 10 {
                    return Err(io::Error::other(format!("tpm: short response ({n} bytes)")));
                }
                buf.truncate(n);
                let rc = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
                if rc != 0 {
                    return Err(io::Error::other(format!("tpm: response code {rc:#010x}")));
                }
                Ok(buf)
            }
        }

        /// TBS, reached by loading `tbs.dll` at run time: a machine without a TPM or without the service simply has no plate, and the crate links nothing a build without the import library could miss.
        #[cfg(target_os = "windows")]
        mod tbs {
            use std::io;

            type Handle = *mut core::ffi::c_void;
            #[repr(C)]
            struct ContextParams2 {
                version: u32,
                flags: u32,
            }
            const VERSION_TWO: u32 = 2;
            /// `includeTpm20`, bit two of the flags union.
            const INCLUDE_TPM20: u32 = 1 << 2;
            const LOCALITY_ZERO: u32 = 0;
            const PRIORITY_NORMAL: u32 = 200;

            type ContextCreate = unsafe extern "system" fn(*const ContextParams2, *mut Handle) -> u32;
            type SubmitCommand = unsafe extern "system" fn(Handle, u32, u32, *const u8, u32, *mut u8, *mut u32) -> u32;
            type ContextClose = unsafe extern "system" fn(Handle) -> u32;

            #[link(name = "kernel32")]
            extern "system" {
                fn LoadLibraryW(name: *const u16) -> Handle;
                fn GetProcAddress(module: Handle, name: *const u8) -> *const core::ffi::c_void;
            }

            pub(super) struct Context {
                handle: Handle,
                submit: SubmitCommand,
                close: ContextClose,
            }

            impl Context {
                pub(super) fn open() -> io::Result<Context> {
                    let name: Vec<u16> = "tbs.dll".encode_utf16().chain(core::iter::once(0)).collect();
                    // SAFETY: a NUL-terminated wide string; a null module means the service is absent, reported as an error.
                    let module = unsafe { LoadLibraryW(name.as_ptr()) };
                    if module.is_null() {
                        return Err(io::Error::new(io::ErrorKind::NotFound, "tpm: tbs.dll is not present"));
                    }
                    // SAFETY: the names are NUL-terminated byte strings and the module is live; the function types are the documented TBS signatures.
                    let (create, submit, close) = unsafe {
                        let create = GetProcAddress(module, b"Tbsi_Context_Create\0".as_ptr());
                        let submit = GetProcAddress(module, b"Tbsip_Submit_Command\0".as_ptr());
                        let close = GetProcAddress(module, b"Tbsip_Context_Close\0".as_ptr());
                        if create.is_null() || submit.is_null() || close.is_null() {
                            return Err(io::Error::new(io::ErrorKind::NotFound, "tpm: tbs.dll lacks the TBS entry points"));
                        }
                        (
                            core::mem::transmute::<*const core::ffi::c_void, ContextCreate>(create),
                            core::mem::transmute::<*const core::ffi::c_void, SubmitCommand>(submit),
                            core::mem::transmute::<*const core::ffi::c_void, ContextClose>(close),
                        )
                    };
                    let params = ContextParams2 { version: VERSION_TWO, flags: INCLUDE_TPM20 };
                    let mut handle: Handle = core::ptr::null_mut();
                    // SAFETY: the params struct matches TBS_CONTEXT_PARAMS2 and the out-pointer is valid for the call.
                    let rc = unsafe { create(&params, &mut handle) };
                    if rc != 0 || handle.is_null() {
                        return Err(io::Error::other(format!("tpm: TBS context refused ({rc:#010x})")));
                    }
                    Ok(Context { handle, submit, close })
                }

                /// Submit one command; the answer's length is what TBS wrote into `out`.
                pub(super) fn submit(&mut self, cmd: &[u8], out: &mut [u8]) -> io::Result<usize> {
                    let mut len = out.len() as u32;
                    // SAFETY: both buffers are valid for their stated lengths for the duration of the call, and `len` is in/out as documented.
                    let rc = unsafe { (self.submit)(self.handle, LOCALITY_ZERO, PRIORITY_NORMAL, cmd.as_ptr(), cmd.len() as u32, out.as_mut_ptr(), &mut len) };
                    if rc != 0 {
                        return Err(io::Error::other(format!("tpm: TBS submit refused ({rc:#010x})")));
                    }
                    Ok(len as usize)
                }
            }

            impl Drop for Context {
                fn drop(&mut self) {
                    // SAFETY: the handle came from a successful Tbsi_Context_Create and is closed once.
                    unsafe { (self.close)(self.handle) };
                }
            }
        }

        /// The outPublic TPM2B_PUBLIC bytes (size prefix included, the form `tpm2_createek -u` writes) from a CreatePrimary response, and the transient handle to flush.
        pub(super) fn parse_create_primary(resp: &[u8]) -> io::Result<(u32, Vec<u8>)> {
            // Header 10, objectHandle 4, parameterSize 4, then TPM2B_PUBLIC's own u16 size.
            // WHY: the response is untrusted length-prefixed input from a device; a truncated or hostile reply must be an error, not a slice panic.
            if resp.len() < 20 {
                return Err(io::Error::other("tpm: CreatePrimary response too short"));
            }
            let handle = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
            let size = u16::from_be_bytes([resp[18], resp[19]]) as usize;
            let end = 20 + size;
            if resp.len() < end {
                return Err(io::Error::other("tpm: outPublic runs past the response"));
            }
            Ok((handle, resp[18..end].to_vec()))
        }

        /// `BLAKE3` of the endorsement key's marshalled public half, created and flushed in the same breath: nothing persists in the TPM or on disk.
        /// Errors: no TPM (`NotFound`), no access (`PermissionDenied`, the user is not in `tss`), or the chip refusing the template (its response code).
        pub fn tpm_plate() -> io::Result<[u8; 32]> {
            let mut chip = Chip::open()?;
            let resp = chip.transact(&create_primary_ek_command())?;
            let (handle, public) = parse_create_primary(&resp)?;
            // The flush is owed whether or not the parse was happy; its failure is reported only if the plate itself succeeded.
            let flushed = chip.transact(&flush_context_command(handle));
            flushed?;
            Ok(*blake3::hash(&public).as_bytes())
        }

        const CC_HMAC: u32 = 0x0000_0155;
        const ALG_KEYEDHASH: u16 = 0x0008;
        const ALG_HMAC: u16 = 0x0005;
        /// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | sign: a keyed-hash primary that only signs, never leaves the chip, and answers to the empty password.
        const HMAC_ATTRIBUTES: u32 = 0x0004_0472;
        /// Our own authorization policy digest for the key's template: no policy is ever satisfied against it (userWithAuth is the path used), it only makes the derived key ours and not some other application's keyed-hash primary.
        const HMAC_POLICY: [u8; 32] = *b"tohu.tpm.hmac-primary.v0\0\0\0\0\0\0\0\0";
        /// What the key is asked to answer when it is the device root: a fixed label, so the root is one value per chip for this application.
        const ROOT_LABEL: &[u8] = b"tohu.device-root.v0";

        /// `TPM2_CreatePrimary` under the endorsement hierarchy with the keyed-hash (HMAC-SHA256) template, same marshalling as the EK command, a different template.
        pub(super) fn create_primary_hmac_command() -> Vec<u8> {
            let mut public = Vec::new();
            public.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
            public.extend_from_slice(&ALG_SHA256.to_be_bytes());
            public.extend_from_slice(&HMAC_ATTRIBUTES.to_be_bytes());
            public.extend_from_slice(&(HMAC_POLICY.len() as u16).to_be_bytes());
            public.extend_from_slice(&HMAC_POLICY);
            // TPMS_KEYEDHASH_PARMS: scheme HMAC with SHA256.
            public.extend_from_slice(&ALG_HMAC.to_be_bytes());
            public.extend_from_slice(&ALG_SHA256.to_be_bytes());
            // unique: an empty digest.
            public.extend_from_slice(&0u16.to_be_bytes());
            create_primary_with(&public)
        }

        /// The CreatePrimary envelope around any template: hierarchy, empty password session, empty sensitive, the template, no outside info, no creation PCRs.
        fn create_primary_with(public: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&RH_ENDORSEMENT.to_be_bytes());
            let auth: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];
            body.extend_from_slice(&(auth.len() as u32).to_be_bytes());
            body.extend_from_slice(&auth);
            body.extend_from_slice(&4u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 4]);
            body.extend_from_slice(&(public.len() as u16).to_be_bytes());
            body.extend_from_slice(public);
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut cmd = Vec::with_capacity(10 + body.len());
            cmd.extend_from_slice(&ST_SESSIONS.to_be_bytes());
            cmd.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            cmd.extend_from_slice(&CC_CREATE_PRIMARY.to_be_bytes());
            cmd.extend_from_slice(&body);
            cmd
        }

        /// `TPM2_HMAC(handle, message)` with SHA256 (Part 3 §15.4), password session with the empty password.
        pub(super) fn hmac_command(handle: u32, message: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&handle.to_be_bytes());
            let auth: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];
            body.extend_from_slice(&(auth.len() as u32).to_be_bytes());
            body.extend_from_slice(&auth);
            // TPM2B_MAX_BUFFER: one buffer of at most 1024 bytes; the callers' messages are short labels and 32-byte challenges.
            body.extend_from_slice(&(message.len() as u16).to_be_bytes());
            body.extend_from_slice(message);
            body.extend_from_slice(&ALG_SHA256.to_be_bytes());
            let mut cmd = Vec::with_capacity(10 + body.len());
            cmd.extend_from_slice(&ST_SESSIONS.to_be_bytes());
            cmd.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            cmd.extend_from_slice(&CC_HMAC.to_be_bytes());
            cmd.extend_from_slice(&body);
            cmd
        }

        /// The 32-byte tag from an HMAC response: header 10, parameterSize 4, then TPM2B_DIGEST (size 32, bytes).
        pub(super) fn parse_hmac(resp: &[u8]) -> io::Result<[u8; 32]> {
            // WHY: a device answer of the wrong shape is a transport or firmware fault; the slice below must never panic on it.
            if resp.len() < 16 + 32 || u16::from_be_bytes([resp[14], resp[15]]) != 32 {
                return Err(io::Error::other("tpm: HMAC response is not a 32-byte digest"));
            }
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&resp[16..48]);
            Ok(tag)
        }

        /// The chip's answer to `message` under its keyed-hash primary: derived from the endorsement seed on every call, used, flushed. The secret never leaves the chip, so there is nothing to copy off the machine.
        /// This is PIPE's `attest(challenge)` shape with the TPM as the silicon: symmetric, so only a holder of the same chip can check it, which makes it a local root, not a remote proof, until the answered form certifies the key.
        pub fn tpm_hmac(message: &[u8]) -> io::Result<[u8; 32]> {
            // WHY: TPM2B_MAX_BUFFER carries at most 1024 bytes and a u16 length; a longer message is a caller error, said so rather than truncated.
            if message.len() > 1 << 10 {
                return Err(io::Error::other("tpm: HMAC message longer than one TPM buffer"));
            }
            let mut chip = Chip::open()?;
            let resp = chip.transact(&create_primary_hmac_command())?;
            let (handle, _) = parse_create_primary(&resp)?;
            let answer = chip.transact(&hmac_command(handle, message)).and_then(|r| parse_hmac(&r));
            let flushed = chip.transact(&flush_context_command(handle));
            let tag = answer?;
            flushed?;
            Ok(tag)
        }

        /// The TPM key root: the chip's HMAC over a fixed label, one value per chip for this application, nothing stored. The candidate successor to `machine-id` as what `device_secret` hashes.
        pub fn tpm_root() -> io::Result<[u8; 32]> {
            tpm_hmac(ROOT_LABEL)
        }

        // ---- NV storage: the chip-held vault salt (photon docs/global-vault.md "Per-domain separation"; the 2026-11-24 decision) ----
        const CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
        const CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
        const CC_NV_WRITE: u32 = 0x0000_0137;
        const CC_NV_READ: u32 = 0x0000_014E;
        const CC_GET_RANDOM: u32 = 0x0000_017B;
        const RH_OWNER: u32 = 0x4000_0001;
        /// TPMA_NV ownerWrite | ownerRead | noDA: written and read under the storage hierarchy's own authorization, with no dictionary-attack counter charged against it.
        const NV_ATTRIBUTES: u32 = 0x0202_0002;
        /// The password session on a hierarchy with an empty authorization: TPM_RS_PW, no nonce, no attributes, no hmac.
        const PW_SESSION: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];
        /// Where the probe keeps its 32 bytes for the length of one run: the owner-defined index range, a value no other software is known to use.
        pub const NV_PROBE_INDEX: u32 = 0x0150_0001;

        /// A command from its tag, code and body: the ten-byte header carries the whole length.
        fn framed(tag: u16, cc: u32, body: &[u8]) -> Vec<u8> {
            let mut cmd = Vec::with_capacity(10 + body.len());
            cmd.extend_from_slice(&tag.to_be_bytes());
            cmd.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
            cmd.extend_from_slice(&cc.to_be_bytes());
            cmd.extend_from_slice(body);
            cmd
        }

        /// The handles and the one password session every owner-authorized NV command opens with.
        fn owner_nv_prefix(index: Option<u32>) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&RH_OWNER.to_be_bytes());
            if let Some(i) = index {
                body.extend_from_slice(&i.to_be_bytes());
            }
            body.extend_from_slice(&(PW_SESSION.len() as u32).to_be_bytes());
            body.extend_from_slice(&PW_SESSION);
            body
        }

        /// `TPM2_NV_DefineSpace` under the storage hierarchy: `size` bytes at `index`, an empty index authorization, SHA-256 name, [`NV_ATTRIBUTES`].
        pub(super) fn nv_define_command(index: u32, size: u16) -> Vec<u8> {
            let mut body = owner_nv_prefix(None);
            // auth: TPM2B_AUTH, empty.
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut public = Vec::new();
            public.extend_from_slice(&index.to_be_bytes());
            public.extend_from_slice(&ALG_SHA256.to_be_bytes());
            public.extend_from_slice(&NV_ATTRIBUTES.to_be_bytes());
            // authPolicy: TPM2B_DIGEST, empty.
            public.extend_from_slice(&0u16.to_be_bytes());
            public.extend_from_slice(&size.to_be_bytes());
            body.extend_from_slice(&(public.len() as u16).to_be_bytes());
            body.extend_from_slice(&public);
            framed(ST_SESSIONS, CC_NV_DEFINE_SPACE, &body)
        }

        /// `TPM2_NV_Write` of `data` at offset 0, the storage hierarchy authorizing.
        pub(super) fn nv_write_command(index: u32, data: &[u8]) -> Vec<u8> {
            let mut body = owner_nv_prefix(Some(index));
            body.extend_from_slice(&(data.len() as u16).to_be_bytes());
            body.extend_from_slice(data);
            body.extend_from_slice(&0u16.to_be_bytes());
            framed(ST_SESSIONS, CC_NV_WRITE, &body)
        }

        /// `TPM2_NV_Read` of `size` bytes at offset 0, the storage hierarchy authorizing.
        pub(super) fn nv_read_command(index: u32, size: u16) -> Vec<u8> {
            let mut body = owner_nv_prefix(Some(index));
            body.extend_from_slice(&size.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            framed(ST_SESSIONS, CC_NV_READ, &body)
        }

        /// `TPM2_NV_UndefineSpace`: the index and its bytes gone from the chip.
        pub(super) fn nv_undefine_command(index: u32) -> Vec<u8> {
            framed(ST_SESSIONS, CC_NV_UNDEFINE_SPACE, &owner_nv_prefix(Some(index)))
        }

        /// `TPM2_GetRandom`: `n` bytes from the chip's generator, no session.
        pub(super) fn get_random_command(n: u16) -> Vec<u8> {
            framed(ST_NO_SESSIONS, CC_GET_RANDOM, &n.to_be_bytes())
        }

        /// A TPM2B at `at` in a response: its u16 size, then its bytes.
        fn parse_tpm2b(resp: &[u8], at: usize) -> io::Result<Vec<u8>> {
            // WHY: the response is untrusted length-prefixed input from a device; a short or hostile reply must be an error, not a slice panic.
            if resp.len() < at + 2 {
                return Err(io::Error::other("tpm: response too short for its buffer"));
            }
            let size = u16::from_be_bytes([resp[at], resp[at + 1]]) as usize;
            if resp.len() < at + 2 + size {
                return Err(io::Error::other("tpm: buffer runs past the response"));
            }
            Ok(resp[at + 2..at + 2 + size].to_vec())
        }

        /// `n` bytes of the chip's randomness (at most one TPM2B_DIGEST, 64 bytes on every chip).
        pub fn tpm_random(n: u16) -> io::Result<Vec<u8>> {
            // WHY: the chip answers at most one digest's worth per call; asking for more is a caller error, said so rather than a short read mistaken for the whole.
            if n > 64 {
                return Err(io::Error::other("tpm: GetRandom of more than 64 bytes"));
            }
            let mut chip = Chip::open()?;
            let resp = chip.transact(&get_random_command(n))?;
            // Header 10, then the TPM2B (no session area on a no-sessions command).
            parse_tpm2b(&resp, 10)
        }

        pub fn tpm_nv_define(index: u32, size: u16) -> io::Result<()> {
            Chip::open()?.transact(&nv_define_command(index, size)).map(|_| ())
        }

        pub fn tpm_nv_write(index: u32, data: &[u8]) -> io::Result<()> {
            // WHY: one NV write carries at most a TPM2B_MAX_NV_BUFFER; the salt is 32 bytes.
            if data.len() > 1 << 10 {
                return Err(io::Error::other("tpm: NV write longer than one buffer"));
            }
            Chip::open()?.transact(&nv_write_command(index, data)).map(|_| ())
        }

        pub fn tpm_nv_read(index: u32, size: u16) -> io::Result<Vec<u8>> {
            let resp = Chip::open()?.transact(&nv_read_command(index, size))?;
            // Header 10, parameterSize 4, then the TPM2B.
            parse_tpm2b(&resp, 14)
        }

        pub fn tpm_nv_undefine(index: u32) -> io::Result<()> {
            Chip::open()?.transact(&nv_undefine_command(index)).map(|_| ())
        }

        /// Where the vault salt lives on Linux: an owner-defined index of 32 bytes, minted from the chip's own randomness, destroyed by `TPM2_NV_UndefineSpace` ([`super::chip_salt_destroy`]).
        pub const NV_SALT_INDEX: u32 = 0x0150_0B5A;

        /// The second copy's index: the same 32 bytes, so one damaged index leaves the salt readable ([`super::chip_salt_kept`]).
        pub const NV_SALT_INDEX_SECOND: u32 = 0x0150_0B5B;

        /// The 32 bytes an index holds, or None when it is undefined, unwritten, unreadable or of another length.
        // Linux's salt alone: Windows blocks NV_DefineSpace to a user process and takes the Platform Crypto Provider path, so these three are unused there.
        #[allow(dead_code)]
        pub(super) fn nv_salt_held(index: u32) -> Option<[u8; 32]> {
            // WHY try_from: the chip answers with whatever length the index was defined at, and an index some other program defined at this address is not a salt.
            tpm_nv_read(index, 32).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        }

        /// One index made to hold `salt`: written where it is defined, defined first where it is not, then read back so a write that did not take is an error and not a copy.
        #[allow(dead_code)]
        pub(super) fn nv_salt_mend(index: u32, salt: &[u8; 32]) -> io::Result<()> {
            if tpm_nv_write(index, salt).is_err() {
                tpm_nv_define(index, 32)?;
                tpm_nv_write(index, salt)?;
            }
            if nv_salt_held(index) != Some(*salt) {
                return Err(io::Error::other("tpm: the salt index does not read back what was written"));
            }
            Ok(())
        }

        /// A chip that holds no salt has one minted in the first index (defined, filled from GetRandom) and read back, so two asks agree.
        #[allow(dead_code)]
        pub(super) fn nv_salt_mint() -> io::Result<[u8; 32]> {
            tpm_nv_define(NV_SALT_INDEX, 32)?;
            let fresh = tpm_random(32)?;
            tpm_nv_write(NV_SALT_INDEX, &fresh)?;
            nv_salt_held(NV_SALT_INDEX).ok_or_else(|| io::Error::other("tpm: the salt index does not read back after its mint"))
        }

        /// THE NV PROBE (2026-12-02): may a user process keep a destroyable salt in this chip's NV storage under the storage hierarchy's empty authorization? Define 32 bytes at [`NV_PROBE_INDEX`], write 32 chip-random bytes, read them back, undefine, and report each step with the chip's response code; a leftover index from an earlier run is undefined first. Nothing stays in the chip after it.
        pub fn tpm_nv_probe() -> String {
            let mut out = String::new();
            let mut say = |line: String| {
                out.push_str(&line);
                out.push('\n');
            };
            let open = match Chip::open() {
                Ok(_) => "the chip opens",
                Err(e) => {
                    say(format!("tpm: no chip for this process ({e})"));
                    return out;
                }
            };
            say(open.to_string());
            match tpm_random(32) {
                Ok(r) => say(format!("GetRandom 32: ok ({} bytes)", r.len())),
                Err(e) => say(format!("GetRandom 32: {e}")),
            }
            // A probe index left behind by a run that died midway is cleared first; an absent index answers with a handle error, which is the expected answer here.
            match tpm_nv_undefine(NV_PROBE_INDEX) {
                Ok(()) => say("UndefineSpace (leftover): removed an index an earlier run left".to_string()),
                Err(e) => say(format!("UndefineSpace (leftover): {e} (expected when none was left)")),
            }
            match tpm_nv_define(NV_PROBE_INDEX, 32) {
                Ok(()) => say("DefineSpace 32 bytes under the storage hierarchy, empty auth: ok".to_string()),
                Err(e) => {
                    say(format!("DefineSpace: {e}"));
                    say("verdict: NV is NOT open to this process; the salt on this platform needs another home".to_string());
                    return out;
                }
            }
            let salt: Vec<u8> = match tpm_random(32) {
                Ok(r) if r.len() == 32 => r,
                _ => (0u8..32).collect(),
            };
            let mut wrote = false;
            match tpm_nv_write(NV_PROBE_INDEX, &salt) {
                Ok(()) => {
                    wrote = true;
                    say("NV_Write 32 bytes: ok".to_string());
                }
                Err(e) => say(format!("NV_Write: {e}")),
            }
            if wrote {
                match tpm_nv_read(NV_PROBE_INDEX, 32) {
                    Ok(back) if back == salt => say("NV_Read 32 bytes: ok, the bytes written came back".to_string()),
                    Ok(back) => say(format!("NV_Read: {} bytes came back and they differ from what was written", back.len())),
                    Err(e) => say(format!("NV_Read: {e}")),
                }
            }
            match tpm_nv_undefine(NV_PROBE_INDEX) {
                Ok(()) => say("UndefineSpace: ok, nothing of the probe stays in the chip".to_string()),
                Err(e) => say(format!("UndefineSpace: {e} (the probe index may still be defined)")),
            }
            match tpm_nv_read(NV_PROBE_INDEX, 32) {
                Ok(_) => say("NV_Read after undefine: the bytes STILL read (unexpected)".to_string()),
                Err(e) => say(format!("NV_Read after undefine: {e} (expected: the index is gone)")),
            }
            say(if wrote { "verdict: NV holds a destroyable salt for this process on this machine".to_string() } else { "verdict: NV defines but does not write for this process".to_string() });
            out
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            /// The command's header, hierarchy, session and template fields sit exactly where Part 3 puts them; the sizes agree with the bytes that follow.
            #[test]
            fn ek_command_is_well_formed() {
                let cmd = create_primary_ek_command();
                assert_eq!(&cmd[..2], &ST_SESSIONS.to_be_bytes());
                assert_eq!(u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize, cmd.len());
                assert_eq!(&cmd[6..10], &CC_CREATE_PRIMARY.to_be_bytes());
                assert_eq!(&cmd[10..14], &RH_ENDORSEMENT.to_be_bytes());
                assert_eq!(&cmd[14..18], &9u32.to_be_bytes());
                assert_eq!(&cmd[18..22], &RS_PW.to_be_bytes());
                // inSensitive at 27: size 4 then four zero bytes; inPublic size follows at 33.
                assert_eq!(&cmd[27..29], &4u16.to_be_bytes());
                let public_len = u16::from_be_bytes([cmd[33], cmd[34]]) as usize;
                assert_eq!(&cmd[35..37], &ALG_RSA.to_be_bytes());
                assert_eq!(&cmd[39..43], &EK_ATTRIBUTES.to_be_bytes());
                // Template: 2 type + 2 nameAlg + 4 attributes + 2 + 32 policy + 2 + 2 + 2 + 2 + 2 + 4 parms + 2 + 256 unique.
                assert_eq!(public_len, 2 + 2 + 4 + 2 + 32 + 2 + 2 + 2 + 2 + 2 + 4 + 2 + 256);
                assert_eq!(cmd.len(), 35 + public_len + 2 + 4);
            }

            /// Each NV command's header length agrees with its bytes, its code is the one Part 3 names, and the storage hierarchy opens every owner-authorized one with the password session.
            #[test]
            fn nv_commands_are_well_formed() {
                for (cmd, cc) in [
                    (nv_define_command(0x0150_0001, 32), CC_NV_DEFINE_SPACE),
                    (nv_write_command(0x0150_0001, &[7u8; 32]), CC_NV_WRITE),
                    (nv_read_command(0x0150_0001, 32), CC_NV_READ),
                    (nv_undefine_command(0x0150_0001), CC_NV_UNDEFINE_SPACE),
                ] {
                    assert_eq!(&cmd[..2], &ST_SESSIONS.to_be_bytes());
                    assert_eq!(u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize, cmd.len());
                    assert_eq!(&cmd[6..10], &cc.to_be_bytes());
                    assert_eq!(&cmd[10..14], &RH_OWNER.to_be_bytes());
                }
                let define = nv_define_command(0x0150_0001, 32);
                // After the handle: the 9-byte session (size 4 + 9), the empty auth (2), then the TPM2B_NV_PUBLIC of 14 bytes.
                assert_eq!(&define[14..18], &9u32.to_be_bytes());
                assert_eq!(&define[27..29], &0u16.to_be_bytes());
                assert_eq!(&define[29..31], &14u16.to_be_bytes());
                assert_eq!(&define[31..35], &0x0150_0001u32.to_be_bytes());
                assert_eq!(&define[37..41], &NV_ATTRIBUTES.to_be_bytes());
                assert_eq!(&define[43..45], &32u16.to_be_bytes());
                let random = get_random_command(32);
                assert_eq!(&random[..2], &ST_NO_SESSIONS.to_be_bytes());
                assert_eq!(random.len(), 12);
            }

            /// The keyed-hash template and the HMAC command sit where Part 3 puts them; a digest response of the wrong size is refused.
            #[test]
            fn hmac_commands_are_well_formed() {
                let cmd = create_primary_hmac_command();
                assert_eq!(u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize, cmd.len());
                let public_len = u16::from_be_bytes([cmd[33], cmd[34]]) as usize;
                assert_eq!(&cmd[35..37], &ALG_KEYEDHASH.to_be_bytes());
                assert_eq!(&cmd[39..43], &HMAC_ATTRIBUTES.to_be_bytes());
                // Template: 2 type + 2 nameAlg + 4 attributes + 2 + 32 policy + 2 scheme + 2 hash + 2 empty unique.
                assert_eq!(public_len, 2 + 2 + 4 + 2 + 32 + 2 + 2 + 2);
                let h = hmac_command(0x8000_0002, b"abc");
                assert_eq!(&h[6..10], &CC_HMAC.to_be_bytes());
                assert_eq!(&h[10..14], &0x8000_0002u32.to_be_bytes());
                assert_eq!(&h[27..29], &3u16.to_be_bytes());
                assert_eq!(&h[29..32], b"abc");
                assert_eq!(&h[32..34], &ALG_SHA256.to_be_bytes());
                assert_eq!(u32::from_be_bytes([h[2], h[3], h[4], h[5]]) as usize, h.len());
                let mut resp = vec![0u8; 14];
                resp.extend_from_slice(&31u16.to_be_bytes());
                resp.extend_from_slice(&[1u8; 32]);
                assert!(parse_hmac(&resp).is_err(), "a 31-byte digest must be refused");
                resp[14..16].copy_from_slice(&32u16.to_be_bytes());
                assert_eq!(parse_hmac(&resp).expect("digest"), [1u8; 32]);
            }

            /// A response shorter than its own outPublic size is refused, and a well-formed one yields the handle and the size-prefixed public.
            #[test]
            fn create_primary_response_parses_or_refuses() {
                let mut resp = vec![0u8; 18];
                resp[..2].copy_from_slice(&ST_SESSIONS.to_be_bytes());
                resp[10..14].copy_from_slice(&0x8000_0001u32.to_be_bytes());
                resp.extend_from_slice(&3u16.to_be_bytes());
                resp.extend_from_slice(&[7, 8]);
                assert!(parse_create_primary(&resp).is_err(), "a short outPublic must be refused");
                resp.push(9);
                let (handle, public) = parse_create_primary(&resp).expect("whole");
                assert_eq!(handle, 0x8000_0001);
                assert_eq!(public, vec![0, 3, 7, 8, 9]);
            }
        }
    }

    /// Read once a process: the MachineGuid cannot change under a running process and any local code can read it, so the cache holds nothing secret.
    /// Every read spawned `reg.exe`, and a console window flashed for each from a GUI app (2026-11-25: 8 to 12 s of them before Photon showed on a new Windows device, papers_root reading it again on every fingerprint).
    #[cfg(target_os = "windows")]
    pub fn machine_identity() -> io::Result<Vec<u8>> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        static READ: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        if let Some(id) = READ.get() {
            return Ok(id.clone());
        }
        let output = Command::new("reg")
            .args([
                "query",
                "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        // Only a read that succeeded is kept: a failed one is asked again next time.
        if output.status.success() {
            let _ = READ.set(output.stdout.clone());
        }
        Ok(output.stdout)
    }

    /// CreateProcess's flag for a console tool run from a GUI process: no console window.
    #[cfg(target_os = "windows")]
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[cfg(target_os = "macos")]
    pub fn machine_fingerprint() -> io::Result<Vec<u8>> {
        use std::process::Command;
        // Extract ONLY IOPlatformUUID; the full ioreg block carries dynamic fields (addresses, timestamps) that change run to run.
        let output = Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(start) = line.rfind('"') {
                    if let Some(end) = line[..start].rfind('"') {
                        let uuid = &line[end + 1..start];
                        if uuid.len() > 8 {
                            return Ok(uuid.as_bytes().to_vec());
                        }
                    }
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "IOPlatformUUID not found",
        ))
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos",
        target_os = "android"
    )))]
    pub fn machine_fingerprint() -> io::Result<Vec<u8>> {
        if let Ok(hostid) = std::fs::read("/etc/hostid") {
            return Ok(hostid);
        }
        Ok(std::fs::read("/etc/hostname").unwrap_or_else(|_| b"unknown".to_vec()))
    }

    /// Android: the root the app selected with [`android_select_root`], read fresh each call.
    /// Widevine's device ID ‖ the APK signing certificate ‖ `ANDROID_ID` is the key root (Nick 2026-11-02); the first two name the device for good ([`android_plate`]), the third keeps the key secret from other apps and rotates it on a wipe.
    /// ANDROID ROOT CONVERSION PIN, MIGRATION-EXPIRES: 2027-02-01: a vault founded under the `ANDROID_ID` root keeps that root until converted, so the legacy source stays selectable for thirty versions after v138.
    #[cfg(target_os = "android")]
    pub fn machine_fingerprint() -> io::Result<Vec<u8>> {
        match android::selected_root()? {
            AndroidRoot::Widevine => android::widevine_root(),
            AndroidRoot::LegacyAndroidId => android::android_id(),
        }
    }

    /// Which source feeds `device_secret` on Android.
    #[cfg(target_os = "android")]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum AndroidRoot {
        /// Widevine `deviceUniqueId` ‖ APK signing certificate ‖ `ANDROID_ID`: the plate part names the device thru a wipe, the `ANDROID_ID` part keeps the key per signer and rotates it on a wipe.
        Widevine,
        /// `Settings.Secure.ANDROID_ID`: the root every Android vault was founded under before v139. Conversion pin, MIGRATION-EXPIRES: 2027-02-01.
        LegacyAndroidId,
    }

    #[cfg(target_os = "android")]
    pub use android::{android_id, android_init, android_plate, android_root, android_select_root, signing_cert, widevine_id, widevine_root, widevine_root_parts, Widevine};

    // NEEDS ON-DEVICE TEST: this path only compiles under an android target and only runs on a device — it has NOT been executed. JNI calls target jni 0.21. The app `Context` is fetched via `ActivityThread.currentApplication()` so no Java-side change is needed; the only thing the app must do is hand tohu the JavaVM once via [`android_init`] (from its `JNI_OnLoad`). Build the APK to compile-verify before relying on it.
    #[cfg(target_os = "android")]
    mod android {
        use jni::objects::{JByteArray, JObject, JObjectArray, JString, JValue};
        use jni::{AttachGuard, JNIEnv, JavaVM};
        use std::io;
        use std::string::{String, ToString};
        use std::sync::OnceLock;
        use std::vec::Vec;

        static VM: OnceLock<JavaVM> = OnceLock::new();
        static ROOT: OnceLock<super::AndroidRoot> = OnceLock::new();

        /// Hand tohu the `JavaVM` once at startup (call from the app's `JNI_OnLoad`, where the vm is handed to you). Required for [`super::machine_fingerprint`] on Android — the app `Context` is then resolved internally via `ActivityThread.currentApplication()`. First call wins.
        pub fn android_init(vm: JavaVM) {
            let _ = VM.set(vm);
        }

        /// Choose the root once, before any derivation: the app looks for its device vault under each candidate and keeps the one that opens it (a fresh device gets Widevine).
        /// First call wins, so every later `device_secret()` in the process, the session capsules included, follows the same choice.
        pub fn android_select_root(root: super::AndroidRoot) {
            let _ = ROOT.set(root);
        }

        /// The root selected for this process, if the app has chosen yet.
        pub fn android_root() -> Option<super::AndroidRoot> {
            ROOT.get().copied()
        }

        pub(super) fn selected_root() -> io::Result<super::AndroidRoot> {
            ROOT.get().copied().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "tohu::device::android_select_root must be called before machine_fingerprint on Android",
                )
            })
        }

        /// The Widevine root, the KEY: `deviceUniqueId` ‖ the APK signing certificate's DER ‖ `ANDROID_ID`.
        /// The Widevine ID is readable by every app on the device (tested 2026-11-02), so on its own any app could compute this app's device secret; `ANDROID_ID` is scoped per signing key, so folding it in keeps the key secret from other apps. It also rotates on a factory wipe, so the key does too, and the owner pairs the wiped phone again as before.
        /// The device itself is named by [`android_plate`], which has no `ANDROID_ID` in it and survives the wipe: the car keeps its plate, the key stays in the owner's pocket (Nick 2026-11-02).
        /// The error is an error: a transient CDM failure must never flip a device onto a different root, so nothing here falls back.
        pub fn widevine_root() -> io::Result<Vec<u8>> {
            let (mut root, cert, android_id) = widevine_root_parts()?;
            root.extend_from_slice(&cert);
            root.extend_from_slice(&android_id);
            Ok(root)
        }

        /// The three parts of [`widevine_root`] apart: the Widevine device ID, the signing certificate, and `ANDROID_ID`.
        pub fn widevine_root_parts() -> io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
            Ok((widevine_id()?.device_unique_id, signing_cert()?, android_id()?))
        }

        /// The PLATE: `BLAKE3(deviceUniqueId ‖ signing certificate)`, the stable public name of this device for this app family. It survives a factory wipe and an OS reinstall; only a logic board swap changes it.
        /// Published beside the device key so a fleet or the phonebook can recognise a wiped device that comes back under a new key, and refuse a plate reported stolen. A reported value, like every root until PIPE.
        pub fn android_plate() -> io::Result<[u8; 32]> {
            let (id, cert, _) = widevine_root_parts()?;
            Ok(*blake3::hash(&[id, cert].concat()).as_bytes())
        }

        /// `Settings.Secure.getString(ActivityThread.currentApplication().getContentResolver(), "android_id")`.
        /// The legacy root: per (device, user, signing key), 64 bits, and reset by a factory wipe. ANDROID ROOT CONVERSION PIN, MIGRATION-EXPIRES: 2027-02-01.
        pub fn android_id() -> io::Result<Vec<u8>> {
            let mut env = attach()?;
            let app = app_context(&mut env)?;
            let resolver = env
                .call_method(
                    &app,
                    "getContentResolver",
                    "()Landroid/content/ContentResolver;",
                    &[],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let name = env.new_string("android_id").map_err(|e| jerr(&mut env, e))?;
            let value = env
                .call_static_method(
                    "android/provider/Settings$Secure",
                    "getString",
                    "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(&resolver), JValue::Object(&name)],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let s: String = env.get_string(&JString::from(value)).map_err(|e| jerr(&mut env, e))?.into();
            Ok(s.into_bytes())
        }

        /// What the Widevine CDM reports about this device, read locally from the TEE with no permission and no network (docs/oracle-hardening.md).
        pub struct Widevine {
            /// `MediaDrm.PROPERTY_DEVICE_UNIQUE_ID`: the device credential's identifier, burned in at manufacture and expected to survive a factory reset.
            pub device_unique_id: Vec<u8>,
            /// `L1` (TEE-backed) or `L3` (software).
            pub security_level: String,
            /// The CDM version string.
            pub version: String,
        }

        /// Read the Widevine device identity: `new MediaDrm(WIDEVINE_UUID)`, three property reads, `close()`.
        /// No session is opened, so the provisioning round trip that a license session needs never happens.
        /// A device without Widevine throws `UnsupportedSchemeException` from the constructor and lands here as an error.
        pub fn widevine_id() -> io::Result<Widevine> {
            let mut env = attach()?;
            // edef8ba9-79d6-4ace-a3c8-27dcd51d21ed, the Widevine DRM scheme UUID, as the two halves `java.util.UUID(long, long)` takes.
            let uuid = env
                .new_object(
                    "java/util/UUID",
                    "(JJ)V",
                    &[
                        JValue::Long(0xEDEF8BA979D64ACEu64 as i64),
                        JValue::Long(0xA3C827DCD51D21EDu64 as i64),
                    ],
                )
                .map_err(|e| jerr(&mut env, e))?;
            let drm = env
                .new_object(
                    "android/media/MediaDrm",
                    "(Ljava/util/UUID;)V",
                    &[JValue::Object(&uuid)],
                )
                .map_err(|e| jerr(&mut env, e))?;
            let read = (|| -> io::Result<Widevine> {
                let name = env.new_string("deviceUniqueId").map_err(|e| jerr(&mut env, e))?;
                let id = env
                    .call_method(
                        &drm,
                        "getPropertyByteArray",
                        "(Ljava/lang/String;)[B",
                        &[JValue::Object(&name)],
                    )
                    .and_then(|v| v.l())
                    .map_err(|e| jerr(&mut env, e))?;
                let device_unique_id = env
                    .convert_byte_array(JByteArray::from(id))
                    .map_err(|e| jerr(&mut env, e))?;
                let security_level = property_string(&mut env, &drm, "securityLevel")?;
                let version = property_string(&mut env, &drm, "version")?;
                Ok(Widevine { device_unique_id, security_level, version })
            })();
            // Release the CDM instance whether or not the reads succeeded; the error of the reads is the one worth reporting.
            let closed = env.call_method(&drm, "close", "()V", &[]).map_err(|e| jerr(&mut env, e));
            let out = read?;
            closed?;
            Ok(out)
        }

        /// The DER bytes of the certificate this APK was signed with: `getPackageInfo(package, GET_SIGNING_CERTIFICATES).signingInfo.getApkContentsSigners()[0].toByteArray()`.
        /// Every app in the family signs with the same key, so a plate folded with this is one value across them and another value for anyone else's build.
        pub fn signing_cert() -> io::Result<Vec<u8>> {
            let mut env = attach()?;
            let app = app_context(&mut env)?;
            let pm = env
                .call_method(
                    &app,
                    "getPackageManager",
                    "()Landroid/content/pm/PackageManager;",
                    &[],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let package = env
                .call_method(&app, "getPackageName", "()Ljava/lang/String;", &[])
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            // PackageManager.GET_SIGNING_CERTIFICATES.
            let flags = JValue::Int(1 << 27);
            let info = env
                .call_method(
                    &pm,
                    "getPackageInfo",
                    "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
                    &[JValue::Object(&package), flags],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let signing = env
                .get_field(&info, "signingInfo", "Landroid/content/pm/SigningInfo;")
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let signers = env
                .call_method(
                    &signing,
                    "getApkContentsSigners",
                    "()[Landroid/content/pm/Signature;",
                    &[],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            let signers = JObjectArray::from(signers);
            // An installed APK always carries at least one signer, so element 0 exists.
            let first = env
                .get_object_array_element(&signers, 0)
                .map_err(|e| jerr(&mut env, e))?;
            let der = env
                .call_method(&first, "toByteArray", "()[B", &[])
                .and_then(|v| v.l())
                .map_err(|e| jerr(&mut env, e))?;
            env.convert_byte_array(JByteArray::from(der)).map_err(|e| jerr(&mut env, e))
        }

        fn property_string(env: &mut JNIEnv, drm: &JObject, name: &str) -> io::Result<String> {
            let name = env.new_string(name).map_err(|e| jerr(env, e))?;
            let value = env
                .call_method(
                    drm,
                    "getPropertyString",
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(&name)],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(env, e))?;
            Ok(env.get_string(&JString::from(value)).map_err(|e| jerr(env, e))?.into())
        }

        fn attach() -> io::Result<AttachGuard<'static>> {
            let vm = VM.get().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "tohu::device::android_init(vm) must be called (from JNI_OnLoad) before machine_fingerprint on Android",
                )
            })?;
            vm.attach_current_thread().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
        }

        /// The salt key's alias in the app's Android Keystore; versioned like every context in the crate.
        pub(super) const SALT_KEY: &str = "tohu.vault-salt.v0";
        /// The second copy's key ([`super::chip_salt_kept`]).
        pub(super) const SALT_KEY_SECOND: &str = "tohu.vault-salt.second.v0";
        /// What a salt key MACs: a fixed label, so the same secret comes back while the key exists and none after it is deleted.
        const SALT_LABEL: &[u8] = b"tohu.vault-salt.v0:label";
        /// `KeyProperties.PURPOSE_SIGN`: the purpose an HMAC key is made for.
        const PURPOSE_SIGN: i32 = 4;

        /// `KeyStore.getInstance("AndroidKeyStore")`, loaded.
        fn keystore<'a>(env: &mut JNIEnv<'a>) -> io::Result<JObject<'a>> {
            let kind = env.new_string("AndroidKeyStore").map_err(|e| jerr(env, e))?;
            let ks = env
                .call_static_method("java/security/KeyStore", "getInstance", "(Ljava/lang/String;)Ljava/security/KeyStore;", &[JValue::Object(&kind)])
                .and_then(|v| v.l())
                .map_err(|e| jerr(env, e))?;
            env.call_method(&ks, "load", "(Ljava/security/KeyStore$LoadStoreParameter;)V", &[JValue::Object(&JObject::null())]).map_err(|e| jerr(env, e))?;
            Ok(ks)
        }

        /// The key `alias` holds, or a null object when the keystore has none of that name.
        fn keystore_key<'a>(env: &mut JNIEnv<'a>, alias: &str) -> io::Result<JObject<'a>> {
            let ks = keystore(env)?;
            let name = env.new_string(alias).map_err(|e| jerr(env, e))?;
            env.call_method(&ks, "getKey", "(Ljava/lang/String;[C)Ljava/security/Key;", &[JValue::Object(&name), JValue::Object(&JObject::null())]).and_then(|v| v.l()).map_err(|e| jerr(env, e))
        }

        /// The secret a salt key gives: the hash of its HMAC-SHA256 over the fixed label, computed in the chip.
        fn keystore_secret(env: &mut JNIEnv, key: &JObject) -> io::Result<[u8; 32]> {
            let alg = env.new_string("HmacSHA256").map_err(|e| jerr(env, e))?;
            let mac = env
                .call_static_method("javax/crypto/Mac", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Mac;", &[JValue::Object(&alg)])
                .and_then(|v| v.l())
                .map_err(|e| jerr(env, e))?;
            env.call_method(&mac, "init", "(Ljava/security/Key;)V", &[JValue::Object(key)]).map_err(|e| jerr(env, e))?;
            let label = env.byte_array_from_slice(SALT_LABEL).map_err(|e| jerr(env, e))?;
            let out = env.call_method(&mac, "doFinal", "([B)[B", &[JValue::Object(&label)]).and_then(|v| v.l()).map_err(|e| jerr(env, e))?;
            let tag = env.convert_byte_array(JByteArray::from(out)).map_err(|e| jerr(env, e))?;
            Ok(blake3::derive_key("tohu vault salt android keystore v0", &tag))
        }

        /// Make the HMAC key `alias` in the Android Keystore, in StrongBox when `strongbox`.
        fn keystore_make(env: &mut JNIEnv, alias: &str, strongbox: bool) -> io::Result<()> {
            let name = env.new_string(alias).map_err(|e| jerr(env, e))?;
            let builder = env
                .new_object("android/security/keystore/KeyGenParameterSpec$Builder", "(Ljava/lang/String;I)V", &[JValue::Object(&name), JValue::Int(PURPOSE_SIGN)])
                .map_err(|e| jerr(env, e))?;
            if strongbox {
                env.call_method(&builder, "setIsStrongBoxBacked", "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;", &[JValue::Bool(1)]).map_err(|e| jerr(env, e))?;
            }
            let spec = env.call_method(&builder, "build", "()Landroid/security/keystore/KeyGenParameterSpec;", &[]).and_then(|v| v.l()).map_err(|e| jerr(env, e))?;
            let alg = env.new_string("HmacSHA256").map_err(|e| jerr(env, e))?;
            let provider = env.new_string("AndroidKeyStore").map_err(|e| jerr(env, e))?;
            let generator = env
                .call_static_method("javax/crypto/KeyGenerator", "getInstance", "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;", &[JValue::Object(&alg), JValue::Object(&provider)])
                .and_then(|v| v.l())
                .map_err(|e| jerr(env, e))?;
            env.call_method(&generator, "init", "(Ljava/security/spec/AlgorithmParameterSpec;)V", &[JValue::Object(&spec)]).map_err(|e| jerr(env, e))?;
            env.call_method(&generator, "generateKey", "()Ljavax/crypto/SecretKey;", &[]).map_err(|e| jerr(env, e))?;
            Ok(())
        }

        /// The secret of the key `alias` as it stands: None when the keystore has no such key, or has one that no longer answers (the caller makes it again).
        pub(super) fn keystore_salt_held(alias: &str) -> Option<[u8; 32]> {
            let mut env = attach().ok()?;
            let key = keystore_key(&mut env, alias).ok()?;
            if key.is_null() {
                return None;
            }
            keystore_secret(&mut env, &key).ok()
        }

        /// The secret of the key `alias`, the key made first when it is absent or no longer answers: in StrongBox where the device has one, else in the TEE-backed keystore.
        /// A key made again has a new secret; the caller wraps the salt under it afresh.
        pub(super) fn keystore_salt(alias: &str) -> io::Result<[u8; 32]> {
            if let Some(secret) = keystore_salt_held(alias) {
                return Ok(secret);
            }
            let mut env = attach()?;
            // A key that stands but does not answer is in the way of the new one's name.
            let _ = delete_entry(&mut env, alias);
            // A device without StrongBox throws StrongBoxUnavailableException from generateKey, and one below API 28 has no such setter: either way the TEE-backed keystore is asked next.
            if keystore_make(&mut env, alias, true).is_err() {
                let _ = delete_entry(&mut env, alias);
                keystore_make(&mut env, alias, false)?;
            }
            let key = keystore_key(&mut env, alias)?;
            if key.is_null() {
                return Err(io::Error::other("the Android Keystore made the salt key and holds none of its name"));
            }
            let secret = keystore_secret(&mut env, &key)?;
            // The salt is only as good as the key's answer is the same every time: asked twice before anything is sealed under it.
            if keystore_secret(&mut env, &key)? != secret {
                return Err(io::Error::other("the Android Keystore gave two answers for one key and label"));
            }
            Ok(secret)
        }

        fn delete_entry(env: &mut JNIEnv, alias: &str) -> io::Result<()> {
            let ks = keystore(env)?;
            let name = env.new_string(alias).map_err(|e| jerr(env, e))?;
            env.call_method(&ks, "deleteEntry", "(Ljava/lang/String;)V", &[JValue::Object(&name)]).map_err(|e| jerr(env, e))?;
            Ok(())
        }

        /// Delete the key `alias` from the Android Keystore; a key already gone is not an error.
        pub(super) fn keystore_salt_destroy(alias: &str) -> io::Result<()> {
            let mut env = attach()?;
            delete_entry(&mut env, alias)
        }

        /// The Application context without a Java-side handoff.
        fn app_context<'a>(env: &mut JNIEnv<'a>) -> io::Result<JObject<'a>> {
            let app = env
                .call_static_method(
                    "android/app/ActivityThread",
                    "currentApplication",
                    "()Landroid/app/Application;",
                    &[],
                )
                .and_then(|v| v.l())
                .map_err(|e| jerr(env, e))?;
            if app.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "ActivityThread.currentApplication() returned null (called before Application onCreate?)",
                ));
            }
            Ok(app)
        }

        /// Turn a JNI failure into an io::Error, carrying the Java exception's text when one is pending and clearing it so the thread can return to Java.
        fn jerr(env: &mut JNIEnv, e: jni::errors::Error) -> io::Error {
            let text = match e {
                jni::errors::Error::JavaException => match env.exception_occurred() {
                    Ok(t) => {
                        let _ = env.exception_clear();
                        env.call_method(&t, "toString", "()Ljava/lang/String;", &[])
                            .and_then(|v| v.l())
                            .and_then(|s| env.get_string(&JString::from(s)).map(String::from))
                            .unwrap_or_else(|_| "Java exception".to_string())
                    }
                    Err(_) => "Java exception".to_string(),
                },
                e => e.to_string(),
            };
            io::Error::new(io::ErrorKind::Other, text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_seed_nfc_equivalence() {
        let precomposed = handle_seed("café");
        let decomposed = handle_seed("cafe\u{0301}");
        assert_eq!(precomposed, decomposed, "NFC must collapse to same seed");
    }

    #[test]
    fn reboot_capsule_round_trips_and_rejects_tamper() {
        // Needs a readable device fingerprint; skip where the oracle is absent (CI sandboxes).
        if device::device_secret().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("tohu-rebtest-{}", std::process::id()));
        let path = dir.join("reboot_capsule");
        let s = SessionIdentity {
            identity_seed: [7u8; 32],
            vault_seed: [9u8; 32],
            handle_proof: [11u8; 32],
        };
        store_reboot_capsule(&s, &path).unwrap();
        let opened = load_reboot_capsule(&path).expect("same-device open");
        assert_eq!(opened.identity_seed, s.identity_seed);
        assert_eq!(opened.vault_seed, s.vault_seed);
        assert_eq!(opened.handle_proof, s.handle_proof);
        // Tamper a ciphertext byte → AEAD auth fails → None (caller falls through to typed attest).
        let mut bytes = std::fs::read(&path).unwrap();
        let n = bytes.len();
        bytes[n - 1] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();
        assert!(load_reboot_capsule(&path).is_none(), "tamper must not open");
        // Wrong magic → None.
        std::fs::write(&path, b"XXXXXXXXnonsense").unwrap();
        assert!(load_reboot_capsule(&path).is_none(), "bad magic must not open");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn handle_seed_distinguishes_case() {
        assert_ne!(handle_seed("Alice"), handle_seed("alice"), "NFC does not case-fold");
    }

    #[test]
    fn vault_path_name_app_separation() {
        let seed = handle_seed("alice");
        let device = [0x42u8; 32];
        let photon = vault_path_name("photon", &seed, &device);
        let lumis = vault_path_name("lumis", &seed, &device);
        assert_ne!(photon, lumis, "different app_ids must yield different paths");
    }

    #[test]
    fn vault_path_name_device_separation() {
        let seed = handle_seed("alice");
        let a = vault_path_name("photon", &seed, &[0x42u8; 32]);
        let b = vault_path_name("photon", &seed, &[0x43u8; 32]);
        assert_ne!(a, b, "different device_secrets must yield different paths");
    }

    #[test]
    fn vault_path_name_handle_separation() {
        let device = [0x42u8; 32];
        let a = vault_path_name("photon", &handle_seed("alice"), &device);
        let b = vault_path_name("photon", &handle_seed("bob"), &device);
        assert_ne!(a, b, "different handles must yield different paths");
    }

    #[test]
    fn vault_anchor_key_role_separation() {
        // Same inputs, different role → different output (vault-path vs vault-anchor)
        let seed = handle_seed("alice");
        let device = [0x42u8; 32];
        let path_bytes = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            URL_SAFE_NO_PAD.decode(vault_path_name("photon", &seed, &device)).unwrap()
        };
        let anchor = vault_anchor_key("photon", &seed, &device);
        assert_ne!(path_bytes.as_slice(), anchor.as_slice(), "different roles must derive different bytes");
    }

    #[test]
    fn vault_path_name_format() {
        let path = vault_path_name("photon", &handle_seed("alice"), &[0u8; 32]);
        assert_eq!(path.len(), 43, "32 bytes base64url no-pad → 43 chars");
        assert!(path.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    /// The papers on real hardware (needs a TPM this user may open, so ignored by default; `cargo test --features std -- --ignored papers`): the same answer twice, apart from the machine identity and from the chip's plain key root.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    #[ignore]
    fn papers_are_stable_and_their_own() {
        let a = device::papers_root().expect("papers");
        let b = device::papers_root().expect("papers again");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        assert_ne!(a, device::machine_identity().expect("machine identity"));
        assert_ne!(a.as_slice(), device::tpm_root().expect("tpm root").as_slice());
        assert_eq!(device::desktop_root(), device::DesktopRoot::Legacy);
    }

    /// Snapshot test: if any of these fail, the v0 derivation has shifted and every existing vault on every device is now unreachable. Either revert the change or bump to v1 with a coordinated stack migration.
    #[test]
    fn snapshot_v0() {
        let seed = handle_seed("alice");
        let device = [0xAAu8; 32];

        assert_eq!(
            hex::encode(seed),
            "e450d4112116ee2d7ee2388cfcf1b4ad39399be7e31b57839be0d9a8de0dbdde",
            "handle_seed(\"alice\") shifted",
        );
        assert_eq!(
            vault_path_name("photon", &seed, &device),
            "ak2ZJo3J5u7LII8RDplU-jmascCgevi5T24GvYvBW-Q",
            "vault_path_name shifted",
        );
        assert_eq!(
            hex::encode(vault_anchor_key("photon", &seed, &device)),
            "af52ecc6d9883732bacfcc9114a5938dd2d8e117fdcba037c8c3d500787b218f",
            "vault_anchor_key shifted",
        );
        assert_eq!(
            hex::encode(attest_with(&[0x11u8; 32], &device)),
            "7e3c1e1ad504a78f43181585b0f1c38ba21a2ffe3f7bd582020058e20efbe94f",
            "attest_with shifted",
        );
        assert_eq!(
            hex::encode(health_vector()),
            "0001010003000000000000000000000000000000000000000000000000000000",
            "health_vector shifted",
        );
    }

    #[test]
    fn health_decodes_software_state() {
        let h = decode_health(&health_vector());
        assert!(h.ready, "emulator is responsive");
        assert!(!h.hardware, "emulator must report NO hardware (drives Security posture)");
        assert_eq!(h.state, ChipState::Ora, "software emulation is operational (ORA), no silicon redundancy");
        assert_eq!(h.slots, 1, "software is a single slot");
        assert_eq!(h.rings_online, 0, "software has zero rings online");
    }

    #[test]
    fn health_decodes_hardware_flag() {
        // A future hardware vector with both flags set decodes as ready + hardware.
        let mut v = health_vector();
        v[1] |= HEALTH_FLAG_HARDWARE;
        let h = decode_health(&v);
        assert!(h.ready && h.hardware);
    }

    #[test]
    fn pipe_health_challenge_returns_health() {
        // The all-zeros challenge returns the health vector, NOT an attestation, and never touches the oracle.
        assert_eq!(
            pipe(&HEALTH_CHALLENGE).unwrap(),
            health_vector(),
            "all-zeros challenge must be the health check",
        );
    }

    #[test]
    fn attest_separation_and_determinism() {
        let device = [0x42u8; 32];
        let input = [0x11u8; 32];
        // Deterministic: same 256-bit input + secret → same 256-bit output.
        assert_eq!(
            attest_with(&input, &device),
            attest_with(&input, &device),
            "attest must be deterministic",
        );
        // Input sensitivity.
        assert_ne!(
            attest_with(&[0x01u8; 32], &device),
            attest_with(&[0x02u8; 32], &device),
            "different inputs must differ",
        );
        // Device binding.
        assert_ne!(
            attest_with(&input, &[0x42u8; 32]),
            attest_with(&input, &[0x43u8; 32]),
            "different device_secrets must differ",
        );
    }
}
