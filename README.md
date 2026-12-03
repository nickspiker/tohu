![tohu](tohu.webp)

# tohu

**Device identity for the passless app stack.**

*tohu* (תֹּהוּ, Hebrew): the formless — primordial void and chaos, randomness before it takes shape. *tohu* (Māori): a sign, a mark, a proof. The crate is the passage between the two senses: it takes the device's formless randomness — the high-entropy root the platform yields up (ANDROID_ID, machine-id, a firmware UUID) — and draws from it one stable **sign**: the keys and attestations this device answers with. Chaos in, a fixed mark out.

---

## Two layers

tohu is one small crate with two cleanly separated halves:

- **The device oracle** (`device`, `std` only) — reads the strongest device-bound fact each platform allows and returns it as a 32-byte `device_secret`. This is the part that varies by platform, and the only part hardware (PIPE) later replaces.
- **The frozen derivation** (`handle_seed`, `vault_path_name`, `vault_anchor_key`, `attest_with` — pure, `no_std`) — turns a handle plus a `device_secret` into per-app, per-handle, per-device material. `pipe` is the bitwise 256-in / 256-out interface hardware later replaces verbatim: non-zero challenge → attestation, all-zeros → health report. The version suffix (`v0`) is baked into every context string; bumping it is a coordinated migration across every app in the stack.

```text
  handle (any Unicode string)
    │  NFC normalize → BLAKE3
    ▼
  handle_seed (32 bytes)            device_secret (32 bytes, from `device`)
    │                                 │
    └──────────────┬──────────────────┘
                   ▼
   vault_path_name(app_id, handle_seed, device_secret) → 43-char base64url filename
   vault_anchor_key(app_id, handle_seed, device_secret) → 32-byte key
```

Every app in the stack (Photon, Lumis, …) embeds tohu, passes its own constant `app_id`, and derives material no other app or device can reproduce.

---

## The device oracle

`device_secret = BLAKE3(machine_fingerprint())`. The fingerprint per platform:

| Platform | Source | Notes |
|----------|--------|-------|
| Linux    | `/etc/machine-id` | per-install |
| Windows  | registry `MachineGuid` | per-install |
| macOS    | `IOPlatformUUID` | firmware — survives reinstall |
| Android  | Widevine `deviceUniqueId` ‖ APK signing certificate ‖ `ANDROID_ID` via JNI | key per-(device, app-signing-key), secret from other apps, rotates on a wipe; the plate `BLAKE3(deviceUniqueId ‖ certificate)` names the phone thru the wipe |
| other    | `/etc/hostid`, else `/etc/hostname` | best effort |

On Linux a second value sits beside the root: `device::tpm_plate()`, `BLAKE3` of the TPM 2.0 endorsement key's public half, derived by the chip from its factory seed on every call and flushed at once (raw TPM commands over `/dev/tpmrm0`, no C library). It survives an OS reinstall and a TPM clear. It is absent until the user is in the `tss` group, and absent changes nothing. Nothing derives from it yet (docs/oracle-hardening.md).

**Nothing here opens a socket.** Desktop reads a file or firmware fact; Android reads the Widevine device ID from the TEE over JNI, with no DRM session and so no provisioning round trip (verified in airplane mode on a Pixel 8 Pro, 2026-11-02). The crate's entire dependency list is `blake3`, `unicode-normalization`, `base64`, and `jni` (Android only) — none of which can reach the network. "tohu cannot exfiltrate your identity" is therefore something you can *verify by inspection*, not a promise you have to trust.

### Android

Android denies native code a stable hardware identifier, so the root lives behind Java APIs: `MediaDrm` for the Widevine device ID (burned in at manufacture, Google-issued but read with no Google in the loop), `PackageManager` for the signing certificate, and `Settings.Secure` for `ANDROID_ID`. The Widevine ID is readable by every app on the phone, so the key folds in `ANDROID_ID`, which Android scopes per signing key; the plate (`android_plate`) leaves it out and so survives a factory wipe while the key rotates. tohu reads both itself — hand it the `JavaVM` once from your `JNI_OnLoad`, select the root once with `android_select_root` (the app keeps whichever root its device vault was founded under; the legacy `ANDROID_ID` root stays selectable under a conversion pin until v168), and it resolves the application `Context` via `ActivityThread.currentApplication()` (no Java-side change required):

```rust
// in your #[no_mangle] JNI_OnLoad:
tohu::device::android_init(vm);
```

---

## Usage

```rust
let handle_seed = tohu::handle_seed("alice");
let device_secret = tohu::device::device_secret()?;            // platform oracle
let path = tohu::vault_path_name("photon", &handle_seed, &device_secret);
let key  = tohu::vault_anchor_key("photon", &handle_seed, &device_secret);

// PIPE / injected / test: skip the platform read, hash a value you already have
let device_secret = tohu::device::device_secret_from(&raw_bytes);
```

### `pipe` — the 256-in / 256-out interface

`pipe(challenge) -> [u8; 32]` is the narrow waist, deliberately **bitwise 256-in / 256-out** to match the PIPE wire exactly. It is **the one function hardware replaces**: swap its body for a real PIPE transaction and every caller is unchanged. The caller assembles whatever it wants bound to the device (signing identity, a challenge, a file hash) and hashes it to 32 bytes *first*; tohu only appends `device_secret` and never inspects the input or holds a key.

```rust
let challenge: [u8; 32] = blake3::hash(&assembled_payload).into();  // caller-side: domain, pubkey, payload → 256 bits
let proof = tohu::pipe(&challenge)?;                  // software emulation today; passes to PIPE silicon later
let proof = tohu::attest_with(&challenge, &device_secret);         // pure / no_std attest core
```

Today the attest path is `BLAKE3.derive_key("tohu-attest-v0", challenge ‖ device_secret)`; with PIPE present it's a pass-through to the chip. Either way the secret stays on the device.

### Health check — the all-zeros challenge

A challenge of all zeros ([`HEALTH_CHALLENGE`]) is reserved: `pipe` returns a **health report** instead of an attestation — no secret touched, no identity revealed. A real challenge is a BLAKE3 output, so it hits the sentinel only at 2⁻²⁵⁶ (never), which is what makes the overload safe.

```rust
let health = tohu::decode_health(&tohu::pipe(&tohu::HEALTH_CHALLENGE)?);
// software emulator → HealthState { ready: true, hardware: false, slots: 1, rings_online: 0 }
// "dead but responsive": no silicon, but the interface answers.
```

`hardware: false` is the bit an app keys its **Security** posture on — software root vs. hardware root — so the same health check that says "ready" today flips that posture to high the day a real PIPE answers, with no caller change.

---

## The handle (design)

`handle_seed(handle)` takes the handle as input but never says where it comes from or how every app on the device agrees on one. That gap — **one handle per device** (anti-sybil, keyed by `device_secret`), entered once and broadcast to every app via `tohu::handle()`, persisted to a device-encrypted slot or held session-only in the best volatile store each platform offers — is designed in [docs/handle.md](docs/handle.md). It's new `std` surface only; the frozen `v0` derivations are untouched.

---

## Uniqueness

`device_secret` carries exactly the oracle's entropy. The Widevine device ID is 256-bit. The legacy `ANDROID_ID` root was 64-bit, so an accidental two-device collision there is birthday-bound at ~5 billion installs (`√(2·2⁶⁴·ln 2)`) — more than every Android device on Earth. And the provided derivations (`vault_path_name` / `vault_anchor_key`) fold `handle_seed` in regardless, so identities separate by handle even then. Not a concern at realistic scale; the collision-free root is hardware.

---

## Status

`v0` — the derivation primitives are frozen (a snapshot test guards them: if any output shifts, every existing vault on every device becomes unreachable). The device oracle is an interim; the endgame is a hardware identity device, slotted in behind the same `device_secret` boundary with no change to callers. The root is deliberately ONE stable value per device, never salted per handle, randomised per install, rotated or kept in a keystore: that stability is the anti-sybil core, and it is what keeps a stolen device recognisable. What each platform offers beyond today's oracle, under those rules (nothing stored, one device one plate), is scoped in [docs/oracle-hardening.md](docs/oracle-hardening.md).

## Terminology

tohu is the software stand-in for PIPE's silicon identity, so it speaks the same vocabulary (full cross-stack glossary: `GLOSSARY.md` in the ferros repo).

- ***ira*** — the permanent device identity. In hardware the *ira* is begotten by the *whakaira* ceremony and burned write-once; here `device_secret` (`BLAKE3(machine_fingerprint())`) is its software stand-in — the same 32 bytes feed the same downstream derivation.
- ***wairua*** — the per-session secret. PIPE draws it from fresh entropy into a volatile register; tohu's stand-in is the per-boot key the session capsule seals under, derived from the kernel's boot id (Linux, and Android thru the platform), the boot session UUID (macOS) or a volatile registry key minted at the first launch after a boot (Windows, 2026-12-03): gone when the kernel goes, kept thru sleep and hibernate.
- ***whakaira*** — the owner-initiated genesis ceremony that begets the *ira* (PIPE only; tohu derives `device_secret` from the platform oracle instead).
- **`pipe`** — the bitwise 256-in / 256-out interface mirroring the PIPE wire: the all-zeros `HEALTH_CHALLENGE` returns a `HealthState`, any other challenge attests.
- **`ChipState`** — chip vitality on PIPE's two-bit scale: KORE (`00`, void) · WHARA (`01`, min quorum) · HARA (`10`, single-fault) · ORA (`11`, operational). NGARO (silent failure) is inferred from no response. Software emulation reports ORA with `hardware: false`.

---

## License

MIT OR Apache-2.0, at your option.
