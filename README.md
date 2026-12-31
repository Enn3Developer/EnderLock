# EnderLock

> Post-quantum hybrid TCP encryption & server authentication for GTNH servers (offline-mode and online-mode)

## AI Usage Disclaimer

Generative AI (LLM) was used in developing this mod, every AI contribution was marked as such in corresponding commits.

If you're turned off by this, then please skip over this mod.

## About

Minecraft 1.7.10 leaves offline-mode traffic completely in cleartext and protects online-mode traffic only with legacy
RSA-1024 and unauthenticated AES-128-CFB8 (no forward secrecy, no packet integrity, no server identity pinning).

EnderLock targets **Java 25+** (using native JDK 25 JCA APIs with zero external crypto dependencies) and replaces the
login handshake and TCP transport cipher for **both offline-mode and online-mode** servers with a modern post-quantum
hybrid suite:

- **Server Identity (TOFU / `known_hosts`)**: Persistent **ML-DSA-87** (FIPS 204 / NIST Level 5) keypair signing each
  ephemeral handshake.
- **Key Exchange (Perfect Forward Secrecy)**: Ephemeral hybrid **ML-KEM-1024** (FIPS 203 / NIST Level 5) + **X448**
  (448-bit ECDH, unaffected by <384-bit ECC deprecations, with RFC 7748 all-zero contributory check).
- **Key Derivation**: **HKDF-SHA-512** (JEP 510) bound to the full handshake transcript, deriving independent
  directional keys/IVs, a constant-time verified client confirmation tag, and a transcript-bound Mojang session secret.
- **Transport Encryption**: TLS-1.3-style **AES-256-GCM** AEAD record layer with directional keys, deterministic
  sequence-bound nonces, AAD authentication over sequence number and length, strict record bounds, and fail-closed
  error handling.
- **Online-Mode Compatibility**: Preserves Mojang account verification (`joinServer` / `hasJoinedServer`) bound to the
  post-quantum session secret while protecting the entire client↔server TCP channel with PQC + PFS + AEAD.
- **Downgrade Protection**: Fail-closed server side; client refuses plaintext and legacy vanilla RSA handshakes by
  default and never downgrades a host already pinned with `ML-DSA-87`.

## Requirements

- **Java 25+** on both client and server
- **UniMixins** (standard in GTNH)

## Installation

Simply drop the `.jar` mod file inside `mods/` on both the server and the client.

## Configuration

| Option                       | Side   | Default | Description                                                                                      |
|------------------------------|--------|---------|--------------------------------------------------------------------------------------------------|
| `enabled`                    | Server | `true`  | Enable post-quantum encryption for both offline-mode and online-mode logins                      |
| `loginTimeoutSeconds`        | Both   | `300`   | Login timeout in seconds while waiting on the fingerprint trust screen                           |
| `allowLegacyVanillaFallback` | Client | `false` | Allow falling back to vanilla RSA-1024 / plaintext on non-EnderLock servers (never for PQC pins) |

## FAQ

**Do I need this mod in the client?**
Yes, servers using EnderLock strictly require the post-quantum login protocol to prevent downgrade attacks.

**Does this mod authenticate clients?**
In `online-mode`, Mojang session authentication still verifies player accounts while EnderLock upgrades the channel to
post-quantum encryption and authenticates the server. In `offline-mode`, EnderLock authenticates servers, not clients;
for offline client auth check out [SeamlessAuth](https://github.com/lubinacourec/SeamlessAuth).

**What happens if I upgrade from EnderLock 1.x (RSA)?**
The server generates a new `ML-DSA-87` identity key (`config/enderlock/server_key_mldsa87.der` + `.pub.der`) and writes
its new fingerprint to `config/enderlock/server_fingerprint.txt`. Existing clients with an older RSA entry in
`known_hosts` will explicitly see a key-change prompt showing the old `RSA` pin vs the new `ML-DSA-87` fingerprint so
they can confirm the upgrade safely.
