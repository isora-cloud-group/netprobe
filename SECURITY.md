# Security Policy

- **Repository:** `isora-cloud-group/netprobe`
- **Security Operations:** `security@isora.com.co`
- **General Contact:** `contact@isora.com.co`
- **Revision:** `2.0.4`
- **Status:** Active

---

## 1. Supported Versions

| Version | Supported |
| :--- | :---: |
| `2.0.x` | :white_check_mark: |
| `1.9.x` | :x: *(breaking transit protocol upgrade in `2.0.0`)* |
| `<= 1.8.x` | :x: |

---

## 2. Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues. Send a detailed report to **`security@isora.com.co`** including:

- Affected version and OS environment.
- Steps to reproduce or proof of concept.
- Potential impact assessment.

---

## 3. Response Timeline

Voluntary, non-binding target response windows (no commercial SLA implied):

- **Initial acknowledgment:** within 3 business days.
- **Triage & assessment:** within 7 business days.
- **Fix & coordinated disclosure:** prioritized by severity.

---

## 4. In-Transit Encryption (`HKDF-SHA256` + `AES-256-GCM`)

Starting in **`v2.0.0`**, authenticated Client/Server HTTP communication replaces plaintext Bearer `GET` requests with an encrypted AEAD envelope over `POST /api/v1/status`:

- **Key Derivation:** A 256-bit (32-byte) symmetric key is derived from the shared token via **`HKDF-SHA256`** with Netprobe-specific domain separation (`salt = b"netprobe:transit:v2:salt"`, `info = b"netprobe:http-aead:aes-256-gcm:v2"`).
- **Authenticated Encryption (AEAD):** Every request and response JSON payload is encrypted using **`AES-256-GCM`** with a fresh **12-byte random nonce** (`os.urandom(12)`) and direction-/request-bound AAD (`b"POST:/api/v1/status"` for requests, `f"RESP:/api/v1/status:{req_jti}"` for responses), transmitted as Base64 `nonce` + `ciphertext`.
- **Anti-Replay Protection:** Every encrypted payload embeds a UTC timestamp (`_ts`) and random token (`_jti`). Requests outside the **±30-second** skew window or repeating a `(nonce, _jti)` pair within the server's bounded `ReplayGuard` cache are rejected with `HTTP 401`.
- **No Plaintext Token on the Wire:** `Authorization: Bearer` headers are never sent. Unencrypted `GET /api/v1/status` requests against authenticated servers are rejected with `HTTP 401`.
- **Symmetric Post-Quantum Resistance (256-bit):** Because confidentiality and key derivation rely exclusively on 256-bit symmetric primitives (`HKDF-SHA256` + `AES-256-GCM`) without RSA/ECDH key exchange, captured traffic retains ~128-bit effective post-quantum security against *Harvest Now, Decrypt Later* attacks (Grover's bound) assuming high-entropy shared tokens.

---

## 5. At-Rest Credential Storage Matrix

Remote tokens are **never** stored in plaintext inside `data/config.json`.

| Runtime Mode | Platform / Environment | Storage Backend | Machine Binding | Key Prefix |
| :--- | :--- | :--- | :---: | :--- |
| **Installed** | Windows (`%LOCALAPPDATA%\Netprobe` or `Program Files`) | **DPAPI** (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`) | Yes (OS user profile) | `enc:dpapi:` |
| **Installed** | Linux (GUI) / macOS | **OS Keyring** (Secret Service / GNOME Keyring / KWallet / Keychain) | Yes (OS vault) | `enc:keyring:` |
| **Installed** | Linux headless / SSH (no usable keyring) | **AES-256-GCM** + `HKDF-SHA256(data/.netprobe.key \| machine-id)` (`chmod 0600`) | Yes (`/etc/machine-id` or D-Bus ID) | `enc:mid:` |
| **Portable** | Any OS (`Remember = Yes`, after explicit warning) | **AES-256-GCM** + `HKDF-SHA256(data/.netprobe.key)` (`chmod 0600` on POSIX) | **No** | `enc:portable:` |
| **Any Mode** | `Remember = No` (default in UI) | **RAM only** (destination saved in `config.json`, `token_enc: ""`) | Session-only | *(none)* |

- **Anti-Downgrade & Copy Protection:** Machine-bound tokens (`enc:dpapi:`, `enc:keyring:`, `enc:mid:`) **never** fall back to portable decryption. If a folder is copied to another machine or user profile, decryption fails gracefully without crashing, clears the token in memory, and warns the user to re-enter it.
- **No Secret Leakage:** Decrypted tokens are never printed to logs, CSV exports, connection history, or exception messages.
- **Legacy Compatibility:** Unencrypted legacy tokens or `enc:v1:` tokens are detected cleanly and migrated out of plaintext on save.

---

## 6. Operational Security Guidelines & Residual Risks

- `netprobe` runs completely unprivileged, uses `shell=False` on all subprocesses, avoids `eval`/`exec`, and emits zero telemetry.
- Use `python -m netprobe --audit` (read-only, zero disk writes) or `--decompile <dir>` to verify AST/bytecode parity and SHA-256 checksums before deploying in restricted environments.
- Treat `data/logs/outages.csv`, `data/logs/connections_history.jsonl`, `data/.netprobe.key`, and `data/config.json` as internal operational artifacts; avoid committing them to public repositories.
- **Accepted Residual Risks:**
  - In **Portable Mode**, selecting `Remember = Yes` stores tokens encrypted only with the local `data/.netprobe.key`; anyone with read access to the complete portable directory can decrypt and reuse them.
  - On **Windows**, NTFS ACL inheritance relies on per-user `%LOCALAPPDATA%` isolation rather than POSIX `0600` mode bits.
  - **Authenticated Localhost IPC (`127.0.0.1`):** An attached TUI retrieves remote credentials over authenticated localhost IPC (`data/daemon.json`, `chmod 0600` on POSIX) to poll remote servers directly; processes running as the same OS user share this trust boundary.
  - Client/Server mode operates over plain HTTP wrapping AEAD envelopes; metadata such as IP addresses, ports, packet timing, and approximate payload lengths remain visible on the network.
  - Clock drift exceeding **±30 seconds** between client and server causes valid encrypted requests to be rejected (use NTP synchronization).
