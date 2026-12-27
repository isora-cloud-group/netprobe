"""Cryptographic primitives for Netprobe v2.0.0 (zero rich/textual imports).

Provides:
- Transit AEAD envelope encryption (HKDF-SHA256 + AES-256-GCM + UTC anti-replay).
- Multiplatform at-rest credential encryption matrix:
    * Installed / Windows: DPAPI (CryptProtectData / CryptUnprotectData)
    * Installed / macOS & Linux GUI: system keyring (Keychain / Secret Service / KWallet)
    * Installed / Linux headless fallback: AES-256-GCM bound to data/.netprobe.key + machine-id (chmod 0600)
    * Portable (explicit Remember): AES-256-GCM with local data/.netprobe.key only (chmod 0600)
    * Legacy read-only fallback: enc:v1: (PBKDF2-SHA256 + HMAC-SHA256)
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import math
import os
import secrets
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Envelope / storage prefixes
TRANSIT_VERSION = 2
TRANSIT_ALG = "HKDF-SHA256/AES-256-GCM"
_TRANSIT_SALT = b"netprobe:transit:v2:salt"
_TRANSIT_INFO = b"netprobe:http-aead:aes-256-gcm:v2"

_REST_MID_SALT = b"netprobe:rest-mid:v2:salt"
_REST_MID_INFO = b"netprobe:rest-mid:aes-256-gcm:v2"
_REST_PORTABLE_SALT = b"netprobe:rest-portable:v2:salt"
_REST_PORTABLE_INFO = b"netprobe:rest-portable:aes-256-gcm:v2"

_DPAPI_ENTROPY = b"netprobe:dpapi:v2"
_CRYPTPROTECT_UI_FORBIDDEN = 0x1

KEYRING_SERVICE = "netprobe.isora.tokens"

ENC_PREFIX_DPAPI = "enc:dpapi:"
ENC_PREFIX_KEYRING = "enc:keyring:"
ENC_PREFIX_MID = "enc:mid:"
ENC_PREFIX_PORTABLE = "enc:portable:"
ENC_PREFIX_V1 = "enc:v1:"
_PBKDF2_ITERS_V1 = 100_000

_KEY_FILE_LOCK = threading.Lock()
DEFAULT_MAX_SKEW_S = 30.0


class TransitAuthError(Exception):
    """Raised when transit AEAD authentication fails (never includes secret values)."""


class TransitReplayError(Exception):
    """Raised when a transit payload violates timestamp skew or nonce/jti replay checks."""


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    kdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return kdf.derive(ikm)


def derive_transit_key(token: str) -> bytes:
    """Derive a 256-bit (32-byte) symmetric key from the shared token via HKDF-SHA256."""
    if not isinstance(token, str) or not token:
        raise TransitAuthError("authentication failed")
    return _hkdf_sha256(token.encode("utf-8"), _TRANSIT_SALT, _TRANSIT_INFO, length=32)


class ReplayGuard:
    """Thread-safe bounded cache rejecting replayed (nonce, jti) pairs within TTL."""

    def __init__(self, max_entries: int = 4096, ttl_s: float = 60.0) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(16, int(max_entries))
        self._ttl_s = max(1.0, float(ttl_s))
        self._seen: OrderedDict[tuple[str, str], float] = OrderedDict()

    def check_and_record(self, nonce_b64: str, jti: str, now_ts: float) -> bool:
        """Return True if fresh and recorded; False if duplicate replay detected."""
        key = (nonce_b64, jti)
        cutoff = now_ts - self._ttl_s
        with self._lock:
            while self._seen:
                oldest_k, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break
            if key in self._seen:
                return False
            while len(self._seen) >= self._max_entries:
                self._seen.popitem(last=False)
            self._seen[key] = now_ts
            return True


def encrypt_transit_payload(
    payload: dict[str, Any],
    token: str,
    *,
    now_ts: float | None = None,
    aad: bytes = b"",
) -> dict[str, Any]:
    """Encrypt a JSON payload with HKDF-SHA256 + AES-256-GCM and a UTC anti-replay timestamp."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    key = derive_transit_key(token)
    ts = float(now_ts if now_ts is not None else time.time())
    body = dict(payload)
    body["_ts"] = ts
    body["_jti"] = secrets.token_urlsafe(12)
    plaintext = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad if aad else None)
    return {
        "v": TRANSIT_VERSION,
        "alg": TRANSIT_ALG,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_transit_payload(
    envelope: dict[str, Any],
    token: str,
    *,
    max_skew_s: float = DEFAULT_MAX_SKEW_S,
    now_ts: float | None = None,
    aad: bytes = b"",
    replay_cache: ReplayGuard | None = None,
) -> dict[str, Any]:
    """Decrypt and authenticate a v2 AEAD transit envelope with timestamp skew & replay checks.

    Returns the payload dict with '_ts' and '_jti' stripped (or '_req_jti' available via return_jti).
    """
    return _decrypt_transit_impl(
        envelope,
        token,
        max_skew_s=max_skew_s,
        now_ts=now_ts,
        aad=aad,
        replay_cache=replay_cache,
        return_jti=False,
    )[0]


def decrypt_transit_payload_with_jti(
    envelope: dict[str, Any],
    token: str,
    *,
    max_skew_s: float = DEFAULT_MAX_SKEW_S,
    now_ts: float | None = None,
    aad: bytes = b"",
    replay_cache: ReplayGuard | None = None,
) -> tuple[dict[str, Any], str]:
    """Decrypt a v2 AEAD transit envelope and return (payload, jti) for request-response binding."""
    return _decrypt_transit_impl(
        envelope,
        token,
        max_skew_s=max_skew_s,
        now_ts=now_ts,
        aad=aad,
        replay_cache=replay_cache,
        return_jti=True,
    )


def _decrypt_transit_impl(
    envelope: dict[str, Any],
    token: str,
    *,
    max_skew_s: float = DEFAULT_MAX_SKEW_S,
    now_ts: float | None = None,
    aad: bytes = b"",
    replay_cache: ReplayGuard | None = None,
    return_jti: bool = False,
) -> tuple[dict[str, Any], str]:
    """Validate and decrypt an AEAD transit envelope using HKDF-SHA256 + AES-256-GCM.

    Enforces strict envelope versioning (``v == 2``), ±``max_skew_s`` UTC timestamp
    anti-replay window, optional ``(nonce, _jti)`` replay protection, and AAD binding.

    Args:
        envelope: Parsed JSON envelope dictionary (``v``, ``n``, ``ct``).
        token: Shared Bearer token used to derive the 256-bit AEAD key.
        max_skew_s: Maximum allowed clock skew in seconds (default ``30.0``).
        now_ts: Optional reference UTC epoch timestamp (for deterministic tests).
        aad: Additional authenticated data bound to HTTP method/path or request JTI.
        replay_cache: Optional bounded ``ReplayGuard`` to reject replayed nonces/JTIs.
        return_jti: Whether the caller expects the extracted ``_jti`` string.

    Returns:
        Tuple of ``(decrypted_payload_dict, jti_string)``.

    Raises:
        TransitAuthError: If envelope format, version, AAD, or GCM tag fails.
        TransitReplayError: If timestamp skew exceeds ``max_skew_s`` or nonce/JTI repeats.
    """
    if not isinstance(envelope, dict):
        raise TransitAuthError("authentication failed")
    if type(envelope.get("v")) is not int or envelope.get("v") != TRANSIT_VERSION:
        raise TransitAuthError("authentication failed")
    if envelope.get("alg") != TRANSIT_ALG:
        raise TransitAuthError("authentication failed")
    nonce_b64 = envelope.get("nonce")
    ct_b64 = envelope.get("ciphertext")
    if not isinstance(nonce_b64, str) or not isinstance(ct_b64, str):
        raise TransitAuthError("authentication failed")
    try:
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        ct = base64.b64decode(ct_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise TransitAuthError("authentication failed") from None
    if len(nonce) != 12 or len(ct) < 16:
        raise TransitAuthError("authentication failed")

    key = derive_transit_key(token)
    try:
        pt = AESGCM(key).decrypt(nonce, ct, aad if aad else None)
    except (InvalidTag, ValueError):
        raise TransitAuthError("authentication failed") from None

    try:
        data = json.loads(pt.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise TransitAuthError("authentication failed") from None
    if not isinstance(data, dict):
        raise TransitAuthError("authentication failed")

    raw_ts = data.get("_ts")
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
        raise TransitReplayError("timestamp skew exceeded")
    try:
        ts_val = float(raw_ts)
    except OverflowError:
        raise TransitReplayError("timestamp skew exceeded") from None
    if not math.isfinite(ts_val):
        raise TransitReplayError("timestamp skew exceeded")

    ref_now = float(now_ts if now_ts is not None else time.time())
    if abs(ref_now - ts_val) > float(max_skew_s):
        raise TransitReplayError("timestamp skew exceeded")

    jti = data.get("_jti")
    if not isinstance(jti, str) or len(jti) < 12:
        raise TransitReplayError("invalid jti")
    if replay_cache is not None and not replay_cache.check_and_record(nonce_b64, jti, ref_now):
        raise TransitReplayError("replay detected")

    data.pop("_ts", None)
    data.pop("_jti", None)
    return data, (jti if return_jti else "")


# ---------------------------------------------------------------------------
# At-rest key management & multiplatform credential encryption matrix
# ---------------------------------------------------------------------------

def _enforce_posix_mode_600(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        if os.path.islink(path):
            return
        st = os.lstat(path)
        if (st.st_mode & 0o077) != 0:
            os.chmod(path, 0o600)
    except OSError:
        pass


def load_local_key_readonly(key_path: Path) -> bytes | None:
    """Load an existing 32-byte local key without ever overwriting or recreating it."""
    if os.path.islink(key_path) or not key_path.is_file():
        return None
    _enforce_posix_mode_600(key_path)
    try:
        raw = base64.urlsafe_b64decode(key_path.read_text(encoding="utf-8").strip().encode("ascii"))
        return raw if len(raw) == 32 else None
    except (OSError, ValueError):
        return None


def ensure_local_key(key_path: Path) -> bytes:
    """Return a 32-byte local key, creating it atomically with mode 0600 on POSIX if absent."""
    with _KEY_FILE_LOCK:
        existing = load_local_key_readonly(key_path)
        if existing is not None:
            return existing
        key = secrets.token_bytes(32)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(key_path.parent), prefix=f".{key_path.name}.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        encoded = base64.urlsafe_b64encode(key).decode("ascii")
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded.encode("ascii"))
            os.replace(tmp_path, key_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        _enforce_posix_mode_600(key_path)
        return key


def _get_machine_id(machine_id_override: str | None = None) -> bytes:
    """Read OS machine identifier for headless Linux machine-binding."""
    if machine_id_override is not None:
        return machine_id_override.strip().encode("utf-8")
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        p = Path(candidate)
        try:
            if p.is_file():
                val = p.read_text(encoding="utf-8", errors="ignore").strip()
                if val:
                    return val.encode("utf-8")
        except OSError:
            continue
    return b""


# --- Windows DPAPI helpers ---

class _DataBlob(ctypes.Structure):
    """Win32 ``DATA_BLOB`` structure for ``CryptProtectData`` / ``CryptUnprotectData``."""

    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_encrypt(plaintext: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI bound to the current OS user profile.

    Args:
        plaintext: Raw secret bytes to protect.

    Returns:
        Opaque DPAPI ciphertext bytes.

    Raises:
        RuntimeError: If invoked on a non-Windows platform.
        OSError: If ``CryptProtectData`` fails.
    """
    if sys.platform != "win32":
        raise RuntimeError("DPAPI unavailable on this platform")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.c_wchar_p, ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DataBlob(len(plaintext), in_buf)
    ent_blob = _DataBlob(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DataBlob()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "Netprobe",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_decrypt(ciphertext: bytes) -> bytes:
    """Decrypt Windows DPAPI ciphertext protected under the current OS user profile.

    Args:
        ciphertext: Opaque DPAPI bytes produced by ``_dpapi_encrypt``.

    Returns:
        Decrypted plaintext bytes.

    Raises:
        OSError: If not on Windows or if ``CryptUnprotectData`` fails (e.g. different user/machine).
    """
    if sys.platform != "win32":
        raise OSError("DPAPI unavailable on this platform")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.POINTER(ctypes.c_wchar_p), ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DataBlob(len(ciphertext), in_buf)
    ent_blob = _DataBlob(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DataBlob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


# --- OS keyring helpers ---

def _is_keyring_available() -> bool:
    if sys.platform == "darwin":
        pass
    elif sys.platform.startswith("linux"):
        has_gui = any(
            bool(os.environ.get(var, "").strip())
            for var in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")
        )
        if not has_gui:
            return False
    else:
        return False
    try:
        import keyring
        backend = keyring.get_keyring()
        cls_name = type(backend).__name__.lower()
        mod_name = type(backend).__module__.lower()
        if any(bad in cls_name or bad in mod_name for bad in ("fail", "null")):
            return False
        if cls_name == "chainerbackend" and not getattr(backend, "backends", None):
            return False
        return True
    except Exception:
        return False


def _keyring_set(account_id: str, plaintext: str) -> None:
    import keyring
    keyring.set_password(KEYRING_SERVICE, account_id, plaintext)


def _keyring_get(account_id: str) -> str | None:
    import keyring
    return keyring.get_password(KEYRING_SERVICE, account_id)


def delete_keyring_token(stored: str) -> None:
    """Best-effort removal of a keyring entry when disconnecting/removing a credential."""
    if not stored or not stored.startswith(ENC_PREFIX_KEYRING):
        return
    account_id = stored[len(ENC_PREFIX_KEYRING):].strip()
    if not account_id:
        return
    try:
        import keyring
        keyring.delete_password(KEYRING_SERVICE, account_id)
    except Exception:
        pass


# --- Legacy v1 decryption (read-only compatibility) ---

def _keystream_v1(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _decrypt_v1(stored: str, key_path: Path) -> tuple[str, str]:
    parts = stored[len(ENC_PREFIX_V1):].split(":")
    if len(parts) != 3:
        return "", "corrupt"
    try:
        nonce = base64.urlsafe_b64decode(parts[0].encode("ascii"))
        ct = base64.urlsafe_b64decode(parts[1].encode("ascii"))
        tag = base64.urlsafe_b64decode(parts[2].encode("ascii"))
    except ValueError:
        return "", "corrupt"
    master = load_local_key_readonly(key_path)
    if master is None:
        return "", "machine_mismatch"
    derived = hashlib.pbkdf2_hmac("sha256", master, nonce, _PBKDF2_ITERS_V1, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return "", "machine_mismatch"
    stream = _keystream_v1(enc_key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    try:
        return pt.decode("utf-8"), ""
    except UnicodeDecodeError:
        return "", "corrupt"


# --- Public at-rest API ---

def encrypt_token_v2(
    plaintext: str,
    *,
    key_path: Path,
    mode: str = "installed",
    account_id: str = "",
    backend_override: str | None = None,
    machine_id_override: str | None = None,
) -> str:
    """Encrypt a remote token according to the runtime mode and OS security matrix."""
    if not plaintext:
        return ""
    pt_bytes = plaintext.encode("utf-8")

    backend = backend_override
    if backend is None:
        if mode == "portable":
            backend = "portable"
        elif sys.platform == "win32":
            backend = "dpapi"
        elif _is_keyring_available():
            backend = "keyring"
        else:
            backend = "mid"

    if backend == "dpapi":
        blob = _dpapi_encrypt(pt_bytes)
        return f"{ENC_PREFIX_DPAPI}{base64.b64encode(blob).decode('ascii')}"

    if backend == "keyring":
        acct = account_id.strip() or f"tok-{secrets.token_hex(8)}"
        _keyring_set(acct, plaintext)
        return f"{ENC_PREFIX_KEYRING}{acct}"

    if backend == "mid":
        local_key = ensure_local_key(key_path)
        mid = _get_machine_id(machine_id_override)
        if not mid:
            raise RuntimeError("machine-id unavailable for machine-bound encryption")
        key = _hkdf_sha256(local_key + b"|" + mid, _REST_MID_SALT, _REST_MID_INFO, length=32)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, pt_bytes, b"netprobe:rest:mid:v2")
        return (
            f"{ENC_PREFIX_MID}"
            f"{base64.b64encode(nonce).decode('ascii')}:"
            f"{base64.b64encode(ct).decode('ascii')}"
        )

    if backend == "portable":
        local_key = ensure_local_key(key_path)
        key = _hkdf_sha256(local_key, _REST_PORTABLE_SALT, _REST_PORTABLE_INFO, length=32)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, pt_bytes, b"netprobe:rest:portable:v2")
        return (
            f"{ENC_PREFIX_PORTABLE}"
            f"{base64.b64encode(nonce).decode('ascii')}:"
            f"{base64.b64encode(ct).decode('ascii')}"
        )

    raise ValueError(f"Unsupported encryption backend: {backend}")


def decrypt_token_strict(
    stored: str,
    *,
    key_path: Path,
    machine_id_override: str | None = None,
    mode: str | None = None,
) -> tuple[str, str]:
    """Decrypt a stored token honoring its exact prefix (prevents installed->portable downgrade).

    Returns (plaintext, error_code) where error_code is one of:
      ''                  -> success (or empty input)
      'machine_mismatch'  -> DPAPI/keyring/machine-id binding failed on this environment
      'corrupt'           -> malformed ciphertext/envelope
      'legacy_plaintext'  -> unencrypted legacy token found; caller should migrate cleanly
    """
    if not stored:
        return "", ""

    if stored.startswith(ENC_PREFIX_DPAPI):
        raw_b64 = stored[len(ENC_PREFIX_DPAPI):]
        try:
            blob = base64.b64decode(raw_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            return "", "corrupt"
        try:
            pt = _dpapi_decrypt(blob)
            return pt.decode("utf-8"), ""
        except (OSError, UnicodeDecodeError):
            return "", "machine_mismatch"

    if stored.startswith(ENC_PREFIX_KEYRING):
        acct = stored[len(ENC_PREFIX_KEYRING):].strip()
        if not acct:
            return "", "corrupt"
        try:
            val = _keyring_get(acct)
        except Exception:
            return "", "machine_mismatch"
        if val is None or val == "":
            return "", "machine_mismatch"
        return str(val), ""

    if stored.startswith(ENC_PREFIX_MID):
        parts = stored[len(ENC_PREFIX_MID):].split(":")
        if len(parts) != 2:
            return "", "corrupt"
        try:
            nonce = base64.b64decode(parts[0].encode("ascii"), validate=True)
            ct = base64.b64decode(parts[1].encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            return "", "corrupt"
        if len(nonce) != 12 or len(ct) < 16:
            return "", "corrupt"
        local_key = load_local_key_readonly(key_path)
        if local_key is None:
            return "", "machine_mismatch"
        mid = _get_machine_id(machine_id_override)
        if not mid:
            return "", "machine_mismatch"
        key = _hkdf_sha256(local_key + b"|" + mid, _REST_MID_SALT, _REST_MID_INFO, length=32)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, b"netprobe:rest:mid:v2")
            return pt.decode("utf-8"), ""
        except (InvalidTag, ValueError, UnicodeDecodeError):
            return "", "machine_mismatch"

    if stored.startswith(ENC_PREFIX_PORTABLE):
        if mode == "installed":
            return "", "machine_mismatch"
        parts = stored[len(ENC_PREFIX_PORTABLE):].split(":")
        if len(parts) != 2:
            return "", "corrupt"
        try:
            nonce = base64.b64decode(parts[0].encode("ascii"), validate=True)
            ct = base64.b64decode(parts[1].encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            return "", "corrupt"
        if len(nonce) != 12 or len(ct) < 16:
            return "", "corrupt"
        local_key = load_local_key_readonly(key_path)
        if local_key is None:
            return "", "machine_mismatch"
        key = _hkdf_sha256(local_key, _REST_PORTABLE_SALT, _REST_PORTABLE_INFO, length=32)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, b"netprobe:rest:portable:v2")
            return pt.decode("utf-8"), ""
        except (InvalidTag, ValueError, UnicodeDecodeError):
            return "", "machine_mismatch"

    if stored.startswith(ENC_PREFIX_V1):
        return _decrypt_v1(stored, key_path)

    # Legacy unencrypted token stored directly in config.json
    if stored.startswith("enc:"):
        return "", "corrupt"
    return stored, "legacy_plaintext"
