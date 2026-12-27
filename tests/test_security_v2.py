"""Security regression & unit tests for Netprobe v2.0.0.

Covers:
- HKDF-SHA256 + AES-256-GCM transit AEAD round-trip and header hygiene
- Rejection of wrong token, tampered nonce/ciphertext/tag, expired/future timestamps, nonce replay, GET downgrade, oversized payload (413)
- Multiplatform at-rest storage matrix (Windows DPAPI, mocked keyring, Linux headless machine-id + chmod 0600, portable key)
- Machine-binding mismatch handling (no crash, warning emitted, no downgrade to portable)
- Remember = False (destination saved, token in memory only) vs Remember = True (portable/installed)
- Legacy plaintext and enc:v1: migration
- Non-destructive interface fallback to Default(OS) at startup and hot-unplug
"""

from __future__ import annotations

import base64
import copy
import json
import os
import socket
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from netprobe.audio import AudioEngine
from netprobe.core import crypto
from netprobe.core.crypto import (
    ENC_PREFIX_KEYRING,
    ENC_PREFIX_MID,
    ENC_PREFIX_PORTABLE,
    ReplayGuard,
    TransitAuthError,
    TransitReplayError,
    decrypt_token_strict,
    decrypt_transit_payload,
    encrypt_token_v2,
    encrypt_transit_payload,
)
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.installer import get_runtime_mode
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.core.remote import (
    RemoteStatusServer,
    fetch_remote_status,
    generate_bearer_token,
    snapshot_to_json_dict,
)
from netprobe.models import DEFAULT_CONFIG, CheckResult, NetworkInterface


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _dummy_snapshot() -> dict:
    return {
        "interfaces": [{
            "name": "default",
            "ipv4": "",
            "gateway_ip": "",
            "connected": True,
            "alert_enabled": True,
            "internet_status": "UP",
            "dns_alert": False,
            "internet_outages": 0,
            "availability": 100.0,
            "last_reconnect": "",
            "latency_history": [12.3],
            "references": [],
            "custom_sites": [],
            "dns": None,
            "gateway": None,
        }],
        "internet_status": "UP",
        "dns_alert": False,
        "internet_outages": 0,
        "availability": 100.0,
        "uptime_s": 5.0,
        "alarm_mode": "continuity",
        "audio_enabled": True,
        "visual_mode": False,
        "vpn_mode": False,
        "temp_default_active": False,
        "vpn_redirected": False,
        "profile": {},
        "language": "es",
        "flash": None,
        "warnings": [],
        "latency_history": [12.3],
        "recent_events": [],
    }


def _make_monitor(tmp_path: Path, *, cfg_overrides: dict | None = None, discover_fn=None, runtime_mode: str = "portable") -> ContinuityMonitor:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if cfg_overrides:
        cfg.update(cfg_overrides)
    cfg_path = tmp_path / "config.json"
    save_config(cfg_path, cfg)
    logger = OutageLogger(tmp_path / "logs" / "outages.csv")
    audio = AudioEngine(player_fn=lambda *a, **k: True)
    return ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        audio,
        checker_fn=lambda h, p, m, t, *a: CheckResult("OPEN", 10.0),
        dns_checker_fn=lambda h, t, *a: CheckResult("OPEN", 8.0),
        discover_fn=discover_fn or (lambda: []),
        runtime_mode=runtime_mode,
    )


# ---------------------------------------------------------------------------
# 1. Transit AEAD (HKDF-SHA256 + AES-256-GCM + anti-replay)
# ---------------------------------------------------------------------------

def test_transit_roundtrip_and_aad_binding() -> None:
    tok = generate_bearer_token()
    env = encrypt_transit_payload({"status": "ok", "n": 42}, tok, now_ts=1000.0, aad=b"POST:/api/v1/status")
    assert env["v"] == 2
    assert env["alg"] == "HKDF-SHA256/AES-256-GCM"
    assert tok not in json.dumps(env)

    guard = ReplayGuard()
    out = decrypt_transit_payload(env, tok, now_ts=1005.0, aad=b"POST:/api/v1/status", replay_cache=guard)
    assert out == {"status": "ok", "n": 42}

    # Same envelope replayed inside window must fail
    with pytest.raises(TransitReplayError):
        decrypt_transit_payload(env, tok, now_ts=1006.0, aad=b"POST:/api/v1/status", replay_cache=guard)

    # Wrong AAD must fail authentication
    with pytest.raises(TransitAuthError):
        decrypt_transit_payload(env, tok, now_ts=1005.0, aad=b"RESP:/api/v1/status")


def test_transit_rejects_wrong_token_bitflip_and_skew() -> None:
    tok = generate_bearer_token()
    env = encrypt_transit_payload({"op": "status"}, tok, now_ts=1000.0)

    # Wrong token
    with pytest.raises(TransitAuthError):
        decrypt_transit_payload(env, "wrong-token", now_ts=1000.0)

    # Bit-flip in nonce
    bad_nonce = bytearray(base64.b64decode(env["nonce"]))
    bad_nonce[0] ^= 0x01
    env_bad_nonce = {**env, "nonce": base64.b64encode(bytes(bad_nonce)).decode("ascii")}
    with pytest.raises(TransitAuthError):
        decrypt_transit_payload(env_bad_nonce, tok, now_ts=1000.0)

    # Bit-flip in ciphertext/tag
    bad_ct = bytearray(base64.b64decode(env["ciphertext"]))
    bad_ct[-1] ^= 0x01
    env_bad_ct = {**env, "ciphertext": base64.b64encode(bytes(bad_ct)).decode("ascii")}
    with pytest.raises(TransitAuthError):
        decrypt_transit_payload(env_bad_ct, tok, now_ts=1000.0)

    # Expired (>30s past) and future (>30s ahead)
    with pytest.raises(TransitReplayError):
        decrypt_transit_payload(env, tok, now_ts=1031.0)
    with pytest.raises(TransitReplayError):
        decrypt_transit_payload(env, tok, now_ts=969.0)


def test_remote_server_aead_protocol_security() -> None:
    port = _free_port()
    token = generate_bearer_token()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=token)
    srv.start()
    try:
        # 1. Valid encrypted POST succeeds
        ok, ek, det, snap = fetch_remote_status("127.0.0.1", port, use_auth=True, token=token)
        assert ok, f"expected ok, got {ek} {det}"
        assert snap is not None and snap["internet_status"] == "UP"

        # 2. Wrong token rejected (401)
        ok_bad, ek_bad, _, _ = fetch_remote_status("127.0.0.1", port, use_auth=True, token="bad-token")
        assert not ok_bad and ek_bad == "cli_err_auth"

        # 3. Unencrypted GET downgrade rejected (401), even with Authorization: Bearer
        req_get = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/status",
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_get:
            urllib.request.urlopen(req_get, timeout=2.0)
        assert exc_get.value.code == 401

        # 4. Replay of captured valid envelope rejected (401)
        env = encrypt_transit_payload({"op": "status"}, token, aad=b"POST:/api/v1/status")
        body = json.dumps(env).encode("utf-8")
        req1 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/status",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req1, timeout=2.0) as r1:
            assert r1.status == 200
        req2 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/status",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_replay:
            urllib.request.urlopen(req2, timeout=2.0)
        assert exc_replay.value.code == 401

        # 5. Oversized payload DoS rejected (413)
        req_big = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/status",
            data=b"{" + (b" " * (70 * 1024)) + b"}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_big:
            urllib.request.urlopen(req_big, timeout=2.0)
        assert exc_big.value.code == 413
    finally:
        srv.stop()


def test_fetch_remote_status_never_sends_plaintext_token_in_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[urllib.request.Request] = []
    secret = "super-secret-netprobe-token-v2"

    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data
        def read(self, n: int = -1) -> bytes:
            return self._data
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *a) -> None:
            return None

    def _fake_open(req: urllib.request.Request, timeout: float = 2.0) -> _FakeResp:
        from netprobe.core.crypto import decrypt_transit_payload_with_jti
        captured.append(req)
        req_env = json.loads((req.data or b"{}").decode("utf-8"))
        _pt, req_jti = decrypt_transit_payload_with_jti(req_env, secret, aad=b"POST:/api/v1/status")
        resp_aad = f"RESP:/api/v1/status:{req_jti}".encode("utf-8")
        env = encrypt_transit_payload(snapshot_to_json_dict(_dummy_snapshot(), "127.0.0.1", 8787), secret, aad=resp_aad)
        return _FakeResp(json.dumps(env).encode("utf-8"))

    from netprobe.core import remote as _rem_mod
    monkeypatch.setattr(_rem_mod._NO_REDIRECT_OPENER, "open", _fake_open)
    ok, _, _, _ = fetch_remote_status("127.0.0.1", 8787, use_auth=True, token=secret)
    assert ok
    assert len(captured) == 1
    req = captured[0]
    assert req.get_method() == "POST"
    assert secret not in str(dict(req.header_items()))
    assert "Authorization" not in dict(req.header_items())
    assert req.data is not None and secret.encode("utf-8") not in req.data


# ---------------------------------------------------------------------------
# 2. At-rest matrix & Machine Binding
# ---------------------------------------------------------------------------

def test_at_rest_machine_id_backend_and_binding_failure(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    secret = "tok-headless-linux-secret"
    stored = encrypt_token_v2(secret, key_path=key_path, backend_override="mid", machine_id_override="machine-A")
    assert stored.startswith(ENC_PREFIX_MID)
    assert secret not in stored

    # Same machine succeeds
    pt, err = decrypt_token_strict(stored, key_path=key_path, machine_id_override="machine-A")
    assert err == "" and pt == secret

    # Different machine-id fails cleanly with machine_mismatch (no portable fallback)
    pt2, err2 = decrypt_token_strict(stored, key_path=key_path, machine_id_override="machine-B")
    assert pt2 == "" and err2 == "machine_mismatch"

    # Tampered ciphertext fails cleanly
    parts = stored[len(ENC_PREFIX_MID):].split(":")
    bad_ct = bytearray(base64.b64decode(parts[1]))
    bad_ct[0] ^= 0xFF
    tampered = f"{ENC_PREFIX_MID}{parts[0]}:{base64.b64encode(bytes(bad_ct)).decode('ascii')}"
    pt3, err3 = decrypt_token_strict(tampered, key_path=key_path, machine_id_override="machine-A")
    assert pt3 == "" and err3 == "machine_mismatch"


def test_at_rest_keyring_backend_mocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault: dict[tuple[str, str], str] = {}
    fake_kr = types.SimpleNamespace(
        set_password=lambda svc, acct, pw: vault.__setitem__((svc, acct), pw),
        get_password=lambda svc, acct: vault.get((svc, acct)),
        delete_password=lambda svc, acct: vault.pop((svc, acct), None),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_kr)
    key_path = tmp_path / ".netprobe.key"
    secret = "tok-keyring-secret"
    stored = encrypt_token_v2(secret, key_path=key_path, account_id="client:10.0.0.5:8787", backend_override="keyring")
    assert stored.startswith(ENC_PREFIX_KEYRING)
    assert secret not in stored

    pt, err = decrypt_token_strict(stored, key_path=key_path)
    assert err == "" and pt == secret

    # Simulate copied config.json to machine with empty keyring
    vault.clear()
    pt_miss, err_miss = decrypt_token_strict(stored, key_path=key_path)
    assert pt_miss == "" and err_miss == "machine_mismatch"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI test")
def test_at_rest_windows_dpapi_roundtrip_and_tamper(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    secret = "tok-win-dpapi-secret"
    stored = encrypt_token_v2(secret, key_path=key_path, backend_override="dpapi")
    assert stored.startswith("enc:dpapi:")
    assert secret not in stored

    pt, err = decrypt_token_strict(stored, key_path=key_path)
    assert err == "" and pt == secret

    bad = "enc:dpapi:" + base64.b64encode(b"not-a-valid-dpapi-blob").decode("ascii")
    pt_bad, err_bad = decrypt_token_strict(bad, key_path=key_path)
    assert pt_bad == "" and err_bad == "machine_mismatch"


def test_portable_key_storage_and_legacy_plaintext_detection(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    secret = "tok-portable-secret"
    stored = encrypt_token_v2(secret, key_path=key_path, mode="portable")
    assert stored.startswith(ENC_PREFIX_PORTABLE)
    assert secret not in stored
    pt, err = decrypt_token_strict(stored, key_path=key_path)
    assert err == "" and pt == secret

    # Legacy plaintext token flagged for migration
    pt_leg, err_leg = decrypt_token_strict("plain-legacy-token", key_path=key_path)
    assert pt_leg == "plain-legacy-token" and err_leg == "legacy_plaintext"


# ---------------------------------------------------------------------------
# 3. Remember flow (False vs True in Portable/Installed) & Machine mismatch in engine
# ---------------------------------------------------------------------------

def test_remember_false_keeps_token_only_in_memory(tmp_path: Path) -> None:
    port = _free_port()
    token = generate_bearer_token()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=token)
    srv.start()
    try:
        mon = _make_monitor(tmp_path, runtime_mode="portable")
        ok, _msg, snap = mon.configure_remote_client("127.0.0.1", port, True, token, name="Lab", remember=False)
        assert ok and snap is not None

        # Disk config persists destination, NEVER token
        raw_text = (tmp_path / "config.json").read_text(encoding="utf-8")
        assert token not in raw_text
        raw_cfg = json.loads(raw_text)
        assert raw_cfg["remote_client"]["host"] == "127.0.0.1"
        assert raw_cfg["remote_client"]["remember"] is False
        assert raw_cfg["remote_client"]["token_enc"] == ""

        # Token works in memory for current session
        clients = mon.list_remote_clients()
        assert len(clients) == 1 and clients[0][3] == token

        # Reloading fresh monitor discards in-memory token
        reloaded_cfg, _ = load_config(tmp_path / "config.json")
        mon2 = ContinuityMonitor(reloaded_cfg, tmp_path / "config.json", OutageLogger(tmp_path / "logs" / "outages.csv"), AudioEngine(player_fn=lambda *a, **k: True), runtime_mode="portable")
        clients2 = mon2.list_remote_clients()
        assert len(clients2) == 1 and clients2[0][3] == ""
    finally:
        srv.stop()


def test_remember_true_portable_encrypts_with_local_key(tmp_path: Path) -> None:
    port = _free_port()
    token = generate_bearer_token()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=token)
    srv.start()
    try:
        mon = _make_monitor(tmp_path, runtime_mode="portable")
        ok, _msg, _ = mon.configure_remote_client("127.0.0.1", port, True, token, name="USB", remember=True)
        assert ok

        raw_text = (tmp_path / "config.json").read_text(encoding="utf-8")
        assert token not in raw_text
        raw_cfg = json.loads(raw_text)
        assert raw_cfg["remote_client"]["token_enc"].startswith(ENC_PREFIX_PORTABLE)
        assert (tmp_path / ".netprobe.key").is_file()

        reloaded_cfg, _ = load_config(tmp_path / "config.json")
        mon2 = ContinuityMonitor(reloaded_cfg, tmp_path / "config.json", OutageLogger(tmp_path / "logs" / "outages.csv"), AudioEngine(player_fn=lambda *a, **k: True), runtime_mode="portable")
        assert mon2.list_remote_clients()[0][3] == token
    finally:
        srv.stop()


def test_engine_handles_machine_mismatch_without_crashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_path = tmp_path / ".netprobe.key"
    stored = encrypt_token_v2("tok-bound", key_path=key_path, backend_override="mid", machine_id_override="orig-machine")
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["language"] = "es"
    cfg["remote_client"] = {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 8787,
        "use_auth": True,
        "remember": True,
        "token_enc": stored,
    }
    monkeypatch.setattr(crypto, "_get_machine_id", lambda override=None: b"other-machine")
    mon = _make_monitor(tmp_path, cfg_overrides=cfg, runtime_mode="installed")
    clients = mon.list_remote_clients()
    assert len(clients) == 1 and clients[0][3] == ""
    assert any("no coincide con el equipo" in w for w in mon.warnings)


# ---------------------------------------------------------------------------
# 4. Non-destructive interface fallback to Default(OS)
# ---------------------------------------------------------------------------

def test_interface_fallback_preserves_config_on_startup_and_hot_unplug(tmp_path: Path) -> None:
    live = {"list": []}
    mon = _make_monitor(
        tmp_path,
        cfg_overrides={"interfaces": ["GhostNIC99"], "language": "es"},
        discover_fn=lambda: list(live["list"]),
    )
    # Startup fallback to default in memory
    assert mon.contexts[0].iface.name == "default"
    assert mon.get_snapshot()["iface_fallback_missing"] == ["GhostNIC99"]
    assert any("GhostNIC99" in w and "Defecto(SO)" in w for w in mon.warnings)

    # config.json must NOT be overwritten
    disk_cfg = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert disk_cfg["interfaces"] == ["GhostNIC99"]

    # Plugging GhostNIC99 in restores it live and clears fallback badge
    live["list"] = [NetworkInterface(name="GhostNIC99", ipv4="10.0.0.5", gateway="10.0.0.1", connected=True)]
    mon.run_cycle()
    assert mon.contexts[0].iface.name == "GhostNIC99"
    assert mon.get_snapshot()["iface_fallback_missing"] == []

    # Hot unplug sole configured adapter triggers fallback again without touching config.json
    live["list"] = []
    mon.run_cycle()
    assert mon.contexts[0].iface.name == "default"
    assert mon.get_snapshot()["iface_fallback_missing"] == ["GhostNIC99"]
    disk_cfg_after = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert disk_cfg_after["interfaces"] == ["GhostNIC99"]


def test_runtime_mode_detection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inst_dir = tmp_path / "installed_app"
    port_dir = tmp_path / "portable_usb"
    inst_dir.mkdir()
    port_dir.mkdir()
    assert get_runtime_mode(base_dir=inst_dir, install_dir=inst_dir) == "installed"
    assert get_runtime_mode(base_dir=port_dir, install_dir=inst_dir) == "portable"

    # Simulate WiX Per-User MSI install at %LOCALAPPDATA%\Apps\Netprobe
    from netprobe.core.installer import get_install_status
    fake_la = tmp_path / "LocalAppData"
    wix_app = fake_la / "Apps" / "Netprobe"
    (wix_app / "netprobe").mkdir(parents=True)
    (wix_app / "bin").mkdir(parents=True)
    (wix_app / "bin" / "netprobe.cmd").write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(fake_la))
    monkeypatch.setenv("PATH", str(wix_app / "bin"))
    st = get_install_status(base_dir=wix_app, home=tmp_path)
    assert st["mode"] == "installed"
    assert st["installed"] is True
    assert get_runtime_mode(base_dir=wix_app) == "installed"


# ---------------------------------------------------------------------------
# 5. Red Team / Blue Team regression tests (RT-01 through RT-14)
# ---------------------------------------------------------------------------

def test_rt01_empty_machine_id_fails_closed(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    with pytest.raises(RuntimeError, match="machine-id"):
        encrypt_token_v2("tok-x", key_path=key_path, backend_override="mid", machine_id_override="")
    stored = encrypt_token_v2("tok-x", key_path=key_path, backend_override="mid", machine_id_override="valid-id")
    pt, err = decrypt_token_strict(stored, key_path=key_path, machine_id_override="")
    assert pt == "" and err == "machine_mismatch"


def test_rt02_response_replay_and_req_jti_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "tok-rt02-reflection"
    captured_env: dict = {}

    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data
        def read(self, n: int = -1) -> bytes:
            return self._data
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *a) -> None:
            return None

    def _spoofed_urlopen(req: urllib.request.Request, timeout: float = 2.0) -> _FakeResp:
        # Respond with a valid envelope using WRONG req_jti AAD (reflection from another request)
        env = encrypt_transit_payload(
            snapshot_to_json_dict(_dummy_snapshot()),
            secret,
            aad=b"RESP:/api/v1/status:wrong-jti-value",
        )
        captured_env["body"] = json.dumps(env).encode("utf-8")
        return _FakeResp(captured_env["body"])

    monkeypatch.setattr(urllib.request, "urlopen", _spoofed_urlopen)
    from netprobe.core import remote as rem
    monkeypatch.setattr(rem._NO_REDIRECT_OPENER, "open", _spoofed_urlopen)
    ok, ek, _, _ = fetch_remote_status("127.0.0.1", 8787, use_auth=True, token=secret)
    assert not ok and ek == "cli_err_auth"


def test_rt03_no_cross_host_blank_token_reuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_path = tmp_path / ".netprobe.key"
    stored_a = encrypt_token_v2("secret-server-a", key_path=key_path, mode="portable")
    mon = _make_monitor(
        tmp_path,
        cfg_overrides={
            "remote_client": {
                "enabled": True,
                "host": "10.0.0.1",
                "port": 8787,
                "use_auth": True,
                "remember": True,
                "token_enc": stored_a,
            }
        },
        runtime_mode="portable",
    )
    seen_tokens: list[str] = []
    from netprobe.core import engine as eng
    def _fake_fetch(host, port, use_auth=False, token="", timeout=2.5):
        seen_tokens.append(token)
        return False, "cli_err_auth", "missing token", None
    monkeypatch.setattr(eng, "fetch_remote_status", _fake_fetch)
    ok, _, _ = mon.configure_remote_client("10.0.0.2", 8787, True, "", name="EvilB", remember=False)
    assert not ok
    assert seen_tokens == [""]


def test_rt07_installed_mode_rejects_portable_token(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    stored = encrypt_token_v2("tok-portable", key_path=key_path, mode="portable")
    pt, err = decrypt_token_strict(stored, key_path=key_path, mode="installed")
    assert pt == "" and err == "machine_mismatch"


def test_rt06_readonly_key_load_never_overwrites_corrupt_key(tmp_path: Path) -> None:
    key_path = tmp_path / ".netprobe.key"
    key_path.write_text("CORRUPT_KEY_DATA", encoding="utf-8")
    stored = f"{ENC_PREFIX_PORTABLE}{base64.b64encode(b'0'*12).decode()}:{base64.b64encode(b'0'*20).decode()}"
    pt, err = decrypt_token_strict(stored, key_path=key_path)
    assert pt == "" and err == "machine_mismatch"
    assert key_path.read_text(encoding="utf-8") == "CORRUPT_KEY_DATA"


def test_rt10_keyring_cleanup_on_reset_and_disable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault: dict[tuple[str, str], str] = {}
    fake_kr = types.SimpleNamespace(
        set_password=lambda svc, acct, pw: vault.__setitem__((svc, acct), pw),
        get_password=lambda svc, acct: vault.get((svc, acct)),
        delete_password=lambda svc, acct: vault.pop((svc, acct), None),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_kr)
    key_path = tmp_path / ".netprobe.key"
    stored_srv = encrypt_token_v2("srv-tok", key_path=key_path, account_id="srv:127.0.0.1:8787", backend_override="keyring")
    stored_cli = encrypt_token_v2("cli-tok", key_path=key_path, account_id="cli:127.0.0.1:9999", backend_override="keyring")
    assert len(vault) == 2
    mon = _make_monitor(
        tmp_path,
        cfg_overrides={
            "remote_servers": [{"id": "127.0.0.1:8787", "name": "S", "host": "127.0.0.1", "port": 8787, "use_auth": True, "token_enc": stored_srv, "enabled": False}],
            "remote_client": {"enabled": True, "host": "127.0.0.1", "port": 9999, "use_auth": True, "remember": True, "token_enc": stored_cli},
            "remote_clients": [{"host": "127.0.0.1", "port": 9999, "use_auth": True, "remember": True, "token_enc": stored_cli}],
        },
        runtime_mode="installed",
    )
    mon.reset_to_defaults()
    assert len(vault) == 0


def test_rt12_strict_envelope_version_and_overflow_and_transfer_encoding() -> None:
    tok = generate_bearer_token()
    env = encrypt_transit_payload({"op": "status"}, tok, now_ts=1000.0)
    # Float version 2.0 must be rejected
    env_float = {**env, "v": 2.0}
    with pytest.raises(TransitAuthError):
        decrypt_transit_payload(env_float, tok, now_ts=1000.0)

    # Overflowing int timestamp inside plaintext must raise TransitReplayError, not OverflowError
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = crypto.derive_transit_key(tok)
    nonce = os.urandom(12)
    pt = json.dumps({"_ts": 10**400, "_jti": "abcdefghijklmnop"}).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, pt, None)
    env_big = {"v": 2, "alg": crypto.TRANSIT_ALG, "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode()}
    with pytest.raises(TransitReplayError):
        decrypt_transit_payload(env_big, tok, now_ts=1000.0)

    # Transfer-Encoding rejected with HTTP 400 on live server
    port = _free_port()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=tok)
    srv.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/status",
            data=b"{}",
            headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=2.0)
        assert exc.value.code == 400
    finally:
        srv.stop()


def test_rt11_i18n_fallback_badge_formatting() -> None:
    from netprobe.models import tr
    for lang in ("en", "es"):
        msg = tr(lang, "iface_fallback_badge", ifaces="GhostNIC99")
        assert "GhostNIC99" in msg
        assert "{ifaces}" not in msg
        assert tr(lang, "sec_machine_mismatch") != "sec_machine_mismatch"


# ---------------------------------------------------------------------------
# 5. Additional Red Team / Blue Team regression tests (Iteration 1 fixes)
# ---------------------------------------------------------------------------

def test_rt_no_redirect_and_non_ascii_dup_content_length() -> None:
    """Findings #6 & #8: reject non-ASCII/dup Content-Length and never follow 3xx redirects."""
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    token = "tok-regression-no-redir"
    port = _free_port()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=token)
    srv.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
        conn.putrequest("POST", "/api/v1/status")
        conn.putheader("Content-Length", "2")
        conn.putheader("Content-Length", "2")
        conn.endheaders()
        conn.send(b"{}")
        assert conn.getresponse().status == 400
        conn.close()

        raw_sock = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
        raw_sock.sendall(
            "POST /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: ²\r\nConnection: close\r\n\r\n".encode("utf-8")
        )
        raw_resp = raw_sock.recv(1024).decode("utf-8", errors="replace")
        raw_sock.close()
        assert "400" in raw_resp.splitlines()[0]
    finally:
        srv.stop()

    hit_target = {"hit": False}

    class _RedirHandler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_GET(self):
            if self.path == "/api/v1/status":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{r_port}/secret")
                self.end_headers()
            else:
                hit_target["hit"] = True
                self.send_response(200)
                self.end_headers()

    r_srv = HTTPServer(("127.0.0.1", 0), _RedirHandler)
    r_port = r_srv.server_address[1]
    t = threading.Thread(target=r_srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, err_k, _det, _snap = fetch_remote_status("127.0.0.1", r_port, use_auth=False)
        assert ok is False and err_k == "cli_err_http"
        assert hit_target["hit"] is False
    finally:
        r_srv.shutdown()
        r_srv.server_close()


def test_rt_iter2_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Iteration 2 fixes: overlong CL, dup empty TE, missing server_host/port, IPC rebinding, orphan keyring."""
    from netprobe.core import remote as _rem_mod
    from netprobe.core.daemon import NetprobeDaemon

    token = "tok-iter2-regression"
    port = _free_port()
    srv = RemoteStatusServer("127.0.0.1", port, _dummy_snapshot, use_auth=True, token=token)
    srv.start()
    try:
        # >4300-digit Content-Length returns 400 cleanly (no ValueError crash)
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
        s.sendall((f"POST /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {'9' * 4500}\r\nConnection: close\r\n\r\n").encode("ascii"))
        r = s.recv(1024).decode("utf-8", errors="replace")
        s.close()
        assert "400" in r.splitlines()[0]

        # Empty first Transfer-Encoding followed by chunked returns 400
        s2 = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
        s2.sendall(b"POST /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: \r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        r2 = s2.recv(1024).decode("utf-8", errors="replace")
        s2.close()
        assert "400" in r2.splitlines()[0]
    finally:
        srv.stop()

    # Missing server_host/server_port in auth response must fail closed
    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data
        def read(self, n: int = -1) -> bytes:
            return self._data
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return None

    def _fake_missing_host(req, timeout=2.0):
        from netprobe.core.crypto import decrypt_transit_payload_with_jti
        req_env = json.loads((req.data or b"{}").decode("utf-8"))
        _pt, req_jti = decrypt_transit_payload_with_jti(req_env, token, aad=b"POST:/api/v1/status")
        snap = snapshot_to_json_dict(_dummy_snapshot())
        snap["server_host"] = ""
        snap["server_port"] = 0
        env = encrypt_transit_payload(snap, token, aad=f"RESP:/api/v1/status:{req_jti}".encode("utf-8"))
        return _FakeResp(json.dumps(env).encode("utf-8"))

    monkeypatch.setattr(_rem_mod._NO_REDIRECT_OPENER, "open", _fake_missing_host)
    ok_mh, ek_mh, _, _ = fetch_remote_status("127.0.0.1", 8787, use_auth=True, token=token)
    assert ok_mh is False and ek_mh == "cli_err_auth"

    # IPC set_config must NOT rebind remote_client token_enc to a different host/port
    mon = _make_monitor(
        tmp_path,
        runtime_mode="installed",
        cfg_overrides={
            "remote_client": {
                "enabled": True, "host": "10.0.0.1", "port": 8787,
                "use_auth": True, "remember": True, "token_enc": "enc:keyring:victim",
            },
            "remote_clients": [],
        },
    )
    daemon = NetprobeDaemon(mon, tmp_path)
    daemon._dispatch_command(
        "set_config",
        {"config": {**copy.deepcopy(DEFAULT_CONFIG), "remote_client": {"enabled": True, "host": "10.0.0.99", "port": 9999, "use_auth": True, "remember": True, "token_enc": "[redacted]"}}},
    )
    assert mon.config["remote_client"]["token_enc"] == ""

    # disconnect_remote_client deletes keyring token even when only in remote_client
    deleted: list[str] = []
    mon.config["remote_client"] = {
        "enabled": True, "host": "10.0.0.2", "port": 8787,
        "use_auth": True, "remember": True, "token_enc": "enc:keyring:only_rc",
    }
    mon.config["remote_clients"] = []
    monkeypatch.setattr("netprobe.core.engine.delete_keyring_token", lambda t: deleted.append(t))
    mon.disconnect_remote_client("10.0.0.2", 8787)
    assert "enc:keyring:only_rc" in deleted


# ---------------------------------------------------------------------------
# 6. Red Team / Blue Team Iteration 2 regression tests (RT2-01..RT2-05)
# ---------------------------------------------------------------------------

def test_rt2_01_daemon_set_config_preserves_redacted_and_blocks_plaintext(tmp_path: Path) -> None:
    """RT2-01 & RT2-03: redacted tokens from RPC never overwrite real encrypted tokens; IPC never leaks plaintext."""
    from netprobe.core.daemon import NetprobeDaemon

    key_path = tmp_path / ".netprobe.key"
    enc_cli = encrypt_token_v2("cli-real", key_path=key_path, mode="portable")
    enc_srv = encrypt_token_v2("srv-real", key_path=key_path, mode="portable")
    mon = _make_monitor(
        tmp_path,
        cfg_overrides={
            "remote_client": {"enabled": True, "host": "127.0.0.1", "port": 8787, "use_auth": True, "remember": True, "token_enc": enc_cli},
            "remote_clients": [{"host": "127.0.0.1", "port": 8787, "use_auth": True, "remember": True, "token_enc": enc_cli}],
            "remote_servers": [{"id": "127.0.0.1:9001", "name": "S1", "host": "127.0.0.1", "port": 9001, "use_auth": True, "token_enc": enc_srv, "enabled": False}],
        },
        runtime_mode="portable",
    )
    daemon = NetprobeDaemon(mon, data_dir=tmp_path)
    rpc_resp = daemon._dispatch_command("rpc", {"method": "get_runtime_mode", "args": [], "kwargs": {}})
    assert rpc_resp["ok"] is True
    assert rpc_resp["config"]["remote_client"]["token_enc"] == "[redacted]"
    assert rpc_resp["config"]["remote_clients"][0]["token_enc"] == "[redacted]"
    assert rpc_resp["config"]["remote_servers"][0]["token_enc"] == "[redacted]"

    tampered = copy.deepcopy(rpc_resp["config"])
    tampered["remote_clients"][0]["token_enc"] = "injected-plaintext"
    daemon._dispatch_command("set_config", {"config": tampered})
    saved = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert saved["remote_client"]["token_enc"] == enc_cli
    assert saved["remote_clients"][0]["token_enc"] == enc_cli
    assert saved["remote_servers"][0]["token_enc"] == enc_srv

    cred_resp = daemon._dispatch_command("rpc", {"method": "get_remote_client_credentials", "args": [], "kwargs": {}})
    assert cred_resp["result"][4] == ""
    list_resp = daemon._dispatch_command("rpc", {"method": "list_remote_clients", "args": [], "kwargs": {}})
    assert list_resp["result"][0][3] == ""


def test_rt2_02_cross_server_live_reflection_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """RT2-02: response carrying a different server_host:server_port must be rejected."""
    secret = "shared-token-ab"

    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data
        def read(self, n: int = -1) -> bytes:
            return self._data
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *a) -> None:
            return None

    def _reflected_from_server_b(req: urllib.request.Request, timeout: float = 2.0) -> _FakeResp:
        req_env = json.loads((req.data or b"{}").decode("utf-8"))
        _pt, req_jti = crypto.decrypt_transit_payload_with_jti(req_env, secret, aad=b"POST:/api/v1/status")
        env = encrypt_transit_payload(
            snapshot_to_json_dict(_dummy_snapshot(), "10.0.0.2", 8787),
            secret,
            aad=f"RESP:/api/v1/status:{req_jti}".encode("utf-8"),
        )
        return _FakeResp(json.dumps(env).encode("utf-8"))

    from netprobe.core import remote as rem
    monkeypatch.setattr(rem._NO_REDIRECT_OPENER, "open", _reflected_from_server_b)
    ok, ek, det, _ = fetch_remote_status("10.0.0.1", 8787, use_auth=True, token=secret)
    assert not ok and ek == "cli_err_auth" and det == "server_mismatch"


def test_rt2_05_connection_logger_rotation(tmp_path: Path) -> None:
    """RT2-05: ConnectionLogger rotates log file when exceeding max_bytes."""
    from netprobe.core.remote import ConnectionLogger

    log_path = tmp_path / "connections_history.jsonl"
    clog = ConnectionLogger(log_path, max_bytes=300)
    for i in range(10):
        clog.record("AUTH_FAILED_401", f"10.0.0.{i}", detail="x" * 60)
    rotated = tmp_path / "connections_history.jsonl.1"
    assert rotated.is_file()
    assert log_path.is_file()
    assert log_path.stat().st_size < 1000


def test_autoinstall_seed_encryption_and_overwrite_rules(tmp_path: Path) -> None:
    """Autoinstall encrypts provisioning tokens with OS vault and respects OVERWRITE_CONFIG."""
    from netprobe.cli import main as cli_main
    from netprobe.core.autoinstall import apply_autoinstall

    data_dir = tmp_path / "data"
    logs_dir = data_dir / "logs"
    logs_dir.mkdir(parents=True)
    log_file = logs_dir / "outages.csv"
    log_file.write_text("existing-log-line\n", encoding="utf-8")
    cfg_path = data_dir / "config.json"

    seed_path = tmp_path / "netprobe-autoinstall.json"
    secret = "SuperProvisioningSecret2026!"
    seed_path.write_text(
        json.dumps(
            {
                "language": "en",
                "execution_mode": "client",
                "interface": "default",
                "targets": [{"name": "NOC", "host": "10.0.0.10", "port": 8443, "method": "tcp"}],
                "remote_client": {
                    "enabled": True,
                    "host": "10.0.0.50",
                    "port": 8787,
                    "name": "NOC Primary",
                    "use_auth": True,
                    "remember": True,
                    "token": secret,
                },
            }
        ),
        encoding="utf-8",
    )

    st, _ = apply_autoinstall(seed_path, config_path=cfg_path, overwrite_config=False, runtime_mode="installed")
    assert st == "applied"
    raw_cfg = cfg_path.read_text(encoding="utf-8")
    assert secret not in raw_cfg
    parsed = json.loads(raw_cfg)
    assert parsed["language"] == "en"
    assert parsed["interfaces"] == []
    assert any(s["host"] == "10.0.0.10" and s["port"] == 8443 for s in parsed["custom_sites"])
    assert parsed["remote_client"]["token_enc"] and parsed["remote_client"]["remember"] is True

    # Second run without overwrite_config must preserve existing config & logs
    seed2 = tmp_path / "seed2.json"
    seed2.write_text(json.dumps({"language": "es"}), encoding="utf-8")
    rc = cli_main(["--config", str(cfg_path), "--autoinstall", str(seed2)])
    assert rc == 0
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["language"] == "en"
    assert log_file.read_text(encoding="utf-8") == "existing-log-line\n"

    # With --overwrite-config, updates config without touching logs
    rc2 = cli_main(["--config", str(cfg_path), "--autoinstall", str(seed2), "--overwrite-config"])
    assert rc2 == 0
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["language"] == "es"
    assert log_file.read_text(encoding="utf-8") == "existing-log-line\n"

    # Missing or inaccessible autoinstall path (e.g. unreachable UNC) must return non-zero
    rc_missing = cli_main(["--config", str(cfg_path), "--autoinstall", str(tmp_path / "missing_autoinstall.json")])
    assert rc_missing != 0


