"""Core models, constants, i18n, validation, and runtime state dataclasses (zero rich imports)."""

from __future__ import annotations

import copy
import ctypes
import ipaddress
import locale
import os
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


VERSION = "2.0.0"
APP_NAME = "Network Continuity Probe"
ORGANIZATION = "Isora Cloud Group"
ISORA_URL = "https://isora.com.co"
AUTHOR = "Sandra Gabriela Puerto Torres"
LICENSE_ID = "Apache-2.0"

CONFIG_FILENAME = "config.json"
LOG_DIR = "logs"
LOG_FILENAME = "outages.csv"
MAX_LOG_BYTES = 5 * 1024 * 1024
CSV_HEADERS = [
    "timestamp",
    "tz",
    "interface",
    "source_ip",
    "source_mac",
    "mode",
    "target",
    "protocol",
    "host",
    "port",
    "event",
    "duration_s",
]
FLASH_DURATION_S = 4.0
BUNDLED_AUDIT_FILES = ("LICENSE", "requirements.txt", "README.md")

LATENCY_WARN_MS = 100.0
LATENCY_HIGH_MS = 250.0

VPN_PROFILES: dict[bool, dict[str, float | int]] = {
    False: {
        "dns_warn_ms": 65.0,
        "tcp_warn_ms": 110.0,
        "tcp_high_ms": 250.0,
        "loss_warn_pct": 1.0,
        "loss_fail_pct": 10.0,
        "failures_to_down": 3,
    },
    True: {
        "dns_warn_ms": 175.0,
        "tcp_warn_ms": 275.0,
        "tcp_high_ms": 450.0,
        "loss_warn_pct": 5.0,
        "loss_fail_pct": 15.0,
        "failures_to_down": 5,
    },
}

# Frequencies (Hz) and durations (ms). frequency_hz == 0 indicates a silent gap.
TONES: dict[str, list[tuple[int, int]]] = {
    "INTERNET_DOWN": [(880, 120), (0, 80), (622, 160), (0, 450)],
    "INTERNET_RECOVERED": [(523, 100), (0, 60), (784, 180), (0, 600)],
    "CONTINUITY_PULSE": [(880, 120), (0, 80), (622, 160), (0, 450)],
    "SITE_DOWN": [(440, 90), (0, 50), (330, 110), (0, 400)],
    "SITE_RECOVERED": [(587, 100), (0, 50), (880, 140)],
    "DNS_FAILURE": [(660, 160), (0, 40), (550, 180)],
    "DNS_RECOVERED": [(550, 110), (0, 30), (660, 150)],
}

EVENT_PRIORITY: dict[str, int] = {
    "INTERNET_DOWN": 1,
    "INTERNET_RECOVERED": 1,
    "DNS_FAILURE": 2,
    "DNS_RECOVERED": 2,
    "SITE_DOWN": 3,
    "SITE_RECOVERED": 3,
}

_RE_HOSTNAME = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)



SUPPORTED_LANGUAGES: tuple[str, ...] = ("en", "es")
LANGUAGE_LABELS: dict[str, str] = {"en": "English", "es": "Español"}

TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "banner_ok": "INTERNET OK",
        "banner_down": "INTERNET DOWN",
        "banner_dns": "DNS RESOLUTION FAILURE",
        "gw_isp_fail": "\nLocal gateway responds -> ISP failure",
        "gw_local_fail": "\nLocal gateway unreachable -> local router or cable failure",
        "col_group": "Group",
        "col_name": "Name",
        "col_host": "Host:Port",
        "col_method": "Method",
        "col_status": "Status",
        "col_latency": "Latency",
        "col_down": "Outages",
        "col_last": "Last Check",
        "grp_ref": "Internet",
        "grp_custom": "Service",
        "grp_dns": "Internet",
        "grp_gw": "Gateway",
        "name_system_dns": "System DNS",
        "name_local_gw": "Local Gateway",
        "status_up": "[OK]",
        "status_up_refused": "[OK*]",
        "status_down": "[FAIL] ({reason})",
        "status_starting": "[WAIT]",
        "panel_header_title": "NETWORK DIAGNOSTICS",
        "panel_header_outage": "INTERNET OUTAGE",
        "win_title_ok": "Netprobe [v{version}] — OK",
        "win_title_outage": "Netprobe [v{version}] — INTERNET OUTAGE",
        "panel_latency_title": "Latency (ms) - Last {n} samples",
        "panel_events_title": "Recent Activity",
        "label_status": "Overall Status",
        "label_interface": "Interface",
        "label_interface_compact": "IF",
        "stat_min": "Minimum",
        "stat_min_compact": "Min",
        "stat_avg": "Average",
        "stat_avg_compact": "Avg",
        "stat_loss": "Loss",
        "stat_loss_compact": "Loss",
        "events_empty": "[INFO] Waiting for probe results...",
        "reason_port_closed": "port closed",
        "reason_no_response": "no response",
        "reason_dns_failure": "dns failure",
        "reason_invalid_host": "invalid host",
        "reason_pending": "pending",
        "reason_adapter_disconnected": "adapter disconnected",
        "banner_multi_ok": "INTERNET OK ({up}/{total} INTERFACES UP)",
        "banner_multi_alert": "NETWORK ALERT: {down}/{total} INTERFACES DOWN",
        "banner_multi_dns": "DNS FAILURE ({up}/{total} UP)",
        "iface_disconnected": "disconnected",
        "iface_selector_title": "Select Network Interfaces",
        "iface_sel_col_chk": "Sel",
        "iface_sel_col_id": "ID",
        "iface_sel_col_name": "Interface / Name",
        "iface_sel_col_ip": "IP Address",
        "iface_sel_col_type": "Type / Status",
        "iface_type_default": "[DEFAULT]",
        "iface_type_wan": "[WAN]",
        "iface_type_lan": "[LAN]",
        "iface_type_offline": "[OFFLINE]",
        "iface_default_ip": "OS Routing",
        "iface_selector_help": "[↑/↓ j/k] Move  [Space] Toggle  [A] All  [W] WAN  [0/D] Default  [Enter] Apply  [Esc] Cancel",
        "msg_interfaces_set": "Interfaces updated: {items}.",
        "msg_interfaces_none_selected": "Select at least one interface to run the probe (Space to toggle, Esc to cancel).",
        "iface_list_title": "Detected Network Interfaces",
        "iface_col_name": "Adapter Name",
        "iface_col_ip": "IPv4",
        "iface_col_idx": "Index",
        "iface_col_gw": "Gateway",
        "iface_col_dns": "DNS Server",
        "iface_col_metric": "Metric",
        "iface_default_label": "Default(OS)",
        "menu_add_title": "Add Target",
        "menu_edit_title": "Modify Target",
        "menu_edit_ref_title": "Modify Reference Target",
        "menu_edit_dns_title": "Modify DNS Monitoring",
        "menu_edit_pick_title": "Select Target to Modify",
        "tgt_mgr_title": "Targets",
        "tgt_mgr_add": "Add target",
        "tgt_mgr_empty": "No targets configured. Press Add target to create one.",
        "tgt_actions_title": "Target Actions",
        "tgt_act_edit": "Edit",
        "tgt_act_del": "Delete",
        "tgt_del_prompt": "Delete target '{name}' ({dest})?",
        "tgt_dns_removed": "DNS target removed.",
        "menu_remove_title": "Delete Target",
        "menu_back_help": "[Enter] Confirm  [Esc] Back",
        "iface_none_found": "No active non-loopback IPv4 interfaces detected.",
        "stat_outages": "Outages: {count}",
        "stat_avail": "Availability: {pct:.1f}%",
        "stat_avail_compact": "Avail: {pct:.1f}%",
        "stat_session": "Session: {dur}",
        "stat_last_outage": "Last outage: {summary}",
        "reconnect_summary": "Internet down for {dur}",
        "mode_continuity": "CONTINUITY",
        "mode_events": "EVENTS",
        "audio_on": "ON",
        "audio_muted": "MUTED",
        "visual_yes": "YES",
        "visual_no": "NO",
        "status_bar": "Alarm Mode: {mode} | Sound alert: {audio} | Visual alert: {visual} | Lang: {lang_code}",
        "prompt_remove": "Remove site [{choices}]\nEnter site number (Enter=confirm, Esc=cancel): {buf}_",
        "msg_cancelled": "Cancelled.",
        "msg_no_sites": "No targets to remove.",
        "msg_invalid_number": "Enter a valid number.",
        "msg_site_added": "Added '{name}' ({host}:{port}).",
        "msg_site_updated": "Updated '{name}' ({host}:{port}).",
        "msg_dns_updated": "DNS settings updated.",
        "msg_site_exists": "{host}:{port} is already in the list.",
        "msg_site_removed": "Removed '{name}' ({host}:{port}).",
        "msg_invalid_index": "Invalid site number.",
        "msg_invalid_host_port": "Invalid host or port.",
        "msg_alarm_mode": "Alarm mode: {mode}.",
        "msg_audio_on": "Sound alert enabled.",
        "msg_audio_off": "Sound alert muted.",
        "msg_visual_on": "Visual alert enabled.",
        "msg_visual_off": "Visual alert disabled.",
        "msg_lang_changed": "Language: {label} ({code}).",
        "warn_no_audio": "No audio device available: visual alert enabled automatically.",
        "reset_label": "Reset",
        "reset_title": "Reset Factory Defaults",
        "reset_prompt": "Reset config.json to factory defaults? (outages.csv will be kept)",
        "reset_help": "[Y / Enter] Reset config.json   [Esc] Cancel",
        "msg_reset_config": "Configuration reset to factory defaults.",
        "msg_file_opened": "Opened {name} in editor.",
        "open_err_title": "Open Log File",
        "open_err_body": "Could not open the file automatically ({err}).\nYou can open it manually at:",
        "open_err_help": "[Enter / Esc] Back",
        "app_subtitle": "Network Continuity and Diagnostics Monitor",
        "alert_banner_down": "▲ ALERT: NETWORK OUTAGE DETECTED",
        "alert_banner_iface_one": "INTERFACE DOWN: {name}",
        "alert_banner_iface_many": "NETWORK OUTAGE: {down}/{total} INTERFACES DOWN ({names})",
        "alert_banner_server_down": "▲ ALERT: SERVER DOWN — {host}:{port} not responding",
        "alert_banner_server_down_named": "▲ ALERT: SERVER DOWN — {name} ({host}:{port}) not responding",
        "remote_down_named": "REMOTE DOWN: {name} ({host}:{port})",
        "remote_down_unnamed": "REMOTE DOWN: {host}:{port}",
        "alert_banner_service_one": "SERVICE DOWN: {name} ({dest})",
        "alert_banner_service_many": "SERVICES DOWN: {count}",
        "alert_banner_recovery": "● CONNECTION RESTORED",
        "vpn_routed_ok": "VPN ROUTED (OS DEFAULT OK)",
        "chart_latency_iface": "Latency (ms) · {iface}",
        "col_time": "Time",
        "quit_toast_title": "Do you want to quit?",
        "quit_toast_body": "Press Ctrl+Q to quit the app",
        "notify_title_info": "Netprobe",
        "notify_title_warn": "Warning",
        "notify_title_error": "Error",
        "msg_vpn_on": "VPN Mode: ON",
        "msg_vpn_off": "VPN Mode: OFF",
        "msg_vpn_on_default": "VPN: ON (OS Default)",
        "hk_t": "Targets",
        "hk_a": "Add Target",
        "hk_b": "Alarm",
        "hk_i": "Interfaces",
        "hk_p": "VPN active?",
        "hk_e": "Edit Target",
        "hk_m": "Mute Sound",
        "hk_l": "Language",
        "hk_h": "History",
        "hk_d": "Delete Target",
        "hk_v": "Visual Alert",
        "hk_c": "Credits",
        "hk_g": "Background",
        "hk_n": "Install",
        "hk_x": "Reset",
        "hk_q": "Quit",
        "cmp_menu": "Menu",
        "btn_back": "Back",
        "btn_cancel": "Cancel",
        "btn_save": "Save",
        "btn_apply": "Apply",
        "btn_archive": "Archive",
        "btn_open": "Open",
        "btn_clear": "Clear",
        "btn_all": "All",
        "btn_alarm": "Alarm",
        "btn_keep_nics": "Keep NICs",
        "btn_use_default": "Use Default(OS)",
        "btn_key_yes": "[Y / Enter]",
        "modal_archive_title": "Archive History",
        "modal_archive_body": "Archive current history in logs/ and start a fresh empty log?",
        "modal_vpn_title": "VPN Mode · Confirmation",
        "modal_vpn_body": "If your VPN redirects all traffic or uses a kill switch, physical interfaces may report false positives.\nSwitch temporarily to Default(OS)?",
        "modal_credits_title": "Credits & License",
        "modal_credits_arch": "Architecture & Design",
        "modal_credits_impl": "Built with",
        "modal_quick_menu_title": "Quick Menu",
        "modal_site_ifaces_title": "Assign to Active Interfaces",
        "modal_site_ifaces_all": "All active interfaces",
        "modal_site_ifaces_help": "[↑/↓] Move  ·  [Space/Click] Toggle",
        "form_host_ip": "Host / IP:",
        "form_port": "Port:",
        "form_interfaces": "Interfaces:",
        "form_name": "Display Name:",
        "form_optional": "Optional",
        "form_protocol": "Protocol:",
        "form_type": "Type:",
        "form_alerting": "Alerting:",
        "form_mute_label": "Mute when internet is down",
        "form_all_active": "All active  [Space]",
        "form_examples": "Examples: 1.1.1.1 · erp.company.com (8443) · 192.168.10.5 (ICMP)",
        "form_help": "[Tab/↑↓] Move  ·  [Space] Toggle / Open",
        "form_err_port": "Invalid port: '{port}' (1-65535).",
        "dns_enable_label": "Enable DNS monitoring",
        "dns_state": "State:",
        "dns_domain": "Domain:",
        "dns_server": "DNS Server:",
        "dns_server_ph": "OS / adapter default",
        "ifaces_help": "[↑/↓] Move  ·  [Space/Click] Toggle  ·  [Esc] Cancel",
        "ifaces_legend": "• Default(OS): automatically follows the primary route chosen by Windows/Linux (recommended when switching between Wi-Fi, Ethernet, or VPN).\n• [WAN] / [LAN]: indicates whether the interface reaches the Internet or an internal/virtual network (e.g. Hyper-V, Tailscale).\n• Alarm:ON/OFF: controls whether an outage on that specific interface triggers sound/visual alerts ([N] to toggle).",
        "ifaces_alarm_prefix": "Alarm:",
        "history_title": "Event History",
        "history_count_title": "{title} · {count} records",
        "history_count_capped_title": "{title} · {total} records (latest {shown})",
        "history_col_date": "Date",
        "history_col_time": "Time",
        "history_col_mode": "Mode",
        "history_col_src_ip": "Source IP",
        "history_col_target": "Target",
        "history_col_event": "Event / Status",
        "history_empty": "No events recorded.",
        "history_clean": "History is already clean.",
        "history_archived": "Archived: {name}",
        "tip_t": "Manage monitored targets (add, edit, delete)",
        "tip_b": "Configure Continuity/Events mode, sound alert, and visual alerts",
        "tip_i": "Select active network interfaces and per-NIC alarm toggles",
        "tip_p": "Toggle VPN profile (higher thresholds and OS-default routing option)",
        "tip_l": "Switch UI language (English / Spanish)",
        "tip_h": "View live event history from logs/outages.csv",
        "msg_ref_keep_one": "At least one Internet site must remain.",
        "tip_c": "View credits, license, and factory reset",
        "tip_n": "Install Netprobe to your user folder and add to PATH",
        "tip_x": "Reset config.json to factory defaults (keeps logs)",
        "tip_q": "Quit Netprobe safely",
        "inst_title": "Install Netprobe",
        "inst_body_new": "Install Netprobe v{new} to user space?\nDestination: {dest}\nData & logs will be stored in: {data_dir}",
        "inst_confirm_replace": "An existing Netprobe installation (v{old}) was found. Do you want to replace it with v{new}? The previous version will be backed up to releases/v{old}.",
        "inst_btn_install": "Install",
        "inst_btn_replace": "Replace",
        "inst_progress": "Installing Netprobe v{new}...",
        "inst_done": "Netprobe v{new} installed at {dest}. Open a new terminal to run 'netprobe'.",
        "inst_err": "Installation error: {detail}",
        "uninst_btn": "Uninstall",
        "uninst_title": "Uninstall Netprobe",
        "uninst_confirm": "Remove Netprobe from {dest} and user PATH?\nYour logs and connection history in {data_dir} will NOT be deleted.",
        "uninst_done": "Netprobe has been uninstalled and removed from PATH. Your logs and connection history were preserved at: {data_path}",
        "credits_install_info": "Mode: Installed · {path} · PATH: {path_st}",
        "path_registered": "Registered",
        "path_not_registered": "Not registered",
        "tip_g": "Keep monitoring running in the background and close the UI",
        "bg_confirm_title": "Run in Background",
        "bg_confirm_body": "Do you want to keep Netprobe running in the background? The interface will close, but monitoring will stay active and reopen in full screen if an outage occurs.",
        "bg_btn_confirm": "Run in Background",
        "bg_daemon_failed": "Could not start background daemon: {detail}",
        "daemon_ipc_connecting": "Connecting to background service...",
        "daemon_ipc_reconnecting": "DAEMON DISCONNECTED · RECONNECTING...",
        "daemon_ipc_unavailable": "Cannot connect to background service (IPC unavailable).",
        "daemon_ipc_unavailable_detail": "Cannot connect to background service (IPC unavailable): {detail}",
        "daemon_start_timeout": "The background service did not become ready on local IPC in time.",
        "daemon_start_timeout_detail": "The background service did not become ready on local IPC in time ({detail}).",
        "tag_fail": "[FAIL]",
        "daemon_quit_title": "Exit Netprobe",
        "daemon_quit_body": "Netprobe is connected to the background monitoring daemon. What would you like to do?",
        "daemon_quit_bg": "Return to background",
        "daemon_quit_stop": "Stop monitoring and exit",
        "daemon_stopped_msg": "Netprobe background daemon stopped.",
        "daemon_not_running": "No active Netprobe background daemon found.",
        "help_modal_title": "Quick Help · Shortcuts & Options",
        "help_modal_hint": "[↑/↓] Scroll",
        "hk_s": "Run Mode",
        "tip_s": "Configure execution mode (Client / Server)",
        "hk_k": "Connect",
        "hk_k_server": "Connected Clients",
        "tip_k": "Connect to a remote Netprobe server",
        "tip_k_server": "View connected clients and connection history",
        "hk_r_local": "View: Local",
        "hk_r_remote": "View: Remote",
        "hk_r_server": "Active Servers",
        "tip_r": "Switch instantly between Local and Remote server views",
        "tip_r_server": "Manage configured server instances (add, edit, start/stop, delete)",
        "remote_badge": "REMOTE · {host}:{port}",
        "remote_disconnected_badge": "REMOTE OFFLINE · {host}:{port}",
        "remote_offline_badge": "REMOTE OFFLINE",
        "view_actions_title": "View Actions",
        "server_badge": "SRV: {host}:{port}",
        "server_badge_prefix": "SERVERS",
        "server_badge_stopped": "STOPPED",
        "srv_title": "Execution Mode · Remote HTTP/JSON Server",
        "srv_edit_title": "Edit Server",
        "srv_mgr_title": "Configured Servers",
        "srv_mgr_actions_title": "Server Actions",
        "srv_mgr_col_name": "Interface",
        "srv_mgr_col_port": "Port",
        "srv_mgr_col_auth": "Auth",
        "srv_mgr_col_status": "Status",
        "srv_mgr_status_running": "[RUNNING]",
        "srv_mgr_status_starting": "[STARTING]",
        "srv_mgr_status_failed": "[FAILED]",
        "srv_mgr_status_stopped": "[STOPPED]",
        "srv_cnt_active_one": "{n} active",
        "srv_cnt_active_many": "{n} active",
        "srv_cnt_starting": "{n} starting",
        "srv_cnt_failed_one": "{n} failed",
        "srv_cnt_failed_many": "{n} failed",
        "srv_mgr_empty": "No configured servers. Press Add Server to create one.",
        "srv_mgr_btn_add": "Add Server",
        "srv_mgr_btn_edit": "Edit",
        "srv_mgr_btn_start": "Start",
        "srv_mgr_btn_stop": "Stop",
        "srv_mgr_btn_del": "Delete",
        "srv_del_title": "Delete Server",
        "srv_del_prompt": "Remove server {detail}? If active, it will be stopped first.",
        "srv_iface_lbl": "Listen Interface:",
        "srv_port_lbl": "Port:",
        "srv_auth_lbl": "Authentication:",
        "srv_auth_chk": "Require Bearer token",
        "srv_token_lbl": "Bearer Token:",
        "srv_token_ph": "Leave empty to auto-generate",
        "srv_token_ph_keep": "Leave empty to keep current token",
        "srv_btn_regen": "Regenerate",
        "srv_btn_start": "Start Server",
        "srv_err_internal_conflict": "Internal conflict: a server is already configured on {detail}",
        "srv_err_unspecified_ip": "Wildcard IP {detail} is not allowed; select a specific interface IP.",
        "srv_err_missing_token": "Cannot start {detail}: missing stored Bearer token.",
        "srv_err_bind_conflict": "Local port conflict on {detail}",
        "srv_err_net_conflict": "Another service is already responding on {detail}",
        "srv_started": "Server listening on {host}:{port}.",
        "srv_updated": "Server configuration updated ({detail}).",
        "srv_updated_restarted": "Server updated and restarted on {host}:{port}.",
        "srv_stopped": "Remote servers stopped.",
        "srv_stopped_id": "Server stopped ({detail}).",
        "srv_removed": "Server removed ({detail}).",
        "srv_token_title": "Generated Bearer Token",
        "srv_token_body": "Save this token now. It is stored encrypted locally and will not be shown again:",
        "srv_token_copy": "Copy Token",
        "srv_token_copied": "Token copied to clipboard.",
        "alarm_modal_title": "Alarm Configuration",
        "alarm_lbl_mode": "Alarm Mode:",
        "alarm_lbl_audio": "Sound alert:",
        "alarm_chk_audio": "Enable sound alert",
        "alarm_lbl_visual": "Visual alert:",
        "alarm_chk_visual": "Flash banner on outage",
        "alarm_mode_help_tip": "View difference between Events and Continuity modes",
        "alarm_mode_help_title": "Alarm Modes",
        "alarm_mode_help_events": "Only triggers alerts (sound or visual) when a new state change occurs (e.g., an outage or recovery). Ideal to avoid repetitive noise.",
        "alarm_mode_help_continuity": "Keeps the alert active persistently or periodically while the target or link remains down, until it recovers or is muted.",
        "cli_title": "Connect to Remote Server",
        "cli_host_lbl": "Server IP / Host:",
        "cli_port_lbl": "Port:",
        "cli_name_lbl": "Name (label):",
        "cli_name_ph": "(optional: e.g. Office, Home)",
        "cli_auth_lbl": "Authentication:",
        "cli_auth_chk": "Use Bearer token",
        "cli_token_lbl": "Bearer Token:",
        "cli_token_ph": "Paste Bearer token",
        "cli_remember_lbl": "Remember:",
        "cli_remember_chk": "Remember token (Yes/No)",
        "cli_remember_help_title": "Remember Token Behavior",
        "cli_remember_help_installed": "Installed Mode: encrypts and binds the token to this machine/user using the OS vault (DPAPI / Keyring / machine-id).",
        "cli_remember_help_portable": "Portable Mode: encrypts the token with the local key (data/.netprobe.key), but it is NOT bound to this device.",
        "cli_security_note_installed": "Transit security: tokens and all HTTP payloads are encrypted with HKDF-SHA256 + AES-256-GCM. When saved (Remember = Yes), the token is encrypted and bound to this device via the OS vault (DPAPI / Keyring / machine-id).",
        "cli_security_note_portable": "Transit security: tokens and all HTTP payloads are encrypted with HKDF-SHA256 + AES-256-GCM. In Portable Mode (Remember = Yes), the token is encrypted with the local key (data/.netprobe.key) without device binding.",
        "portable_tok_warn_title": "Portable Mode · Token Warning",
        "portable_tok_warn_body": "Portable environment detected: the token will be stored encrypted with the local key (data/.netprobe.key), but it is not bound to this device. Anyone who copies this entire folder will be able to use the token to connect to the service. To protect it at the OS level, use installed mode.",
        "portable_tok_warn_confirm": "Save & Connect",
        "sec_machine_mismatch": "This environment does not match the machine where the token was configured. Please re-enter the token.",
        "iface_fallback_notice": "Interface {ifaces} not found; using Default(OS) (saved config preserved).",
        "iface_fallback_badge": "Fallback: {ifaces} → Default(OS)",
        "cli_err_replay": "Encrypted session rejected (expired or replayed timestamp).",
        "cli_btn_connect": "Connect",
        "cli_btn_disconnect": "Disconnect",
        "cli_err_auth": "Authentication failed (HTTP 401): invalid or missing token.",
        "cli_err_http": "Remote server returned HTTP {detail}.",
        "cli_err_timeout": "Connection timed out ({detail}).",
        "cli_err_network": "Network error: {detail}",
        "cli_err_invalid": "Invalid remote status payload ({detail}).",
        "cli_connected": "Connected to remote server {host}:{port}.",
        "cli_disconnected": "Disconnected from remote server.",
        "cli_view_local": "Switched to Local view.",
        "cli_view_remote": "Switched to Remote view ({host}:{port}).",
        "loading_generic": "Loading...",
        "loading_starting_server": "Starting server ({host}:{port})...",
        "loading_stopping_server": "Stopping server ({detail})...",
        "loading_stopping_servers": "Stopping active servers...",
        "loading_restarting_server": "Updating & restarting server ({host}:{port})...",
        "loading_connecting": "Connecting to server ({host}:{port})...",
        "loading_reconnecting": "Connection interrupted · Reconnecting ({host}:{port})...",
        "loading_esc_hint": "[Esc] Cancel & switch to Local view",
        "run_mode_title": "Execution Mode",
        "run_mode_prompt": "Select the active operating mode:",
        "run_mode_client_title": "Client Mode (default)",
        "run_mode_client_desc": "Monitors this device's connectivity and lets you connect to a remote Netprobe server to view its status.",
        "run_mode_server_title": "Server Mode",
        "run_mode_server_desc": "Exposes this device's metrics and status over an encrypted API (HKDF-SHA256 + AES-256-GCM) for remote Netprobe clients.",
        "run_mode_server": "Server Mode",
        "run_mode_client": "Client Mode",
        "run_mode_switched_server": "Switched to Server Mode.",
        "run_mode_switched_client": "Switched to Client Mode.",
        "stop_servers_confirm_title": "Switch to Client Mode",
        "stop_servers_confirm_body": "There are currently {count} interface(s) running in server mode. Switching to client mode will stop them (configurations are saved). Are you sure?",
        "conn_hist_btn": "Connections",
        "conn_hist_btn_all": "Full History",
        "conn_hist_title": "Connection History",
        "conn_hist_col_event": "Role / Event",
        "conn_hist_col_server": "Server",
        "conn_hist_col_host": "Client / Origin",
        "conn_hist_col_client_ip": "Client IP",
        "conn_hist_col_detail": "Detail",
        "conn_hist_empty": "No connection events recorded.",
        "conn_hist_cleared": "Connection history cleared.",
        "conn_hist_filtered_cleared": "Connection history cleared for {server}.",
        "conn_clear_title": "Clear Connection History",
        "conn_clear_body": "Permanently truncate the connection history file without creating backups?",
        "conn_clear_filtered_body": "Permanently remove connection events only for {server}?",
        "clients_title": "Connected Clients",
        "clients_empty": "No active clients in the last 30s.",
        "clients_col_server": "Server (IP:Port)",
        "clients_col_client": "Client (IP)",
        "clients_col_mac": "Client MAC",
        "clients_col_reqs": "HTTP Requests",
        "clients_col_last": "Last Seen",
        "conn_ev_SERVER_STARTED": "Server started",
        "conn_ev_SERVER_STOPPED": "Server stopped",
        "conn_ev_SERVER_START_FAILED": "Server start failed",
        "conn_ev_CLIENT_CONNECTED": "Client connected",
        "conn_ev_CLIENT_DISCONNECTED": "Client disconnected",
        "conn_ev_AUTH_FAILED_401": "Authentication failed (401)",
        "view_picker_title": "Select View",
        "view_local_label": "Local (this machine)",
        "view_badge_local": "LOCAL",
        "view_status_online": "[ONLINE]",
        "view_status_offline": "[OFFLINE]",
        "view_btn_select": "Select",
        "view_btn_add": "Add Server",
        "view_btn_remove": "Disconnect",
    },
    "es": {
        "banner_ok": "INTERNET OK",
        "banner_down": "SIN INTERNET",
        "banner_dns": "SIN RESOLUCIÓN DE NOMBRES",
        "gw_isp_fail": "\nGateway local responde -> falla el proveedor",
        "gw_local_fail": "\nGateway local sin respuesta -> falla router o cable local",
        "col_group": "Grupo",
        "col_name": "Nombre",
        "col_host": "Host:Puerto",
        "col_method": "Método",
        "col_status": "Estado",
        "col_latency": "Latencia",
        "col_down": "Caídas",
        "col_last": "Últ. Rev.",
        "grp_ref": "Internet",
        "grp_custom": "Servicio",
        "grp_dns": "Internet",
        "grp_gw": "Gateway",
        "name_system_dns": "DNS del sistema",
        "name_local_gw": "Gateway local",
        "status_up": "[OK]",
        "status_up_refused": "[OK*]",
        "status_down": "[FAIL] ({reason})",
        "status_starting": "[WAIT]",
        "panel_header_title": "DIAGNÓSTICO DE RED",
        "panel_header_outage": "CAÍDA DE INTERNET",
        "win_title_ok": "Netprobe [v{version}] — OK",
        "win_title_outage": "Netprobe [v{version}] — CAÍDA DE INTERNET",
        "panel_latency_title": "Latencia (ms) - Últimas {n} muestras",
        "panel_events_title": "Actividad Reciente",
        "label_status": "Estado General",
        "label_interface": "Interfaz",
        "label_interface_compact": "IF",
        "stat_min": "Mínimo",
        "stat_min_compact": "Mín",
        "stat_avg": "Promedio",
        "stat_avg_compact": "Prom",
        "stat_loss": "Pérdida",
        "stat_loss_compact": "Pérd",
        "events_empty": "[INFO] Esperando resultados de sondeo...",
        "reason_port_closed": "puerto cerrado",
        "reason_no_response": "sin respuesta",
        "reason_dns_failure": "sin resolución",
        "reason_invalid_host": "host inválido",
        "reason_pending": "pendiente",
        "reason_adapter_disconnected": "adaptador desconectado",
        "banner_multi_ok": "INTERNET OK ({up}/{total} INTERFACES ARRIBA)",
        "banner_multi_alert": "ALERTA DE RED: {down}/{total} INTERFACES CAÍDAS",
        "banner_multi_dns": "FALLA DNS ({up}/{total} ARRIBA)",
        "iface_disconnected": "desconectado",
        "iface_selector_title": "Seleccionar interfaces de red",
        "iface_sel_col_chk": "Sel",
        "iface_sel_col_id": "ID",
        "iface_sel_col_name": "Interfaz / Nombre",
        "iface_sel_col_ip": "Dirección IP",
        "iface_sel_col_type": "Tipo / Estado",
        "iface_type_default": "[DEFECTO]",
        "iface_type_wan": "[WAN]",
        "iface_type_lan": "[LAN]",
        "iface_type_offline": "[SIN ENLACE]",
        "iface_default_ip": "Ruteo del SO",
        "iface_selector_help": "[↑/↓ j/k] Mover  [Espacio] Marcar  [A] Todas  [W] WAN  [0/D] Defecto  [Enter] Confirmar  [Esc] Cancelar",
        "msg_interfaces_set": "Interfaces actualizadas: {items}.",
        "msg_interfaces_none_selected": "Selecciona al menos una interfaz para ejecutar la prueba (Espacio para marcar, Esc para volver).",
        "iface_list_title": "Interfaces de Red Detectadas",
        "iface_col_name": "Adaptador",
        "iface_col_ip": "IPv4",
        "iface_col_idx": "Índice",
        "iface_col_gw": "Gateway",
        "iface_col_dns": "Servidor DNS",
        "iface_col_metric": "Métrica",
        "iface_default_label": "Defecto(SO)",
        "menu_add_title": "Agregar destino",
        "menu_edit_title": "Modificar destino",
        "menu_edit_ref_title": "Modificar objetivo de referencia",
        "menu_edit_dns_title": "Modificar monitoreo DNS",
        "menu_edit_pick_title": "Seleccionar destino a modificar",
        "tgt_mgr_title": "Destinos",
        "tgt_mgr_add": "Agregar destino",
        "tgt_mgr_empty": "No hay destinos configurados. Pulsa Agregar destino para crear uno.",
        "tgt_actions_title": "Acciones del destino",
        "tgt_act_edit": "Editar",
        "tgt_act_del": "Eliminar",
        "tgt_del_prompt": "¿Eliminar el destino '{name}' ({dest})?",
        "tgt_dns_removed": "Destino DNS eliminado.",
        "menu_remove_title": "Eliminar destino",
        "menu_back_help": "[Enter] Confirmar  [Esc] Volver",
        "iface_none_found": "No se detectaron interfaces IPv4 activas.",
        "stat_outages": "Caídas: {count}",
        "stat_avail": "Disponibilidad: {pct:.1f}%",
        "stat_avail_compact": "Disp.: {pct:.1f}%",
        "stat_session": "Sesión: {dur}",
        "stat_last_outage": "Último corte: {summary}",
        "reconnect_summary": "Sin internet durante {dur}",
        "mode_continuity": "CONTINUIDAD",
        "mode_events": "EVENTOS",
        "audio_on": "ACTIVA",
        "audio_muted": "SILENCIADA",
        "visual_yes": "SÍ",
        "visual_no": "NO",
        "status_bar": "Modo Alarma: {mode} | Alerta sonora: {audio} | Alerta visual: {visual} | Idioma: {lang_code}",
        "prompt_remove": "Eliminar sitio [{choices}]\nIngresa el número del sitio (Enter=confirmar, Esc=cancelar): {buf}_",
        "msg_cancelled": "Cancelado.",
        "msg_no_sites": "No hay destinos para eliminar.",
        "msg_invalid_number": "Ingresa un número válido.",
        "msg_site_added": "Agregado '{name}' ({host}:{port}).",
        "msg_site_updated": "Actualizado '{name}' ({host}:{port}).",
        "msg_dns_updated": "Configuración DNS actualizada.",
        "msg_site_exists": "{host}:{port} ya está en la lista.",
        "msg_site_removed": "Eliminado '{name}' ({host}:{port}).",
        "msg_invalid_index": "Número de sitio inválido.",
        "msg_invalid_host_port": "Host o puerto inválido.",
        "msg_alarm_mode": "Modo de alarma: {mode}.",
        "msg_audio_on": "Alerta sonora activada.",
        "msg_audio_off": "Alerta sonora silenciada.",
        "msg_visual_on": "Alerta visual activada.",
        "msg_visual_off": "Alerta visual desactivada.",
        "msg_lang_changed": "Idioma: {label} ({code}).",
        "warn_no_audio": "Sin dispositivo de audio: alerta visual activada automáticamente.",
        "reset_label": "Restablecer",
        "reset_title": "Restablecer Valores de Fábrica",
        "reset_prompt": "¿Restablecer config.json a los valores de fábrica? (se conserva outages.csv)",
        "reset_help": "[S / Enter] Restablecer config.json   [Esc] Cancelar",
        "msg_reset_config": "Configuración restablecida a valores de fábrica.",
        "msg_file_opened": "Archivo {name} abierto en el editor.",
        "open_err_title": "Abrir Archivo de Historial",
        "open_err_body": "No se pudo abrir el archivo automáticamente ({err}).\nPuedes abrirlo manualmente en:",
        "open_err_help": "[Enter / Esc] Volver",
        "app_subtitle": "Monitor de Continuidad y Diagnóstico de Red",
        "alert_banner_down": "▲ ALERTA: CAÍDA DE RED DETECTADA",
        "alert_banner_iface_one": "CAÍDA DE INTERFAZ: {name}",
        "alert_banner_iface_many": "CAÍDA DE RED: {down}/{total} INTERFACES CAÍDAS ({names})",
        "alert_banner_server_down": "▲ ALERTA: SERVIDOR CAÍDO — {host}:{port} no responde",
        "alert_banner_server_down_named": "▲ ALERTA: SERVIDOR CAÍDO — {name} ({host}:{port}) no responde",
        "remote_down_named": "CAÍDA EN REMOTO: {name} ({host}:{port})",
        "remote_down_unnamed": "CAÍDA EN REMOTO: {host}:{port}",
        "alert_banner_service_one": "CAÍDA DE SERVICIO: {name} ({dest})",
        "alert_banner_service_many": "CAÍDA DE SERVICIOS: {count}",
        "alert_banner_recovery": "● CONEXIÓN RESTABLECIDA",
        "vpn_routed_ok": "TRÁFICO POR VPN (DEFECTO SO OK)",
        "chart_latency_iface": "Latencia (ms) · {iface}",
        "col_time": "Hora",
        "quit_toast_title": "¿Deseas salir?",
        "quit_toast_body": "Pulsa Ctrl+Q para salir de la aplicación",
        "notify_title_info": "Netprobe",
        "notify_title_warn": "Advertencia",
        "notify_title_error": "Error",
        "msg_vpn_on": "Modo VPN: ON",
        "msg_vpn_off": "Modo VPN: OFF",
        "msg_vpn_on_default": "VPN: ON (Defecto SO)",
        "hk_t": "Destinos",
        "hk_a": "Agregar Destino",
        "hk_b": "Alarma",
        "hk_i": "Interfaces",
        "hk_p": "¿VPN activa?",
        "hk_e": "Editar Destino",
        "hk_m": "Silenciar Sonido",
        "hk_l": "Idioma",
        "hk_h": "Historial",
        "hk_d": "Eliminar Destino",
        "hk_v": "Alerta Visual",
        "hk_c": "Créditos",
        "hk_g": "Segundo plano",
        "hk_n": "Instalar",
        "hk_x": "Restablecer",
        "hk_q": "Salir",
        "cmp_menu": "Menú",
        "btn_back": "Volver",
        "btn_cancel": "Cancelar",
        "btn_save": "Guardar",
        "btn_apply": "Aplicar",
        "btn_archive": "Archivar",
        "btn_open": "Abrir",
        "btn_clear": "Limpiar",
        "btn_all": "Todas",
        "btn_alarm": "Alarma",
        "btn_keep_nics": "Mantener NICs",
        "btn_use_default": "Usar Defecto(SO)",
        "btn_key_yes": "[S / Enter]",
        "modal_archive_title": "Archivar Historial",
        "modal_archive_body": "¿Archivar el historial actual en logs/ y dejar uno nuevo limpio?",
        "modal_vpn_title": "Modo VPN · Confirmación",
        "modal_vpn_body": "Si tu VPN redirige todo el tráfico o usa kill switch, las interfaces físicas actuales podrían reportar falsos positivos.\n¿Cambiar temporalmente a Defecto(SO)?",
        "modal_credits_title": "Créditos y Licencia",
        "modal_credits_arch": "Arquitectura y Diseño",
        "modal_credits_impl": "Implementado con",
        "modal_quick_menu_title": "Menú Rápido",
        "modal_site_ifaces_title": "Asignar a Interfaces Activas",
        "modal_site_ifaces_all": "Todas las activas",
        "modal_site_ifaces_help": "[↑/↓] Mover  ·  [Espacio/Clic] Marcar",
        "form_host_ip": "Host / IP:",
        "form_port": "Puerto:",
        "form_interfaces": "Interfaces:",
        "form_name": "Nombre (alias):",
        "form_optional": "Opcional",
        "form_protocol": "Protocolo:",
        "form_type": "Tipo:",
        "form_alerting": "Alerta:",
        "form_mute_label": "Silenciar si cae Internet",
        "form_all_active": "Todas las activas  [Espacio]",
        "form_examples": "Ejemplos: 1.1.1.1 · erp.empresa.com (8443) · 192.168.10.5 (ICMP)",
        "form_help": "[Tab/↑↓] Mover  ·  [Espacio] Alternar / Abrir",
        "form_err_port": "Puerto inválido: '{port}' (1-65535).",
        "dns_enable_label": "Activar monitoreo DNS",
        "dns_state": "Estado:",
        "dns_domain": "Dominio:",
        "dns_server": "Servidor DNS:",
        "dns_server_ph": "Sistema / adaptador",
        "ifaces_help": "[↑/↓] Mover  ·  [Espacio/Clic] Marcar  ·  [Esc] Cancelar",
        "ifaces_legend": "• Defecto(SO): sigue automáticamente la ruta principal elegida por Windows/Linux (recomendado si cambias entre Wi-Fi, Ethernet o VPN).\n• [WAN] / [LAN]: indica si la interfaz sale a Internet o a una red interna/virtual (ej. Hyper-V, Tailscale).\n• Alarma:ON/OFF: controla si una caída en esa interfaz específica dispara alertas sonoras/visuales ([N] para alternar).",
        "ifaces_alarm_prefix": "Alarma:",
        "history_title": "Historial de Eventos",
        "history_count_title": "{title} · {count} registros",
        "history_count_capped_title": "{title} · {total} registros (últimos {shown})",
        "history_col_date": "Fecha",
        "history_col_time": "Hora",
        "history_col_mode": "Modo",
        "history_col_src_ip": "IP origen",
        "history_col_target": "Objetivo",
        "history_col_event": "Evento / Estado",
        "history_empty": "No hay eventos registrados.",
        "history_clean": "El historial ya está limpio.",
        "history_archived": "Archivado: {name}",
        "tip_t": "Gestiona los destinos monitoreados (agregar, editar, eliminar)",
        "tip_b": "Configura modo Continuidad/Eventos, alerta sonora y alerta visual",
        "tip_i": "Selecciona interfaces de red activas y alertas por adaptador",
        "tip_p": "Alterna perfil VPN (umbrales más altos y opción de ruta del SO)",
        "tip_l": "Cambia el idioma de la interfaz (Español / Inglés)",
        "tip_h": "Abre el historial en vivo de logs/outages.csv",
        "msg_ref_keep_one": "Debe quedar al menos un sitio de Internet.",
        "tip_c": "Muestra créditos, licencia y restablecimiento de fábrica",
        "tip_n": "Instala Netprobe en tu carpeta de usuario y agrégalo al PATH",
        "tip_x": "Restablece config.json a valores de fábrica (conserva logs)",
        "tip_q": "Cierra Netprobe de forma segura",
        "inst_title": "Instalar Netprobe",
        "inst_body_new": "¿Instalar Netprobe v{new} en el espacio de usuario?\nDestino: {dest}\nLos datos y logs se guardarán en: {data_dir}",
        "inst_confirm_replace": "Ya existe una instalación de Netprobe (v{old}). ¿Deseas reemplazarla por v{new}? La versión anterior se respaldará en releases/v{old}.",
        "inst_btn_install": "Instalar",
        "inst_btn_replace": "Reemplazar",
        "inst_progress": "Instalando Netprobe v{new}...",
        "inst_done": "Netprobe v{new} instalado en {dest}. Abre una nueva terminal para usar 'netprobe'.",
        "inst_err": "Error al instalar: {detail}",
        "uninst_btn": "Desinstalar",
        "uninst_title": "Desinstalar Netprobe",
        "uninst_confirm": "¿Eliminar Netprobe de {dest} y del PATH de usuario?\nTus logs e historial de conexiones en {data_dir} NO se eliminarán.",
        "uninst_done": "Netprobe ha sido desinstalado y removido del PATH. Tus logs e historial de conexiones no se eliminaron y permanecen en: {data_path}",
        "credits_install_info": "Modo: Instalado · {path} · PATH: {path_st}",
        "path_registered": "Registrado",
        "path_not_registered": "No registrado",
        "tip_g": "Deja el monitoreo activo en segundo plano y cierra la interfaz",
        "bg_confirm_title": "Ejecutar en segundo plano",
        "bg_confirm_body": "¿Deseas dejar Netprobe ejecutándose en segundo plano? La interfaz se cerrará, pero el monitoreo continuará activo y se reabrirá en pantalla completa si ocurre una caída.",
        "bg_btn_confirm": "Pasar a segundo plano",
        "bg_daemon_failed": "No se pudo iniciar el servicio en segundo plano: {detail}",
        "daemon_ipc_connecting": "Conectando al servicio en segundo plano...",
        "daemon_ipc_reconnecting": "DESCONECTADO DEL DAEMON · RECONECTANDO...",
        "daemon_ipc_unavailable": "No hay conexión con el servicio en segundo plano (IPC no disponible).",
        "daemon_ipc_unavailable_detail": "No hay conexión con el servicio en segundo plano (IPC no disponible): {detail}",
        "daemon_start_timeout": "El servicio en segundo plano no respondió a tiempo en el IPC local.",
        "daemon_start_timeout_detail": "El servicio en segundo plano no respondió a tiempo en el IPC local ({detail}).",
        "tag_fail": "[FALLO]",
        "daemon_quit_title": "Salir de Netprobe",
        "daemon_quit_body": "Netprobe está conectado al monitoreo en segundo plano. ¿Qué deseas hacer?",
        "daemon_quit_bg": "Volver a segundo plano",
        "daemon_quit_stop": "Detener monitoreo y salir",
        "daemon_stopped_msg": "Servicio en segundo plano de Netprobe detenido.",
        "daemon_not_running": "No hay ningún servicio en segundo plano activo.",
        "help_modal_title": "Ayuda Rápida · Atajos y Opciones",
        "help_modal_hint": "[↑/↓] Desplazar",
        "hk_s": "Modo de ejecución",
        "tip_s": "Configura el modo de ejecución (Cliente / Servidor)",
        "hk_k": "Conectar",
        "hk_k_server": "Clientes conectados",
        "tip_k": "Conéctate a un servidor Netprobe remoto",
        "tip_k_server": "Muestra los clientes conectados y el historial de conexiones",
        "hk_r_local": "Vista: Local",
        "hk_r_remote": "Vista: Remoto",
        "hk_r_server": "Servidores activos",
        "tip_r": "Alterna al instante entre la vista Local y la del servidor remoto",
        "tip_r_server": "Gestiona instancias de servidor configuradas (agregar, editar, iniciar/detener, eliminar)",
        "remote_badge": "REMOTO · {host}:{port}",
        "remote_disconnected_badge": "REMOTO SIN CONEXIÓN · {host}:{port}",
        "remote_offline_badge": "REMOTO SIN CONEXIÓN",
        "view_actions_title": "Acciones de vista",
        "server_badge": "SRV: {host}:{port}",
        "server_badge_prefix": "SERVIDORES",
        "server_badge_stopped": "DETENIDOS",
        "srv_title": "Modo de ejecución · Servidor HTTP/JSON",
        "srv_edit_title": "Editar servidor",
        "srv_mgr_title": "Servidores configurados",
        "srv_mgr_actions_title": "Acciones del servidor",
        "srv_mgr_col_name": "Interfaz",
        "srv_mgr_col_port": "Puerto",
        "srv_mgr_col_auth": "Auth",
        "srv_mgr_col_status": "Estado",
        "srv_mgr_status_running": "[ACTIVO]",
        "srv_mgr_status_starting": "[CARGANDO]",
        "srv_mgr_status_failed": "[FALLIDO]",
        "srv_mgr_status_stopped": "[DETENIDO]",
        "srv_cnt_active_one": "{n} activo",
        "srv_cnt_active_many": "{n} activos",
        "srv_cnt_starting": "{n} cargando",
        "srv_cnt_failed_one": "{n} fallido",
        "srv_cnt_failed_many": "{n} fallidos",
        "srv_mgr_empty": "No hay servidores configurados. Pulsa Agregar servidor para crear uno.",
        "srv_mgr_btn_add": "Agregar servidor",
        "srv_mgr_btn_edit": "Editar",
        "srv_mgr_btn_start": "Iniciar",
        "srv_mgr_btn_stop": "Detener",
        "srv_mgr_btn_del": "Eliminar",
        "srv_del_title": "Eliminar servidor",
        "srv_del_prompt": "¿Eliminar el servidor {detail}? Si está activo, se detendrá primero.",
        "srv_iface_lbl": "Interfaz / IP:",
        "srv_port_lbl": "Puerto:",
        "srv_auth_lbl": "Autenticación:",
        "srv_auth_chk": "Exigir Bearer token",
        "srv_token_lbl": "Bearer Token:",
        "srv_token_ph": "Déjalo vacío para autogenerar",
        "srv_token_ph_keep": "Déjalo vacío para conservar el actual",
        "srv_btn_regen": "Regenerar",
        "srv_btn_start": "Iniciar Servidor",
        "srv_err_internal_conflict": "Conflicto interno: ya existe un servidor configurado en {detail}",
        "srv_err_unspecified_ip": "No se permite la IP comodín {detail}; selecciona una IP de interfaz específica.",
        "srv_err_missing_token": "No se puede iniciar {detail}: falta el Bearer token almacenado.",
        "srv_err_bind_conflict": "Conflicto local: el puerto ya está en uso en {detail}",
        "srv_err_net_conflict": "Conflicto en red: otro servicio ya responde en {detail}",
        "srv_started": "Servidor escuchando en {host}:{port}.",
        "srv_updated": "Configuración de servidor actualizada ({detail}).",
        "srv_updated_restarted": "Servidor actualizado y reiniciado en {host}:{port}.",
        "srv_stopped": "Servidores remotos detenidos.",
        "srv_stopped_id": "Servidor detenido ({detail}).",
        "srv_removed": "Servidor eliminado ({detail}).",
        "srv_token_title": "Bearer Token Generado",
        "srv_token_body": "Guarda este token ahora. Se almacena cifrado localmente y no se volverá a mostrar:",
        "srv_token_copy": "Copiar Token",
        "srv_token_copied": "Token copiado al portapapeles.",
        "alarm_modal_title": "Configuración de alarma",
        "alarm_lbl_mode": "Modo Alarma:",
        "alarm_lbl_audio": "Alerta sonora:",
        "alarm_chk_audio": "Activar alerta sonora",
        "alarm_lbl_visual": "Alerta visual:",
        "alarm_chk_visual": "Parpadear banner ante caída",
        "alarm_mode_help_tip": "Ver diferencia entre modo Eventos y Continuidad",
        "alarm_mode_help_title": "Modos de Alarma",
        "alarm_mode_help_events": "Solo activa la alerta (sonora o visual) cuando ocurre un cambio de estado nuevo (p. ej., una caída o una recuperación). Ideal para evitar ruido repetitivo.",
        "alarm_mode_help_continuity": "Mantiene la alerta activa de forma persistente o periódica mientras el objetivo o enlace siga caído, hasta que se recupere o se silencie.",
        "cli_title": "Conectar a servidor",
        "cli_host_lbl": "IP / Host:",
        "cli_port_lbl": "Puerto:",
        "cli_name_lbl": "Nombre (etiqueta):",
        "cli_name_ph": "(opcional: ej. Oficina, Casa)",
        "cli_auth_lbl": "Autenticación:",
        "cli_auth_chk": "Usar Bearer token",
        "cli_token_lbl": "Bearer Token:",
        "cli_token_ph": "Pega el Bearer token",
        "cli_remember_lbl": "Recordar:",
        "cli_remember_chk": "Recordar token (Sí/No)",
        "cli_remember_help_title": "Comportamiento de Recordar Token",
        "cli_remember_help_installed": "Modo Instalado: guarda el token cifrado y vinculado a este equipo/usuario mediante la bóveda o identificador del sistema (DPAPI / Keyring / machine-id).",
        "cli_remember_help_portable": "Modo Portable: cifra el token con la llave local (data/.netprobe.key), pero NO queda vinculado a este equipo.",
        "cli_security_note_installed": "Seguridad en tránsito: el token y todo payload HTTP viajan cifrados con HKDF-SHA256 + AES-256-GCM. Al guardar (Recordar = Sí), el token se cifra vinculado a este equipo con la bóveda del sistema (DPAPI / Keyring / machine-id).",
        "cli_security_note_portable": "Seguridad en tránsito: el token y todo payload HTTP viajan cifrados con HKDF-SHA256 + AES-256-GCM. En Modo Portable (Recordar = Sí), el token se cifra con la llave local (data/.netprobe.key) sin vinculación a este equipo.",
        "portable_tok_warn_title": "Modo Portable · Advertencia de Token",
        "portable_tok_warn_body": "Entorno portable detectado: el token se guardará cifrado con la llave local (data/.netprobe.key), pero no está vinculado a este equipo. Cualquier persona que copie esta carpeta completa podrá usar el token para conectarse al servicio. Para protegerlo a nivel de sistema, usa el modo instalado.",
        "portable_tok_warn_confirm": "Guardar y Conectar",
        "sec_machine_mismatch": "Este entorno no coincide con el equipo donde se configuró el token. Vuelve a ingresarlo.",
        "iface_fallback_notice": "Interfaz {ifaces} no encontrada; usando Defecto(SO) (configuración conservada).",
        "iface_fallback_badge": "Respaldo: {ifaces} → Defecto(SO)",
        "cli_err_replay": "Sesión cifrada rechazada (timestamp expirado o repetido).",
        "cli_btn_connect": "Conectar",
        "cli_btn_disconnect": "Desconectar",
        "cli_err_auth": "Error de autenticación (HTTP 401): token inválido o faltante.",
        "cli_err_http": "El servidor remoto respondió HTTP {detail}.",
        "cli_err_timeout": "Tiempo de espera agotado ({detail}).",
        "cli_err_network": "Error de red: {detail}",
        "cli_err_invalid": "Respuesta remota inválida ({detail}).",
        "cli_connected": "Conectado al servidor remoto {host}:{port}.",
        "cli_disconnected": "Desconectado del servidor remoto.",
        "cli_view_local": "Vista cambiada a Local.",
        "cli_view_remote": "Vista cambiada a Remoto ({host}:{port}).",
        "loading_generic": "Cargando...",
        "loading_starting_server": "Iniciando servidor ({host}:{port})...",
        "loading_stopping_server": "Deteniendo servidor ({detail})...",
        "loading_stopping_servers": "Deteniendo servidores activos...",
        "loading_restarting_server": "Actualizando y reiniciando servidor ({host}:{port})...",
        "loading_connecting": "Conectando al servidor ({host}:{port})...",
        "loading_reconnecting": "Conexión interrumpida · Reconectando ({host}:{port})...",
        "loading_esc_hint": "[Esc] Cancelar y volver a Vista Local",
        "run_mode_title": "Modo de ejecución",
        "run_mode_prompt": "Selecciona el modo de funcionamiento activo:",
        "run_mode_client_title": "Modo Cliente (por defecto)",
        "run_mode_client_desc": "Monitorea la conectividad de este equipo y permite conectarse a un servidor Netprobe remoto para ver su estado.",
        "run_mode_server_title": "Modo Servidor",
        "run_mode_server_desc": "Expone métricas y estado de este equipo mediante API cifrada (HKDF-SHA256 + AES-256-GCM) para que otros clientes Netprobe se conecten.",
        "run_mode_server": "Modo Servidor",
        "run_mode_client": "Modo Cliente",
        "run_mode_switched_server": "Cambiado a Modo Servidor.",
        "run_mode_switched_client": "Cambiado a Modo Cliente.",
        "stop_servers_confirm_title": "Cambiar a Modo Cliente",
        "stop_servers_confirm_body": "Actualmente hay {count} interfaz(ces) en modo servidor. Al cambiar a modo cliente, se apagarán (sus configuraciones se conservan). ¿Estás seguro?",
        "conn_hist_btn": "Conexiones",
        "conn_hist_btn_all": "Historial total",
        "conn_hist_title": "Historial de Conexiones",
        "conn_hist_col_event": "Rol / Evento",
        "conn_hist_col_server": "Servidor",
        "conn_hist_col_host": "Cliente / Origen",
        "conn_hist_col_client_ip": "IP Cliente",
        "conn_hist_col_detail": "Detalle",
        "conn_hist_empty": "No hay eventos de conexión registrados.",
        "conn_hist_cleared": "Historial de conexiones vaciado.",
        "conn_hist_filtered_cleared": "Historial de conexiones vaciado para {server}.",
        "conn_clear_title": "Limpiar Historial de Conexiones",
        "conn_clear_body": "¿Vaciar directamente el archivo de historial de conexiones sin crear copias de respaldo?",
        "conn_clear_filtered_body": "¿Eliminar permanentemente del historial únicamente los eventos de {server}?",
        "clients_title": "Clientes Conectados",
        "clients_empty": "No hay clientes activos en los últimos 30s.",
        "clients_col_server": "Servidor (IP:Puerto)",
        "clients_col_client": "Cliente (IP)",
        "clients_col_mac": "MAC Cliente",
        "clients_col_reqs": "Peticiones HTTP",
        "clients_col_last": "Última vez",
        "conn_ev_SERVER_STARTED": "Servidor iniciado",
        "conn_ev_SERVER_STOPPED": "Servidor detenido",
        "conn_ev_SERVER_START_FAILED": "Error al iniciar servidor",
        "conn_ev_CLIENT_CONNECTED": "Cliente conectado",
        "conn_ev_CLIENT_DISCONNECTED": "Cliente desconectado",
        "conn_ev_AUTH_FAILED_401": "Autenticación fallida (401)",
        "view_picker_title": "Seleccionar vista",
        "view_local_label": "Local (este equipo)",
        "view_badge_local": "LOCAL",
        "view_status_online": "[EN LÍNEA]",
        "view_status_offline": "[SIN CONEXIÓN]",
        "view_btn_select": "Seleccionar",
        "view_btn_add": "Agregar servidor",
        "view_btn_remove": "Desconectar",
    },
}

_REASON_KEYS: dict[str, str] = {
    "port closed": "reason_port_closed",
    "no response": "reason_no_response",
    "dns failure": "reason_dns_failure",
    "invalid host": "reason_invalid_host",
    "pending": "reason_pending",
    "adapter disconnected": "reason_adapter_disconnected",
}


def detect_system_language() -> str:
    """Detect OS UI language prioritizing Spanish ('es') and English ('en')."""
    for env_var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_var, "").strip().lower()
        if val.startswith("es"):
            return "es"
        if val.startswith("en"):
            return "en"
    if sys.platform == "win32":
        try:
            primary_lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF
            if primary_lang_id == 0x0A:
                return "es"
            if primary_lang_id == 0x09:
                return "en"
        except (AttributeError, OSError):
            pass
    try:
        loc_code = (locale.getlocale()[0] or "").strip().lower()
        if loc_code.startswith("es"):
            return "es"
    except ValueError:
        pass
    return "en"


def resolve_language(code: str | None) -> str:
    """Normalize a language setting ('auto', 'en', 'es', 'es-CO', ...) to a supported code."""
    if not code:
        return detect_system_language()
    norm = str(code).strip().lower()
    if norm == "auto" or not norm:
        return detect_system_language()
    if norm.startswith("es"):
        return "es"
    if norm.startswith("en"):
        return "en"
    return "en"


def tr(lang: str, key: str, **kwargs: Any) -> str:
    """Return the localized UI string for key with optional format arguments."""
    table = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    template = table.get(key, TRANSLATIONS["en"].get(key, key))
    return template.format(**kwargs) if kwargs else template


def tr_resp(lang: str, key: str, compact: bool = False, **kwargs: Any) -> str:
    """Return full or compact localized UI string depending on terminal width."""
    if compact:
        compact_key = f"{key}_compact"
        table = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
        if compact_key in table or compact_key in TRANSLATIONS["en"]:
            return tr(lang, compact_key, **kwargs)
    return tr(lang, key, **kwargs)


def get_active_profile(config: dict[str, Any]) -> dict[str, float | int]:
    """Return active latency/loss/debounce thresholds for Direct vs VPN profile."""
    is_vpn = bool(config.get("vpn_mode", False))
    prof = dict(VPN_PROFILES[is_vpn])
    for key in ("dns_warn_ms", "tcp_warn_ms", "tcp_high_ms", "loss_warn_pct", "loss_fail_pct"):
        if key in config and isinstance(config[key], (int, float)) and not isinstance(config[key], bool):
            prof[key] = float(config[key])
    return prof




def get_base_dir() -> Path:
    """Return the directory containing the script package root or frozen PyInstaller executable."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_bundle_dir() -> Path:
    """Return the directory containing bundled resources (_MEIPASS when frozen)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


def format_duration(seconds: float) -> str:
    """Format a duration in seconds as a concise human-readable string."""
    total = max(0, int(round(seconds)))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours} h {minutes} min {secs} s"
    if minutes:
        return f"{minutes} min {secs} s"
    return f"{secs} s"





DEFAULT_REFERENCES: list[dict[str, Any]] = [
    {"name": "Quad9", "host": "9.9.9.9", "method": "tcp", "port": 443},
    {"name": "Google", "host": "8.8.8.8", "method": "tcp", "port": 443},
    {"name": "Cloudflare", "host": "1.1.1.1", "method": "tcp", "port": 443},
]

DEFAULT_CONFIG: dict[str, Any] = {
    "interval_s": 2,
    "timeout_s": 1.5,
    "failures_to_down": 3,
    "successes_to_up": 2,
    "alarm_mode": "continuity",
    "audio_enabled": True,
    "visual_mode": False,
    "continuity_pulse_s": 5,
    "check_dns_resolution": True,
    "dns_test_hostname": "google.com",
    "dns_server": "",
    "detect_gateway": False,
    "vpn_mode": False,
    "interface_alerts": {},
    "language": "auto",
    "interfaces": [],
    "internet_references": copy.deepcopy(DEFAULT_REFERENCES),
    "custom_sites": [],
    "execution_mode": "client",
    "remote_servers": [],
    "remote_client": {
        "enabled": False,
        "host": "",
        "port": 8787,
        "use_auth": True,
        "remember": False,
        "token_enc": "",
    },
    "remote_clients": [],
}



def validate_host(host: str) -> bool:
    """Return True if host is a valid IPv4/IPv6 address or RFC 1123 hostname."""
    if not isinstance(host, str):
        return False
    h = host.strip()
    if not h or len(h) > 253 or h.startswith("-") or "://" in h or "/" in h:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in h):
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    labels = h.rstrip(".").split(".")
    if all(label.isdigit() for label in labels):
        return False
    return bool(_RE_HOSTNAME.fullmatch(h.rstrip(".")))


def validate_port(port: Any) -> bool:
    """Return True if port is an integer between 1 and 65535 (excluding bool)."""
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def parse_host_port(text: str, default_port: int = 443) -> tuple[str, int]:
    """Parse 'host', 'host:port', '[ipv6]:port', or bare IPv6 with validation."""
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Address cannot be empty.")
    host, port_str = cleaned, ""
    if cleaned.startswith("["):
        close_idx = cleaned.find("]")
        if close_idx == -1:
            raise ValueError("Invalid IPv6 format (missing ']').")
        host = cleaned[1:close_idx]
        rest = cleaned[close_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("Invalid format after ']'.")
            port_str = rest[1:]
    elif cleaned.count(":") == 1:
        host, port_str = cleaned.rsplit(":", 1)
    host = host.strip()
    if not validate_host(host):
        raise ValueError(f"Invalid host: '{host}'.")
    if not port_str:
        return host, default_port
    if not port_str.isdigit():
        raise ValueError(f"Invalid port: '{port_str}' (must be 1-65535).")
    port = int(port_str)
    if not validate_port(port):
        raise ValueError(f"Port out of range: {port} (must be 1-65535).")
    return host, port




@dataclass(frozen=True)
class NetworkInterface:
    """Metadata for a local network adapter or the OS default routing pseudo-interface."""

    name: str
    ipv4: str = ""
    if_index: int = 0
    gateway: str = ""
    dns_server: str = ""
    metric: int = 9999
    connected: bool = True
    mac: str = "—"




@dataclass(frozen=True)
class CheckResult:
    """Normalized result of a single network probe."""

    raw_status: str  # "OPEN", "REFUSED", "NO_RESPONSE"
    latency_ms: float | None
    detail: str = ""




@dataclass
class TargetState:
    """Configuration and debounced runtime state for a single monitored target."""

    name: str
    host: str
    port: int
    method: str
    group: str  # "reference", "custom", "gateway", "dns"
    mute_when_internet_down: bool = True
    status: str = "STARTING"  # "STARTING", "UP", "DOWN"
    last_raw: str = ""
    detail: str = "pending"
    latency_ms: float | None = None
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    outage_count: int = 0
    down_since: float | None = None
    last_check: str = "--:--:--"
    muted_during_outage: bool = False

    def log_key(self) -> str:
        if self.group == "dns":
            return f"DNS:{self.host}"
        if self.method == "icmp":
            return f"{self.name} ({self.host})"
        return f"{self.name} ({self.host}:{self.port})"

    def apply_result(
        self,
        res: CheckResult,
        failures_threshold: int,
        successes_threshold: int,
        now_mono: float,
        time_label: str,
    ) -> tuple[str | None, float | None]:
        """Apply group semantics and debounce thresholds, returning (transition, duration_s)."""
        self.last_raw = res.raw_status
        self.latency_ms = res.latency_ms
        self.last_check = time_label
        is_success = (
            res.raw_status in ("OPEN", "REFUSED")
            if self.group in ("reference", "gateway")
            else res.raw_status == "OPEN"
        )
        if is_success:
            self.detail = "port closed (host reachable)" if res.raw_status == "REFUSED" else ""
            self.consecutive_failures = 0
            self.consecutive_successes += 1
            if self.status == "STARTING":
                self.status = "UP"
                return None, None
            if self.status == "DOWN" and self.consecutive_successes >= successes_threshold:
                duration = (now_mono - self.down_since) if self.down_since is not None else 0.0
                self.status = "UP"
                self.down_since = None
                return "RECOVERY", max(0.0, duration)
            return None, None

        self.detail = res.detail or ("port closed" if res.raw_status == "REFUSED" else "no response")
        self.consecutive_successes = 0
        self.consecutive_failures += 1
        if self.status != "DOWN" and self.consecutive_failures >= failures_threshold:
            self.status = "DOWN"
            self.outage_count += 1
            self.down_since = now_mono
            return "DOWN", None
        return None, None




@dataclass
class InterfaceContext:
    """Independent continuity state machine bound to a single network interface."""

    spec: str
    iface: NetworkInterface
    references: list[TargetState]
    custom_sites: list[TargetState]
    dns_target: TargetState | None
    gateway_target: TargetState | None
    internet_status: str = "UP"
    internet_down_since: float | None = None
    internet_outages: int = 0
    dns_alert_active: bool = False
    dns_down_since: float | None = None
    last_outage_duration_s: float | None = None
    last_reconnect_summary: str = ""
    downtime_accum_s: float = 0.0
    alert_enabled: bool = True
    latency_history: deque[float | None] = field(default_factory=lambda: deque(maxlen=60))

    def log_prefix(self) -> str:
        return "" if self.iface.name == "default" else f"[{self.iface.name}] "




@dataclass
class UIState:
    """Typed state for interactive TUI views, forms, scrolling, and notifications."""

    mode: str = "normal"  # "normal", "add_host", "add_name", "edit_pick", "edit_site", "edit_ref", "edit_dns", "remove", "interfaces", "site_ifaces", "history", "history_open_error", "vpn_confirm", "reset_confirm", "credits", "compact_menu"
    buffer: str = ""
    pending_host: str = ""
    pending_port: int = 443
    message: str = ""
    message_style: str = "cyan"
    message_until: float = 0.0
    recovery_banner_until: float = 0.0
    _was_outage: bool = False
    available_interfaces: list[NetworkInterface] = field(default_factory=list)
    iface_cursor: int = 0
    iface_selected: set[int] = field(default_factory=set)
    iface_preset: str | None = None
    iface_alerts: dict[str, bool] = field(default_factory=dict)
    add_cursor: int = 0
    add_host: str = ""
    add_host_pos: int = 0
    add_port: str = "443"
    add_port_pos: int = 3
    add_name: str = ""
    add_name_pos: int = 0
    add_method: str = "tcp"
    add_target_type: str = "service"
    add_mute: bool = True
    add_interfaces: list[str] = field(default_factory=list)
    add_iface_choices: list[str] = field(default_factory=list)
    add_error: str = ""
    edit_index: int = 0
    edit_items: list[tuple[str, int, str]] = field(default_factory=list)
    edit_pick_cursor: int = 0
    dns_cursor: int = 0
    dns_enabled: bool = True
    dns_domain: str = "google.com"
    dns_domain_pos: int = 10
    dns_server: str = ""
    dns_server_pos: int = 0
    site_ifaces_choices: list[str] = field(default_factory=list)
    site_ifaces_cursor: int = 0
    site_ifaces_return_mode: str = "add_host"
    history_rows: list[dict[str, str]] = field(default_factory=list)
    history_offset: int = 0
    history_clear_confirm: bool = False
    history_path: str = ""
    history_stat: tuple[int, int, int] | None = None
    open_err_msg: str = ""
    open_err_path: str = ""
    dash_scroll: int = 0
    dash_max_scroll: int = 0
    dash_page_size: int = 10


