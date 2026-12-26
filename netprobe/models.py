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


VERSION = "1.4.0"
APP_NAME = "Network Continuity Probe"
ORGANIZATION = "Isora Cloud Group"
AUTHOR = "Sandra Gabriela Puerto Torres"
LICENSE_ID = "Apache-2.0"

CONFIG_FILENAME = "config.json"
LOG_DIR = "logs"
LOG_FILENAME = "outages.csv"
MAX_LOG_BYTES = 5 * 1024 * 1024
CSV_HEADERS = ["timestamp", "tz", "interface", "mode", "target", "protocol", "host", "port", "event", "duration_s"]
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
        "iface_row": "{name} ({ip})",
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
        "msg_interfaces_invalid": "Invalid interface selection.",
        "msg_interfaces_none_selected": "Select at least one interface to run the probe (Space to toggle, Esc to cancel).",
        "iface_list_title": "Detected Network Interfaces",
        "iface_col_name": "Adapter Name",
        "iface_col_ip": "IPv4",
        "iface_col_idx": "Index",
        "iface_col_gw": "Gateway",
        "iface_col_dns": "DNS Server",
        "iface_col_metric": "Metric",
        "iface_default_label": "Default(OS)",
        "menu_add_title": "Add Custom Site",
        "menu_edit_title": "Modify Custom Site",
        "menu_edit_ref_title": "Modify Reference Target",
        "menu_edit_dns_title": "Modify DNS Monitoring",
        "menu_edit_pick_title": "Select Site to Modify",
        "menu_edit_ref_pick_title": "Modify Reference Targets / DNS",
        "menu_remove_title": "Delete Site",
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
        "status_bar": "Alarm Mode: {mode} | Audio: {audio} | Visual Flash: {visual} | Lang: {lang_code}",
        "hotkeys_bar": (
            "[A] Add Site  [D] Delete Site  [B] Alarm Mode  [M] Mute Audio\n"
            "[V] Visual Flash  [I] Interfaces  [L] Language  [Q] Quit"
        ),
        "prompt_add_host": "Add site — Enter host or host:port (default 443; Enter=confirm, Esc=cancel): {buf}_",
        "prompt_add_name": "Display name for {host}:{port} (Enter=use host, Esc=cancel): {buf}_",
        "prompt_remove": "Remove site [{choices}]\nEnter site number (Enter=confirm, Esc=cancel): {buf}_",
        "msg_cancelled": "Cancelled.",
        "msg_no_sites": "No sites to remove.",
        "msg_no_sites_edit": "No custom sites to modify.",
        "msg_invalid_number": "Enter a valid number.",
        "msg_site_added": "Added '{name}' ({host}:{port}).",
        "msg_site_updated": "Updated '{name}' ({host}:{port}).",
        "msg_dns_updated": "DNS settings updated.",
        "msg_site_exists": "{host}:{port} is already in the list.",
        "msg_site_removed": "Removed '{name}' ({host}:{port}).",
        "msg_invalid_index": "Invalid site number.",
        "msg_invalid_host_port": "Invalid host or port.",
        "msg_alarm_mode": "Alarm mode: {mode}.",
        "msg_audio_on": "Audio enabled.",
        "msg_audio_off": "Audio muted.",
        "msg_visual_on": "Visual mode enabled.",
        "msg_visual_off": "Visual mode disabled.",
        "msg_lang_changed": "Language: {label} ({code}).",
        "warn_no_audio": "No audio device available: visual mode enabled automatically.",
        "reset_label": "Reset",
        "reset_title": "Reset Factory Defaults",
        "reset_prompt": "Reset config.json to factory defaults? (outages.csv will be kept)",
        "reset_help": "[Y / Enter] Reset config.json   [Esc] Cancel",
        "msg_reset_config": "Configuration reset to factory defaults.",
        "msg_file_opened": "Opened {name} in editor.",
        "msg_file_open_err": "Could not open file: {err}",
        "open_err_title": "Open Log File",
        "open_err_body": "Could not open the file automatically ({err}).\nYou can open it manually at:",
        "open_err_help": "[Enter / Esc] Back",
        "app_subtitle": "Network Continuity and Diagnostics Monitor",
        "alert_banner_down": "▲ ALERT: NETWORK OUTAGE DETECTED",
        "alert_banner_service_one": "▲ ALERT: SERVICE DOWN — {name} ({dest})",
        "alert_banner_service_many": "▲ ALERT: {count} SERVICES DOWN",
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
        "hk_a": "Add Host",
        "hk_b": "Alarm Mode",
        "hk_i": "Interfaces",
        "hk_p": "VPN Mode",
        "hk_e": "Edit Host",
        "hk_m": "Mute Audio",
        "hk_l": "Language",
        "hk_h": "History",
        "hk_d": "Delete Host",
        "hk_v": "Visual Alert",
        "hk_c": "Credits",
        "hk_x": "Reset",
        "hk_q": "Quit",
        "cmp_menu": "Menu",
        "btn_back": "Back",
        "btn_cancel": "Cancel",
        "btn_save": "Save",
        "btn_apply": "Apply",
        "btn_modify": "Modify",
        "btn_delete": "Delete",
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
        "form_port": "Port:",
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
        "edit_pick_help": "[↑/↓ / Click] Select",
        "ifaces_help": "[↑/↓] Move  ·  [Space/Click] Toggle  ·  [Esc] Cancel",
        "ifaces_alarm_prefix": "Alarm:",
        "history_title": "Event History",
        "history_count_title": "{title} · {count} records",
        "history_count_capped_title": "{title} · {total} records (latest {shown})",
        "history_help": "[↑/↓ PgUp/PgDn] Scroll  [Click header] Sort  [O] Open  [C] Clear  [Esc] Back",
        "history_col_date": "Date",
        "history_col_time": "Time",
        "history_col_mode": "Mode",
        "history_col_target": "Target",
        "history_col_event": "Event / Status",
        "history_empty": "No events recorded.",
        "history_clean": "History is already clean.",
        "history_archived": "Archived: {name}",
        "tip_a": "Add a custom Service or Internet target",
        "tip_b": "Switch between Continuity (periodic) and Events (changes only) alarms",
        "tip_i": "Select active network interfaces and per-NIC alarm toggles",
        "tip_p": "Toggle VPN profile (higher thresholds and OS-default routing option)",
        "tip_e": "Edit an existing Service, Internet reference, or DNS target",
        "tip_m": "Mute or unmute audible WAV alarm tones",
        "tip_l": "Switch UI language (English / Spanish)",
        "tip_h": "View live event history from logs/outages.csv",
        "msg_ref_keep_one": "At least one Internet site must remain.",
        "tip_d": "Delete a monitored Service or Internet site",
        "tip_v": "Toggle solid header visual alert banner on outage/recovery",
        "tip_c": "View credits, license, and factory reset",
        "tip_x": "Reset config.json to factory defaults (keeps logs)",
        "tip_q": "Quit Netprobe safely",
        "help_modal_title": "Quick Help · Shortcuts & Options",
        "help_modal_hint": "[↑/↓] Scroll",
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
        "iface_row": "{name} ({ip})",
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
        "msg_interfaces_invalid": "Selección de interfaces inválida.",
        "msg_interfaces_none_selected": "Selecciona al menos una interfaz para ejecutar la prueba (Espacio para marcar, Esc para volver).",
        "iface_list_title": "Interfaces de Red Detectadas",
        "iface_col_name": "Adaptador",
        "iface_col_ip": "IPv4",
        "iface_col_idx": "Índice",
        "iface_col_gw": "Gateway",
        "iface_col_dns": "Servidor DNS",
        "iface_col_metric": "Métrica",
        "iface_default_label": "Defecto(SO)",
        "menu_add_title": "Agregar sitio personalizado",
        "menu_edit_title": "Modificar sitio personalizado",
        "menu_edit_ref_title": "Modificar objetivo de referencia",
        "menu_edit_dns_title": "Modificar monitoreo DNS",
        "menu_edit_pick_title": "Seleccionar sitio a modificar",
        "menu_edit_ref_pick_title": "Modificar Referencias / DNS",
        "menu_remove_title": "Eliminar sitio",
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
        "audio_on": "ACTIVO",
        "audio_muted": "SILENCIADO",
        "visual_yes": "SÍ",
        "visual_no": "NO",
        "status_bar": "Modo Alarma: {mode} | Audio: {audio} | Alerta Visual: {visual} | Idioma: {lang_code}",
        "hotkeys_bar": (
            "[A] Agregar Sitio  [D] Eliminar Sitio  [B] Modo Alarma  [M] Silenciar Audio\n"
            "[V] Alerta Visual  [I] Interfaces  [L] Idioma  [Q] Salir"
        ),
        "prompt_add_host": "Agregar sitio — Ingresa host o host:puerto (por defecto 443; Enter=confirmar, Esc=cancelar): {buf}_",
        "prompt_add_name": "Nombre para {host}:{port} (Enter=usar host, Esc=cancelar): {buf}_",
        "prompt_remove": "Eliminar sitio [{choices}]\nIngresa el número del sitio (Enter=confirmar, Esc=cancelar): {buf}_",
        "msg_cancelled": "Cancelado.",
        "msg_no_sites": "No hay sitios para eliminar.",
        "msg_no_sites_edit": "No hay sitios propios para modificar.",
        "msg_invalid_number": "Ingresa un número válido.",
        "msg_site_added": "Agregado '{name}' ({host}:{port}).",
        "msg_site_updated": "Actualizado '{name}' ({host}:{port}).",
        "msg_dns_updated": "Configuración DNS actualizada.",
        "msg_site_exists": "{host}:{port} ya está en la lista.",
        "msg_site_removed": "Eliminado '{name}' ({host}:{port}).",
        "msg_invalid_index": "Número de sitio inválido.",
        "msg_invalid_host_port": "Host o puerto inválido.",
        "msg_alarm_mode": "Modo de alarma: {mode}.",
        "msg_audio_on": "Audio activado.",
        "msg_audio_off": "Audio silenciado.",
        "msg_visual_on": "Modo visual activado.",
        "msg_visual_off": "Modo visual desactivado.",
        "msg_lang_changed": "Idioma: {label} ({code}).",
        "warn_no_audio": "Sin dispositivo de audio: modo visual activado automáticamente.",
        "reset_label": "Restablecer",
        "reset_title": "Restablecer Valores de Fábrica",
        "reset_prompt": "¿Restablecer config.json a los valores de fábrica? (se conserva outages.csv)",
        "reset_help": "[S / Enter] Restablecer config.json   [Esc] Cancelar",
        "msg_reset_config": "Configuración restablecida a valores de fábrica.",
        "msg_file_opened": "Archivo {name} abierto en el editor.",
        "msg_file_open_err": "No se pudo abrir el archivo: {err}",
        "open_err_title": "Abrir Archivo de Historial",
        "open_err_body": "No se pudo abrir el archivo automáticamente ({err}).\nPuedes abrirlo manualmente en:",
        "open_err_help": "[Enter / Esc] Volver",
        "app_subtitle": "Monitor de Continuidad y Diagnóstico de Red",
        "alert_banner_down": "▲ ALERTA: CAÍDA DE RED DETECTADA",
        "alert_banner_service_one": "▲ ALERTA: SERVICIO CAÍDO — {name} ({dest})",
        "alert_banner_service_many": "▲ ALERTA: {count} SERVICIOS CAÍDOS",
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
        "hk_a": "Agregar Host",
        "hk_b": "Modo Alarma",
        "hk_i": "Interfaces",
        "hk_p": "Modo VPN",
        "hk_e": "Editar Host",
        "hk_m": "Silenciar Audio",
        "hk_l": "Idioma",
        "hk_h": "Historial",
        "hk_d": "Eliminar Host",
        "hk_v": "Alerta Visual",
        "hk_c": "Créditos",
        "hk_x": "Restablecer",
        "hk_q": "Salir",
        "cmp_menu": "Menú",
        "btn_back": "Volver",
        "btn_cancel": "Cancelar",
        "btn_save": "Guardar",
        "btn_apply": "Aplicar",
        "btn_modify": "Modificar",
        "btn_delete": "Eliminar",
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
        "form_port": "Puerto:",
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
        "edit_pick_help": "[↑/↓ / Clic] Seleccionar",
        "ifaces_help": "[↑/↓] Mover  ·  [Espacio/Clic] Marcar  ·  [Esc] Cancelar",
        "ifaces_alarm_prefix": "Alarma:",
        "history_title": "Historial de Eventos",
        "history_count_title": "{title} · {count} registros",
        "history_count_capped_title": "{title} · {total} registros (últimos {shown})",
        "history_help": "[↑/↓ PgUp/PgDn] Desplazar  [Clic cabecera] Ordenar  [O] Abrir  [C] Limpiar  [Esc] Volver",
        "history_col_date": "Fecha",
        "history_col_time": "Hora",
        "history_col_mode": "Modo",
        "history_col_target": "Objetivo",
        "history_col_event": "Evento / Estado",
        "history_empty": "No hay eventos registrados.",
        "history_clean": "El historial ya está limpio.",
        "history_archived": "Archivado: {name}",
        "tip_a": "Agrega un destino Servicio o Internet personalizado",
        "tip_b": "Alterna entre alarma de Continuidad (periódica) y Eventos (solo cambios)",
        "tip_i": "Selecciona interfaces de red activas y alertas por adaptador",
        "tip_p": "Alterna perfil VPN (umbrales más altos y opción de ruta del SO)",
        "tip_e": "Edita un destino Servicio, Internet o configuración DNS",
        "tip_m": "Silencia o reactiva las alertas sonoras WAV",
        "tip_l": "Cambia el idioma de la interfaz (Español / Inglés)",
        "tip_h": "Abre el historial en vivo de logs/outages.csv",
        "msg_ref_keep_one": "Debe quedar al menos un sitio de Internet.",
        "tip_d": "Elimina un sitio Servicio o Internet monitoreado",
        "tip_v": "Activa o desactiva el banner visual en el encabezado",
        "tip_c": "Muestra créditos, licencia y restablecimiento de fábrica",
        "tip_x": "Restablece config.json a valores de fábrica (conserva logs)",
        "tip_q": "Cierra Netprobe de forma segura",
        "help_modal_title": "Ayuda Rápida · Atajos y Opciones",
        "help_modal_hint": "[↑/↓] Desplazar",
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


