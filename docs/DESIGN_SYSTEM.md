# Sistema de Diseño TUI en Textual — Estándar Isora Cloud Group

**Organización:** Isora Cloud Group (`https://isora.com.co`)  
**Arquitecta y Diseñadora:** Sandra Gabriela Puerto Torres (SGPT) (`https://sandrapuerto.com` | `https://www.linkedin.com/in/sandra-puerto/`)  
**Ingeniería IA:** Google Antigravity AI  
**Licencia:** Apache-2.0  
**Alcance:** Fuente única de verdad para el diseño UI/UX, arquitectura de modales, comportamiento asíncrono, trazabilidad atómica, alertas e internacionalización de TUIs en Textual (`netprobe` y proyectos derivados).

> **Cómo usar este documento:**  
> Referencia `DESIGN_SYSTEM.md` al solicitar nuevas pantallas, modales o proyectos en Textual (p. ej., *"Implementa la TUI siguiendo `DESIGN_SYSTEM.md`"*). Las reglas marcadas como **`DEBE`** y **`NO DEBE`** son normativas; los tokens, clases CSS, identificadores Python y flujos reflejan el código real auditado.

---

## 1. Arquitectura Visual, Tokens de Color, Superficies y Tipografía

### 1.1 Filosofía de color semántico 90/10
- **90% neutros oscuros mate:** fondos, tarjetas, etiquetas, metadatos secundarios y divisores estructurales **DEBEN** mantenerse en grises oscuros mate (`#121212` a `#d4d4d4`).
- **10% color con propósito:**
  - El azul corporativo (`#569cd6`) se reserva para bordes activos, títulos, corchetes de atajos (`[T]`), íconos de ayuda contextual (`ⓘ`), enlaces clicables y estado de carga (`starting`).
  - Los colores semánticos (`#6a9955`, `#cca700`, `#f44747`) se reservan **exclusivamente** para estados operativos, banners de alerta y acciones destructivas.
- **NO DEBE** usarse una paleta arcoíris ni emojis decorativos dentro del cromo de la interfaz.

### 1.2 Tabla completa de tokens de color (`netprobe/tui/netprobe.tcss` y `netprobe/tui/theme.py`)

| Token / Rol | Hex / Valor | Uso principal |
| :--- | :--- | :--- |
| Canvas / Fondo de shell | `#121212` | `Screen`, `#app-shell`, `#shell-header`, `#diag-bar`, `#bottom-dock`, `#compact-footer` |
| Superficie elevada (tarjetas) | `#151515` | `.iface-card`, `#events-card` |
| Superficie modal / header compacto / track scrollbar | `#181818` | `.modal-box`, `.modal-box.modal-actions`, `#compact-header`, `scrollbar-background` |
| Superficie profunda (listas / tablas / pickers) | `#141414` | `.modal-table`, `.modal-selection-list`, `.picker-scroll`, `.form-checkbox > .toggle--button` |
| Superficie de control por defecto | `#252526` | `.modal-btn`, `.form-input`, `.form-toggle-btn`, `.form-checkbox`, `.hotkey-btn:hover`, `.compact-bar-btn:hover`, `.action-menu-btn:hover`, `.picker-row:hover` |
| Superficie de tooltip / cabecera / loading | `#1e1e1e` | `Tooltip`, `.datatable--header`, `.selection-list--button`, `.loading-modal-box` |
| Superficie hover de controles | `#333333` | `.modal-btn:hover`, `.form-toggle-btn:hover`, `.form-checkbox:hover` |
| Borde primario / divisores / scrollbar thumb | `#555555` | `border: round #555555`, `border-top/bottom: solid #555555`, `scrollbar-color`, `THEME_BORDER` |
| Borde interno de subcontenedores | `#333333` | `.modal-table`, `.modal-selection-list`, `.picker-scroll` |
| Texto primario | `#d4d4d4` | Datos principales, filas, controles, popovers, cuerpo de `Tooltip` (`THEME_TEXT`) |
| Texto atenuado / secundario | `#808080` | Etiquetas `.form-label`, ejes, atajos inactivos, hints, copyright footer (`THEME_MUTED`) |
| Texto inverso / foco activo | `#ffffff` | Botones enfocados, fila activa/cursor, banners de alerta |
| Acento de marca / foco | `#569cd6` | Bordes de modales activos, títulos, corchetes `[X]`, ícono `ⓘ`, `.inline-info-btn`, `#loading-spinner`, enlaces OSC 8, borde de `Tooltip` (`THEME_ACCENT`) |
| Relleno de foco (primario / cursor / fila activa) | `#264f78` | `.btn-primary`, `.datatable--cursor`, `.option-list--option-highlighted`, `.hotkey-btn:focus`, `.action-menu-btn:focus`, `.inline-info-btn:focus` |
| Relleno hover / foco de botón | `#3a6fa3` | `.modal-btn:focus`, `.btn-primary:hover`, `.btn-primary:focus` |
| Relleno de foco en input | `#2d3e50` | `.form-input:focus` |
| Relleno checkbox resaltado | `#1b3a59` | `.selection-list--button-highlighted` |
| Semántico OK / Activo | `#6a9955` | `[OK]`, `[ACTIVO]`/`[ACTIVE]`, texto checkbox marcado, borde de recuperación (`THEME_OK`) |
| Relleno OK (banner / marcado) | `#1f4d2a` | `#shell-header.alert-recovery #header-alert-text` (texto `#e6ffe6`), `.form-checkbox.-on > .toggle--button`, `.selection-list--button-selected` |
| Relleno OK (seleccionado + resaltado) | `#2e7d32` | `.selection-list--button-selected-highlighted` (texto `#ffffff`) |
| Semántico WARN / Degradado | `#cca700` | `[WARN]`, `[VPN]`, `.iface-card.card-warn`, desconexión remota en badge (`THEME_WARN`) |
| Relleno WARN (banner servicio caído) | `#6b5300` | `#shell-header.alert-service-down #header-alert-text` (texto `#fff8dc`) |
| Semántico FAIL / Crítico / Peligro | `#f44747` | `[FAIL]`, `[FALLIDO]`/`[FAILED]`, `.iface-card.card-down`, `.modal-error` (`THEME_ERR`) |
| Relleno FAIL (banner crítico) | `#7a1f1f` | `#shell-header.alert-down #header-alert-text` (texto `#ffffff`) |
| Relleno botón destructivo | `#6b2222` | `.modal-btn.btn-danger` (hover/focus `#8f2d2d`, texto `#ffffff`) |
| Telón modal (backdrop) | `rgba(0, 0, 0, 0.72)` | Fondo atenuado de `ModalScreen` |

### 1.3 Clases de superficie y componentes vigentes (`netprobe.tcss`)
- **Overlay de carga:** `.loading-modal-box` (`width: 56%; max-width: 58; min-width: 42; border: round #569cd6; background: #1e1e1e; padding: 1 2;`), `#loading-spinner` (`height: 3; color: #569cd6; margin: 0 0 1 0;`), `#loading-message` (`text-align: center; color: #d4d4d4;`).
- **Popover contextual de acciones:** `.modal-box.modal-actions` (`width: 52; max-width: 60; height: auto; border: round #569cd6; background: #181818; padding: 1 2;`), `.action-menu-list` (`width: 100%; height: auto; margin: 1 0 0 0;`), `.action-menu-btn` (`height: 1; border: none; background: transparent; color: #d4d4d4; text-align: left; padding: 0 1;`).
- **Botón inline de ayuda contextual:** `.inline-info-btn` (`width: auto; min-width: 3; height: 1; border: none; background: transparent; color: #569cd6; padding: 0 1; margin-left: 1;`; `:hover`/`:focus` → `background: #264f78; color: #ffffff;`).
- **Tabla embebida de interfaces en formulario de servidor:** `#srv-iface-table` (`height: auto; min-height: 3; max-height: 7; margin-bottom: 1;`).

### 1.4 Regla anti-saturación (`NO DEBE`)
- **NO DEBE** renderizarse ningún bloque con fondo azul sólido agresivo en estado de reposo dentro de tablas, listas expandibles ni popovers de acciones.
- Toda opción de menú contextual (`.action-menu-btn`, `.picker-row`) y todo botón auxiliar (`.inline-info-btn`, `.hotkey-btn`) **DEBE** permanecer en `background: transparent` en reposo, pasar a `#252526` en `:hover`, y aplicar `#264f78` con texto `#ffffff` (negrita en menú/foco) **únicamente** en `:focus` — manteniendo total consistencia visual con `.datatable--cursor`.

### 1.5 Jerarquía tipográfica y seguridad de marcado Rich

| Nivel | Uso | Estilo / Color |
| :--- | :--- | :--- |
| **L1 · Marca / Título principal** | Cabecera `#header-titles` (`NETPROBE` + `Isora Cloud Group`) | `bold #569cd6`, separador `  |  ` en `#555555`, organización en `bold #d4d4d4` |
| **L2 · Secciones y títulos de modal** | `#diag-bar`, `#events-card`, `.modal-title`, `.datatable--header` | `bold #569cd6` |
| **L3 · Datos primarios y nombres** | Valores de tabla, entradas, etiquetas de menú, botones neutros | `#d4d4d4` (`bold` cuando están enfocados o resaltados) |
| **L4 · Secundarios / Metadatos** | `.form-label`, ejes de gráfica, hints, copyright, atajos en reposo | `#808080` |
| **L5 · Foco activo / Inverso** | `.btn-primary`, `.btn-danger`, `.datatable--cursor`, banners sólidos | `#ffffff` sobre `#264f78`/`#3a6fa3`/`#6b2222`/`#7a1f1f`, `#fff8dc` sobre `#6b5300`, `#e6ffe6` sobre `#1f4d2a` |
| **L6 · Énfasis semántico** | Badges `[OK]`, `[ACTIVO]`, `[CARGANDO]`, `[FALLIDO]`, `[FAIL]`, errores | `bold #6a9955`, `bold #569cd6`, `bold #cca700`, `bold #f44747` |

- **Seguridad con corchetes:** toda etiqueta con corchetes (`[T]`, `[Enter]`, `[Esc]`, `[Esc / Enter]`) **DEBE** construirse mediante `rich.text.Text` (`_btn_text`, `_hotkey_label`) y nunca como `str` crudo con markup, para evitar que Rich/Textual elimine `[...]` interpretándolo como tag.

### 1.6 Vocabulario estandarizado de glifos Unicode / ASCII

| Categoría | Glifos exactos | Uso |
| :--- | :--- | :--- |
| **Emblema ASCII** | `╭───╮` / `─┤ · ├─` / `╰───╯` | Ícono fijo de 3 líneas `#header-icon` (`#555555` con punto central `bold #569cd6`) |
| **Divisores estructurales** | `─`, `│`, `└`, `|`, `·` | Ejes de gráficas, separadores KPI/footer (`  |  `), separadores de título/contexto (` · `) |
| **Indicadores de estado** | `●`, `▲`, `—`, `>`, `…` | Punto ejecutivo (`●`), advertencia en banner (`▲`), valor vacío (`—`), prefijo de evento (`>`), truncado |
| **Controles e íconos interactivos** | `◀ VALOR ▶`, `ⓘ`, `▲` / `▼` | Selectores cíclicos, ayuda contextual (`"  ⓘ"` o `.inline-info-btn` en `bold #569cd6`), dirección de ordenamiento en `DataTable` |
| **Visualización de datos** | Braille `U+2800` (`_BRAILLE_DOTS`), sparkline `"▁▂▃▄▅▆▇"` | Gráfica de línea continua de 2 filas en Textual y respaldo por bloques |
| **Badges de estado** | `[OK]`, `[WARN]`, `[FAIL]`, `[WAIT]`, `[ACTIVO]`/`[ACTIVE]`, `[CARGANDO]`/`[STARTING]`, `[FALLIDO]`/`[FAILED]`, `[DETENIDO]`/`[STOPPED]` | Estado homogéneo de objetivos, enlaces e instancias de servidor |

### 1.7 Scrollbars, geometría del shell y desbordamiento
- `Screen { overflow: hidden; }`: prohibido el scroll externo del terminal; el desplazamiento ocurre dentro de `#dashboard-scroll`, `#compact-body`, `DataTable`, `SelectionList` o `.picker-scroll`.
- `#app-shell`: único marco redondeado (`border: round #555555`), `border-title-align: right` con `[vX.Y.Z]` una sola vez, `margin: 1 1 0 1` (`margin: 0` en `.compact-mode`), `padding: 0 1`.
- `#shell-header`: altura fija `height: 4` (`3` filas + `1` `border-bottom`), `box-sizing: border-box; overflow: hidden;`. **Cero salto de layout** al alternar entre el emblema normal y los banners `.alert-down`, `.alert-service-down` o `.alert-recovery`.
- Overflow en una línea: `no_wrap=True, overflow="ellipsis"` en nombres/títulos/KPIs y `overflow="crop"` en líneas divisorias horizontales (`─`).

---

## 2. Layout, Responsividad en 3 Breakpoints y Alineación Matemática

### 2.1 Anatomía general del viewport (`≥ 70 cols`)

```text
┌──────────────────────────────────────────────────────────────────  [vX.Y.Z]  ─┐
│                    ╭───╮   NETPROBE  |  Isora Cloud Group                     │  #shell-header (h=4 fijo)
│                   ─┤ · ├─  ──────────────────────────────                     │  (reemplazado in-place por
│                    ╰───╯   Monitor de Continuidad y Diagnóstico de Red        │   banner sólido en alerta)
├───────────────────────────────────────────────────────────────────────────────┤
│ DIAGNÓSTICO DE RED  ·  ● INTERNET OK (2/2)      SERVIDORES: 2 ACTIVOS | VPN:ON│  #diag-bar (2 líneas × 2 zonas)
│ Caídas: 0  |  Disponibilidad: 100.0%        Sesión: 12 m · 04:05:12 (UTC-05:00)│
├───────────────────────────────────────────────────────────────────────────────┤
│ ┌─ NIC ... ─────────────────────────────────────────────────────────────────┐ │  #dashboard-scroll (h=1fr)
│ │  Tabla de destinos + gráfica Braille de latencia (Mínimo | Promedio | Pérd)│ │  (tarjetas cacheadas .iface-card)
│ └───────────────────────────────────────────────────────────────────────────┘ │
│ ┌─ Actividad Reciente ──────────────────────────────────────────────────────┐ │  #events-card
│ └───────────────────────────────────────────────────────────────────────────┘ │
├───────────────────────────────────────────────────────────────────────────────┤
│     Modo Alarma: CONTINUIDAD | Alerta sonora: ACTIVA | Alerta visual: SÍ      │  #status-toast-row (h=2)
├───────────────────────────────────────────────────────────────────────────────┤
│ [T] Destinos   ⓘ   [P] ¿VPN activa?      ⓘ   [H] Historial           [C] Créd.│  #hotkeys-grid (4×3 column-major,
│ [B] Alarma     ⓘ   [S] Modo de ejecución ⓘ   [K] Clientes conectados [Q] Salir│   llena max 3 filas por columna)
│ [I] Interfaces ⓘ   [L] Idioma                [R] Servidores activos  ⓘ        │
├───────────────────────────────────────────────────────────────────────────────┤
│  © 2026 Sandra Gabriela Puerto Torres · Isora Cloud Group · Apache-2.0 | Links│  #footer-bar (h=2)
└───────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Los 3 breakpoints responsivos

En `on_resize(event)` **DEBE** pasarse `event.size.width` explícitamente a `_apply_responsive_classes(width)`, `_update_labels_for_lang(lang, width=width)` y `_refresh_ui(width=width)` para evitar desincronización con `self.size.width`.

| Nivel | Ancho | Header y Cromo | Tablas | Gráficas y Footer |
| :--- | :--- | :--- | :--- | :--- |
| **Completo** | `≥ 110 cols` | `#app-shell` completo, `#diag-bar` 2 líneas con etiquetas completas, `#footer-bar` completo con links OSC 8 | Todas las columnas (`Grupo`, `Nombre`, `Host:Puerto`, `Método`, `Estado`, `Latencia`, `Caídas`, `Hora`) | Etiquetas completas en Braille; `#hotkeys-grid` **4 × 3** (`3 · 3 · 3 · 2`) |
| **Ventana / Intermedio** | `70–109 cols` | `#app-shell` completo, etiquetas compactas vía `tr_resp`, `#footer-bar` compacto si `< 88 cols` | Oculta columnas secundarias (`Grupo`, `Método`, `Hora`) preservando `Nombre`, `Estado` y métrica | Etiquetas compactas (`Mín`/`Prom`); `#hotkeys-grid` **4 × 3** (`95–109`) o **2 × 6** (`.cols-2`, `< 95`) |
| **Compacto / Sidecar** | `< 70 cols` | `.compact-mode` oculta `#shell-header`, `#diag-bar`, `#dashboard-scroll`, `#bottom-dock`; muestra `#compact-header` centrado con reloj/estado | `Table.grid(expand=True)` sin bordes: `Nombre` (`ratio=1, overflow="ellipsis"`), `Estado` (`width=7, no_wrap`), `Latencia` (`width=7, justify="right", no_wrap`) | Sin gráfica; `#compact-footer` (altura 3): autor + `[?] Menú  [P] VPN  [Q] Salir` |

### 2.3 Umbrales secundarios y preservación de unidades
- **Unidades intactas (`DEBE`):** en layouts angostos, solo `Nombre` recibe `ratio=1, overflow="ellipsis"`. Las columnas de estado y métrica con unidad (`ms`, `%`, `s`) **DEBEN** llevar ancho fijo y `no_wrap=True` para nunca truncarse antes del nombre.
- **Tablas en modales anchos (`ServerManagerModal`, `HistoryModal`):** si `width < 90` (o `< 110` en `HistoryModal`), **DEBE** reducirse al subconjunto esencial de columnas (`IP | Puerto | Estado` o `Fecha | Hora | Modo | Objetivo | Evento`).

### 2.4 Encabezado ejecutivo (`#diag-bar`) y observabilidad temporal
- **Estrictamente 2 líneas × 2 zonas** (`Table.grid(expand=True)`, izquierda `ratio=1, overflow="ellipsis"`, derecha `justify="right", no_wrap=True`).
- **Reloj en vivo:** formato exacto **`HH:MM:SS (UTC±HH:MM)`** usando `datetime.now().astimezone()`, refrescado cada `1.0s` (`set_interval(1.0, self._tick_clock)`) tanto en vista normal (junto a `Sesión:`) como en `#compact-header`.
- **Badge dinámico de servidores (solo Modo Servidor en vista local):**
  - En ancho normal (`≥ 70 cols`): prefijo **`SERVIDORES:`** / **`SERVERS:`** seguido de los conteos dinámicos (`2 ACTIVOS`, `1 ACTIVO, 1 CARGANDO`, `1 ACTIVO, 1 FALLIDO`, `DETENIDOS`).
  - En modo compacto (`< 70 cols`): prefijo abreviado **`SRV:`**.
  - Color semántico del badge: rojo si `failed > 0` y `active == 0`; ámbar si `failed > 0` y `active > 0`; azul si `starting > 0`; verde si `active > 0`; atenuado si todos detenidos.
- **Escalabilidad (1 a 10+ interfaces):** **NO DEBE** listarse la relación inline de todas las NICs/IPs en `#diag-bar`. Cada NIC vive en su propia `.iface-card`. En el encabezado solo se adjuntan nombres inline cuando `0 < down_count <= 2`.
- **Reemplazo dinámico ante caída remota (Modo Cliente):** si el remoto activo no responde (`not r_ok`) o reporta caída crítica (`internet_status == "DOWN"` o cualquier interfaz `DOWN`), la zona principal de `line1_left` **DEBE** reemplazarse por:
  - Con etiqueta personalizada: **`● CAÍDA EN REMOTO: <Nombre> (<IP>:<Puerto>)`** (EN: **`● REMOTE DOWN: <Name> (<IP>:<Port>)`**).
  - Sin etiqueta: **`● CAÍDA EN REMOTO: <IP>:<Puerto>`** (EN: **`● REMOTE DOWN: <IP>:<Port>`**).
  - Al recuperarse la conexión y la salud del remoto, el encabezado **DEBE** restaurar su texto ejecutivo normal.

### 2.5 Pie de página (`#bottom-dock`), cuadrícula automática 3×N y alineación vertical de `ⓘ`
El dock inferior se ancla con `dock: bottom` en 3 bandas separadas por líneas `solid #555555`:
1. `#status-toast-row` (`height: 2`, sin título de sección): muestra en línea centrada `Modo Alarma: ... | Alerta sonora: ... | Alerta visual: ... | Idioma: ...`.
2. `#hotkeys-grid`: **llenado automático column-major en bloques de máximo 3 filas por columna** (`_hotkey_layout` + `_grid_ordered_hotkeys`).
   - Cálculo:
     - `width >= 95`: `rows_per_col = 3`, `num_cols = ceil(total / 3)`. Con los 11 ítems actuales → **4 columnas (`3 · 3 · 3 · 2`)**.
     - `width < 95`: `num_cols = 2`, `rows_per_col = ceil(total / 2)` → **2 columnas (`6 · 5`)**.
   - Mapeo en `Grid` (Textual llena fila por fila): se ordena `(r in range(rows_per_col), c in range(num_cols))` tomando `idx = c * rows_per_col + r`, y al redimensionar o cambiar de idioma/modo se reordena con `grid.move_child(btn, before=pos)`.
3. **Alineación vertical matemática de iconos `ⓘ`:**
   - Para cada columna `col = idx // rows_per_col`, se calcula `label_len = len(key_tag) + 1 + len(desc_txt)` y se almacena el máximo en `widths[col]`.
   - `_hotkey_label(..., pad_to=widths[col])` rellena con espacios a la derecha la descripción antes de añadir `"  ⓘ"` en `bold #569cd6`.
   - Este cálculo **DEBE** ejecutarse en `compose()`, `on_resize()` y cada cambio de idioma (`ES`/`EN`) o modo (`Cliente`/`Servidor`), garantizando alineación vertical exacta sin zigzags.
4. **Atribución de copyright (`#footer-bar`, `height: 2`):**
   - **Titularidad exclusiva (`DEBE`):** los derechos de autor pertenecen **únicamente** a **`Sandra Gabriela Puerto Torres`**. **NO DEBE** atribuirse copyright a `Netprobe` (nombre de la herramienta) ni a la organización como titular sustituto.
   - Variantes adaptativas (`_footer_renderable`):
     - `width >= 88`: `© 2026 Sandra Gabriela Puerto Torres · Isora Cloud Group · Apache-2.0  |  Website · LinkedIn`
     - `50 <= width < 88`: `© 2026 Sandra Puerto  |  Website · LinkedIn`
     - `width < 50`: `© 2026 Sandra Puerto`
   - Los enlaces `Website` y `LinkedIn` **DEBEN** usar texto limpio (no URLs crudas) con estilo OSC 8 (`#569cd6 link <url>`) y sin puntos colgantes.

---

## 3. Arquitectura de Navegación, Modales y Popovers Contextuales

### 3.1 Estándar global de teclado (`ModalNavMixin`)
Todo modal (`ModalScreen`) **DEBE** heredar de `ModalNavMixin[_ModalT]` (`netprobe/tui/modals.py`) en lugar de duplicar manejadores de navegación:
- **Navegación lateral en footers (`←` / `→`):** `handle_modal_btn_left_right` cicla horizontalmente entre todos los botones `.modal-btn` visibles y habilitados. **NO DEBE** interceptar `←`/`→` cuando el foco está en un `Input` (cursor de texto) ni en `.form-toggle-btn` (`◀ VALOR ▶`).
- **Navegación vertical continua (`↑` / `↓`):** avanza/retrocede el foco de forma fluida entre campos, checkboxes, toggles y botones del footer. Dentro de `DataTable` o `SelectionList`, navega filas normalmente y **DEBE** salir automáticamente hacia el control anterior/siguiente al presionar `↑` en la primera fila o `↓` en la última.
- **Saltos directos `Home` / `End` (`priority=True`):** saltan al primer/último elemento de `DataTable`, `SelectionList` o borde de `VerticalScroll`. **DEBE** protegerse con `if isinstance(self.focused, Input): return False` (y `check_action`) para no interferir con campos de texto.
- **`Enter` secuencial (sin submits prematuros):** en formularios multi-paso (`ClientConnectModal`, `ServerConfigModal`, `AlarmConfigModal`), `Enter` en un campo intermedio avanza al siguiente campo o botón primario; solo ejecuta el guardado/acción cuando el foco está en el botón de confirmación.
- **`Esc` seguro en cascada:** cierra únicamente el modal/popover superior sin guardar cambios y devuelve el foco al **cursor exacto** del modal padre (p. ej., cerrar `TargetActionsModal` o `ServerActionsModal` con `Esc` mantiene el `cursor_row` seleccionado en `TargetsModal` / `ServerManagerModal`).

### 3.2 Foco inicial seguro (Safe Focus)

| Tipo de modal | Foco inicial obligatorio en `on_mount()` | Justificación |
| :--- | :--- | :--- |
| **Confirmaciones destructivas** (`DeleteTargetConfirmModal`, `DeleteServerConfirmModal`, `ClearConnectionsConfirmModal`, `ResetConfirmModal`, `ArchiveConfirmModal`) | Botón seguro (`#btn-cancel` / `#btn-no`) | Evita borrados o reinicios accidentales al pulsar `Enter` |
| **Cambio de modo con impacto** (`StopServersConfirmModal`) | Botón seguro (`#btn-no` / `No`) | Evita detener servidores activos por inercia |
| **Modales de gestión / créditos / historial** (`TargetsModal`, `ServerManagerModal`, `CreditsModal`, `HistoryModal`, `ConnectionsHistoryModal`, `ConnectedClientsModal`) | Botón `[Esc] Volver` / `[Esc] Cancelar` | Previene acciones destructivas o mutaciones al abrir |
| **Configuración en borrador** (`AlarmConfigModal`) | `[Esc] Cancelar` (`#btn-alarm-cancel`) | Salida segura sin modificar ajustes si se pulsa `Enter` |
| **Modal de token generado** (`GeneratedTokenModal`) | `[Esc / Enter] Volver`; token estrictamente `read_only` | Impide editar accidentalmente el token al pulsar `[C] Copiar` |
| **Popover contextual de acciones** (`ServerActionsModal`, `TargetActionsModal`) | Opción **`Editar`** (`#act-srv-edit`, `#act-tgt-edit`) | Acción más segura y reversible; nunca `Detener` ni `Eliminar` |
| **Formularios de entrada** (`HostFormModal`, `ClientConnectModal`) | Primer campo `Input` | Permite escribir de inmediato |

- **Estilos explícitos `:focus` (`DEBE`):** `.modal-btn`, `.btn-primary` y `.btn-danger` **DEBEN** definir `:focus` explícitamente en `.tcss` para evitar franjas laterales blancas del estilo `reverse` por defecto de Textual.

### 3.3 Patrón Selección → Acción (Popover Contextual Compacto)
Las tablas de gestión (`ServerManagerModal`, `TargetsModal`) **NO DEBEN** insertar barras horizontales expandidas con botones de color sólido pegados debajo de las filas, ni depender de `Tab` para llegar a las acciones de la fila seleccionada. **DEBEN** usar una tabla uniforme combinada con un popover modal compacto centrado (`.modal-box.modal-actions`):

```text
┌─ Destinos / Servidores configurados (modal-wide) ──────────┐
│  #   Grupo / Nombre          Host / IP         Estado      │
│ >1   API Local               10.1.1.5:8080     TCP         │  ← Enter o clic
│  2   DNS del sistema         google.com        DNS         │
├────────────────────────────────────────────────────────────┤
│           [ Agregar destino ]   [ [Esc] Volver ]           │  ← solo acciones globales
└────────────────────────────────────────────────────────────┘
                             │
                             ▼
            ┌─ Acciones del destino (modal-actions) ─┐
            │ API Local · 10.1.1.5:8080              │  ← subtítulo de contexto
            │────────────────────────────────────────│
            │ > Editar                               │  ← foco inicial seguro
            │   Eliminar                             │  ← abre confirmación (foco en Cancelar)
            └────────────────────────────────────────┘
              ↑/↓ mover · Enter ejecutar · Esc volver al mismo cursor
```

### 3.4 Variantes de tamaño y reglas anti-huecos de modales

| Clase CSS | Dimensiones | Uso típico |
| :--- | :--- | :--- |
| `.modal-box` | `width: 84%; max-width: 96; height: auto; max-height: 92%; padding: 1 2;` | Formularios y pickers estándar |
| `.modal-box.modal-wide` | `width: 96%; max-width: 160; height: 90%;` | Tablas de alta densidad (`HistoryModal`, `ConnectionsHistoryModal`, `ServerManagerModal`, `TargetsModal`) |
| `.modal-box.modal-narrow` | `width: 72%; max-width: 68;` | Confirmaciones, Créditos, `AlarmConfigModal`, `AlarmModeHelpModal`, `QuickMenuModal` |
| `.modal-box.modal-actions` | `width: 52; max-width: 60; height: auto;` | Popovers contextuales (`ServerActionsModal`, `TargetActionsModal`) |
| `.modal-box.modal-ifaces` | `width: 92%; max-width: 118; height: auto; padding: 1 2 0 2;` | Selectores multi-columna con nombres largos de sistema |
| `.loading-modal-box` | `width: 56%; max-width: 58; min-width: 42; height: auto;` | Overlay central de carga no apilable (`LoadingModal`) |

- **Regla anti-huecos:** el cuerpo scrolleable **DEBE** usar `height: auto; max-height: 1fr` (o `max-height: 16` en modales `height: auto`), la línea de error `.modal-error` **DEBE** ocultarse con `display = False` mientras no haya error, y los footers de modales con 4+ acciones **DEBEN** dividirse en 2 filas (`.modal-btn-row-top` y `.modal-btn-row-bottom`) ancladas bajo `border-top: solid #555555`.
- **Hints minimalistas:** la línea `.modal-hint` **NO DEBE** duplicar botones clicables visibles ni mencionar atajos no implementados.
- **Widgets nativos obligatorios:** **DEBE** usarse `Checkbox`, `SelectionList`, `DataTable`, `Input`, `Button` y `LoadingIndicator` nativos de Textual en lugar de selectores `[ ]`/`[x]` de texto plano. En listas con opción `"__ALL__"` mutuamente excluyente, **DEBE** protegerse la sincronización con un flag `self._syncing`.

---

## 4. Principio de Borrador, Confirmaciones y Política de Notificaciones

### 4.1 Modales de configuración en borrador (`AlarmConfigModal`)
- Al abrirse, el modal **DEBE** copiar los valores actuales a un estado temporal local (`_orig_*` y `_draft_*`).
- **Cero efectos secundarios prematuros (`NO DEBE`):** alternar `◀ EVENTOS / CONTINUIDAD ▶` o marcar/desmarcar `Alerta sonora` / `Alerta visual` **NO DEBE** persistir en disco, cambiar el motor ni disparar notificaciones mientras el modal siga abierto.
- **Confirmación explícita:**
  - **`Guardar`** (`#btn-alarm-save`): aplica atómicamente solo los campos modificados respecto a `_orig_*` y cierra el modal.
  - **`[Esc] Cancelar`** (`#btn-alarm-cancel`, foco inicial seguro): descarta todo el borrador sin efectos secundarios.
- **Ayuda inline en el formulario:** el botón `ⓘ` (`.inline-info-btn`, `#btn-alarm-mode-info`) junto a `Modo Alarma:` expone un tooltip breve y al activarse (`Enter`/`Espacio`/clic) abre `AlarmModeHelpModal` explicando `EVENTOS` vs. `CONTINUIDAD`.

### 4.2 Confirmaciones con impacto operativo (`StopServersConfirmModal`)
- Al cambiar de **`Modo Servidor`** → **`Modo Cliente`** con `X` instancias activas:
  - **NO DEBE** borrarse ninguna configuración ni token cifrado en disco.
  - **DEBE** mostrarse un modal de confirmación con el conteo dinámico `{count}` indicando explícitamente que las instancias se apagarán pero sus configuraciones se conservan.
  - Foco inicial seguro en **`No`** (`#btn-no`); solo si el usuario confirma explícitamente se detienen los servidores y cambia el modo.

### 4.3 Política de notificaciones (Toasts / Pop-ups)
- **Helper centralizado y límite estricto:** todas las notificaciones pasan por `show_toast(...)` / `_set_toast(...)`. El override `_on_notify` en `NetprobeApp` **DEBE** mantener un máximo de **2 toasts visibles simultáneos**, desalojando el más antiguo de forma síncrona.
- **Severidades:** `"information"` (operaciones exitosas, conexión, cambio de idioma/modo), `"warning"` (eliminaciones, desconexiones), `"error"` (fallos de validación o red).
- **Cuándo SÍ se permiten:** agregar/editar/eliminar destinos o servidores, conectar/desconectar remoto, errores de operación, cambio de idioma/VPN/modo de ejecución, y confirmación de salida `Ctrl+C` localizada (`action_help_quit`).
- **Cuándo se PROHÍBEN (`NO DEBE`):** al probar opciones o al pulsar **`Guardar`** / **`Cancelar`** dentro de **`Configuración de alarma`**. Esos cambios se reflejan de forma **silenciosa** en el motor, `#status-toast-row` y `#shell-header`.

---

## 5. Separación Estricta Datos Atómicos vs. Presentación (Dualidad de Vistas)

### 5.1 Contrato atómico en disco (`ConnectionLogger` — `connections_history.jsonl`)
Cada línea JSONL **DEBE** persistir todos los campos de forma independiente y atómica (**NO DEBE** concatenarse `IP (MAC)` al escribir en disco):

| Campo | Tipo / Formato | Descripción |
| :--- | :--- | :--- |
| `timestamp` | `str` ISO 8601 UTC | Marca temporal canónica (`2026-12-26T09:00:00+00:00` / `Z`) |
| `event` | `str` | Código normalizado (`SERVER_STARTED`, `SERVER_START_FAILED`, `SERVER_STOPPED`, `CLIENT_CONNECTED`, `CLIENT_DISCONNECTED`, `AUTH_FAILED_401`) |
| `server_ip` | `str` | IP específica de escucha o destino (nunca `0.0.0.0`) |
| `server_port` | `int` | Puerto TCP de la instancia |
| `client_ip` | `str` | IP de origen del cliente (vacío en eventos de ciclo de servidor) |
| `client_mac` | `str` | Dirección MAC del cliente si está disponible (`""` o `null` si no aplica) |
| `detail` | `str` | Metadatos contextuales (ej. `auth=ON`, causa exacta de fallo de bind/arranque) |

- **Trazabilidad inmutable en `outages.csv`:** además del nombre de interfaz/objetivo, cada fila guarda `source_ip` y `source_mac` reales desde donde salió la prueba, garantizando auditoría inequívoca aunque luego se renombren interfaces o destinos.

### 5.2 Dualidad de vistas en `ConnectionsHistoryModal`

| Vista | Cuándo aplica | Columnas visibles | Formato de cliente/servidor |
| :--- | :--- | :--- | :--- |
| **Filtrada por servidor** (`Historial de Conexiones · <IP>:<Puerto>`) | Drill-down desde un servidor específico | `Fecha`, `Hora`, `Rol / Evento`, `IP Cliente`, `MAC`, `Detalle` | **Oculta** la columna redundante `Servidor`; separa `IP Cliente` y `MAC` en columnas independientes |
| **Historial total** (sin filtro, o botón `Historial total`) | Vista global de auditoría | `Fecha`, `Hora`, `Rol / Evento`, `Servidor`, `Cliente / Origen`, `Detalle` | Incluye `Servidor` y condensa `Cliente / Origen` como `IP (MAC)` solo en capa de presentación |

- En pantallas compactas (`width < 90`), se omiten columnas secundarias para evitar truncamiento excesivo.

### 5.3 Rendimiento, normalización horaria y limpieza
- **Conversión obligatoria a hora local:** todo timestamp ISO 8601 UTC leído de disco **DEBE** convertirse con `.astimezone()` al mostrarse en `Fecha` (`YYYY-MM-DD`) y `Hora` (`HH:MM:SS`), omitiendo columnas redundantes de `TZ` en las tablas.
- **Tope visual de 500 filas con total real:** `DataTable` renderiza únicamente los últimos **500 registros** insertados en lote mediante `tbl.add_rows(...)`. El título muestra el total real obtenido mediante conteo ligero de líneas (`· N registros` o `· 31,800 registros (últimos 500)`).
- **Higiene de polling:** usar `stat()` (`st_mtime_ns`, `st_size`, `st_ino`) para evitar re-parseos cuando el archivo no cambió, preservar `scroll_y` cuando el usuario no está en la fila superior, y cancelar **siempre** el `set_interval` en `on_unmount()`.

---

## 6. Arranque Asíncrono No Bloqueante y Estados en Vivo

### 6.1 Prioridad absoluta: renderizado inmediato
- `on_mount()` **NO DEBE** bloquear el event loop de Textual esperando sockets, `bind()`, validaciones de red o levantamiento de servidores HTTP/JSON.
- El arranque automático de instancias de servidor y las conexiones remotas **DEBEN** ejecutarse en hilos daemon / workers (`run_worker(..., thread=True)`), comunicando actualizaciones a la UI únicamente mediante mensajes Textual (`SnapshotUpdated`, `RemoteSnapshotUpdated`) o `call_from_thread(...)`.
- Al cerrar (`on_unmount()`), se activa `_stop_event.set()`, se hace `join(timeout=2.0)` al hilo de monitoreo, se detienen todos los servidores con `remote_manager.stop_all()`, se detiene el audio y se registra `PROGRAM_STOP`.

### 6.2 Máquina de estados visual de instancias (`RemoteServerManager`)

```text
  stopped ──(inicio asíncrono)──▶ starting ──(bind OK)──▶ running
     ▲                               │                       │
     │                          (error/conflicto)        (detener)
     │                               ▼                       │
     └──────────────────────────── failed ◀──────────────────┘
```

| Estado interno | Etiqueta (`ES` / `EN`) | Color semántico | Comportamiento de auditoría |
| :--- | :--- | :--- | :--- |
| `stopped` | `[DETENIDO]` / `[STOPPED]` | `#808080` (`THEME_MUTED`) | Registra `SERVER_STOPPED` al detenerse |
| `starting` | `[CARGANDO]` / `[STARTING]` | `bold #569cd6` (`THEME_ACCENT`) | Visible de inmediato en header y `ServerManagerModal` |
| `running` | `[ACTIVO]` / `[ACTIVE]` | `bold #6a9955` (`THEME_OK`) | Registra `SERVER_STARTED` y limpia errores previos |
| `failed` | `[FALLIDO]` / `[FAILED]` | `bold #f44747` (`THEME_ERR`) | **DEBE** registrar `SERVER_START_FAILED` con la causa exacta en `connections_history.jsonl` y conservar `_errors[server_id]` para inspección |

### 6.3 Overlay de carga no apilable (`LoadingModal`)
- Para operaciones explícitas del usuario que puedan tardar (iniciar/detener servidor, conectar, reconexión activa), usar `self.show_loading(msg, cancellable=..., on_cancel=...)` y `self.hide_loading()`.
- **Regla no apilable:** si ya existe un `LoadingModal` montado, **DEBE** actualizarse su mensaje (`set_message(...)`) en lugar de apilar un segundo modal encima.

---

## 7. Sistema de Alertas, Prioridad Local, Multilenguaje (`i18n`) y Atajos

### 7.1 Prioridad local estricta en Modo Cliente
- Al evaluar alertas de servidores remotos (`_evaluate_remote_audio`, `_update_header_banner`), la configuración **local del cliente** (`alarm_mode`, `audio_enabled`, `visual_mode`) **DEBE** mandar siempre sobre la configuración que venga en el snapshot del servidor remoto:
  - Cliente con `Alerta sonora: ACTIVA` + servidor silenciado → **suena y muestra banner** en el cliente.
  - Cliente con `Alerta sonora: SILENCIADA` + servidor activo → **no suena** en el cliente.
  - Lo mismo aplica a `EVENTOS` vs. `CONTINUIDAD` y a `Alerta visual`.

### 7.2 Auto-enfoque ante alerta remota y diferenciación de eventos
- En Modo Cliente (`on_remote_snapshot_updated`), cuando un servidor remoto entra en `server_down` (`not ok`) o reporta caída crítica (`DOWN` / `SITE_DOWN`), la vista activa **DEBE** cambiar automáticamente al **primer servidor afectado** (`_active_remote_key`), cerrando cualquier `LoadingModal` previo para no ocultar el banner ni la tarjeta de diagnóstico.
- **Diferenciación obligatoria de banners en `#shell-header`:**

| Evento | Clase CSS / Colores | Texto (`ES` / `EN`) |
| :--- | :--- | :--- |
| **Servidor remoto caído** (`server_down`) | `.alert-down` (`#7a1f1f` / `#ffffff`) | `▲ ALERTA: SERVIDOR CAÍDO — [<Nombre> (]<IP>:<Puerto>[)] no responde` |
| **Caída de red / Internet / DNS** | `.alert-down` (`#7a1f1f` / `#ffffff`) | `▲ ALERTA: CAÍDA DE RED DETECTADA` / `▲ ALERT: NETWORK OUTAGE DETECTED` |
| **Caída solo de Servicio** (Internet OK) | `.alert-service-down` (`#6b5300` / `#fff8dc`) | `▲ ALERTA: SERVICIO CAÍDO — <Nombre> (<Dest>)` o `{count} SERVICIOS CAÍDOS` |
| **Recuperación** (~3.5s) | `.alert-recovery` (`#1f4d2a` / `#e6ffe6`) | Banner de recuperación temporal sin salto de altura |

### 7.3 Glosario terminológico obligatorio (`ES` / `EN`) y paridad `i18n`
- **Cero textos hardcodeados:** toda cadena visible **DEBE** resolverse vía `tr(lang, key)` o `tr_resp(lang, key, compact=...)`, manteniendo **paridad exacta 1:1** entre `TRANSLATIONS["es"]` y `TRANSLATIONS["en"]`.
- **Glosario normativo:**

| Concepto | `ES` obligatorio | `EN` obligatorio | Regla / Nota gramatical |
| :--- | :--- | :--- | :--- |
| Alerta por sonido | `Alerta sonora` (`ACTIVA` / `SILENCIADA`) | `Sound alert` (`ON` / `MUTED`) | Concordancia femenina en ES; **NO** mezclar `audio` con `visual` (usar **`sonora o visual`**) |
| Alerta en pantalla | `Alerta visual` (`SÍ` / `NO`) | `Visual alert` (`YES` / `NO`) | Misma capitalización que `Alerta sonora` |
| Gestión de pruebas | `Destinos` (`Agregar/Editar/Eliminar destino`) | `Targets` (`Add/Edit/Delete target`) | Reemplaza `Host`/`Sitio`; **todos** los destinos (incluido `DNS del sistema`) permiten editar y eliminar |
| Perfil VPN | `¿VPN activa?` | `VPN active?` | Etiqueta concisa en forma de pregunta |
| Modo de ejecución | `Modo de ejecución` (`Modo Servidor` / `Modo Cliente`) | `Run Mode` (`Server Mode` / `Client Mode`) | Selector limpio sin abrir formularios directamente |
| Gestión en Servidor | `Servidores activos` | `Active Servers` | **Sin** paréntesis de conteo en el footer (el contador vive en `#diag-bar`) |
| Monitoreo en Servidor | `Clientes conectados` | `Connected Clients` | Reemplaza el ambiguo `Conectados` |
| Columnas sin ambigüedad | `Servidor (IP:Puerto)`, `Cliente (IP)`, `MAC Cliente` | `Server (IP:Port)`, `Client (IP)`, `Client MAC` | Diferencia explícitamente origen y destino |
| Modos de alarma | `EVENTOS` / `CONTINUIDAD` | `EVENTS` / `CONTINUITY` | Explicación precisa en `AlarmModeHelpModal` (`sonora o visual`) |

### 7.4 Estándar de atajos de teclado (`[X]`)
Las teclas de acceso rápido del pie de página **DEBEN** priorizar la **primera letra de la opción en inglés**, evitando colisiones. Cuando la inicial ya está ocupada, se asigna una consonante o asociación mnemotécnica estable:

| Orden (column-major 4×3) | Tecla | `ES` | `EN` | Icono `ⓘ` | Motivo |
| :--- | :--- | :--- | :--- | :---: | :--- |
| Col 0 · Fila 0 | `[T]` | `Destinos` | `Targets` | Sí | Inicial de **T**argets (unifica `[A]`/`[E]`/`[D]`) |
| Col 0 · Fila 1 | `[B]` | `Alarma` | `Alarm` | Sí | **B**eep / alarma |
| Col 0 · Fila 2 | `[I]` | `Interfaces` | `Interfaces` | Sí | Inicial de **I**nterfaces |
| Col 1 · Fila 0 | `[P]` | `¿VPN activa?` | `VPN active?` | Sí | **P**rofile / VPN (`[V]` reservado para atajo rápido visual) |
| Col 1 · Fila 1 | `[S]` | `Modo de ejecución` | `Run Mode` | Sí | **S**erver/mode (evita colisión con `[R]`) |
| Col 1 · Fila 2 | `[L]` | `Idioma` | `Language` | No | Inicial de **L**anguage |
| Col 2 · Fila 0 | `[H]` | `Historial` | `History` | No | Inicial de **H**istory |
| Col 2 · Fila 1 | `[K]` | `Conectar` / `Clientes conectados` | `Connect` / `Connected Clients` | Sí | Evita colisión con `[C]` (*Credits*) |
| Col 2 · Fila 2 | `[R]` | `Cambiar Vista` / `Servidores activos` | `Switch View` / `Active Servers` | Sí | **R**emote / se**R**vers |
| Col 3 · Fila 0 | `[C]` | `Créditos` | `Credits` | No | Inicial de **C**redits |
| Col 3 · Fila 1 | `[G]` | `Segundo plano` | `Background` | Sí | Back**g**round daemon (evita colisión con `[B]`) |
| Col 3 · Fila 2 | `[N]` | `Instalar` *(solo modo portable)* | `Install` *(portable mode only)* | Sí | I**n**stall (siempre antes de `[Q]`; evita colisión con `[I]`) |
| Col 4 · Fila 0 | `[Q]` | `Salir` | `Quit` | No | Inicial de **Q**uit |

- Atajos globales no mostrados en el pie de página: `[M]` silenciar/reactivar alerta sonora, `[V]` alternar alerta visual, `[?]` / `[F1]` abrir ayuda rápida (`HelpModal` o `QuickMenuModal` en `< 70 cols`).

---

## 8. Checklist de Verificación para PRs y Blueprint Reutilizable

### 8.1 Checklist obligatorio antes de aprobar cambios de UI
- [ ] **Desacoplamiento:** cero imports de `rich` o `textual` fuera de `netprobe/tui/`.
- [ ] **Anti-`DuplicateIds`:** tarjetas dinámicas cacheadas y actualizadas in-place (`card.update(...)` + `display`).
- [ ] **Regla anti-saturación:** popovers/tablas sin fondos azules sólidos en reposo; foco solo en `:focus`.
- [ ] **ModalNavMixin:** `↑`/`↓` continuo, `←`/`→` en footer (sin interceptar `Input` ni `◀ ▶`), `Home`/`End` fuera de `Input`, `Esc` en cascada conservando cursor del padre.
- [ ] **Safe Focus:** foco inicial en `Cancelar`/`Volver`/`No` en acciones destructivas/borrador/cambio de modo, y en `Editar` en popovers contextuales.
- [ ] **Borrador y Toasts:** `Configuración de alarma` edita en borrador, guarda con `Guardar`, descarta con `Esc`, sin emitir toasts. Máximo **2 toasts** simultáneos en el resto de la app.
- [ ] **Layout 3×N y `ⓘ`:** footer llenado verticalmente en bloques de máximo 3 filas (`3 · 3 · 3 · 3 · 1` con 13 ítems en `≥ 95 cols`, `6 · 5` / `7 · 6` en `< 95 cols`) con iconos `ⓘ` alineados dinámicamente por columna usando `cell_len`.
- [ ] **Fondo transparente y temas adaptativos:** `transparent`/`ansi_default` en vista principal con temas `netprobe-dark` / `netprobe-light`, modales sólidos y contraste reforzado en foco.
- [ ] **Banner visual superior y encabezado de caída:** `#shell-header` reemplaza el logo por `#header-alert-text` (`#000000` sobre rojo `#ff3b30` o amarillo `#ffcc00`, parpadeo `0.5 s`); `#diag-bar` y `self.title` cambian a `CAÍDA DE INTERNET` / `INTERNET OUTAGE` cuando todas las interfaces caen.
- [ ] **Preservación de `scroll_x` y renderizado rápido:** `HistoryModal` preserva `scroll_x` con `call_after_refresh` + `clear(columns=False)`; `cli.py`/`textual_app.py` usan lazy imports y `--attach`/`--attach-alert` conecta de forma asíncrona sin bloquear el primer frame.
- [ ] **Daemon, IPC y rutas `data/`:** `stdout`/`stderr` del daemon redirigidos a `data/logs/daemon.log` (nunca `PIPE` sin consumidor), limpieza de PID/IPC obsoletos, apertura directa de terminal sin `powershell.exe`, `data/` aislado y preservado en `--uninstall`, y detención de procesos activos antes de actualizar en `--install`.
- [ ] **Breakpoints y reloj:** probado en `≥ 110`, `70–109` y `< 70 cols` pasando `event.size.width` en `on_resize`; reloj `HH:MM:SS (UTC±HH:MM)` activo; unidades intactas en modo compacto.
- [ ] **Datos atómicos vs. vista dual:** `connections_history.jsonl` sin concatenar `IP (MAC)`; vista filtrada oculta `Servidor` y separa `IP Cliente` / `MAC`; límite visual de 500 filas con `add_rows(...)` y conteo real ligero; timers cancelados en `on_unmount()`.
- [ ] **Arranque no bloqueante:** `on_mount()` inmediato; máquina `stopped → starting → running | failed`; `SERVER_START_FAILED` con causa exacta en log.
- [ ] **Prioridad local del cliente:** `alarm_mode`, `audio_enabled` y `visual_mode` locales mandan siempre sobre el remoto; auto-cambio de vista y `CAÍDA EN REMOTO` activos.
- [ ] **i18n y copyright:** paridad 1:1 `ES` ↔ `EN`, cero cadenas hardcodeadas, `Alerta sonora`/`Alerta visual` consistentes, `Destinos`/`Targets` unificados (incluido DNS eliminable) y copyright exclusivo de **`Sandra Gabriela Puerto Torres`**.

### 8.2 Blueprint de prompt reutilizable para nuevos proyectos Textual

```text
Crea la TUI en Textual siguiendo DESIGN_SYSTEM.md:
- Paleta mate 90/10 (#121212 canvas, #151515 tarjetas, #181818 modales/popovers, #141414 tablas/listas, #555555 divisores, #569cd6 acento, #6a9955 OK, #cca700 WARN, #f44747 FAIL) y Rich Text (_btn_text/_hotkey_label) para corchetes seguros.
- Un marco redondeado exterior con versión una sola vez en border-title, header fijo de 4 filas sin salto de layout, barra ejecutiva de 2 líneas × 2 zonas con reloj en vivo HH:MM:SS (UTC±HH:MM), y footer dock de 3 zonas con cuadrícula automática column-major (máx. 3 filas/columna), iconos ⓘ alineados por columna y copyright exclusivo de Sandra Gabriela Puerto Torres.
- 3 breakpoints (>=110, 70-109, <70 compact/sidecar) pasando event.size.width en on_resize y sin truncar unidades antes de nombres.
- Hereda ModalNavMixin en todos los modales (↑/↓ continuo, ←/→ en footers, Home/End fuera de Input, Enter secuencial, Esc en cascada al cursor exacto, foco inicial seguro) y usa popovers contextuales compactos (.modal-actions sin fondos sólidos en reposo) en lugar de barras inline.
- Modales de configuración en borrador con Guardar/Cancelar silenciosos (sin toasts) y tope global de 2 toasts simultáneos.
- Arranque asíncrono no bloqueante (starting → running | failed), persistencia JSONL/CSV atómica con vista dual (filtrada separada vs. total condensada), cap visual de 500 filas en DataTable con add_rows y limpieza de timers en on_unmount().
- Paridad 100% i18n ES/EN sin textos hardcodeados, atajos priorizando la inicial en inglés sin colisiones, prioridad local de alarmas en modo cliente y pruebas headless run_test() en los 3 breakpoints.
```
