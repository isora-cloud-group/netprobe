<div align="center">

# Netprobe (`Isora Cloud Group`)
### Monitor de Continuidad y Diagnóstico de Red (`v1.0.0`)

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge)](LICENSE)

</div>

Monitor de continuidad y diagnóstico de red para terminal con alertas sonoras y visuales diferenciadas, sondeo multi-interfaz (`TCP` / `ICMP` / `DNS` / `Gateway`), logs CSV listos para escalar al ISP y auditoría estática SecOps.

---

## Características Clave (`v1.0.0`)

| Capacidad | Descripción |
| :--- | :--- |
| **Sondeo paralelo y debounce** | Verifica referencias WAN (`9.9.9.9`, `8.8.8.8`, `1.1.1.1`), DNS, gateway y sitios propios con histéresis (`3` fallos / `2` éxitos). |
| **Multi-interfaz simultánea** | Monitorea múltiples adaptadores IPv4 en paralelo (`IP_UNICAST_IF` en Windows, `SO_BINDTODEVICE` en Linux) y consultas DNS RFC 1035. |
| **Alertas sonoras WAV y modo visual** | Síntesis PCM 16-bit con `wave` (onda triangular en caída, senoidal en recuperación) y destello visual automático si no hay audio. |
| **Dashboard TUI corporativo** | App Shell persistente en `rich`, gráfica sparkline de latencia, actividad reciente y soporte bilingüe `EN` / `ES`. |
| **Logs CSV para ISP** | Registra `outages.csv` (`timestamp,event,target,duration_s`), cierres `INTERRUPTED` y rotación automática a 5 MB. |
| **Auditoría SecOps (`--audit`)** | Verificación en memoria de paridad AST/bytecode sobre todo el paquete y extracción verificable con `--decompile`. |

---

## Instalación y Uso Rápido

```bash
pip install -r requirements.txt
python -m netprobe
```

### Banderas Principales

```bash
python -m netprobe --once                  # Ejecuta un ciclo de sondeo y sale
python -m netprobe --list-interfaces       # Lista adaptadores IPv4 detectados
python -m netprobe --interfaces wan        # Sondea todas las interfaces con gateway
python -m netprobe --lang es               # Define idioma (auto, en, es)
python -m netprobe --audit                 # Auditoría estática AST/bytecode (solo lectura)
```

---

## Atajos de Teclado (TUI)

| Tecla | Acción | Tecla | Acción |
| :---: | :--- | :---: | :--- |
| `A` | Agregar sitio personalizado | `I` | Selector interactivo de interfaces |
| `D` | Eliminar sitio personalizado | `L` | Cambiar idioma (`EN` / `ES`) |
| `B` | Alternar modo (`Continuidad` / `Eventos`) | `C` | Créditos y licencia |
| `M` | Silenciar / activar audio | `Q` | Salir limpiamente |
| `V` | Modo visual (destello en pantalla) | | |

---

## Créditos y Licencia

- **Arquitectura y Diseño:** Sandra Gabriela Puerto Torres ([sandrapuerto.com](https://sandrapuerto.com) · [linkedin.com/in/sandra-puerto](https://www.linkedin.com/in/sandra-puerto))
- **Implementado con:** Google Antigravity
- **Licencia:** [Apache-2.0](LICENSE) (`© 2026 Sandra Gabriela Puerto Torres`)
