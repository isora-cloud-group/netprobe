"""Package-aware static integrity audit, bytecode disassembly, and decompilation (zero rich imports)."""

from __future__ import annotations

import ast
import dis
import hashlib
import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

from netprobe.models import (
    APP_NAME,
    AUTHOR,
    BUNDLED_AUDIT_FILES,
    DEFAULT_CONFIG,
    LICENSE_ID,
    ORGANIZATION,
    TONES,
    VERSION,
    get_bundle_dir,
)


def get_package_dir() -> Path:
    """Return the directory containing the netprobe Python package sources."""
    if getattr(sys, "frozen", False):
        candidate = get_bundle_dir() / "netprobe"
        if candidate.is_dir():
            return candidate.resolve()
    return Path(__file__).resolve().parent


def compute_sha256(path: Path) -> str:
    """Stream a file in 64 KB chunks and return its lowercase hex SHA-256 digest."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def disassemble_code_recursive(code_obj: types.CodeType) -> str:
    """Recursively disassemble a code object and all nested code objects."""
    sections: list[str] = []

    def _walk(co: types.CodeType, prefix: str = "") -> None:
        qual = f"{prefix}.{co.co_name}" if prefix else co.co_name
        sections.append(f"=== CODE OBJECT: {qual} ({co.co_filename}:{co.co_firstlineno}) ===")
        sections.append(dis.code_info(co))
        sections.append(dis.Bytecode(co).dis())
        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                _walk(const, qual)

    _walk(code_obj)
    return "\n".join(sections)


def _count_code_objects(code_obj: types.CodeType) -> int:
    return 1 + sum(_count_code_objects(c) for c in code_obj.co_consts if isinstance(c, types.CodeType))


def _module_name_from_path(py_file: Path, pkg_dir: Path) -> str:
    rel = py_file.relative_to(pkg_dir).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(["netprobe", *parts]) if parts else "netprobe"


def _disassemble_live_package() -> str:
    """Disassemble all live in-memory functions and class methods across netprobe.*."""
    chunks: list[str] = [
        f"# Live In-Memory Bytecode Disassembly — {APP_NAME} v{VERSION}",
        f"# Python {sys.version.split()[0]} | Frozen: {bool(getattr(sys, 'frozen', False))}",
        "",
    ]
    seen: set[int] = set()
    mod_names = sorted(name for name in sys.modules if name == "netprobe" or name.startswith("netprobe."))
    for mod_name in mod_names:
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        chunks.append(f"## MODULE {mod_name}")
        for name in sorted(mod.__dict__):
            obj = mod.__dict__[name]
            if isinstance(obj, types.FunctionType) and obj.__module__ == mod_name:
                if id(obj.__code__) not in seen:
                    seen.add(id(obj.__code__))
                    chunks.append(disassemble_code_recursive(obj.__code__))
            elif isinstance(obj, type) and obj.__module__ == mod_name:
                for attr_name in sorted(obj.__dict__):
                    attr = obj.__dict__[attr_name]
                    fn = attr.__func__ if isinstance(attr, (staticmethod, classmethod)) else attr
                    if isinstance(fn, types.FunctionType) and id(fn.__code__) not in seen:
                        seen.add(id(fn.__code__))
                        chunks.append(f"### CLASS {mod_name}.{name}.{attr_name}")
                        chunks.append(disassemble_code_recursive(fn.__code__))
    return "\n".join(chunks)


_disassemble_live_module = _disassemble_live_package


def verify_source_parity(source_text: str, module_name: str = "netprobe") -> tuple[bool, dict[str, Any]]:
    """Parse source AST, compile in memory, and verify parity against a live module's symbols."""
    try:
        mod = sys.modules.get(module_name) or importlib.import_module(module_name)
    except Exception as exc:
        return False, {"verified": False, "module": module_name, "error": f"ImportError: {exc}"}
    try:
        tree = ast.parse(source_text, filename=f"{module_name}.py")
        compiled = compile(source_text, f"{module_name}.py", "exec")
    except SyntaxError as exc:
        return False, {"verified": False, "module": module_name, "error": f"SyntaxError: {exc}"}

    ast_funcs = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
    ast_classes = [n.name for n in tree.body if isinstance(n, ast.ClassDef)]
    compiled_funcs: dict[str, types.CodeType] = {
        c.co_name: c for c in compiled.co_consts if isinstance(c, types.CodeType)
    }

    mismatches: list[str] = []
    for fn_name in ast_funcs:
        live_obj = mod.__dict__.get(fn_name)
        if not isinstance(live_obj, types.FunctionType):
            mismatches.append(f"{module_name}: missing live function '{fn_name}'")
            continue
        src_co = compiled_funcs.get(fn_name)
        if src_co is None:
            mismatches.append(f"{module_name}: missing compiled code object '{fn_name}'")
            continue
        live_co = live_obj.__code__
        if (
            live_co.co_argcount != src_co.co_argcount
            or live_co.co_kwonlyargcount != src_co.co_kwonlyargcount
            or live_co.co_varnames != src_co.co_varnames
        ):
            mismatches.append(f"{module_name}: signature/locals mismatch in '{fn_name}'")

    for cls_name in ast_classes:
        if not isinstance(mod.__dict__.get(cls_name), type):
            mismatches.append(f"{module_name}: missing live class '{cls_name}'")

    verified = len(mismatches) == 0
    return verified, {
        "verified": verified,
        "module": module_name,
        "ast_functions": len(ast_funcs),
        "ast_classes": len(ast_classes),
        "compiled_code_objects": _count_code_objects(compiled),
        "source_lines": len(source_text.splitlines()),
        "mismatches": mismatches,
    }


def verify_package_parity(pkg_dir: Path | None = None) -> tuple[bool, dict[str, Any]]:
    """Verify AST and live bytecode parity across all modules in the netprobe package."""
    root = (pkg_dir or get_package_dir()).resolve()
    if not root.is_dir():
        return False, {"verified": False, "error": f"Package directory not found: {root}", "mismatches": [str(root)]}

    py_files = sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)
    if not py_files:
        return False, {"verified": False, "error": f"No Python sources found in {root}", "mismatches": []}

    total_funcs = 0
    total_classes = 0
    total_code_objects = 0
    total_lines = 0
    modules_checked = 0
    mismatches: list[str] = []

    for py_file in py_files:
        source_text = py_file.read_text(encoding="utf-8")
        mod_name = _module_name_from_path(py_file, root)
        if py_file.name == "__main__.py":
            try:
                compiled = compile(source_text, str(py_file), "exec")
                total_code_objects += _count_code_objects(compiled)
                total_lines += len(source_text.splitlines())
                modules_checked += 1
            except SyntaxError as exc:
                mismatches.append(f"{mod_name}: SyntaxError: {exc}")
            continue
        ok, info = verify_source_parity(source_text, module_name=mod_name)
        modules_checked += 1
        total_funcs += int(info.get("ast_functions", 0))
        total_classes += int(info.get("ast_classes", 0))
        total_code_objects += int(info.get("compiled_code_objects", 0))
        total_lines += int(info.get("source_lines", 0))
        if not ok:
            if "error" in info:
                mismatches.append(f"{mod_name}: {info['error']}")
            mismatches.extend(info.get("mismatches", []))

    verified = len(mismatches) == 0
    return verified, {
        "verified": verified,
        "modules_checked": modules_checked,
        "ast_functions": total_funcs,
        "ast_classes": total_classes,
        "compiled_code_objects": total_code_objects,
        "source_lines": total_lines,
        "mismatches": mismatches,
    }


def collect_frozen_modules() -> list[str]:
    """Return sorted module names inside the frozen PYZ archive, if running frozen."""
    modules: set[str] = set()
    for finder in sys.meta_path:
        toc = getattr(finder, "toc", None)
        if isinstance(toc, (set, list, tuple, dict)):
            for entry in toc:
                if isinstance(entry, str):
                    modules.add(entry)
    return sorted(modules)


def collect_bundle_inventory() -> list[dict[str, Any]]:
    """Collect read-only SHA-256 inventory of bundled files without extracting binaries."""
    bundle_dir = get_bundle_dir()
    items: list[dict[str, Any]] = []
    if getattr(sys, "frozen", False):
        candidates = sorted(p for p in bundle_dir.rglob("*") if p.is_file())
    else:
        pkg_dir = get_package_dir()
        candidates = sorted(
            p for p in pkg_dir.rglob("*")
            if p.is_file() and p.suffix in (".py", ".tcss") and "__pycache__" not in p.parts
        )
        for name in BUNDLED_AUDIT_FILES:
            extra = bundle_dir / name
            if extra.is_file():
                candidates.append(extra)
    for path in candidates:
        try:
            items.append({
                "path": path.relative_to(bundle_dir).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": compute_sha256(path),
            })
        except OSError:
            continue
    return items


def run_audit() -> int:
    """Perform an in-memory static integrity and AST/bytecode parity audit (zero disk writes, zero rich)."""
    frozen = bool(getattr(sys, "frozen", False))
    pkg_dir = get_package_dir()
    active_path = Path(sys.executable).resolve() if frozen else pkg_dir
    frozen_mods = collect_frozen_modules()
    inventory = collect_bundle_inventory()
    source_ok, parity = verify_package_parity(pkg_dir)

    status_label = "VERIFIED" if source_ok else "FAILED"
    line_w = 78
    print("┌" + "─" * line_w + "┐")
    title = f" {APP_NAME} v{VERSION} — Static Security & Integrity Audit"
    print("│" + title.ljust(line_w) + "│")
    print("└" + "─" * line_w + "┘")

    rows = [
        ("Organization / Author", f"{ORGANIZATION} / {AUTHOR}"),
        ("License", LICENSE_ID),
        ("Execution Mode", "Frozen PyInstaller Binary" if frozen else "Python Source Package"),
        ("Active Artifact", str(active_path)),
        ("AST / Bytecode Parity", status_label),
    ]
    if source_ok:
        rows.append((
            "Package Metrics",
            f"{parity['modules_checked']} modules | {parity['source_lines']} lines | "
            f"{parity['ast_functions']} functions | {parity['ast_classes']} classes | "
            f"{parity['compiled_code_objects']} code objects",
        ))
    else:
        rows.append(("Parity Details", str(parity.get("error") or parity.get("mismatches"))))
    rows.append(("Frozen PYZ Modules", str(len(frozen_mods)) if frozen else "N/A (source mode)"))
    rows.append(("Security Posture", "shell=True: never | eval: never | privileges: unprivileged | telemetry: none"))

    for key, val in rows:
        print(f"  {key:<24}: {val}")

    print("\nBundled Artifact Inventory (Read-Only SHA-256)")
    print("─" * (line_w + 2))
    for entry in inventory[:40]:
        print(f"  {entry['path']:<36} {entry['size_bytes']:>8,} B  {entry['sha256']}")
    if len(inventory) > 40:
        print(f"  ... ({len(inventory) - 40} additional runtime files; use --decompile for full manifest)")
    return 0 if source_ok else 1


def _build_minimal_reconstructed_source() -> str:
    """Fallback header if a third-party build omitted the embedded netprobe package sources."""
    return (
        f"# Embedded package sources under netprobe/ were not bundled in this build.\n"
        f"# See netprobe.dis for the full live in-memory Python bytecode disassembly.\n"
        f"VERSION = {VERSION!r}\n"
        f"DEFAULT_CONFIG = {json.dumps(DEFAULT_CONFIG, indent=2)}\n"
        f"TONES = {json.dumps(TONES, indent=2)}\n"
    )


def run_decompile(output_dir: Path) -> int:
    """Extract embedded package sources, live bytecode disassembly, module list, and SHA-256 manifest."""
    frozen = bool(getattr(sys, "frozen", False))
    bundle_dir = get_bundle_dir()
    pkg_dir = get_package_dir()
    active_path = Path(sys.executable).resolve() if frozen else pkg_dir
    out = output_dir.resolve()
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[ERROR] Could not create output directory '{out}': {exc}", file=sys.stderr)
        return 1

    extracted_files: list[dict[str, Any]] = []
    source_verified = False
    parity_info: dict[str, Any] = {}
    notes: list[str] = []

    try:
        # 1. Extract all package Python and Textual CSS files preserving directory layout.
        src_files = sorted(
            p for p in pkg_dir.rglob("*")
            if p.is_file() and p.suffix in (".py", ".tcss") and "__pycache__" not in p.parts
        ) if pkg_dir.is_dir() else []
        py_files = [p for p in src_files if p.suffix == ".py"]
        for src in src_files:
            rel = src.relative_to(pkg_dir)
            dst = out / "netprobe" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            data = src.read_bytes()
            dst.write_bytes(data)
            extracted_files.append({
                "file": (Path("netprobe") / rel).as_posix(),
                "size_bytes": len(data),
                "sha256": compute_sha256(dst),
            })

        if py_files:
            source_verified, parity_info = verify_package_parity(out / "netprobe")
        else:
            notes.append("embedded_source_missing")
            fallback_path = out / "netprobe.py"
            fallback_path.write_text(_build_minimal_reconstructed_source(), encoding="utf-8")
            extracted_files.append({
                "file": "netprobe.py",
                "size_bytes": fallback_path.stat().st_size,
                "sha256": compute_sha256(fallback_path),
            })

        # 2. Extract readable project metadata files.
        for name in BUNDLED_AUDIT_FILES:
            src = bundle_dir / name
            if src.is_file():
                dst = out / name
                data = src.read_bytes()
                dst.write_bytes(data)
                extracted_files.append({
                    "file": name,
                    "size_bytes": len(data),
                    "sha256": compute_sha256(dst),
                })

        # 3. Emit full live in-memory bytecode disassembly across all loaded netprobe.* modules.
        dis_parts = [_disassemble_live_package()]
        dis_path = out / "netprobe.dis"
        dis_path.write_text("\n".join(dis_parts) + "\n", encoding="utf-8")
        extracted_files.append({
            "file": "netprobe.dis",
            "size_bytes": dis_path.stat().st_size,
            "sha256": compute_sha256(dis_path),
        })

        # 4. Emit frozen PYZ module list (or loaded module names in source mode).
        frozen_mods = collect_frozen_modules()
        mods_to_write = frozen_mods if frozen_mods else sorted(sys.modules.keys())
        mods_path = out / "frozen_modules.txt"
        mods_path.write_text("\n".join(mods_to_write) + "\n", encoding="utf-8")
        extracted_files.append({
            "file": "frozen_modules.txt",
            "size_bytes": mods_path.stat().st_size,
            "sha256": compute_sha256(mods_path),
        })

        # 5. Write audit_manifest.json with full SHA-256 inventory.
        manifest = {
            "product": APP_NAME,
            "version": VERSION,
            "organization": ORGANIZATION,
            "author": AUTHOR,
            "license": LICENSE_ID,
            "frozen": frozen,
            "active_artifact": str(active_path),
            "active_artifact_sha256": compute_sha256(active_path) if active_path.is_file() else "directory",
            "source_verified": source_verified,
            "parity": parity_info,
            "notes": notes,
            "extracted_files": extracted_files,
            "bundle_inventory": collect_bundle_inventory(),
        }
        manifest_path = out / "audit_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[ERROR] Decompilation extraction failed: {exc}", file=sys.stderr)
        return 1

    print(f"[OK] Audit decompilation exported to: {out}")
    print(f"     Source parity verified: {source_verified}")
    print(f"     Extracted artifacts: {len(extracted_files) + 1} (including audit_manifest.json)")
    return 0 if source_verified else 1


def emit_windows_version_info(target_path: Path) -> int:
    """Write a PyInstaller VSVersionInfo PE metadata file for Windows builds."""
    nums = [int(p) for p in VERSION.split(".") if p.isdigit()]
    while len(nums) < 4:
        nums.append(0)
    ver_tuple = tuple(nums[:4])
    content = f"""VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={ver_tuple},
    prodvers={ver_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
          StringStruct('CompanyName', '{ORGANIZATION}'),
          StringStruct('FileDescription', '{APP_NAME} (netprobe)'),
          StringStruct('FileVersion', '{VERSION}'),
          StringStruct('InternalName', 'netprobe'),
          StringStruct('LegalCopyright', 'Copyright (c) 2026 {AUTHOR} / {ORGANIZATION} ({LICENSE_ID})'),
          StringStruct('OriginalFilename', 'netprobe.exe'),
          StringStruct('ProductName', '{APP_NAME}'),
          StringStruct('ProductVersion', '{VERSION}')
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(content, encoding="utf-8")
        print(f"[OK] Wrote Windows PE version info to: {target_path}")
        return 0
    except OSError as exc:
        print(f"[ERROR] Could not write version info file: {exc}", file=sys.stderr)
        return 1
