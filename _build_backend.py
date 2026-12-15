"""Zero-dependency PEP 517 / PEP 660 in-tree build backend for seedtopic-mcp.

Builds standards-compliant pure-Python wheels (PEP 427) and source distributions
(PEP 625) using only Python 3.10+ standard library modules so builds succeed
100% offline with zero external build requirements.
"""
from __future__ import annotations

import ast
import base64
import csv
import gzip
import hashlib
import io
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
PACKAGE_DIR_NAME = "seedtopic_mcp"
REPRODUCIBLE_ZIP_TIME = (2026, 12, 15, 0, 0, 0)
REPRODUCIBLE_TAR_MTIME = 1797292800

_EXCLUDED_DIR_NAMES = frozenset({
    "__pycache__",
    ".git",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
})
_EXCLUDED_SUFFIXES = frozenset({".pyc", ".pyo", ".pyd", ".so", ".DS_Store"})


def _strip_toml_comment(line: str) -> str:
    in_string = False
    escaped = False
    out: list[str] = []
    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_string:
            out.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string
            out.append(ch)
            continue
        if ch == "#" and not in_string:
            break
        out.append(ch)
    return "".join(out).strip()


def _parse_toml_value(raw: str) -> Any:
    raw = raw.strip()
    if raw.startswith('"') or raw.startswith("["):
        return ast.literal_eval(raw)
    if raw == "true":
        return True
    if raw == "false":
        return False
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    raise ValueError(f"Unsupported TOML value in minimal parser: {raw!r}")


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal deterministic TOML parser for Python 3.10 (where tomllib is absent)."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        cleaned = _strip_toml_comment(lines[idx])
        idx += 1
        if not cleaned:
            continue
        if cleaned.startswith("[") and cleaned.endswith("]") and not cleaned.startswith("[["):
            section_path = [part.strip() for part in cleaned[1:-1].split(".") if part.strip()]
            if not section_path:
                raise ValueError(f"Invalid TOML section header: {cleaned!r}")
            target = root
            for part in section_path:
                existing = target.get(part)
                if existing is None:
                    existing = {}
                    target[part] = existing
                elif not isinstance(existing, dict):
                    raise ValueError(f"TOML section conflict at {part!r}")
                target = existing
            current = target
            continue
        if "=" not in cleaned:
            raise ValueError(f"Invalid TOML assignment: {cleaned!r}")
        key, val_part = cleaned.split("=", 1)
        key = key.strip().strip('"')
        val_part = val_part.strip()
        if val_part.startswith("[") and not val_part.endswith("]"):
            chunks = [val_part]
            while idx < len(lines):
                nxt = _strip_toml_comment(lines[idx])
                idx += 1
                if not nxt:
                    continue
                chunks.append(nxt)
                if nxt.endswith("]"):
                    break
            val_part = " ".join(chunks)
        current[key] = _parse_toml_value(val_part)
    return root


def load_pyproject(project_root: Path = PROJECT_ROOT) -> dict[str, Any]:
    raw_text = (project_root / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        return _parse_toml_fallback(raw_text)
    return tomllib.loads(raw_text)


def _read_package_version(project_root: Path = PROJECT_ROOT) -> str:
    init_path = project_root / PACKAGE_DIR_NAME / "__init__.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    value = ast.literal_eval(node.value)
                    if isinstance(value, str) and value:
                        return value
    raise RuntimeError(f"Could not read __version__ from {init_path}")


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _project_metadata(project_root: Path = PROJECT_ROOT) -> dict[str, Any]:
    data = load_pyproject(project_root)
    project = data.get("project")
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml missing [project] table")
    name = str(project["name"]).strip()
    version = str(project["version"]).strip()
    pkg_version = _read_package_version(project_root)
    if version != pkg_version:
        raise ValueError(
            f"Version mismatch: pyproject.toml has {version!r} but "
            f"{PACKAGE_DIR_NAME}/__init__.py has {pkg_version!r}"
        )
    deps = project.get("dependencies", [])
    if deps:
        raise ValueError(f"seedtopic-mcp must have zero runtime dependencies, found: {deps!r}")
    raw_license = project.get("license", "")
    license_str = raw_license.strip() if isinstance(raw_license, str) else ""
    raw_readme = project.get("readme", "")
    readme_str = raw_readme.strip() if isinstance(raw_readme, str) else ""
    raw_urls = project.get("urls", {})
    urls = {str(k): str(v) for k, v in raw_urls.items()} if isinstance(raw_urls, dict) else {}
    return {
        "name": name,
        "dist_name": _normalize_dist_name(name),
        "version": version,
        "description": str(project.get("description", "")).strip(),
        "license": license_str,
        "readme": readme_str,
        "urls": urls,
        "requires_python": str(project.get("requires-python", ">=3.10")).strip(),
        "dependencies": list(deps),
        "keywords": [str(k) for k in project.get("keywords", [])],
        "classifiers": [str(c) for c in project.get("classifiers", [])],
        "scripts": dict(project.get("scripts", {})),
    }


def _render_metadata(meta: dict[str, Any], project_root: Path = PROJECT_ROOT) -> bytes:
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {meta['name']}",
        f"Version: {meta['version']}",
    ]
    if meta["description"]:
        lines.append(f"Summary: {meta['description']}")
    if meta.get("license"):
        lines.append(f"License: {meta['license']}")
    for label, url in meta.get("urls", {}).items():
        lines.append(f"Project-URL: {label}, {url}")
    if meta["keywords"]:
        lines.append("Keywords: " + ",".join(meta["keywords"]))
    for clf in meta["classifiers"]:
        lines.append(f"Classifier: {clf}")
    if meta["requires_python"]:
        lines.append(f"Requires-Python: {meta['requires_python']}")
    lines.append("Description-Content-Type: text/markdown")
    lines.append("")
    readme_rel = meta.get("readme") or "README.md"
    readme_path = project_root / readme_rel
    if readme_path.is_file():
        readme_text = readme_path.read_text(encoding="utf-8").strip()
        lines.append(readme_text)
    else:
        lines.append("# SeedTopic MCP Server")
        lines.append("")
        lines.append(
            "Official zero-dependency Model Context Protocol (MCP) server "
            "(JSON-RPC 2.0 over stdio, Python 3.10+ standard library only) for "
            "compliant Reddit post, comment, and OP follow-up workflows via the "
            "SeedTopic Customer REST API v1."
        )
    lines.append("")
    return ("\n".join(lines)).encode("utf-8")


def _render_wheel_file(meta: dict[str, Any]) -> bytes:
    lines = [
        "Wheel-Version: 1.0",
        f"Generator: seedtopic-mcp-backend ({meta['version']})",
        "Root-Is-Purelib: true",
        "Tag: py3-none-any",
        "",
    ]
    return ("\n".join(lines)).encode("utf-8")


def _render_entry_points(meta: dict[str, Any]) -> bytes:
    lines = ["[console_scripts]"]
    for cmd_name, target in sorted(meta["scripts"].items()):
        lines.append(f"{cmd_name} = {target}")
    lines.append("")
    return ("\n".join(lines)).encode("utf-8")


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _iter_package_files(project_root: Path = PROJECT_ROOT) -> list[tuple[str, Path]]:
    pkg_root = project_root / PACKAGE_DIR_NAME
    if not pkg_root.is_dir():
        raise FileNotFoundError(f"Package directory missing: {pkg_root}")
    entries: list[tuple[str, Path]] = []
    for path in sorted(pkg_root.rglob("*.py")):
        rel_parts = path.relative_to(project_root).parts
        if any(part in _EXCLUDED_DIR_NAMES or part.startswith(".") for part in rel_parts):
            continue
        if path.suffix in _EXCLUDED_SUFFIXES or path.name.startswith("."):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        arcname = "/".join(rel_parts)
        entries.append((arcname, path))
    if not entries:
        raise RuntimeError(f"No Python files found under {pkg_root}")
    return entries


def _write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes, *, mode: int = 0o644) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)


def _build_record_bytes(records: list[tuple[str, bytes]], record_arcname: str) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for arcname, data in records:
        writer.writerow([arcname, _record_hash(data), str(len(data))])
    writer.writerow([record_arcname, "", ""])
    return buf.getvalue().encode("utf-8")


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def get_requires_for_build_editable(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    meta = _project_metadata()
    dist_info_name = f"{meta['dist_name']}-{meta['version']}.dist-info"
    dist_info_dir = Path(metadata_directory) / dist_info_name
    dist_info_dir.mkdir(parents=True, exist_ok=True)
    (dist_info_dir / "METADATA").write_bytes(_render_metadata(meta))
    (dist_info_dir / "WHEEL").write_bytes(_render_wheel_file(meta))
    (dist_info_dir / "entry_points.txt").write_bytes(_render_entry_points(meta))
    return dist_info_name


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    return prepare_metadata_for_build_wheel(metadata_directory, config_settings)


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    del config_settings, metadata_directory
    meta = _project_metadata()
    wheel_name = f"{meta['dist_name']}-{meta['version']}-py3-none-any.whl"
    dist_info_prefix = f"{meta['dist_name']}-{meta['version']}.dist-info"
    out_dir = Path(wheel_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / wheel_name

    records: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(wheel_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, file_path in _iter_package_files():
            data = file_path.read_bytes()
            mode = 0o755 if file_path.name == "cli.py" else 0o644
            _write_zip_entry(zf, arcname, data, mode=mode)
            records.append((arcname, data))

        dist_info_files = [
            (f"{dist_info_prefix}/METADATA", _render_metadata(meta)),
            (f"{dist_info_prefix}/WHEEL", _render_wheel_file(meta)),
            (f"{dist_info_prefix}/entry_points.txt", _render_entry_points(meta)),
        ]
        license_path = PROJECT_ROOT / "LICENSE"
        if license_path.is_file():
            dist_info_files.append((f"{dist_info_prefix}/LICENSE", license_path.read_bytes()))
        for arcname, data in dist_info_files:
            _write_zip_entry(zf, arcname, data, mode=0o644)
            records.append((arcname, data))

        record_arcname = f"{dist_info_prefix}/RECORD"
        record_bytes = _build_record_bytes(records, record_arcname)
        _write_zip_entry(zf, record_arcname, record_bytes, mode=0o644)

    return wheel_name


def build_editable(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    del config_settings, metadata_directory
    meta = _project_metadata()
    wheel_name = f"{meta['dist_name']}-{meta['version']}-py3-none-any.whl"
    dist_info_prefix = f"{meta['dist_name']}-{meta['version']}.dist-info"
    out_dir = Path(wheel_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / wheel_name

    pth_name = f"{meta['dist_name']}.pth"
    pth_bytes = (str(PROJECT_ROOT.resolve()) + "\n").encode("utf-8")

    records: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(wheel_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_entry(zf, pth_name, pth_bytes, mode=0o644)
        records.append((pth_name, pth_bytes))

        dist_info_files = [
            (f"{dist_info_prefix}/METADATA", _render_metadata(meta)),
            (f"{dist_info_prefix}/WHEEL", _render_wheel_file(meta)),
            (f"{dist_info_prefix}/entry_points.txt", _render_entry_points(meta)),
        ]
        license_path = PROJECT_ROOT / "LICENSE"
        if license_path.is_file():
            dist_info_files.append((f"{dist_info_prefix}/LICENSE", license_path.read_bytes()))
        for arcname, data in dist_info_files:
            _write_zip_entry(zf, arcname, data, mode=0o644)
            records.append((arcname, data))

        record_arcname = f"{dist_info_prefix}/RECORD"
        record_bytes = _build_record_bytes(records, record_arcname)
        _write_zip_entry(zf, record_arcname, record_bytes, mode=0o644)

    return wheel_name


def build_sdist(
    sdist_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    meta = _project_metadata()
    top_dir = f"{meta['dist_name']}-{meta['version']}"
    sdist_name = f"{top_dir}.tar.gz"
    out_dir = Path(sdist_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    sdist_path = out_dir / sdist_name

    entries: list[tuple[str, bytes, int]] = [
        (f"{top_dir}/PKG-INFO", _render_metadata(meta), 0o644),
        (f"{top_dir}/pyproject.toml", (PROJECT_ROOT / "pyproject.toml").read_bytes(), 0o644),
        (f"{top_dir}/_build_backend.py", (PROJECT_ROOT / "_build_backend.py").read_bytes(), 0o644),
    ]
    for extra_name in ("README.md", "LICENSE"):
        extra_path = PROJECT_ROOT / extra_name
        if extra_path.is_file():
            entries.append((f"{top_dir}/{extra_name}", extra_path.read_bytes(), 0o644))
    for arcname, file_path in _iter_package_files():
        mode = 0o755 if file_path.name == "cli.py" else 0o644
        entries.append((f"{top_dir}/{arcname}", file_path.read_bytes(), mode))

    entries.sort(key=lambda item: item[0])

    with open(sdist_path, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=REPRODUCIBLE_TAR_MTIME) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for arcname, data, mode in entries:
                    info = tarfile.TarInfo(name=arcname)
                    info.size = len(data)
                    info.mtime = REPRODUCIBLE_TAR_MTIME
                    info.mode = mode
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tf.addfile(info, io.BytesIO(data))

    return sdist_name
