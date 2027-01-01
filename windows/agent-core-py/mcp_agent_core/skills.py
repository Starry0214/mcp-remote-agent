"""Workspace-scoped Skill store (.mcp-skills/) with strict RFC v2 security hardening."""

from __future__ import annotations

import os
import re
import shutil
import stat
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_TOTAL_EXTRACTED_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024       # 2 MiB
MAX_FILES = 200
MAX_COMPRESSION_RATIO = 100.0
MAX_READ_BYTES = 256 * 1024

_SKILL_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_SECRET_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("openai_or_api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_jwt", re.compile(r"Bearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("cookie_header", re.compile(r"(?im)^\s*cookie\s*:\s*\S{16,}")),
]

_SENSITIVE_FILENAME_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"^\.env($|\.)", re.IGNORECASE),
    re.compile(r"\.(pem|key|pfx|p12|jks|keystore)$", re.IGNORECASE),
    re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$", re.IGNORECASE),
    re.compile(r"^credentials\.json$", re.IGNORECASE),
    re.compile(r"^\.npmrc$|^\.pypirc$|^\.netrc$", re.IGNORECASE),
]


class SkillSecurityError(Exception):
    def __init__(self, code: str, message: str, warnings: Optional[List[Dict[str, Any]]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.warnings = warnings or []


def is_sensitive_filename(file_path: str | Path) -> bool:
    name = os.path.basename(str(file_path))
    if not name:
        return False
    return any(rx.search(name) for rx in _SENSITIVE_FILENAME_PATTERNS)


def is_valid_skill_name(name: Optional[str]) -> bool:
    if not name:
        return False
    if not _SKILL_NAME_RE.fullmatch(name):
        return False
    if name.upper() in _RESERVED_NAMES:
        return False
    return True


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise SkillSecurityError("SYMLINK_CHECK_FAILED", f"无法安全校验路径属性: {exc}") from exc
    return False


def _ensure_no_symlink_chain(stop_root: Path, target: Path) -> None:
    root_norm = os.path.normcase(os.path.abspath(str(stop_root)))
    cur = Path(os.path.abspath(str(target)))
    while True:
        if cur.exists() or cur.is_symlink():
            if _is_reparse_or_symlink(cur):
                raise SkillSecurityError("SYMLINK_FORBIDDEN", f"禁止访问符号链接或重解析点: {cur}")
        if os.path.normcase(str(cur)) == root_norm:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _ensure_strictly_under(base_dir: Path, target: Path, error_code: str) -> None:
    base_abs = os.path.normcase(os.path.abspath(str(base_dir))).rstrip(os.sep) + os.sep
    tgt_abs = os.path.normcase(os.path.abspath(str(target)))
    if not tgt_abs.startswith(base_abs):
        raise SkillSecurityError(error_code, f"路径越界: {target}")


def normalize_relative_path(raw: str, allow_empty: bool = False) -> str:
    if raw is None:
        raise SkillSecurityError("INVALID_PATH", "路径不能为空")
    if "\x00" in raw:
        raise SkillSecurityError("INVALID_PATH", "路径包含非法空字节")
    if any(ord(c) < 0x20 for c in raw):
        raise SkillSecurityError("INVALID_PATH", "路径包含控制字符")
    if ":" in raw:
        raise SkillSecurityError("INVALID_PATH", f"路径禁止包含冒号（盘符或 NTFS ADS）: {raw}")
    if raw.startswith("/") or raw.startswith("\\"):
        raise SkillSecurityError("INVALID_PATH", f"禁止绝对路径或 UNC 路径: {raw}")

    unified = raw.replace("\\", "/")
    if not unified:
        if allow_empty:
            return ""
        raise SkillSecurityError("INVALID_PATH", "路径不能为空")

    clean: List[str] = []
    for part in unified.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise SkillSecurityError("PATH_ESCAPE", f"路径禁止包含 '..': {raw}")
        if part.endswith(".") or part.endswith(" "):
            raise SkillSecurityError("INVALID_PATH", f"路径段禁止以点或空格结尾: {raw}")
        stem = part.split(".", 1)[0]
        if stem.upper() in _RESERVED_NAMES:
            raise SkillSecurityError("INVALID_PATH", f"路径包含 Windows 保留设备名: {raw}")
        clean.append(part)

    if not clean and not allow_empty:
        raise SkillSecurityError("INVALID_PATH", "路径不能为空")
    return "/".join(clean)


def read_limited_utf8(path: Path, max_bytes: int) -> Tuple[str, bool]:
    size = path.stat().st_size
    with open(path, "rb") as fh:
        data = fh.read(max_bytes)
    truncated = size > max_bytes
    return data.decode("utf-8", errors="replace"), truncated


def _parse_frontmatter(text: str) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    trimmed = text.lstrip("\ufeff\r\n ")
    if not trimmed.startswith("---"):
        return meta
    lines = trimmed.splitlines()
    for line in lines[1:]:
        s = line.strip()
        if s == "---":
            break
        if ":" not in s:
            continue
        k, v = s.split(":", 1)
        k = k.strip().lower()
        v = v.strip().strip('"\'')
        if k:
            meta[k] = v
    return meta


class SkillStore:
    def __init__(self, workspace_root: str | Path) -> None:
        self._lock = threading.Lock()
        self._workspace_root = Path(os.path.abspath(str(workspace_root)))
        self._cleanup_staging()

    @property
    def skills_root(self) -> Path:
        return self._workspace_root / ".mcp-skills"

    def update_workspace_root(self, new_root: str | Path) -> None:
        with self._lock:
            self._workspace_root = Path(os.path.abspath(str(new_root)))
            self._cleanup_staging()

    def _cleanup_staging(self) -> None:
        staging = self.skills_root / ".staging"
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    def list_skills(self) -> List[Dict[str, Any]]:
        if not self.skills_root.is_dir():
            return []
        items: List[Dict[str, Any]] = []
        for entry in sorted(self.skills_root.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if not is_valid_skill_name(entry.name) or _is_reparse_or_symlink(entry):
                continue
            skill_md = entry / "SKILL.md"
            if not skill_md.is_file() or _is_reparse_or_symlink(skill_md):
                continue
            meta = _parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
            has_scripts = bool(self._list_rel_files(entry, "scripts"))
            tags_raw = meta.get("tags", "")
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
            updated_at = datetime.fromtimestamp(skill_md.stat().st_mtime, tz=timezone.utc).isoformat()
            items.append(
                {
                    "name": entry.name,
                    "description": meta.get("description", ""),
                    "tags": tags,
                    "has_scripts": has_scripts,
                    "resource_lock": meta.get("resource_lock") or None,
                    "side_effect": meta.get("side_effect") or None,
                    "updated_at": updated_at,
                }
            )
        return items

    def read_skill(self, name: str, file: Optional[str] = None) -> Dict[str, Any]:
        if not is_valid_skill_name(name):
            raise SkillSecurityError("INVALID_SKILL_NAME", f"非法 skill_name: {name}")

        skills_root = self.skills_root
        skill_dir = Path(os.path.abspath(str(skills_root / name)))
        _ensure_strictly_under(skills_root, skill_dir, "SKILL_PATH_ESCAPE")
        if not skill_dir.is_dir():
            raise SkillSecurityError("SKILL_NOT_FOUND", f"Skill 不存在: {name}")
        _ensure_no_symlink_chain(skills_root, skill_dir)

        rel_file = normalize_relative_path(file) if file and file.strip() else "SKILL.md"
        target = Path(os.path.abspath(str(skill_dir / rel_file.replace("/", os.sep))))
        _ensure_strictly_under(skill_dir, target, "SKILL_PATH_ESCAPE")
        _ensure_no_symlink_chain(skill_dir, target)

        if is_sensitive_filename(target):
            raise SkillSecurityError("SENSITIVE_FILE_BLOCKED", f"禁止读取敏感文件: {rel_file}")
        if not target.is_file():
            raise SkillSecurityError("SKILL_FILE_NOT_FOUND", f"Skill 文件不存在: {rel_file}")

        content, truncated = read_limited_utf8(target, MAX_READ_BYTES)
        return {
            "name": name,
            "file": rel_file,
            "skill_root": f".mcp-skills/{name}",
            "content": content,
            "truncated": truncated,
            "scripts": self._list_rel_files(skill_dir, "scripts"),
            "references": self._list_rel_files(skill_dir, "references"),
        }

    def import_skill(
        self,
        source_path_full: str | Path,
        skill_name_override: Optional[str] = None,
        overwrite: bool = False,
        allow_secret_warnings: bool = False,
    ) -> Dict[str, Any]:
        src = Path(source_path_full)
        is_dir = src.is_dir()
        is_zip = src.is_file() and src.suffix.lower() == ".zip"
        if not is_dir and not is_zip:
            raise SkillSecurityError("SOURCE_NOT_FOUND", f"源路径不存在或不支持（仅支持目录或 .zip）: {src}")

        inferred = (
            skill_name_override.strip().lower()
            if skill_name_override and skill_name_override.strip()
            else (src.name if is_dir else src.stem).lower()
        )
        if not is_valid_skill_name(inferred):
            raise SkillSecurityError("INVALID_SKILL_NAME", f"skill_name 非法: {inferred}")

        with self._lock:
            self.skills_root.mkdir(parents=True, exist_ok=True)
            existing_match: Optional[str] = None
            for d in self.skills_root.iterdir():
                if d.is_dir() and not d.name.startswith(".") and d.name.lower() == inferred:
                    existing_match = d.name
                    break
            if existing_match and not overwrite:
                raise SkillSecurityError(
                    "SKILL_ALREADY_EXISTS",
                    f"Skill 已存在（大小写不敏感匹配: {existing_match}），如需覆盖请显式传 overwrite=true",
                )

            stage_id = uuid.uuid4().hex
            staging_root = self.skills_root / ".staging"
            staging_dir = staging_root / stage_id
            unwrapped = staging_root / f"{stage_id}_u"
            backup_root = self.skills_root / ".backup"
            backup_dir = backup_root / stage_id
            staging_dir.mkdir(parents=True, exist_ok=True)
            try:
                files_count = self._extract_zip_safely(src, staging_dir) if is_zip else self._copy_dir_safely(src, staging_dir)
                if not (staging_dir / "SKILL.md").is_file():
                    entries = list(staging_dir.iterdir())
                    if len(entries) == 1 and entries[0].is_dir() and (entries[0] / "SKILL.md").is_file():
                        os.replace(entries[0], unwrapped)
                        shutil.rmtree(staging_dir, ignore_errors=True)
                        os.replace(unwrapped, staging_dir)
                    else:
                        raise SkillSecurityError("MISSING_SKILL_MD", "导入的 Skill 包缺少根目录 SKILL.md")

                warnings = self._scan_secrets(staging_dir)
                if warnings and not allow_secret_warnings:
                    raise SkillSecurityError(
                        "SECRET_SCAN_BLOCKED",
                        f"检测到 {len(warnings)} 处高置信度敏感内容或敏感文件，默认阻断导入（请脱敏或显式传 allow_secret_warnings=true）",
                        warnings=warnings,
                    )

                final_name = existing_match or inferred
                target_dir = self.skills_root / final_name
                moved_old = False
                try:
                    if target_dir.exists():
                        backup_root.mkdir(parents=True, exist_ok=True)
                        os.replace(target_dir, backup_dir)
                        moved_old = True
                    os.replace(staging_dir, target_dir)
                    if moved_old and backup_dir.exists():
                        shutil.rmtree(backup_dir, ignore_errors=True)
                except Exception:
                    if moved_old and not target_dir.exists() and backup_dir.exists():
                        os.replace(backup_dir, target_dir)
                    raise

                return {
                    "ok": True,
                    "name": final_name,
                    "installed_path": f".mcp-skills/{final_name}",
                    "files_count": files_count,
                    "warnings": warnings,
                }
            finally:
                if staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)
                if unwrapped.exists():
                    shutil.rmtree(unwrapped, ignore_errors=True)

    @staticmethod
    def _extract_zip_safely(zip_path: Path, dest_dir: Path) -> int:
        seen = set()
        total_bytes = 0
        file_count = 0
        try:
            zf_cm = zipfile.ZipFile(zip_path, "r")
        except (zipfile.BadZipFile, OSError) as exc:
            raise SkillSecurityError("ZIP_INVALID_OR_SPLIT", f"无效或分卷 Zip 文件: {exc}") from exc
        with zf_cm as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    raise SkillSecurityError("ZIP_ENCRYPTED_FORBIDDEN", f"禁止导入加密 Zip 条目: {info.filename}")
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == stat.S_IFLNK:
                    raise SkillSecurityError("ZIP_SYMLINK_FORBIDDEN", f"禁止 Zip 包含符号链接: {info.filename}")

                is_dir_entry = info.is_dir() or info.filename.endswith("/") or info.filename.endswith("\\")
                norm = normalize_relative_path(info.filename.rstrip("/\\"), allow_empty=is_dir_entry)
                if is_dir_entry and not norm:
                    continue
                if norm.lower() == ".git" or norm.lower().startswith(".git/"):
                    continue
                norm_key = norm.lower()
                if norm_key in seen:
                    raise SkillSecurityError("ZIP_DUPLICATE_ENTRY", f"Zip 含重复或大小写冲突条目: {info.filename}")
                seen.add(norm_key)

                target = Path(os.path.abspath(str(dest_dir / norm.replace("/", os.sep))))
                _ensure_strictly_under(dest_dir, target, "ZIP_SLIP_DETECTED")
                if is_dir_entry:
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > MAX_FILES:
                    raise SkillSecurityError("ZIP_TOO_MANY_FILES", f"文件数量超过上限 ({MAX_FILES})")
                if is_sensitive_filename(target):
                    raise SkillSecurityError("SENSITIVE_FILE_BLOCKED", f"禁止导入敏感文件: {norm}")

                target.parent.mkdir(parents=True, exist_ok=True)
                entry_bytes = 0
                try:
                    with zf.open(info, "r") as src_fh, open(target, "wb") as dst_fh:
                        while True:
                            chunk = src_fh.read(16384)
                            if not chunk:
                                break
                            entry_bytes += len(chunk)
                            total_bytes += len(chunk)
                            if entry_bytes > MAX_SINGLE_FILE_BYTES:
                                raise SkillSecurityError("ZIP_FILE_TOO_LARGE", f"单文件超出上限 (2 MiB): {norm}")
                            if total_bytes > MAX_TOTAL_EXTRACTED_BYTES:
                                raise SkillSecurityError("ZIP_TOO_LARGE", "解压总大小超出上限 (10 MiB)")
                            if info.compress_size > 0 and entry_bytes > 65536 and (entry_bytes / info.compress_size) > MAX_COMPRESSION_RATIO:
                                raise SkillSecurityError("ZIP_BOMB_DETECTED", f"检测到异常高压缩比条目: {norm}")
                            dst_fh.write(chunk)
                except (zipfile.BadZipFile, RuntimeError) as exc:
                    raise SkillSecurityError("ZIP_INVALID_OR_SPLIT", f"Zip 解压失败（可能损坏或加密）: {exc}") from exc
                if info.compress_size > 0 and (entry_bytes / info.compress_size) > MAX_COMPRESSION_RATIO:
                    raise SkillSecurityError("ZIP_BOMB_DETECTED", f"检测到异常高压缩比条目: {norm}")
        return file_count

    @staticmethod
    def _copy_dir_safely(src_dir: Path, dest_dir: Path) -> int:
        if _is_reparse_or_symlink(src_dir):
            raise SkillSecurityError("SYMLINK_FORBIDDEN", "源目录不能是符号链接或重解析点")
        seen = set()
        total_bytes = 0
        file_count = 0
        for root, dirs, files in os.walk(src_dir, followlinks=False):
            root_p = Path(root)
            dirs[:] = [d for d in dirs if d.lower() != ".git"]
            for d in dirs:
                dp = root_p / d
                if _is_reparse_or_symlink(dp):
                    raise SkillSecurityError("SYMLINK_FORBIDDEN", f"源目录包含禁止的符号链接/重解析点: {d}")
            for fname in files:
                fp = root_p / fname
                if _is_reparse_or_symlink(fp):
                    raise SkillSecurityError("SYMLINK_FORBIDDEN", f"源文件为符号链接/重解析点: {fname}")
                rel = os.path.relpath(fp, src_dir)
                norm = normalize_relative_path(rel)
                if norm.lower() in seen:
                    raise SkillSecurityError("DUPLICATE_ENTRY", f"存在大小写冲突文件: {norm}")
                seen.add(norm.lower())
                file_count += 1
                if file_count > MAX_FILES:
                    raise SkillSecurityError("TOO_MANY_FILES", f"文件数量超过上限 ({MAX_FILES})")
                if is_sensitive_filename(fp):
                    raise SkillSecurityError("SENSITIVE_FILE_BLOCKED", f"禁止导入敏感文件: {norm}")
                sz = fp.stat().st_size
                if sz > MAX_SINGLE_FILE_BYTES:
                    raise SkillSecurityError("FILE_TOO_LARGE", f"单文件超出上限 (2 MiB): {norm}")
                total_bytes += sz
                if total_bytes > MAX_TOTAL_EXTRACTED_BYTES:
                    raise SkillSecurityError("SKILL_TOO_LARGE", "导入总大小超出上限 (10 MiB)")
                target = Path(os.path.abspath(str(dest_dir / norm.replace("/", os.sep))))
                _ensure_strictly_under(dest_dir, target, "PATH_ESCAPE")
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, target)
        return file_count

    @staticmethod
    def _scan_secrets(skill_dir: Path) -> List[Dict[str, Any]]:
        warnings: List[Dict[str, Any]] = []
        for fp in skill_dir.rglob("*"):
            if not fp.is_file():
                continue
            rel = fp.relative_to(skill_dir).as_posix()
            if is_sensitive_filename(fp):
                warnings.append({"file": rel, "line_number": 0, "rule_id": "sensitive_filename"})
                continue
            if fp.stat().st_size > MAX_SINGLE_FILE_BYTES:
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), start=1):
                for rule_id, pattern in _SECRET_RULES:
                    if pattern.search(line):
                        warnings.append({"file": rel, "line_number": idx, "rule_id": rule_id})
        return warnings

    @staticmethod
    def _list_rel_files(skill_dir: Path, sub: str) -> List[str]:
        sub_dir = skill_dir / sub
        if not sub_dir.is_dir() or _is_reparse_or_symlink(sub_dir):
            return []
        out: List[str] = []
        for root, dirs, files in os.walk(sub_dir, followlinks=False):
            root_p = Path(root)
            dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(root_p / d)]
            for fname in files:
                fp = root_p / fname
                if _is_reparse_or_symlink(fp) or is_sensitive_filename(fp):
                    continue
                rel = fp.relative_to(skill_dir).as_posix()
                out.append(f".mcp-skills/{skill_dir.name}/{rel}")
        return sorted(out, key=str.lower)
