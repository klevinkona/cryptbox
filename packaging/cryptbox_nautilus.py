"""CryptBox integration extension for GNOME Files (Nautilus).

Displays sync status emblems on files/folders inside your CryptBox sync directory
and adds a right-click 'CryptBox' context menu for quick actions.
"""

import json
import os
import subprocess
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

try:
    from gi.repository import GObject, Nautilus
except ImportError:  # pragma: no cover
    raise SystemExit(0)

_CACHE_TTL_SECS = 1.5
_sync_dir_cache = {"ts": 0.0, "dir": None, "mtime": None, "val": None}
_status_cache = {"ts": 0.0, "dir": None, "mtime": None, "val": {}}


def _xdg_config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def _xdg_data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")


def _valid_profile_name(raw: str | None) -> str | None:
    if not raw:
        return None
    name = raw.strip().lower()
    if not name or len(name) > 32:
        return None
    if all(c.isalnum() or c in "-_" for c in name):
        return name
    return None


def _cryptbox_paths():
    custom = os.environ.get("CRYPTBOX_HOME")
    if custom:
        base = Path(custom)
        cfg_base, data_base = base / "config", base / "data"
    else:
        cfg_base, data_base = _xdg_config_home() / "cryptbox", _xdg_data_home() / "cryptbox"

    prof = _valid_profile_name(os.environ.get("CRYPTBOX_PROFILE"))
    if prof is None:
        active_file = cfg_base / "active_profile"
        if active_file.is_file():
            try:
                prof = _valid_profile_name(active_file.read_text(encoding="utf-8"))
            except OSError:
                prof = None

    if prof and prof != "default":
        return cfg_base / "profiles" / prof, data_base / "profiles" / prof
    return cfg_base, data_base


def _read_sync_dir() -> Path | None:
    now = time.monotonic()
    cfg_dir, _ = _cryptbox_paths()
    dir_key = str(cfg_dir)
    if (
        _sync_dir_cache["dir"] == dir_key
        and now - _sync_dir_cache["ts"] < _CACHE_TTL_SECS
    ):
        return _sync_dir_cache["val"]
    cfg_file = cfg_dir / "config.toml"
    if not cfg_file.is_file():
        _sync_dir_cache.update(ts=now, dir=dir_key, mtime=None, val=None)
        return None
    try:
        mtime = cfg_file.stat().st_mtime
        if (
            _sync_dir_cache["dir"] == dir_key
            and mtime == _sync_dir_cache["mtime"]
            and _sync_dir_cache["val"] is not None
        ):
            _sync_dir_cache["ts"] = now
            return _sync_dir_cache["val"]
        # Works for both plaintext and encrypted config.toml (# CRYPTBOX_CONFIG_ENC_V1
        # intentionally keeps `sync_dir = "..."` readable on line 2).
        for line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines()[:12]:
            stripped = line.strip()
            if stripped.startswith("sync_dir"):
                _, _, rhs = stripped.partition("=")
                raw = rhs.strip().strip('"').strip("'")
                if raw:
                    resolved = Path(raw).expanduser().resolve()
                    _sync_dir_cache.update(ts=now, dir=dir_key, mtime=mtime, val=resolved)
                    return resolved
    except OSError:
        return None
    _sync_dir_cache.update(ts=now, dir=dir_key, mtime=None, val=None)
    return None


def _read_selective_excluded_folders() -> set[str]:
    cfg_dir, _ = _cryptbox_paths()
    filters_file = cfg_dir / "filters.txt"
    if not filters_file.is_file():
        return set()
    excluded: set[str] = set()
    try:
        for line in filters_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("- /") and s.endswith("/**"):
                folder = s[3:-3].strip("/")
                if folder and folder != ".cryptbox_trash":
                    excluded.add(folder)
    except OSError:
        return set()
    return excluded


def _read_status() -> dict:
    now = time.monotonic()
    _, data_dir = _cryptbox_paths()
    dir_key = str(data_dir)
    if (
        _status_cache["dir"] == dir_key
        and now - _status_cache["ts"] < _CACHE_TTL_SECS
    ):
        return _status_cache["val"]
    status_file = data_dir / "status.json"
    if not status_file.is_file():
        _status_cache.update(ts=now, dir=dir_key, mtime=None, val={})
        return {}
    try:
        mtime = status_file.stat().st_mtime
        if _status_cache["dir"] == dir_key and mtime == _status_cache["mtime"]:
            _status_cache["ts"] = now
            return _status_cache["val"]
        parsed = json.loads(status_file.read_text(encoding="utf-8"))
        _status_cache.update(ts=now, dir=dir_key, mtime=mtime, val=parsed)
        return parsed
    except (OSError, json.JSONDecodeError):
        return {}


def _uri_to_path(uri: str) -> Path | None:
    if not uri or not uri.startswith("file://"):
        return None
    parsed = urlparse(uri)
    return Path(unquote(parsed.path)).resolve()


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _spawn_cryptbox(args: list[str]) -> None:
    try:
        subprocess.Popen(
            ["cryptbox", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


class CryptBoxNautilusExtension(
    GObject.GObject, Nautilus.InfoProvider, Nautilus.MenuProvider
):
    """Provides sync emblems and right-click menu actions for CryptBox vaults."""

    def update_file_info(self, file_info):
        sync_dir = _read_sync_dir()
        if sync_dir is None:
            return
        path = _uri_to_path(file_info.get_uri())
        if path is None or not _is_inside(path, sync_dir):
            return

        status = _read_status()
        state = str(status.get("state", "idle")).lower()
        conflicts = {
            c.get("conflict_rel_path", "")
            for c in status.get("conflicts", [])
            if isinstance(c, dict)
        }
        try:
            rel = str(path.relative_to(sync_dir))
        except ValueError:
            rel = ""

        excluded_folders = _read_selective_excluded_folders()
        if rel in conflicts or ".conflict" in path.name or state == "error":
            file_info.add_emblem("emblem-important")
        elif rel in excluded_folders:
            file_info.add_emblem("emblem-shared")
        elif state == "syncing":
            file_info.add_emblem("emblem-synchronizing")
        elif state == "paused":
            file_info.add_emblem("emblem-readonly")
        else:
            file_info.add_emblem("emblem-default")

    def _build_menu(self, target_path: Path | None, sync_dir: Path, is_dir: bool):
        top = Nautilus.MenuItem(
            name="CryptBox::Root",
            label="CryptBox",
            tip="CryptBox encrypted cloud sync actions",
            icon="cryptbox",
        )
        submenu = Nautilus.Menu()
        top.set_submenu(submenu)

        sync_item = Nautilus.MenuItem(
            name="CryptBox::SyncNow",
            label="Sync Vault Now",
            tip="Trigger an immediate encrypted CryptBox sync",
        )
        sync_item.connect("activate", lambda *_: _spawn_cryptbox(["sync"]))
        submenu.append_item(sync_item)

        if target_path is not None and target_path != sync_dir:
            try:
                rel = target_path.relative_to(sync_dir).as_posix()
            except ValueError:
                rel = ""

            share_item = Nautilus.MenuItem(
                name="CryptBox::Share",
                label="Share Encrypted Link / .cbshare...",
                tip="Encrypt and share this file or folder with a zero-knowledge link",
            )
            share_item.connect(
                "activate",
                lambda *_, p=str(target_path): _spawn_cryptbox(["gui", f"--share={p}"]),
            )
            submenu.append_item(share_item)

            versions_item = Nautilus.MenuItem(
                name="CryptBox::Versions",
                label="Restore Previous Version...",
                tip="Open CryptBox Version History & Cloud Trash filtered to this item",
            )
            versions_item.connect(
                "activate",
                lambda *_, p=str(target_path): _spawn_cryptbox(["gui", f"--versions={p}"]),
            )
            submenu.append_item(versions_item)

            if is_dir and rel and rel != ".":
                free_space_item = Nautilus.MenuItem(
                    name="CryptBox::FreeSpace",
                    label="Free Up Local Space (Keep Cloud-Only)",
                    tip=f"Exclude '{rel}' from local sync on this machine while keeping it safely in the cloud",
                )
                free_space_item.connect(
                    "activate",
                    lambda *_, r=rel: _spawn_cryptbox(["selective", "exclude", "--", r]),
                )
                submenu.append_item(free_space_item)

                mirror_item = Nautilus.MenuItem(
                    name="CryptBox::MirrorFolder",
                    label="Keep Folder Mirrored on 2 Accounts",
                    tip=f"Replicate '{rel}' across two separate cloud accounts",
                )
                mirror_item.connect(
                    "activate",
                    lambda *_, r=rel: _spawn_cryptbox(["mirror", "add", "--", r]),
                )
                submenu.append_item(mirror_item)

        gui_item = Nautilus.MenuItem(
            name="CryptBox::OpenGui",
            label="Open CryptBox",
            tip="Open CryptBox Dashboard, Version History, and Settings",
        )
        gui_item.connect("activate", lambda *_: _spawn_cryptbox(["gui"]))
        submenu.append_item(gui_item)

        return [top]

    # Nautilus 4.0 signature: get_file_items(self, files)
    # Nautilus 3.0 signature: get_file_items(self, window, files)
    def get_file_items(self, *args):
        files = args[-1] if args else []
        if not files:
            return []
        sync_dir = _read_sync_dir()
        if sync_dir is None:
            return []
        first = files[0]
        path = _uri_to_path(first.get_uri())
        if path is None or not _is_inside(path, sync_dir):
            return []
        return self._build_menu(path, sync_dir, first.is_directory())

    def get_background_items(self, *args):
        folder = args[-1] if args else None
        if folder is None:
            return []
        sync_dir = _read_sync_dir()
        if sync_dir is None:
            return []
        path = _uri_to_path(folder.get_uri())
        if path is None or not _is_inside(path, sync_dir):
            return []
        return self._build_menu(path, sync_dir, True)
