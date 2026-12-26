"""Playbook loader — reads and validates YAML playbooks from /playbooks.

Robustness:
  * Per-file isolation: one empty/broken/duplicate YAML no longer aborts the whole load
    (and every get_playbook call) — it is logged and skipped (also available via return_errors).
  * Cached per directory + file-signature so edits/new files in a long-lived worker
    invalidate automatically; missing directories are NEVER cached as stale {}.
  * RTS_PLAYBOOKS_DIR is read at CALL time, so setting it after import still takes effect.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Optional

import yaml

from .models import Playbook

logger = logging.getLogger(__name__)

# Cache (playbooks, errors) per (dir, file-signature) so `return_errors=True` does not
# lose its error list on a cache hit, and callers get copies they cannot mutate globally.
_CACHE: dict[tuple[str, tuple], tuple[dict[str, Playbook], list[str]]] = {}


def _playbooks_dir(directory: Optional[str | Path] = None) -> Path:
    if directory:
        return Path(directory)
    env = os.getenv("RTS_PLAYBOOKS_DIR")
    # agents/src/harness/loader.py -> parents[3] is the repo root holding /playbooks.
    return Path(env) if env else Path(__file__).resolve().parents[3] / "playbooks"


# Back-compat: some callers import this module attribute. It reflects the dir at import
# time; prefer _playbooks_dir() / the directory= argument for runtime overrides.
PLAYBOOKS_DIR = _playbooks_dir()


def load_playbook(path: str | Path) -> Playbook:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{Path(path).name}: not a YAML mapping (got {type(data).__name__})")
    return Playbook.model_validate(data)


def clear_cache() -> None:
    _CACHE.clear()


def _dir_signature(d: Path) -> Optional[tuple]:
    """Fingerprint of YAML files in `d` (None when directory does not exist)."""
    if not d.is_dir():
        return None
    sig: list[tuple[str, int, int]] = []
    for p in sorted(d.glob("*.yaml"), key=lambda x: x.name):
        try:
            st = p.stat()
        except OSError:
            continue
        sig.append((p.name, st.st_mtime_ns, st.st_size))
    return tuple(sig)


def load_playbooks(
    directory: Optional[str | Path] = None,
    *,
    use_cache: bool = True,
    return_errors: bool = False,
):
    """Load valid playbooks keyed by id.

    Returns dict[str, Playbook] by default (back-compat); when `return_errors=True`,
    returns (playbooks, errors: list[str]) so callers can detect partial loads.
    """
    d = _playbooks_dir(directory)
    resolved = str(d.resolve())
    sig = _dir_signature(d)
    ckey = (resolved, sig) if sig is not None else None
    if use_cache and ckey is not None and ckey in _CACHE:
        cached_pbs, cached_errs = _CACHE[ckey]
        out_copy = dict(cached_pbs)
        return (out_copy, list(cached_errs)) if return_errors else out_copy

    out: dict[str, Playbook] = {}
    errors: list[str] = []
    tb: Any = None
    if sig is not None:
        for p in sorted(d.glob("*.yaml"), key=lambda x: x.name):
            try:
                pb = load_playbook(p)
                # Validate tool names at LOAD (MED-03): a typo'd tool fails/skip-loads here
                # with the file name + bad tool name instead of KeyError mid-run. Toolbox
                # built lazily once per uncached load (never for an empty/missing dir).
                if tb is None:
                    from ..squads import build_default_toolbox
                    tb = build_default_toolbox()
                validate_playbook_tools(pb, tb)
            except Exception as e:  # noqa: BLE001 — one bad file must not kill the rest
                msg = f"skipping invalid playbook {p.name}: {e}"
                print(f"[loader] WARN: {msg}")
                logger.warning(msg)
                errors.append(msg)
                continue
            if pb.id in out:
                msg = f"duplicate playbook id {pb.id!r} ({p.name}) — keeping the first"
                print(f"[loader] WARN: {msg}")
                logger.warning(msg)
                errors.append(msg)
                continue
            out[pb.id] = pb

    # Only cache real loads (never cache a non-existent directory's empty result).
    if use_cache and ckey is not None:
        # Drop stale signatures for the same resolved directory so _CACHE cannot grow
        # unboundedly as a file is edited repeatedly.
        for k in [k for k in _CACHE if k[0] == resolved and k != ckey]:
            _CACHE.pop(k, None)
        _CACHE[ckey] = (dict(out), list(errors))
    return (out, errors) if return_errors else out


def validate_playbook_tools(pb: Playbook, toolbox: Any) -> None:
    """Fail fast with a clear ValueError if a playbook names tools absent from toolbox.

    Called before running a playbook so a typo fails before target side effects with a
    readable message instead of a bare KeyError mid-run. Kept in loader (duck-typed
    toolbox) so Playbook model stays free of toolbox import cycles.
    """
    names = list(pb.tools) + [s.tool for s in pb.direct_sequence]
    missing: list[str] = []
    for name in names:
        if name in missing:
            continue
        try:
            toolbox.get(name)
        except KeyError:
            missing.append(name)
    if missing:
        raise ValueError(
            f"playbook {pb.id!r} references unknown tool(s) {sorted(missing)} "
            f"not present in the toolbox"
        )


def get_playbook(playbook_id: str, directory: Optional[str | Path] = None) -> Playbook:
    pbs = load_playbooks(directory)
    if playbook_id not in pbs:
        raise KeyError(f"playbook '{playbook_id}' not found (have: {sorted(pbs)})")
    return pbs[playbook_id]
