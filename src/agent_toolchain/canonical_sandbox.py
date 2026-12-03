"""Inner bwrap read-only compute engine for canonical-readonly v2 (_canonical-exec).

Boundary declaration:
- This module enforces the INNER kernel compute boundary (mount, network, PID, IPC, UTS
  namespace isolation via /usr/bin/bwrap --unshare-all --die-with-parent
  --new-session --cap-drop ALL --clearenv) for commands executed inside canonical-readonly
  compute steps.
- It proves only that compute subprocesses routed through ``run_canonical_readonly_compute``
  cannot mutate the canonical checkout, cannot read masked secrets/holdout/sibling worktrees/
  host credential directories, and can persist output in the admitted outbox. Direct rclone
  data commands additionally use the host network and writable rclone configuration. Other
  commands run offline with no host loopback access.
- It NEVER claims that the outer interactive client process itself is kernel-isolated; outer
  native Read/Write/Edit tools, MCP/connectors, and session identity remain governed by outer
  PreToolUse hooks and session-scoped client configuration.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from typing import Any

from . import research_workspace as rw
from .research_egress import PROXY_ENV

CANONICAL_SANDBOX_BOUNDARY_CLAIM = "INNER_BWRAP_COMPUTE_BOUNDARY_ONLY"
OUTER_CLIENT_KERNEL_ISOLATED = False

SYSTEM_RCLONE = "/usr/bin/rclone"

# A networked rclone invocation accepts data operations on configured remotes. Client
# configuration, external helpers, inline backend definitions and RC servers use other APIs.
_RCLONE_OPERATIONS = frozenset({
    "about", "cat", "check", "copy", "copyto", "dedupe", "delete", "deletefile", "listremotes",
    "ls", "lsd", "lsf", "lsjson", "lsl", "md5sum", "mkdir", "move", "moveto", "purge",
    "rmdir", "rmdirs", "sha1sum", "size", "sync", "touch", "tree", "version",
})
_RCLONE_SWITCHES = frozenset({
    "--dirs-only", "--files-only", "--recursive", "-R", "--hash", "--stat", "--metadata",
    "--no-modtime", "--no-mimetype", "--fast-list", "--human-readable", "--json", "--dry-run", "-n",
    "--ignore-existing", "--immutable", "--checksum", "--size-only", "--drive-skip-shortcuts",
    "--drive-shared-with-me", "--progress", "-P",
})
_RCLONE_VALUE_FLAGS = frozenset({
    "--max-depth", "--min-depth", "--include", "--exclude", "--filter", "--max-size", "--min-size",
    "--max-age", "--min-age", "--bwlimit", "--transfers", "--checkers", "--drive-root-folder-id",
    "--drive-export-formats", "--format", "--separator",
})


def validate_rclone_args(args: Sequence[str], *, cwd: Path, data_roots: Sequence[Path]) -> None:
    if not args or args[0] not in _RCLONE_OPERATIONS:
        raise CanonicalSandboxError("INVALID_RCLONE_COMMAND", "expected an rclone data operation")
    options = True
    it = iter(args[1:])
    for token in it:
        if options and token == "--":
            options = False
        elif options and token.startswith("-"):
            flag, equals, value = token.partition("=")
            if flag in _RCLONE_SWITCHES and (not equals or value in {"true", "false"}):
                continue
            if flag in _RCLONE_VALUE_FLAGS and (value if equals else next(it, None)):
                continue
            raise CanonicalSandboxError("INVALID_RCLONE_COMMAND", f"unsupported rclone option {flag!r}")
        elif re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]*:.*", token):
            continue
        else:
            if ":" in token:
                raise CanonicalSandboxError("INVALID_RCLONE_COMMAND", "use a configured remote name")
            target = (cwd / token).resolve(strict=False)
            if not any(target.is_relative_to(root) for root in data_roots):
                raise CanonicalSandboxError("INVALID_RCLONE_COMMAND", "local operand outside admitted data roots")


DEFAULT_MASKED_REPO_NAMES: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.test",
    ".runtime",
    ".aws",
    "holdout",
    "Holdout",
    "HOLDOUT",
)

FORBIDDEN_OUTBOX_HOST_SUFFIXES: tuple[tuple[str, ...], ...] = (
    (".ssh",),
    (".gnupg",),
    (".aws",),
    (".kube",),
    (".docker",),
    (".config", "rclone"),
    (".config", "gcloud"),
    (".config", "gh"),
    (".local", "state", "agent-toolchain"),
    (".local", "state", "worktree-controller"),
    (".local", "share", "worktree-controller"),
    (".claude",),
    (".codex",),
    (".gemini",),
    (".grok",),
    (".qoder",),
    (".qoder-cn",),
    ("bin",),
    (".local", "bin"),
)


class CanonicalSandboxError(Exception):
    """Structured fail-closed error raised by the canonical-readonly inner bwrap engine."""

    def __init__(self, code: str, reason: str, *, exit_code: int = 2) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.exit_code = exit_code


@dataclass(frozen=True)
class CanonicalSandboxConfig:
    bwrap_bin: Path = Path("/usr/bin/bwrap")
    allow_nonroot_bwrap_for_test: bool = False
    timeout_seconds: float = 300.0
    masked_repo_names: tuple[str, ...] = DEFAULT_MASKED_REPO_NAMES


DEFAULT_CANONICAL_SANDBOX_CONFIG = CanonicalSandboxConfig()


def _assert_no_symlink_components(path: Path) -> None:
    if not path.is_absolute():
        raise CanonicalSandboxError("INVALID_PATH", f"path must be absolute: {path}")
    cur = Path("/")
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError as exc:
            raise CanonicalSandboxError("PATH_MISSING", f"path component does not exist: {cur}") from exc
        except OSError as exc:
            raise CanonicalSandboxError("INVALID_PATH", f"cannot stat path component {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise CanonicalSandboxError("SYMLINK_REFUSED", f"symlink component refused: {cur}")


def validate_canonical_root(canonical_root: Path) -> Path:
    expanded = canonical_root.expanduser()
    _assert_no_symlink_components(expanded)
    resolved = expanded.resolve(strict=True)
    st = resolved.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CanonicalSandboxError("INVALID_CANONICAL_ROOT", f"canonical_root is not a real directory: {resolved}")
    if resolved == Path("/"):
        raise CanonicalSandboxError("INVALID_CANONICAL_ROOT", "canonical_root cannot be filesystem root '/'")
    return resolved


def validate_outbox_dir(
    outbox_dir: Path,
    canonical_root: Path,
    *,
    home_dir: Path | None = None,
    extra_forbidden_roots: Sequence[Path] = (),
) -> Path:
    """Validate that outbox_dir is a real UID-owned directory outside canonical_root and sensitive host trees."""
    expanded = outbox_dir.expanduser()
    _assert_no_symlink_components(expanded)
    resolved = expanded.resolve(strict=True)
    st = resolved.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CanonicalSandboxError("OUTBOX_UNSAFE", f"outbox_dir must be a real directory: {resolved}")
    if st.st_uid != os.getuid():
        raise CanonicalSandboxError(
            "OUTBOX_UNSAFE",
            f"outbox_dir must be owned by current UID ({os.getuid()}), got uid={st.st_uid}",
        )
    if ".git" in resolved.parts:
        raise CanonicalSandboxError("OUTBOX_UNSAFE", f"outbox_dir cannot reside inside a .git tree: {resolved}")
    if resolved == canonical_root or resolved.is_relative_to(canonical_root) or canonical_root.is_relative_to(resolved):
        raise CanonicalSandboxError(
            "OUTBOX_INSIDE_CANONICAL_FORBIDDEN",
            f"outbox_dir ({resolved}) must be strictly outside canonical_root ({canonical_root})",
        )
    if st.st_mode & 0o022:
        raise CanonicalSandboxError("OUTBOX_UNSAFE", f"outbox_dir must not be group/world-writable: {resolved}")

    eff_home = (home_dir if home_dir is not None else Path.home()).resolve(strict=False)
    if resolved in {Path("/"), eff_home, Path("/tmp"), Path("/var"), Path("/usr"), Path("/etc")}:
        raise CanonicalSandboxError("OUTBOX_UNSAFE", f"outbox_dir cannot be top-level directory {resolved}")

    forbidden: list[Path] = [eff_home.joinpath(*parts) for parts in FORBIDDEN_OUTBOX_HOST_SUFFIXES]
    forbidden.extend(p.expanduser().resolve(strict=False) for p in extra_forbidden_roots)
    for bad_root in forbidden:
        if resolved == bad_root or resolved.is_relative_to(bad_root) or bad_root.is_relative_to(resolved):
            raise CanonicalSandboxError(
                "OUTBOX_FORBIDDEN_ROOT",
                f"outbox_dir ({resolved}) overlaps protected host directory ({bad_root})",
            )
    return resolved


def validate_readonly_data_dirs(
    readonly_data_dirs: Sequence[Path],
    canonical_root: Path,
    outbox_dir: Path | None,
    *,
    home_dir: Path | None = None,
    extra_forbidden_roots: Sequence[Path] = (),
) -> tuple[Path, ...]:
    eff_home = (home_dir if home_dir is not None else Path.home()).resolve(strict=False)
    forbidden: list[Path] = [eff_home.joinpath(*parts) for parts in FORBIDDEN_OUTBOX_HOST_SUFFIXES]
    forbidden.extend(p.expanduser().resolve(strict=False) for p in extra_forbidden_roots)
    validated: list[Path] = []
    for raw_dir in readonly_data_dirs:
        expanded = raw_dir.expanduser()
        _assert_no_symlink_components(expanded)
        resolved = expanded.resolve(strict=True)
        st = resolved.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise CanonicalSandboxError("INVALID_READONLY_DATA_DIR", f"readonly data dir is not a real directory: {resolved}")
        if resolved in {Path("/"), eff_home}:
            raise CanonicalSandboxError("INVALID_READONLY_DATA_DIR", f"readonly data dir cannot be {resolved}")
        if outbox_dir is not None and (resolved.is_relative_to(outbox_dir) or outbox_dir.is_relative_to(resolved)):
            raise CanonicalSandboxError(
                "INVALID_READONLY_DATA_DIR",
                f"readonly data dir ({resolved}) cannot overlap outbox_dir ({outbox_dir})",
            )
        if resolved == canonical_root or resolved.is_relative_to(canonical_root):
            continue
        for bad_root in forbidden:
            if resolved == bad_root or resolved.is_relative_to(bad_root) or bad_root.is_relative_to(resolved):
                raise CanonicalSandboxError(
                    "FORBIDDEN_READONLY_DATA_DIR",
                    f"readonly data dir ({resolved}) overlaps forbidden root ({bad_root})",
                )
        for part in resolved.parts:
            if part.lower() in {"holdout", "private", "live"}:
                raise CanonicalSandboxError(
                    "FORBIDDEN_READONLY_DATA_DIR",
                    f"readonly data dir ({resolved}) contains protected segment {part!r}",
                )
        if resolved not in validated:
            validated.append(resolved)
    return tuple(validated)


def _discover_masked_paths_in_tree(
    root_dir: Path,
    *,
    masked_names: Sequence[str],
    extra_masked_paths: Sequence[Path] = (),
) -> tuple[list[Path], list[Path]]:
    """Discover existing directories and files inside ``root_dir`` that must be masked in bwrap.

    Returns ``(masked_dirs, masked_files)``.
    """
    name_set = set(masked_names)
    lower_holdout = {"holdout"}
    masked_dirs: list[Path] = []
    masked_files: list[Path] = []

    def _add_candidate(cand: Path) -> None:
        try:
            st = cand.lstat()
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            # If symlink target is a dir or file, mask its parent or replace with /dev/null if regular
            try:
                tst = cand.stat()
                if stat.S_ISDIR(tst.st_mode):
                    if cand not in masked_dirs:
                        masked_dirs.append(cand)
                else:
                    if cand not in masked_files:
                        masked_files.append(cand)
            except OSError:
                if cand not in masked_files:
                    masked_files.append(cand)
        elif stat.S_ISDIR(st.st_mode):
            if cand not in masked_dirs:
                masked_dirs.append(cand)
        elif stat.S_ISREG(st.st_mode) and cand not in masked_files:
            masked_files.append(cand)

    # Top-level and bounded recursive scan (skipping .git internals) for .env*, .runtime, holdout
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        cur = Path(dirpath)
        rel_parts = cur.relative_to(root_dir).parts if cur != root_dir else ()
        if ".git" in rel_parts or ".venv" in rel_parts or "node_modules" in rel_parts:
            dirnames[:] = []
            continue
        if len(rel_parts) > 5:
            dirnames[:] = []
            continue

        keep_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in {".git", ".venv", "node_modules", "__pycache__", ".ruff_cache", ".pytest_cache"}:
                continue
            dpath = cur / dname
            if dname in name_set or dname.lower() in lower_holdout or dname.startswith(".env"):
                _add_candidate(dpath)
            else:
                keep_dirs.append(dname)
        dirnames[:] = keep_dirs

        for fname in sorted(filenames):
            if fname in name_set or fname.startswith(".env") or fname.lower() in lower_holdout:
                _add_candidate(cur / fname)

    for extra in extra_masked_paths:
        exp = extra.expanduser()
        if not exp.is_absolute():
            exp = root_dir / exp
        if exp == root_dir or exp.is_relative_to(root_dir):
            _add_candidate(exp)

    return masked_dirs, masked_files


def verify_canonical_bwrap(config: CanonicalSandboxConfig) -> str:
    """Fail-closed /usr/bin/bwrap binary & namespace capability verification."""
    storage_cfg = rw.StorageConfig(
        bwrap_bin=config.bwrap_bin,
        allow_nonroot_bwrap_for_test=config.allow_nonroot_bwrap_for_test,
    )
    try:
        return rw.verify_bwrap(storage_cfg)
    except rw.WorkspaceError as exc:
        raise CanonicalSandboxError(exc.code, exc.reason, exit_code=exc.exit_code) from exc


def build_canonical_readonly_bwrap_argv(
    bwrap_bin: str,
    *,
    canonical_root: Path,
    outbox_dir: Path | None,
    command: Sequence[str],
    readonly_data_dirs: Sequence[Path] = (),
    extra_masked_paths: Sequence[Path] = (),
    rel_cwd: str | None = None,
    config: CanonicalSandboxConfig = DEFAULT_CANONICAL_SANDBOX_CONFIG,
) -> tuple[list[str], dict[str, Any]]:
    """Build deterministic ``/usr/bin/bwrap`` argv for inner canonical-readonly compute.

    Mount topology:
    - ``--tmpfs /`` empty root (sibling worktrees, host $HOME, ~/.ssh,
      ~/.local/state/agent-toolchain and ~/.local/state/worktree-controller are unmounted).
    - ``--unshare-all --unshare-net --die-with-parent --new-session --cap-drop ALL --clearenv``
      for offline computation. The system rclone data path uses ``--share-net``, the host DNS
      resolver, proxy environment and a writable config bind for OAuth refresh.
    - ``--ro-bind`` for system runtime (/usr, /bin, /sbin, /lib, /lib64, minimal /etc, conda/python).
    - ``--ro-bind <canonical_root> <canonical_root>`` with overlays:
      * ``--tmpfs`` over every ``.runtime``, ``.aws``, ``holdout`` directory inside canonical_root;
      * ``--ro-bind /dev/null`` over every ``.env*`` file inside canonical_root;
    - ``--ro-bind`` for each validated ``readonly_data_dirs`` (with same secret/holdout masking).
    - ``--bind <outbox_dir> <outbox_dir>`` as the persistent data output directory.
    - ``--tmpfs /tmp`` with isolated ``HOME=/tmp/crs-home``, ``TMPDIR=/tmp``,
      ``XDG_CACHE_HOME=/tmp/xdg-cache``, ``UV_CACHE_DIR=/tmp/uv-cache``,
      ``PYTEST_CACHE_DIR=/tmp/pytest-cache``, ``RUFF_CACHE_DIR=/tmp/ruff-cache``,
      ``PYTHONDONTWRITEBYTECODE=1``, ``GIT_OPTIONAL_LOCKS=0``.
    """
    if not command or any(not isinstance(tok, str) or not tok for tok in command):
        raise CanonicalSandboxError("INVALID_COMMAND", "command must be a non-empty list of strings")

    can_res = validate_canonical_root(canonical_root)
    rclone = command[0] in {"rclone", SYSTEM_RCLONE}
    if outbox_dir is None and not rclone:
        raise CanonicalSandboxError("OUTBOX_REQUIRED", "compute commands require an admitted outbox")
    out_res = validate_outbox_dir(outbox_dir, can_res) if outbox_dir is not None else None
    ro_dirs = validate_readonly_data_dirs(
        readonly_data_dirs,
        can_res,
        out_res,
        extra_forbidden_roots=extra_masked_paths,
    )
    try:
        norm_rel_cwd = rw._validate_rel_cwd(rel_cwd, can_res)
    except rw.WorkspaceError as exc:
        raise CanonicalSandboxError(exc.code, exc.reason, exit_code=exc.exit_code) from exc

    if rclone:
        data_roots = (can_res, *ro_dirs) if out_res is None else (can_res, *ro_dirs, out_res)
        validate_rclone_args(command[1:], cwd=can_res / (norm_rel_cwd or ""), data_roots=data_roots)
        command = [SYSTEM_RCLONE, *command[1:]]

    conda_root = None if rclone else rw._detect_conda_root()
    path_entries: list[str] = []
    if not rclone and (can_res / ".venv" / "bin").is_dir():
        path_entries.append(str(can_res / ".venv" / "bin"))
    if conda_root is not None:
        path_entries.append(str(conda_root / "bin"))
    path_entries.extend(["/usr/local/bin", "/usr/bin", "/bin"])

    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--share-net" if rclone else "--unshare-net",
        "--cap-drop",
        "ALL",
        *([] if rclone else ["--clearenv"]),
        "--setenv",
        "PATH",
        ":".join(path_entries),
        "--setenv",
        "HOME",
        "/tmp/crs-home",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "XDG_CACHE_HOME",
        "/tmp/xdg-cache",
        "--setenv",
        "UV_CACHE_DIR",
        "/tmp/uv-cache",
        "--setenv",
        "PYTEST_CACHE_DIR",
        "/tmp/pytest-cache",
        "--setenv",
        "RUFF_CACHE_DIR",
        "/tmp/ruff-cache",
        "--setenv",
        "PYTHONNOUSERSITE",
        "1",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--setenv",
        "GIT_OPTIONAL_LOCKS",
        "0",
        "--setenv",
        "GIT_NO_REPLACE_OBJECTS",
        "1",
        "--setenv",
        "CANONICAL_READONLY_SANDBOX",
        "bwrap-v2",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
    ]

    for top in ("bin", "sbin", "lib", "lib64"):
        host_top = Path("/") / top
        if host_top.is_symlink():
            argv.extend(["--symlink", os.readlink(host_top), f"/{top}"])
        elif host_top.is_dir():
            argv.extend(["--ro-bind", str(host_top), f"/{top}"])

    argv.extend(["--dir", "/etc"])
    for etc_rel in (
        "ld.so.cache",
        "ld.so.conf",
        "ld.so.conf.d",
        "ssl",
        "ca-certificates",
        "localtime",
        "alternatives",
        "mime.types",
        "nsswitch.conf",
        *(("hosts", "resolv.conf") if rclone else ()),
    ):
        host_etc = Path("/etc") / etc_rel
        if host_etc.exists():
            argv.extend(["--ro-bind", str(host_etc), f"/etc/{etc_rel}"])

    if conda_root is not None and not conda_root.is_relative_to(can_res):
        argv.extend(["--ro-bind", str(conda_root), str(conda_root)])

    # Mount fresh /tmp first so any test/ephemeral canonical_root or outbox_dir under /tmp is not shadowed!
    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/crs-home",
            "--dir",
            "/tmp/xdg-cache",
            "--dir",
            "/tmp/uv-cache",
            "--dir",
            "/tmp/pytest-cache",
            "--dir",
            "/tmp/ruff-cache",
        ]
    )

    if rclone:
        config_dir = Path.home() / ".config" / "rclone"
        _assert_no_symlink_components(config_dir)
        argv.extend(["--bind", str(config_dir), "/tmp/crs-home/.config/rclone"])

    # Read-only bind canonical_root at its real host path so internal relative/absolute project paths work
    argv.extend(["--ro-bind", str(can_res), str(can_res)])

    masked_dirs, masked_files = _discover_masked_paths_in_tree(
        can_res,
        masked_names=config.masked_repo_names,
        extra_masked_paths=extra_masked_paths,
    )
    for mdir in masked_dirs:
        argv.extend(["--tmpfs", str(mdir)])
        argv.extend(["--remount-ro", str(mdir)])
    for mfile in masked_files:
        argv.extend(["--ro-bind", "/dev/null", str(mfile)])

    all_masked_dirs = list(masked_dirs)
    all_masked_files = list(masked_files)
    for ro_dir in ro_dirs:
        argv.extend(["--ro-bind", str(ro_dir), str(ro_dir)])
        r_dirs, r_files = _discover_masked_paths_in_tree(
            ro_dir,
            masked_names=config.masked_repo_names,
            extra_masked_paths=extra_masked_paths,
        )
        for mdir in r_dirs:
            argv.extend(["--tmpfs", str(mdir)])
            argv.extend(["--remount-ro", str(mdir)])
            all_masked_dirs.append(mdir)
        for mfile in r_files:
            argv.extend(["--ro-bind", "/dev/null", str(mfile)])
            all_masked_files.append(mfile)

    sandbox_chdir = f"{can_res}/{norm_rel_cwd}" if norm_rel_cwd else str(can_res)
    if out_res is not None:
        argv.extend(["--setenv", "CANONICAL_SANDBOX_OUTBOX_DIR", str(out_res), "--bind", str(out_res), str(out_res)])
    argv.extend(
        [
            "--remount-ro",
            "/",
            "--chdir",
            sandbox_chdir,
            "--",
            *command,
        ]
    )

    metadata: dict[str, Any] = {
        "boundary_claim": CANONICAL_SANDBOX_BOUNDARY_CLAIM,
        "outer_client_kernel_isolated": OUTER_CLIENT_KERNEL_ISOLATED,
        "canonical_root": str(can_res),
        "outbox_dir": str(out_res) if out_res is not None else None,
        "readonly_data_dirs": [str(p) for p in ro_dirs],
        "masked_dirs": [str(p) for p in all_masked_dirs],
        "masked_files": [str(p) for p in all_masked_files],
        "network_isolated": not rclone,
        "chdir": sandbox_chdir,
    }
    return argv, metadata


def run_canonical_readonly_compute(
    *,
    canonical_root: Path,
    outbox_dir: Path | None,
    command: Sequence[str],
    readonly_data_dirs: Sequence[Path] = (),
    extra_masked_paths: Sequence[Path] = (),
    rel_cwd: str | None = None,
    config: CanonicalSandboxConfig = DEFAULT_CANONICAL_SANDBOX_CONFIG,
) -> dict[str, Any]:
    """Execute a read-only compute command inside an inner ``/usr/bin/bwrap`` sandbox.

    Kills the entire child process group on exit or timeout so zero background processes
    survive, and tears down ephemeral ``--tmpfs /tmp`` automatically when bwrap exits.
    """
    bwrap_bin = verify_canonical_bwrap(config)
    bwrap_argv, meta = build_canonical_readonly_bwrap_argv(
        bwrap_bin,
        canonical_root=canonical_root,
        outbox_dir=outbox_dir,
        command=command,
        readonly_data_dirs=readonly_data_dirs,
        extra_masked_paths=extra_masked_paths,
        rel_cwd=rel_cwd,
        config=config,
    )

    proc: subprocess.Popen[str] | None = None
    timed_out = False
    stdout_text = ""
    stderr_text = ""
    exit_code = 125
    try:
        proc = subprocess.Popen(
            bwrap_argv,
            # The launcher saves the original proxy settings before replacing the outer
            # client's proxies. Keep values out of bwrap argv and sandbox metadata.
            env={
                name: value for name in PROXY_ENV
                if (value := os.environ.get(f"AT_RCLONE_{name}", os.environ.get(name)))
            } if not meta["network_isolated"] else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout_text, stderr_text = proc.communicate(timeout=config.timeout_seconds)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            with suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            stdout_text, stderr_text = proc.communicate(timeout=5.0)
            exit_code = 124
    finally:
        if proc is not None and proc.poll() is None:
            with suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5.0)

    if timed_out:
        raise CanonicalSandboxError(
            "EXECUTION_TIMEOUT",
            f"canonical-readonly bwrap compute timed out after {config.timeout_seconds}s",
            exit_code=124,
        )

    return {
        "ok": exit_code == 0,
        "command": "canonical.exec",
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "sandbox_metadata": meta,
    }


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canonical-sandbox",
        description="Inner bwrap read-only compute sandbox for canonical-readonly v2 (_canonical-exec).",
    )
    parser.add_argument("--canonical-root", type=Path, required=True, help="Protected canonical repository root (RO).")
    parser.add_argument("--outbox-dir", type=Path, help="Admitted external outbox directory (RW); optional for rclone.")
    parser.add_argument(
        "--readonly-data-dir",
        dest="readonly_data_dirs",
        type=Path,
        action="append",
        default=[],
        help="Optional approved non-sensitive read-only data directory.",
    )
    parser.add_argument(
        "--mask-path",
        dest="extra_masked_paths",
        type=Path,
        action="append",
        default=[],
        help="Additional path inside canonical/data roots to mask with tmpfs or /dev/null.",
    )
    parser.add_argument("--rel-cwd", default=None, help="Optional relative subdirectory inside canonical_root.")
    parser.add_argument("--timeout", type=float, default=300.0, help="Execution timeout in seconds.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute inside bwrap (after '--').")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_cli_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    try:
        cfg = CanonicalSandboxConfig(timeout_seconds=args.timeout)
        res = run_canonical_readonly_compute(
            canonical_root=args.canonical_root,
            outbox_dir=args.outbox_dir,
            command=cmd,
            readonly_data_dirs=tuple(args.readonly_data_dirs),
            extra_masked_paths=tuple(args.extra_masked_paths),
            rel_cwd=args.rel_cwd,
            config=cfg,
        )
    except CanonicalSandboxError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error_code": exc.code,
                        "reason": exc.reason,
                        "boundary_claim": CANONICAL_SANDBOX_BOUNDARY_CLAIM,
                        "outer_client_kernel_isolated": OUTER_CLIENT_KERNEL_ISOLATED,
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(f"canonical-sandbox error [{exc.code}]: {exc.reason}", file=sys.stderr)
        return exc.exit_code

    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        if res["stdout"]:
            sys.stdout.write(res["stdout"])
        if res["stderr"]:
            sys.stderr.write(res["stderr"])
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
