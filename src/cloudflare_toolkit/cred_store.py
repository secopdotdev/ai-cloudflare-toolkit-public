"""cred_store.py — service-namespaced credential storage abstraction.

Backends
--------
KeyringStore  — OS keyring (Windows DPAPI). Raises on non-Windows.
                service_name maps directly to the keyring service — no prefix.
EnvStore      — .env file (always available; force-write by default).
                stdlib-only.
ProcessEnvStore — the running process's environment; nothing persists.

Usage
-----
    from cloudflare_toolkit.cred_store import make_store, auto_select_store

    store = make_store("auto", service_name="my-service", env_path=Path(".env"))
    store.store("MY_TOKEN", secret_value)
    token = store.retrieve("MY_TOKEN")  # str | None
    store.delete("MY_TOKEN")
"""
from __future__ import annotations

import argparse
import importlib
import logging
import os
import platform
import re
import sys
import tempfile
import time
from pathlib import Path

_log = logging.getLogger(__name__)

# ── Base class ─────────────────────────────────────────────────────────────────

class CredStore:
    """Abstract base for credential storage backends."""

    def store(self, key: str, value: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def retrieve(self, key: str) -> str | None:  # pragma: no cover
        raise NotImplementedError

    def delete(self, key: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def exists(self, key: str) -> bool:
        return self.retrieve(key) is not None


# ── KeyringStore ───────────────────────────────────────────────────────────────

class KeyringStore(CredStore):
    """OS keyring backend (Windows DPAPI on Windows).

    ``service_name`` maps directly to the keyring service — no wrapping prefix.
    ``keyring`` is imported lazily so this module loads cleanly on Linux/macOS
    hosts without the package installed; they cannot instantiate this backend
    (the constructor raises on non-Windows).

    delete() of an absent key does nothing, as in the other backends. A failure to
    delete a present key still propagates ``keyring.errors.PasswordDeleteError``.

    Raises:
        RuntimeError: on non-Windows platforms.
    """

    def __init__(self, service_name: str) -> None:
        if platform.system() != "Windows":
            raise RuntimeError(
                "KeyringStore: no secure headless backend available on "
                "Linux/macOS — use EnvStore (--env-path) or ProcessEnvStore."
            )
        self._service = service_name

    def _kr(self):  # type: ignore[return]  # noqa: ANN202
        try:
            import keyring  # type: ignore[import-not-found]  # pyright: ignore
            return keyring
        except ImportError:
            raise RuntimeError(
                "KeyringStore: `keyring` package not installed — "
                "run: pip install keyring"
            ) from None

    def store(self, key: str, value: str) -> None:
        kr = self._kr()
        try:
            kr.set_password(self._service, key, value)
        except Exception as exc:  # each keyring backend raises its own types
            reason = str(exc).replace(value, "<value>") if value else str(exc)
            raise RuntimeError(
                f"KeyringStore: cannot store {key} ({type(exc).__name__}: {reason})"
            ) from None

    def retrieve(self, key: str) -> str | None:
        kr = self._kr()
        try:
            return kr.get_password(self._service, key)
        except Exception as exc:
            raise RuntimeError(
                f"KeyringStore: cannot read {key} ({type(exc).__name__}: {exc})"
            ) from None

    def delete(self, key: str) -> None:
        kr = self._kr()
        if kr.get_password(self._service, key) is None:
            return
        kr.delete_password(self._service, key)


# ── EnvStore ───────────────────────────────────────────────────────────────────

class EnvStore(CredStore):
    """Credential store backed by a .env file.

    stdlib-only.

    store() always force-writes (credentials must reconcile to live truth).
    delete() writes an empty value (key is preserved but cleared).
    """

    _MAX_RETRIES = 10  # Windows antivirus/indexer lock resilience

    def __init__(self, env_path: Path) -> None:
        self._env_path = Path(env_path)
        self._warned = False

    def _read(self) -> str:
        if not self._env_path.exists():
            return ""
        return self._env_path.read_text(encoding="utf-8-sig")  # a BOM is not part of the key

    def _atomic_write(self, content: str) -> None:
        # Write through a symlink: replacing the link would leave the old value in its target.
        path = self._env_path.resolve()
        fd, tmp = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=".cred_store.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            for attempt in range(self._MAX_RETRIES):
                try:
                    os.replace(tmp, str(path))
                    return
                except PermissionError:
                    if attempt == self._MAX_RETRIES - 1:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def store(self, key: str, value: str) -> None:
        if "\n" in value or "\r" in value:
            # One line per key: a newline would truncate the value and add a line to the file.
            raise ValueError(f"EnvStore: the value for {key} contains a newline")
        if value and not self._warned:  # clearing a value writes no credential
            self._warned = True
            print(
                f"WARNING: writing credentials in cleartext to {self._env_path}. "
                "On Windows, the keyring store (the default there) does not.",
                file=sys.stderr,
            )
        content = self._read()
        new, count = re.subn(
            rf"^{re.escape(key)}=.*$",
            lambda _match: f"{key}={value}",  # a function, so backslashes stay literal
            content,
            flags=re.MULTILINE,
        )
        if not count:
            new = content.rstrip("\n") + f"\n{key}={value}\n"
        self._atomic_write(new)

    def retrieve(self, key: str) -> str | None:
        content = self._read()
        m = re.search(rf"^{re.escape(key)}=(.*)$", content, re.MULTILINE)
        if not m:
            return None
        val = m.group(1).rstrip("\r").strip()
        # Strip surrounding single or double quotes.
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        return val if val else None

    def delete(self, key: str) -> None:
        """Clear *key*'s value. This does not remove the key: ``KEY=`` stays in the file.

        ``retrieve`` then returns ``None``. A key the file never had is left absent.
        """
        if re.search(rf"^{re.escape(key)}=", self._read(), re.MULTILINE):
            self.store(key, "")


# ── ProcessEnvStore ────────────────────────────────────────────────────────────

class ProcessEnvStore(CredStore):
    """Reads/writes ``os.environ`` directly — current process only, no persistence.

    This is what CI does: secrets arrive as environment variables, never through
    a file. Exists so Linux hosts with nothing else configured (no
    ``--env-path``) still get a working ``CredStore``. Always available — the
    last-resort fallback, not a primary store.
    """

    def store(self, key: str, value: str) -> None:
        os.environ[key] = value

    def retrieve(self, key: str) -> str | None:
        return os.environ.get(key) or None

    def delete(self, key: str) -> None:
        os.environ.pop(key, None)


#: What a CLI says when asked to save into a ProcessEnvStore.
NOT_PERSISTENT_MESSAGE = (
    "this backend keeps values only in the running process, so nothing would be saved — "
    "pass --env-path PATH (a .env file)."
)


# ── Environment values ─────────────────────────────────────────────────────────
# The messages below name variables and never quote a value.

def value_problem(name: str, value: str) -> str | None:
    """Why *value* cannot be a credential or identifier, or ``None`` if it can."""
    if value.isascii() and value.isprintable() and " " not in value:
        return None
    return f"{name} contains whitespace (including newlines), control or non-ASCII characters"


def auto_select_store(service_name: str, env_path: Path | None = None) -> CredStore:
    """Return the CredStore the caller named, else the platform's default.

    * *env_path* given → ``EnvStore(env_path)``, on every platform.
    * Windows otherwise → ``KeyringStore(service_name)`` (DPAPI, Windows Credential Manager).
    * Linux/macOS otherwise → ``ProcessEnvStore`` (reads/writes the current
      process's ``os.environ``), logged at info level on this module's logger.
    """
    if env_path is not None:
        return EnvStore(env_path)
    if platform.system() == "Windows":
        return KeyringStore(service_name)
    _log.info("no --env-path: using the process environment, which does not persist")
    return ProcessEnvStore()


def keyring_hint(store_name: str, env_path: Path | None) -> str | None:
    """What to add to "no token" when ``--env-path`` kept the Windows keyring unread."""
    if store_name != "auto" or env_path is None or platform.system() != "Windows":
        return None
    return (
        "NOTE: only the --env-path file was read; "
        "--store keyring uses Windows Credential Manager."
    )


def make_store(name: str, service_name: str, env_path: Path | None = None) -> CredStore:
    """Instantiate a CredStore backend by name.

    Args:
        name:         ``"auto"`` | ``"keyring"`` | ``"env"`` | ``"process-env"``
        service_name: Keyring namespace.
        env_path:     Path to .env file (``EnvStore`` and Linux auto-select).

    Raises:
        ValueError:   Unknown *name* or missing required arg.
        RuntimeError: Platform constraint (e.g. ``KeyringStore`` on Linux).
    """
    if name == "auto":
        return auto_select_store(service_name, env_path)
    if name == "process-env":
        return ProcessEnvStore()
    if name == "keyring":
        return KeyringStore(service_name)
    if name == "env":
        if env_path is None:
            raise ValueError("make_store: env_path required for --store env")
        return EnvStore(env_path)
    raise ValueError(f"make_store: unknown store name {name!r}")


# ── Pre-flight ─────────────────────────────────────────────────────────────────

def _missing_module(module: str) -> list[str]:
    try:
        importlib.import_module(module)
    except ImportError:
        return [f"{module} is not importable"]
    return []


def _env_file_problems(env_path: Path | None) -> list[str]:
    if env_path is None:
        return ["pass --env-path PATH"]
    if env_path.exists():
        usable = env_path.is_file() and os.access(env_path, os.R_OK | os.W_OK)
    else:
        usable = env_path.parent.is_dir()
    # Writes go through a temp file beside the file a symlink points at.
    usable = usable and os.access(env_path.resolve().parent, os.W_OK)
    return [] if usable else [f"cannot read and write {env_path}"]


def backend_report(env_path: Path | None = None) -> list[tuple[str, bool, str]]:
    """``(backend, usable, detail)`` for every backend. Nothing is contacted or written."""
    windows = platform.system() == "Windows"
    windows_only: list[str] = [] if windows else ["Windows only"]
    checks: list[tuple[str, list[str], str]] = [
        ("env", _env_file_problems(env_path), str(env_path)),
        ("process-env", [], "reads exported variables; cannot store"),
        ("keyring", windows_only or _missing_module("keyring"), "OS keyring"),
    ]
    return [(name, not found, "; ".join(found) or detail) for name, found, detail in checks]


# ── CredBroker ─────────────────────────────────────────────────────────────────

class CredBroker:
    """Parser helpers and store construction for credential broker commands."""

    @staticmethod
    def add_store_args(parser: argparse.ArgumentParser) -> None:
        """Add ``--store``, ``--env-path``, and ``--dry-run`` to *parser*."""
        parser.add_argument(
            "--store",
            choices=["auto", "keyring", "env", "process-env"],
            default="auto",
            help="Credential store backend (default: auto).",
        )
        parser.add_argument(
            "--env-path",
            type=Path,
            default=None,
            metavar="PATH",
            help=(
                "Path to .env file (required for --store env; default: none). "
                "On Windows, --store keyring uses Windows Credential Manager instead."
            ),
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Preview actions without writing files or storing credentials.",
        )

    @staticmethod
    def build_store(args: argparse.Namespace, service_name: str) -> CredStore | None:
        """Return the CredStore described by *args*, or ``None`` if ``--dry-run``.

        Raises:
            ValueError:   Unknown store name or missing required arg.
            RuntimeError: Platform constraint (e.g. KeyringStore on Linux).
        """
        if getattr(args, "dry_run", False):
            return None
        return make_store(
            getattr(args, "store", "auto"),
            service_name=service_name,
            env_path=getattr(args, "env_path", None),
        )
