"""
OTA client for RAISIN.

Handles all interactions with the raisin-ota-server:
- SSH challenge-response authentication (no passwords)
- Package upload (used by publish command)
- Package download (used by install command)

Uses DEFAULT_OTA_ENDPOINT by default. Override with RAISIN_OTA_ENDPOINT env var.
All operations fail gracefully — OTA is supplementary, never blocks existing flows.
"""

import base64
import errno
from email.utils import parsedate_to_datetime
from enum import Enum, auto
import json
import math
import os
import random
import re
import hashlib
import shutil
import subprocess
import time
import uuid
import zipfile

from . import transport as requests
import yaml
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple, Union

from . import install_tree
from .install_tree import InstallTreeUnusable, safe_component
from .archive_safety import PERMITTED_MODE, checked_members, restore_modes

# Module-level cached auth token (lives for the CLI session)
_cached_token = None

# Prevents repeated auth attempts after a failure within the same session
_auth_failed = False

# Module-level archive manifest cache to avoid repeated API calls
# Key: (archive_name, platform_str) → Value: (packages_list, archive_id, archive_version)
_archive_cache = {}

# Correlates all OTA package downloads and the final software snapshot from
# one CLI process.
_install_session_id = None

# Debounces per-package installs into one software snapshot report per archive
# at the end of the CLI process.
_pending_snapshot_reports = {}

# Caches file-backed robot API keys by path and file stat metadata.

# Default archive name prefix (build_type is appended for debug)
DEFAULT_ARCHIVE_NAME = "raisin-robot"

# Default OTA server endpoint
DEFAULT_OTA_ENDPOINT = "https://raisin-ota-api.raionrobotics.com/api"

# Persistent token cache file name (stored in script_directory)
_TOKEN_CACHE_FILE = ".ota_token_cache.json"

# Per-install metadata file written after OTA extraction
_INSTALL_METADATA_FILE = "ota-install.json"

# Everything this client remembers between runs, in one place that belongs to
# it. It used to live beside the install tree, which survived a build by being
# the tree's own directory rather than by anyone deciding robot state should —
# and before that inside `install/`, which a build deletes, so a robot that was
# offline when an install failed lost what it was going to say.
#
# The layout is the concurrency design, not decoration. The agent flushes on
# every poll while an engineer on the robot runs `raisin install` in a shell, so
# two processes write here at once, and **every write below is a create that
# fails if the name exists, a rename over one name, or an unlink**. Nothing is
# ever read, changed and written back, which is the only shape that loses one
# writer's work to the other's.
#
#   .ota/
#     session/
#       current -> <session-id>   which attempt is open
#       <session-id>/
#         opened-at               when, for the resume window below
#         archive.json            which archive; created once, so first wins
#         said-started            this attempt has reported its start
#         said-terminal           ... and its outcome
#     events/
#       <event-id>.json           one event still owed to the server
_STATE_DIR = ".ota"
_SESSIONS_DIR = "session"
_EVENTS_DIR = "events"
_CURRENT_SESSION = "current"
_SESSION_OPENED_AT = "opened-at"
_SESSION_ARCHIVE_FILE = "archive.json"
_SESSION_SAID = {"started": "said-started", "terminal": "said-terminal"}

# Half-written files, skipped by every reader. A create is a write to one of
# these followed by a link or a rename onto the real name, so no reader ever
# sees a partial one under a name it looks for.
_TEMP_PREFIX = ".tmp-"

_INSTALL_SESSION_TTL_SECONDS = 24 * 60 * 60
_INSTALL_EVENT_BATCH_LIMIT = 100

# An offline robot buffers indefinitely, so the queue needs a ceiling. Newest
# events are kept: they describe the state the fleet still needs to know about.
_MAX_BUFFERED_INSTALL_EVENTS = 1000
_said_the_buffer_is_full = False
_TERMINAL_EVENT_TYPES = frozenset({"succeeded", "failed", "rolled_back"})

# First failure of the current attempt. A terminal event means the attempt
# finished, so the decision is deferred to the end of the run instead of being
# emitted from inside the package loop while downloads are still going.
_pending_install_failure = None

# Robot API key configuration. The key file is intentionally outside the repo.
_ROBOT_API_KEY_FILE = "robot-api-key"  # pragma: allowlist secret
_ROBOT_API_KEY_ENV = "RAISIN_ROBOT_API_KEY"  # pragma: allowlist secret
_ROBOT_API_KEY_FILE_ENV = "RAISIN_ROBOT_API_KEY_FILE"  # pragma: allowlist secret
_ROBOT_NODE_ENV = "RAISIN_ROBOT_NODE"
_ROBOT_NODE_KEY_ENV = "RAISIN_ROBOT_NODE_KEY"
_ROBOT_CONFIG_FILES = ("configuration_setting.yaml", "secrets.yaml")

# Caches parsed local config by path and file stat metadata.

# Client identity attached to robot OTA audit/history records.
DEFAULT_CLIENT_VERSION = "raisin-cli"


# ============================================================================
# Runtime context
# ============================================================================


def _normalize_optional_string(value) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    if not value or value.lower() in {"none", "null"}:
        return None
    return value


def _response_optional_string(value) -> Optional[str]:
    """Accept a server field only when it is actually a non-empty string."""
    if not isinstance(value, str):
        return None
    return _normalize_optional_string(value)


@dataclass(frozen=True)
class RobotIdentity:
    """Who this process is to the OTA server.

    Resolving this — environment, config files, a key file under someone's
    HOME — is the caller's job. A robot on a service account and a developer
    at a shell answer it differently, and a human running the tool on a robot
    must not be attributed to the robot just because a key file is on disk.
    """

    api_key: str
    node_key: str
    client_version: str = DEFAULT_CLIENT_VERSION


@dataclass(frozen=True)
class OtaContext:
    """Where this process works and what platform it is working for.

    The CLI fills these from its own startup; an agent supplies them directly.
    Reading them from a CLI module would tie the core to a process that only
    exists in one of its two callers.
    """

    workspace: Path
    os_type: str
    os_version: str
    architecture: str
    robot: Optional[RobotIdentity] = None

    @property
    def platform(self) -> str:
        """Platform string as the OTA server names it, e.g. ubuntu-24.04-arm64."""
        return f"{self.os_type}-{self.os_version}-{self.architecture}"

    def package_dir(self, base: Path, package: str, build_type: str) -> Path:
        """Where one package's files live under an install tree.

        The package name comes from the server's manifest and becomes a
        directory, so it is checked here — the one place the layout is built,
        and the place every caller that writes a package goes through. Without
        it, `../ESCAPED` put a package tree outside the install base and
        `a/../../../../OUTSIDE` put it anywhere the process could write, which
        on a robot is anywhere at all.

        `build_type` is checked with it, but for a weaker reason and it is worth
        being clear about the difference: it is *caller*-supplied, not
        server-supplied — a `click.Choice(["debug", "release"])` on the CLI and
        an environment-settable default in an unattended caller. Nothing in a
        server response reaches it. So this half is depth on a path component rather
        than a vector being closed.
        """
        return (
            Path(base)
            / safe_component(package, "package name")
            / self.os_type
            / self.os_version
            / self.architecture
            / safe_component(build_type, "build type")
        )


_context = None


def configure(context: OtaContext) -> None:
    """Point the core at a workspace and platform. Call once at startup."""
    global _context
    _context = context


def _client_version() -> str:
    robot = _ctx().robot
    return robot.client_version if robot else DEFAULT_CLIENT_VERSION


def _ctx() -> OtaContext:
    if _context is None:
        raise RuntimeError(
            "OTA core is not configured; call ota_client.configure(OtaContext(...)) "
            "before using it."
        )
    return _context


def _dependency_parts(dependency):
    if not isinstance(dependency, str):
        return None
    return re.fullmatch(r"\s*([a-zA-Z0-9_][a-zA-Z0-9_.-]*)\s*(.*?)\s*", dependency)


def parse_version_specifier(spec_str: Optional[str]) -> Optional[SpecifierSet]:
    """Parse the whole constraint for both OTA and CLI, including bare versions."""
    text = (spec_str or "").strip()
    if not text:
        return SpecifierSet(">=0.0.0")
    if any(not part.strip() for part in text.split(",")):
        return None
    if re.fullmatch(r"[\d.]+", text):
        text = f"=={text}"
    try:
        # The CLI also accepts space-separated comparisons such as ">=1.0 <2.0".
        return SpecifierSet(re.sub(r"(?<=[\w.*])\s+(?=[<>=!~])", ",", text))
    except InvalidSpecifier:
        return None


# ============================================================================
# Configuration
# ============================================================================


def get_ota_endpoint() -> str:
    """Read RAISIN_OTA_ENDPOINT env var, or use default.

    Returns the OTA server endpoint. Uses DEFAULT_OTA_ENDPOINT if env var is not set.
    """
    return os.environ.get("RAISIN_OTA_ENDPOINT", DEFAULT_OTA_ENDPOINT).strip()


def get_ssh_key_path() -> Path:
    """Get SSH private key path for OTA authentication.

    Resolution order:
        1. RAISIN_SSH_KEY environment variable (if set)
        2. First existing key from: id_ed25519, id_ecdsa, id_rsa
        3. Default to ~/.ssh/id_ed25519 (even if not exists)
    """
    # 1. Check env var
    env_key = os.environ.get("RAISIN_SSH_KEY", "").strip()
    if env_key:
        return Path(env_key).expanduser()

    # 2. Try common key locations in order of preference
    ssh_dir = Path.home() / ".ssh"
    for key_name in ("id_ed25519", "id_ecdsa", "id_rsa"):
        key_path = ssh_dir / key_name
        if key_path.exists():
            return key_path

    # 3. Default fallback
    return ssh_dir / "id_ed25519"


def _state_dir() -> Path:
    return _ctx().workspace / _STATE_DIR


def _sessions_dir() -> Path:
    return _state_dir() / _SESSIONS_DIR


def _events_dir() -> Path:
    return _state_dir() / _EVENTS_DIR


def _current_session_link() -> Path:
    return _sessions_dir() / _CURRENT_SESSION


def _session_dir(session_id: str) -> Path:
    # A session id reaches here from a caller as well as from `uuid4`, and it
    # becomes a directory name. `safe_component` is where that is refused.
    return _sessions_dir() / safe_component(session_id, "install session id")


def _create_once(path: Path, text: str = "") -> bool:
    """Create `path` holding `text`, or leave what is there. True if we made it.

    Written to a temporary name and linked into place, so the name either does
    not exist or holds the whole content — a reader never catches it half
    written, and a second caller never overwrites the first. Two facts in one
    operation: whoever gets True is the one that claimed the name, which is how
    "only the first archive counts" and "report `started` once" are decided
    here without anyone reading first and writing after.
    """
    temporary = path.parent / f"{_TEMP_PREFIX}{uuid.uuid4().hex}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(text, encoding="utf-8")
        os.link(temporary, path)
        return True
    except FileExistsError:
        return False
    except OSError:
        # Not every mount can link, and the claim is what decides whether this
        # robot reports at all — a workspace on the wrong filesystem would
        # otherwise be a robot that silently never says a word. Claiming the
        # name is the part that has to survive; whole-or-nothing is what is
        # given up, and what a reader can then catch is an empty file, which
        # every reader here already treats as nothing.
        return _create_once_unlinked(path, text)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def _create_once_unlinked(path: Path, text: str) -> bool:
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        return False
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        return True
    except OSError:
        return False


def _replace_with(path: Path, text: str) -> bool:
    """Put `text` at `path`, whatever was there. Whole file or nothing."""
    temporary = path.parent / f"{_TEMP_PREFIX}{uuid.uuid4().hex}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, path)
        return True
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass
        return False


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_install_session() -> Optional[str]:
    """The session an interrupted install was using, if it can still be resumed.

    A retry after a crash has to keep the same id: the server pins download
    authorization to what desired state resolved at session start, and the
    partial files on disk belong to that session. Past the window it is not a
    resume any more, and a stale id is worse than a new one — the server pins a
    session to one archive and refuses the rest.
    """
    try:
        session_id = os.readlink(_current_session_link())
    except OSError:
        return None
    if not session_id or "/" in session_id:
        return None
    opened_at = _session_opened_at(session_id)
    if opened_at is None:
        return None
    if time.time() - opened_at > _INSTALL_SESSION_TTL_SECONDS:
        return None
    return session_id


def _session_opened_at(session_id: str) -> Optional[float]:
    try:
        raw = (_session_dir(session_id) / _SESSION_OPENED_AT).read_text(
            encoding="utf-8"
        )
        return float(raw.strip())
    except (OSError, ValueError):
        return None


def _open_install_session() -> str:
    """Start a session and make it the current one."""
    session_id = str(uuid.uuid4())
    _create_once(_session_dir(session_id) / _SESSION_OPENED_AT, repr(time.time()))
    _sweep_expired_sessions()
    _point_current_session_at(session_id)
    return session_id


def _point_current_session_at(session_id: str) -> None:
    link = _current_session_link()
    temporary = link.parent / f"{_TEMP_PREFIX}{uuid.uuid4().hex}"
    try:
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(session_id, temporary)
        os.replace(temporary, link)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass


def _sweep_expired_sessions() -> None:
    """Remove sessions too old to resume, and anything left half written.

    A session retired properly is removed by `clear_install_session`. One that
    dies by the window instead — a crash mid-install, then more than a day
    before the next run — is retired by nothing, and its directory would sit
    there for the life of the machine. A temporary is the same story a level
    down: every create here writes one and renames it, so a crash between the
    two leaves it, and nothing else would ever take it away.

    Swept when a session is opened, which is once per install, rather than on
    every event. A session directory whose `opened-at` cannot be read is left
    alone: most likely another process is creating it right now, and not
    knowing how old something is has never been grounds for deleting it. A
    temporary is dated by the filesystem instead, so it has no such excuse —
    but it is given the same window, because a young one may be in use.
    """
    now = time.time()
    for directory in (_sessions_dir(), _events_dir()):
        try:
            entries = list(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name.startswith(_TEMP_PREFIX):
                _remove_if_older_than(entry, now - _INSTALL_SESSION_TTL_SECONDS)
            elif directory == _sessions_dir() and entry.name != _CURRENT_SESSION:
                opened_at = _session_opened_at(entry.name)
                if opened_at is not None and now - opened_at > (
                    _INSTALL_SESSION_TTL_SECONDS
                ):
                    shutil.rmtree(entry, ignore_errors=True)


def _remove_if_older_than(path: Path, cutoff: float) -> None:
    try:
        if path.stat().st_mtime < cutoff:
            path.unlink()
    except OSError:
        pass


def _session_archive(session_id: str) -> Optional[dict]:
    """The archive this session is for, if it has said which.

    On disk rather than in memory because a session outlives the process that
    opened it: `get_install_session_id` resumes one after a crash so a partial
    install can be finished, and the attempt that resumes has to report against
    the same archive.
    """
    archive = _read_json(_session_dir(session_id) / _SESSION_ARCHIVE_FILE)
    return archive if isinstance(archive, dict) else None


def _remember_session_archive(session_id: str, archive: dict) -> None:
    """Note which archive this session is for. The first one to say wins.

    The server refuses a session used for a second archive, so a session has
    exactly one — and a later, different answer is a mistake to keep the
    evidence of rather than adopt. `_create_once` is that rule: the name is
    claimed or it is not, with no window between asking and writing.

    Inside the session's own directory, so this cannot reach another session's
    record however it is called.
    """
    _create_once(_session_dir(session_id) / _SESSION_ARCHIVE_FILE, json.dumps(archive))


def get_install_session_id() -> str:
    """Return the install session id, resuming an interrupted one if present.

    A retry after a crash has to keep the same id: the server pins download
    authorization to what desired state resolved at session start, and the
    partial files on disk belong to that session.
    """
    global _install_session_id
    if _install_session_id:
        return _install_session_id

    _install_session_id = _read_install_session() or _open_install_session()
    return _install_session_id


def _archive_identity_from_tree(
    install_base_path: Path, build_type: str
) -> Optional[tuple]:
    """(archive_id, name, version) recorded in whatever tree is live right now.

    Read back rather than remembered: after a rollback the live tree is the
    *previous* archive, and only its own install metadata knows which one that
    was. A tree adopted from a pre-versioning install has no such metadata and
    yields None.

    Scoped to this machine's platform. The pattern used to be
    `*/*/*/*/<build>/…`, and those four wildcards are
    `<package>/<os_type>/<os_version>/<architecture>` — so the OS, the version
    and the architecture were all accepted as anything and whichever path sorted
    first won. `archiveId` is per-platform, so a robot that installed its own
    software never saw it; a tree that came from somewhere else did — a golden
    image cloned across hardware, a disk swap, a workspace restored from another
    robot's backup. An x86 machine holding an arm64 tree reported itself as
    running the arm64 archive. Anything reconciling that against what the
    machine was assigned can conclude it is already up to date: install nothing,
    report nothing, and stay that way.

    The platform is not an argument and does not need to be — the process said
    what it was at startup. This asked the tree instead. `_unusable_packages`
    already scopes through `package_dir`, and the sibling reader
    `_collect_archive_snapshot_packages` rejects a foreign entry on
    `metadata["platform"]`; this was the one that checked neither.

    Derived from `package_dir` rather than spelled out again, so a change to the
    tree's shape cannot leave this reading the old one.
    """
    scoped = _ctx().package_dir(Path(install_base_path), "*", build_type)
    pattern = str(scoped.relative_to(Path(install_base_path)) / _INSTALL_METADATA_FILE)
    for metadata_path in sorted(Path(install_base_path).glob(pattern)):
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(metadata, dict) or metadata.get("source") != "archive":
            continue

        archive_id = _normalize_optional_string(metadata.get("archiveId"))
        name = _normalize_optional_string(metadata.get("archiveName"))
        version = _normalize_optional_string(metadata.get("archiveVersion"))
        if archive_id and name and version:
            return (archive_id, name, version)
    return None


def _report_restored_snapshot(
    install_base_path: Path, build_type: str, install_session_id: str
) -> None:
    """Tell the server what the robot is running after a rollback.

    A snapshot is otherwise only sent on a successful commit, so a rollback
    that stays silent leaves the fleet view showing the version that was just
    reverted — software the robot is no longer running.
    """
    identity = _archive_identity_from_tree(install_base_path, build_type)
    if identity is None:
        print(
            "⚠️ Rolled back to a tree with no archive metadata; the server "
            "still lists the version that was reverted."
        )
        return

    archive_id, archive_name, archive_version = identity
    _report_snapshot_from_install_metadata(
        install_base_path=install_base_path,
        archive_id=archive_id,
        archive_name=archive_name,
        archive_version=archive_version,
        platform_str=_ctx().platform,
        build_type=build_type,
        install_session_id=install_session_id,
    )


_LOGGING_CLIENTS = {"raisin_robot_packages": "0.1.30", "raisin_gui": "0.2.31"}
_LOGGING_RUNTIME = frozenset({"raisin", *_LOGGING_CLIENTS})
# Older evaluation plugins pin the common libraries to a single version.
_BINARY_RUNTIME = _LOGGING_RUNTIME | {"raisin_third_party_common"}


def _logging_compatibility_error(
    staging: Path, changed, build_type: str, sources=frozenset(), *, require_core=False
) -> Optional[str]:
    """Check both sides of the fatal handler change before activating binaries."""
    from packaging.version import Version

    # Older apps only register with RaiSim. A new core would exit instead of
    # letting the app catch configuration errors, even on a filtered upgrade.
    if _LOGGING_RUNTIME.isdisjoint(changed):
        return None

    def version_of(name):
        if name in sources:
            path = _ctx().workspace / "src" / name
        else:
            path = _ctx().package_dir(staging, name, build_type)
            if not path.exists():
                return None
        info = yaml.safe_load((path / "release.yaml").read_text(encoding="utf-8"))
        if not isinstance(info, dict):
            raise ValueError(f"Invalid release.yaml for {name}")
        return Version(str(info.get("version", "")))

    try:
        core = None
        for name, minimum in _LOGGING_CLIENTS.items():
            if "raisin" not in changed and name not in changed:
                continue
            client = version_of(name)
            if client is None:
                continue
            if core is None:
                core = version_of("raisin")
                if core is None:
                    if require_core:
                        return f"Cannot activate {name} without the required raisin core."
                    return None
            if (core >= Version("0.6.8")) != (client >= Version(minimum)):
                return (
                    f"Cannot combine raisin {core} with {name} {client}. "
                    f"Update raisin to >=0.6.8 and {name} to >={minimum} together "
                    "or keep both on the previous versions."
                )
    except (OSError, ValueError, yaml.YAMLError) as error:
        return f"Cannot verify fatal handler compatibility: {error}"
    return None


def _unusable_packages(install_base_path: Path, requested, build_type: str) -> list:
    """Requested packages that are not actually present in the live tree.

    This is the post-switch check. There is no process to probe — raisin_master
    installs software, it does not run it — so what it verifies is that the
    thing just made live is complete and readable.
    """
    broken = []
    for name in sorted(requested):
        package_dir = _ctx().package_dir(install_base_path, name, build_type)
        try:
            if not package_dir.is_dir() or not any(package_dir.iterdir()):
                broken.append(name)
        except OSError:
            broken.append(name)
    return broken


def _version_retention() -> int:
    """How many install trees to keep, including the live one."""
    raw = os.environ.get("RAISIN_INSTALL_KEEP_VERSIONS", "").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 2


def _utc_now_iso() -> str:
    """Client clock for `occurredAt`, at millisecond resolution.

    Whole seconds would let two events of one attempt tie, and the server
    orders a delayed batch by this field.
    """
    now = time.time()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now))
    return f"{stamp}.{int(now % 1 * 1000):03d}Z"


def _install_event_path(event_id: str) -> Path:
    """Where a new event goes.

    The name carries the order and the identity, in that order, because a
    directory has neither. `occurredAt` cannot be the key: it is milliseconds,
    and the events of one attempt tie on it — sorting on a tie put a terminal
    event before the `started` it followed, and made "discard the oldest" throw
    away the newest. Nanoseconds do not tie within a process, and between two
    processes on one robot the order was never anyone's to define.
    """
    return (
        _events_dir()
        / f"{time.time_ns():020d}-{safe_component(event_id, 'event id')}.json"
    )


def _buffered_events() -> list:
    """(path, event) for everything still owed to the server, oldest first."""
    try:
        paths = sorted(_events_dir().iterdir())
    except OSError:
        return []

    found = []
    for path in paths:
        if path.name.startswith(_TEMP_PREFIX):
            continue
        event = _read_json(path)
        # A file that cannot be read is skipped rather than removed: it is
        # something this robot was going to say, and a parse failure is not
        # proof it is worthless.
        if isinstance(event, dict) and event.get("eventId"):
            found.append((path, event))
    return found


def _count_buffered_events() -> int:
    """How many events are owed, without reading any of them."""
    try:
        return sum(
            1
            for path in _events_dir().iterdir()
            if not path.name.startswith(_TEMP_PREFIX)
        )
    except OSError:
        return 0


def _read_install_event_queue() -> list:
    return [event for _, event in _buffered_events()]


def _drop_install_event(path: Path) -> None:
    """Forget one event, because the server has it now."""
    try:
        path.unlink()
    except OSError:
        pass


def _trim_install_events() -> None:
    """Hold the buffer to its ceiling, keeping the newest.

    An offline robot buffers until it can talk, so there has to be a ceiling,
    and the newest events are the ones that describe where it actually ended
    up. Counted before anything is read — the count is a directory listing and
    the sweep is not, and on a robot that is under the ceiling, which is all of
    them nearly all of the time, that is all this costs.

    Two processes trimming at once can take one file more or fewer than either
    intended. The ceiling is a bound on growth, not a number anything reads.
    """
    try:
        names = [
            path
            for path in _events_dir().iterdir()
            if not path.name.startswith(_TEMP_PREFIX)
        ]
    except OSError:
        return
    if len(names) <= _MAX_BUFFERED_INSTALL_EVENTS:
        return

    global _said_the_buffer_is_full
    buffered = _buffered_events()
    dropped = len(buffered) - _MAX_BUFFERED_INSTALL_EVENTS
    if dropped <= 0:
        return
    for path, _ in buffered[:dropped]:
        _drop_install_event(path)
    # Once per run. A robot sitting at the ceiling drops one on every event it
    # records, and a warning repeated a thousand times is not a louder warning.
    if not _said_the_buffer_is_full:
        _said_the_buffer_is_full = True
        print(
            "⚠️ OTA install-event buffer is full; discarding the oldest to "
            "keep the newest."
        )


def _append_install_event(event: dict) -> bool:
    """Owe the server one more event.

    Its own file, named for the event, so recording one never reads or rewrites
    what another writer put there — and so acknowledging one is an unlink of
    that name and nothing else.
    """
    if not _replace_with(_install_event_path(event["eventId"]), json.dumps(event)):
        print("⚠️ Failed to buffer OTA install event")
        return False
    _trim_install_events()
    return True


def _install_event_marker_seen(session_id: str, marker: str) -> bool:
    return (_session_dir(session_id) / _SESSION_SAID[marker]).exists()


def _claim_install_event(session_id: str, marker: str) -> bool:
    """Claim the right to report this once, and say whether we got it.

    Asking and marking used to be two steps with the event written between
    them, which is a window even inside one process — a crash after the send
    and before the mark re-reported on resume, which is the duplicate this
    exists to prevent. Creating the name is both questions answered at once.
    """
    return _create_once(_session_dir(session_id) / _SESSION_SAID[marker])


def _release_install_event(session_id: str, marker: str) -> None:
    """Give the claim back, because the event it was for never got written."""
    try:
        (_session_dir(session_id) / _SESSION_SAID[marker]).unlink()
    except OSError:
        pass


def robot_reporting_enabled() -> bool:
    """Whether this machine has a robot identity to attribute reports to.

    `raisin_master` also runs on developer workstations, which have no robot
    credential. Buffering install events there would grow a file that can never
    be flushed, so nothing is recorded in the first place.
    """
    return _ctx().robot is not None


def note_install_failure(
    stage: str, error_code: Optional[str], message: Optional[str] = None
) -> None:
    """Remember why this attempt is going to fail, without ending it yet.

    The first cause wins: an attempt reports one terminal event, and the first
    failure is what explains the rest.
    """
    global _pending_install_failure
    if _pending_install_failure is None:
        _pending_install_failure = (stage, error_code or ERROR_UNKNOWN, message)


def pending_install_failure() -> Optional[tuple]:
    """(stage, error_code) of this attempt's first failure, if any."""
    if _pending_install_failure is None:
        return None
    return (_pending_install_failure[0], _pending_install_failure[1])


def clear_pending_install_failure() -> None:
    global _pending_install_failure
    _pending_install_failure = None


def install_attempt_started() -> bool:
    """Whether this session already reported a `started` event."""
    return _install_event_marker_seen(get_install_session_id(), "started")


def report_install_outcome(
    overall_success: bool, detail: Optional[dict] = None
) -> Optional[dict]:  # noqa: C901
    """Close the attempt with exactly one terminal event.

    Only the caller knows whether the run as a whole worked, and a noted
    failure outranks it: `install_command` returns True when *any* package
    landed, so a partial archive install would otherwise report success.
    `detail` describes only a successful run and is deliberately discarded
    when a failure was noted; failure attribution remains the first cause.
    """
    if not install_attempt_started():
        return None

    failure = _pending_install_failure
    if failure is not None:
        stage, error_code, message = failure
        return record_install_event(
            "failed", stage=stage, error_code=error_code, error_message=message
        )
    if overall_success:
        return record_install_event("succeeded", detail=detail)
    return record_install_event(
        "failed",
        error_code=ERROR_UNKNOWN,
        error_message="install did not complete",
    )


def record_install_event(
    event_type: str,
    stage: Optional[str] = None,
    error_code: Optional[str] = None,
    error_message: Optional[str] = None,
    attempt: Optional[int] = None,
    archive_id: Optional[str] = None,
    archive_name: Optional[str] = None,
    archive_version: Optional[str] = None,
    platform: Optional[str] = None,
    detail: Optional[dict] = None,
    install_session_id: Optional[str] = None,
) -> Optional[dict]:
    """Buffer one install-attempt event.

    An attempt emits exactly one `started` and exactly one terminal event, so
    the guard is persisted rather than held in memory: a crashed run that
    resumes its session must not report a second `started`.

    Returns the event, or None when the guard suppressed it.
    """
    if not robot_reporting_enabled():
        return None

    session_id = install_session_id or get_install_session_id()
    marker = "terminal" if event_type in _TERMINAL_EVENT_TYPES else event_type
    once = marker in ("started", "terminal")
    if once and not _claim_install_event(session_id, marker):
        return None

    # An event that does not name its archive is invisible to anything that
    # filters events by one, and only the caller that starts an install has the
    # archive to hand. The session is already the unit these are grouped by and
    # the server refuses one used for a second archive, so the client can write
    # the archive down once per session instead of every caller carrying it.
    archive = {
        "archiveId": archive_id,
        "archiveName": archive_name,
        "archiveVersion": archive_version,
        "platform": platform,
    }
    named = {key: value for key, value in archive.items() if value is not None}
    if named.get("archiveId"):
        _remember_session_archive(session_id, named)
    else:
        remembered = _session_archive(session_id) or {}
        archive_id = archive_id or remembered.get("archiveId")
        archive_name = archive_name or remembered.get("archiveName")
        archive_version = archive_version or remembered.get("archiveVersion")
        platform = platform or remembered.get("platform")

    event = {
        "eventId": str(uuid.uuid4()),
        "installSessionId": session_id,
        "eventType": event_type,
        "occurredAt": _utc_now_iso(),
        "clientVersion": _client_version(),
    }
    for key, value in (
        ("stage", stage),
        ("errorCode", error_code),
        ("errorMessage", error_message),
        ("attempt", attempt),
        ("archiveId", archive_id),
        ("archiveName", archive_name),
        ("archiveVersion", archive_version),
        ("platform", platform),
        ("detail", detail),
    ):
        if value is not None:
            event[key] = value

    if not _append_install_event(event):
        # The claim is taken before the event is written, so that a crash
        # between the two cannot report twice. It has to be given back when the
        # write is the thing that failed, or the attempt goes on to say nothing
        # at all — a claim is a promise to report, not permission to.
        if once:
            _release_install_event(session_id, marker)
        return None
    return event


@dataclass(frozen=True)
class RobotCallOutcome:
    """Why a robot-facing call did not do what was asked.

    Shared because the *decisions* are shared: anything looping over these has
    to back off when throttled, stop when its credential is refused, and
    simply try again when it could not reach the server. Copying the six
    fields into each result type is how two of them drift apart and a caller
    starts handling one case on one call and not the other.

    Subclasses add what the call actually produced.
    """

    status: Optional[int] = None
    throttled: bool = False
    retry_after: Optional[float] = None
    unauthorized: bool = False
    unreachable: bool = False
    detail: Optional[str] = None
    #: Stable machine-readable code from the server error envelope. Prose is
    #: for a person; callers branch only on this.
    error_code: Optional[str] = None
    #: `X-Credential-Expires` as the server sent it, or None when it sent
    #: nothing. Verbatim on purpose: an ISO timestamp, the word `never`, and an
    #: absent header are three different facts, and normalising any of them
    #: here would collapse "this credential does not expire" into "this server
    #: did not say" — the one confusion that skips a rotation
    #: (`raisin-ota-agent#10`). Parsing belongs to the caller that acts on it.
    credential_expires: Optional[str] = None


@dataclass(frozen=True)
class FlushResult(RobotCallOutcome):
    """Whether the buffered events went.

    `drained` rather than `ok`: "the call succeeded" and "the queue is empty"
    are different facts, and a server that acknowledges half a batch has
    answered fine and left work behind.
    """

    drained: bool = False
    remaining: int = 0


#: What the server sends on every machine response (`raisin-package-manager#323`).
CREDENTIAL_EXPIRES_HEADER = "X-Credential-Expires"


def _credential_expires(response) -> Optional[str]:
    """The caller's own credential expiry, as the server stated it.

    Nothing is ever gated on this. Whether a credential still works is answered
    by the 401 on a real request, and the server re-reads the row every time —
    so this is scheduling input, and a stale or missing value costs a late
    rotation, never an access decision.
    """
    headers = getattr(response, "headers", {}) or {}
    return headers.get(CREDENTIAL_EXPIRES_HEADER) or None


def _retry_after_seconds(response) -> Optional[float]:
    """`Retry-After` as seconds, or None.

    Not defaulted: how long to wait when the server does not say is a policy
    decision, and inventing a number here would hide that it was never given.
    """
    raw = getattr(response, "headers", {}) or {}
    value = raw.get("Retry-After")
    if not isinstance(value, (str, int, float)):
        return None
    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        try:
            when = parsedate_to_datetime(str(value))
            if when.tzinfo is None:
                return None
            return max(0.0, when.timestamp() - time.time())
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def flush_install_events() -> FlushResult:
    """Send buffered install events, keeping anything the server did not ack.

    Never raises. `drained` is true only when the queue is empty afterwards,
    and the reason it is not travels on the result: a caller that flushes on a
    schedule has to know whether to back off, stop, or simply try again.
    """
    remaining = _buffered_events()
    if not remaining:
        return FlushResult(drained=True)

    headers = _robot_auth_headers()
    if not headers:
        # A machine with no robot identity has nothing to report *as*. Not a
        # refusal by the server, and not something to back off from.
        return FlushResult(
            remaining=len(remaining), detail="no robot credential configured"
        )

    request_headers = dict(headers)
    request_headers["Content-Type"] = "application/json"
    base = get_ota_endpoint().rstrip("/")
    url = f"{base}/robots/me/install-events"

    failure = {}
    while remaining:
        batch = [event for _, event in remaining[:_INSTALL_EVENT_BATCH_LIMIT]]
        try:
            resp = requests.post(
                url, headers=request_headers, json={"events": batch}, timeout=15
            )
            if resp.status_code == 429:
                failure = {
                    "status": 429,
                    "throttled": True,
                    "retry_after": _retry_after_seconds(resp),
                    "detail": "throttled by the OTA server",
                }
                break
            if resp.status_code in (401, 403):
                failure = {
                    "status": resp.status_code,
                    "unauthorized": True,
                    "detail": _robot_auth_refusal_detail(resp),
                }
                break
            resp.raise_for_status()
            data = _unwrap_response(resp.json()) or {}
        except (requests.ConnectionError, requests.Timeout) as e:
            failure = {"unreachable": True, "detail": str(e)}
            break
        except (requests.RequestException, ValueError) as e:
            print(f"⚠️ Failed to report OTA install events: {e}")
            failure = {"detail": str(e)}
            break

        acks = data.get("acks") if isinstance(data, dict) else None
        acked = {
            ack.get("eventId")
            for ack in (acks or [])
            if isinstance(ack, dict) and ack.get("eventId")
        }
        # The loop only terminates by draining the queue, so it has to be the
        # queue that is checked. A response can be non-empty and still acknowledge
        # nothing we sent — ids from another node, or from a batch already
        # dropped — and testing the response instead reposts the same batch
        # forever.
        before = len(remaining)
        # Forgotten one at a time, as each is acknowledged. Not by writing back
        # what is left: the list here was read before the request went out, and
        # writing it back would erase whatever another process recorded while
        # this one waited on the network — which is a terminal event, most of
        # the time, and an attempt with no terminal event stays in progress on
        # the server forever.
        for path, event in remaining:
            if event.get("eventId") in acked:
                _drop_install_event(path)
        remaining = [pair for pair in remaining if pair[1].get("eventId") not in acked]
        if len(remaining) == before:
            print(
                "⚠️ OTA server acknowledged none of the install events in this "
                "batch; keeping the queue."
            )
            break

    # Asked again rather than counted from the list above, for the same reason:
    # what is owed now includes anything recorded while this was running.
    # Counted rather than read: this is a number, and reading a full buffer to
    # produce it costs ten times the listing on every poll of an offline robot.
    owed = _count_buffered_events()
    if owed:
        print(f"ℹ️  {owed} OTA install event(s) buffered for a later run.")
    return FlushResult(drained=not owed, remaining=owed, **failure)


def clear_install_session() -> None:
    """Retire the session so the next install starts a fresh one."""
    global _install_session_id
    clear_pending_install_failure()
    retired = _install_session_id or _read_install_session()
    _install_session_id = None
    # The pointer first: nothing may follow it into a directory being removed.
    try:
        _current_session_link().unlink()
    except OSError:
        pass
    if retired:
        shutil.rmtree(_session_dir(retired), ignore_errors=True)


def archive_is_pinned(
    archive_name: Optional[str] = None, archive_version: Optional[str] = None
) -> bool:
    """Whether this install targets one deliberately chosen archive.

    A pin is a decision someone made about this machine, so nothing may quietly
    substitute another archive or another tag for it. It can come from the
    command line, or per-node from `RAISIN_ARCHIVE_NAME` — an operator who
    exports that on a robot has pinned that robot.

    Both the core and `install_command` have to agree on what counts, which is
    why they ask here instead of each deciding for themselves.
    """
    return bool(
        archive_name or archive_version or os.environ.get("RAISIN_ARCHIVE_NAME")
    )


def get_archive_name(build_type: str, archive_name: Optional[str] = None) -> str:
    """Get archive name based on build type.

    Convention:
        - release → 'raisin-robot'
        - debug → 'raisin-robot-debug'
    """
    base = archive_name or os.environ.get("RAISIN_ARCHIVE_NAME", DEFAULT_ARCHIVE_NAME)
    if build_type.lower() == "debug":
        if archive_name and base.endswith("-debug"):
            return base
        return f"{base}-debug"
    return base


# ============================================================================
# Token Persistence
# ============================================================================


def _get_token_cache_path() -> Path:
    """Path to the persistent token cache file."""
    return _ctx().workspace / _TOKEN_CACHE_FILE


def _load_cached_token() -> Optional[str]:
    """Load token from persistent cache file if it's still valid.

    Uses the ``expiresAt`` timestamp saved alongside the token rather
    than re-parsing the JWT, so this works for opaque tokens too.
    """
    cache_path = _get_token_cache_path()
    try:
        if not cache_path.is_file():
            return None
        with open(cache_path, "r") as f:
            data = json.loads(f.read())
        token = data.get("accessToken")
        endpoint = data.get("endpoint")
        expires_at = data.get("expiresAt", 0)
        if endpoint != get_ota_endpoint():
            return None
        if not token:
            return None
        # 30-second buffer to avoid using a token that's about to expire
        if time.time() > (expires_at - 30):
            return None
        return token
    except Exception:
        return None


def _extract_jwt_expiry(token: str) -> float:
    """Try to read the ``exp`` claim from a JWT. Returns epoch seconds.

    Falls back to 1 hour from now if the token can't be parsed.
    """
    try:
        payload_b64 = token.split(".")[1]
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.b64decode(padded))
        exp = payload.get("exp")
        if exp is not None:
            return float(exp)
    except Exception:
        pass
    return time.time() + 3600


def _save_token(token: str):
    """Save token and its expiry to persistent cache file."""
    try:
        cache_path = _get_token_cache_path()
        data = {
            "accessToken": token,
            "endpoint": get_ota_endpoint(),
            "expiresAt": _extract_jwt_expiry(token),
        }
        # 0600, like the robot key file beside it. This is a bearer token: on a
        # shared machine a readable copy grants that account the same access
        # until it expires, which is the threat the key file check exists for.
        # `os.open` sets the mode at creation so there is no window where it is
        # readable, and `chmod` afterwards tightens one an older version left
        # loose — upgrading should fix the file, not walk past it.
        fd = os.open(cache_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(data))
        os.chmod(cache_path, 0o600)
    except Exception:
        pass


def _clear_cached_token():
    """Clear both in-memory and persistent token caches, and reset failure flag."""
    global _cached_token, _auth_failed
    _cached_token = None
    _auth_failed = False
    try:
        cache_path = _get_token_cache_path()
        if cache_path.is_file():
            cache_path.unlink()
    except Exception:
        pass


# ============================================================================
# SSH Authentication
# ============================================================================


def _sign_nonce(nonce: str, key_path: Path) -> str:
    """Sign a nonce with an SSH private key.

    Imported lazily: signing is the only thing here that needs
    `cryptography`, and it belongs to the user-authenticated path. A robot
    authenticates with its own credential and never reaches this, so it
    should not have to install a native extension to run.
    """
    try:
        from . import ssh as ota_ssh
    except ImportError as e:  # pragma: no cover - depends on the install extra
        raise RuntimeError(
            "SSH authentication needs the 'cryptography' package. "
            "Install the ssh extra, or use a robot credential instead."
        ) from e

    return ota_ssh.sign_nonce(nonce, key_path)


def _get_ssh_fingerprint(key_path: Path) -> str:
    """Run ssh-keygen -lf <key.pub> and return hex-encoded SHA256 fingerprint.

    The OTA server expects the fingerprint as a hex string without the
    ``SHA256:`` prefix that ssh-keygen normally prints.
    """
    pub_key = key_path.with_suffix(".pub") if key_path.suffix != ".pub" else key_path
    result = subprocess.run(
        ["ssh-keygen", "-lf", str(pub_key)],
        capture_output=True,
        text=True,
        check=True,
    )
    # Output format: "256 SHA256:<base64> user@host (ED25519)"
    parts = result.stdout.strip().split()
    sha256_b64 = parts[1].split(":", 1)[1]  # strip "SHA256:" prefix
    # Convert base64 → raw bytes → hex
    padded = sha256_b64 + "=" * (-len(sha256_b64) % 4)
    return base64.b64decode(padded).hex()


def authenticate() -> Optional[str]:
    """Return a valid JWT access token, authenticating only if necessary.

    Token resolution order:
    1. In-memory cache (fastest, same CLI session)
    2. Persistent file cache (~/.ota_token_cache.json)
    3. SSH challenge-response against the OTA server

    Tokens are checked for JWT expiry before reuse.
    Returns access token string, or None on failure.
    """
    global _cached_token, _auth_failed

    # 1. In-memory cache (same CLI session — always trust it; if expired
    #    the server returns 401 and the retry handler clears the cache)
    if _cached_token:
        return _cached_token

    # Don't retry after a failure in the same session
    if _auth_failed:
        return None

    # 2. Persistent file cache
    file_token = _load_cached_token()
    if file_token:
        _cached_token = file_token
        return _cached_token

    # 3. SSH challenge-response
    endpoint = get_ota_endpoint()
    key_path = get_ssh_key_path()

    if not key_path.exists():
        print(
            f"⚠️ SSH key not found at {key_path} — continuing without OTA "
            "authentication; only anonymously readable archives will be visible."
        )
        _auth_failed = True
        return None

    try:
        fingerprint = _get_ssh_fingerprint(key_path)
        base = endpoint.rstrip("/")

        # Step 1: Request challenge
        resp = requests.post(
            f"{base}/auth/ssh/challenge",
            json={"fingerprint": fingerprint},
            timeout=10,
        )
        resp.raise_for_status()
        nonce = _unwrap_response(resp.json())["nonce"]

        # Step 2: Sign nonce locally
        signature = _sign_nonce(nonce, key_path)

        # Step 3: Verify signature with server
        resp = requests.post(
            f"{base}/auth/ssh/verify",
            json={
                "fingerprint": fingerprint,
                "nonce": nonce,
                "signature": signature,
            },
            timeout=10,
        )
        resp.raise_for_status()
        _cached_token = _unwrap_response(resp.json())["accessToken"]
        _save_token(_cached_token)
        return _cached_token

    except FileNotFoundError:
        print(
            "⚠️ ssh-keygen not found — continuing without OTA authentication; "
            "only anonymously readable archives will be visible."
        )
        _auth_failed = True
        return None
    except subprocess.CalledProcessError as e:
        print(
            f"⚠️ SSH key operation failed: {e.stderr.strip()} — continuing without "
            "OTA authentication; only anonymously readable archives will be visible."
        )
        _auth_failed = True
        return None
    except requests.RequestException as e:
        print(
            f"⚠️ OTA server unreachable while authenticating: {e} — continuing "
            "without OTA authentication."
        )
        _auth_failed = True
        return None
    except (KeyError, ValueError) as e:
        print(
            f"⚠️ Unexpected OTA auth response: {e} — continuing without OTA "
            "authentication; only anonymously readable archives will be visible."
        )
        _auth_failed = True
        return None


def _unwrap_response(resp_json):
    """Unwrap the OTA server's standard response envelope.

    The server wraps all JSON responses in ``{"success": bool, "data": ...}``.
    Returns the inner ``data`` payload, or the original value if not wrapped.
    """
    if isinstance(resp_json, dict) and "data" in resp_json:
        return resp_json["data"]
    return resp_json


def _auth_headers(token: str) -> dict:
    """Build Authorization header dict for authenticated requests."""
    return {"Authorization": f"Bearer {token}"}


def _get_auth_context() -> Optional[tuple]:
    """Get authenticated context for OTA API calls.

    Returns:
        Tuple of (base_url, headers) on success, None on auth failure.
        base_url is the endpoint with trailing slash stripped.
    """
    token = authenticate()
    if not token:
        return None
    base = get_ota_endpoint().rstrip("/")
    headers = _auth_headers(token)
    return (base, headers)


# ============================================================================


def _fetch_archive_manifest(
    archive_name: str,
    platform_str: str,
    archive_version: Optional[str] = None,
):
    """Fetch available archive manifest from OTA server.

    Args:
        archive_name: Name of the archive (e.g., 'raisin-robot', 'raisin-robot-debug')
        platform_str: Platform string (e.g., 'ubuntu-24.04-x86_64')
        archive_version: Optional specific version (e.g., 'v2024.01'). If None,
            fetches the latest available archive.

    Returns:
        Tuple of (packages_list, archive_id, archive_version) on success, None on failure.
        Uses a module-level cache to avoid repeated calls during a single install run.
    """
    cache_key = (archive_name, platform_str, archive_version)
    if cache_key in _archive_cache:
        return _archive_cache[cache_key]

    ctx = _get_auth_context()
    if not ctx:
        return None
    base, headers = ctx

    try:
        # Use the server's exact `version` filter when pinning an archive.
        # Do not send `search=<version>`: search is fuzzy and has historically
        # mixed sibling archive names into requests such as dso@1.0.3.
        params = {
            "name": archive_name,
            "platform": platform_str,
            "status": "available",
        }
        if archive_version:
            # Normalize the `v` prefix so callers can use either `1.0.3` or
            # `v1.0.3` without depending on how the server stores versions.
            params["version"] = archive_version.lstrip("vV")

        resp = requests.get(
            f"{base}/archives",
            headers=headers,
            params=params,
            timeout=10,
        )
        resp.raise_for_status()
        result_data = _unwrap_response(resp.json())
        # Response is paginated: {archives: [...], total, page, ...}
        archives = (
            result_data.get("archives", [])
            if isinstance(result_data, dict)
            else result_data
        )

        # Strict client-side filter: even though we sent `name=...` and
        # `platform=...`, the server has been observed to ignore both filters
        # when other params are present, returning archives with different
        # names AND different platforms (e.g. an x86_64 archive surfacing in
        # response to an arm64 query). Guard against that explicitly.
        archives = [
            a
            for a in archives
            if a.get("name") == archive_name and a.get("platform") == platform_str
        ]
        if not archives:
            return None

        archive = None
        if archive_version:
            v_stripped = archive_version.lstrip("vV")
            for a in archives:
                # Use `or ""` rather than `.get(key, "")` because the server
                # returns the key with a null value when version is unset,
                # and the dict default only applies when the key is missing.
                a_ver = a.get("version") or ""
                if a_ver == archive_version or a_ver.lstrip("vV") == v_stripped:
                    archive = a
                    break
            if not archive:
                # Version pinned but not present for this archive name. Do not
                # silently fall back to "most recent" — that's how `dso 1.0.3`
                # got resolved to a sibling archive in the past.
                return None
        else:
            archive = archives[0]

        result = (
            archive.get("packages", []),
            archive.get("id"),
            archive.get("version"),
        )
        _archive_cache[cache_key] = result
        return result

    except requests.RequestException as e:
        print(f"⚠️ OTA server unreachable: {e}")
        return None


def _fetch_archive_by_tag(
    archive_name: str,
    platform_str: str,
    tag: str,
    _retry: bool = True,
):
    """Fetch an archive resolved through a tag (e.g., 'stable').

    Two-step resolution:
      1. GET /archive-tags/by-name?archiveName=&tagName= to find the archive id
         for the requested platform.
      2. GET /archives/{archive_id} to get the package manifest list.

    Args:
        archive_name: Archive base name (e.g., 'raisin-robot').
        platform_str: Platform (e.g., 'ubuntu-24.04-arm64').
        tag: Tag name to resolve (e.g., 'stable').
        _retry: When True (default), a 401 response triggers a single
            re-auth + retry. Set to False internally on the retry to
            prevent infinite loops.

    Returns:
        Tuple of (packages_list, archive_id, archive_version) on success, None
        if the tag doesn't exist for that platform or the server is unreachable.
    """
    cache_key = ("__by_tag__", archive_name, platform_str, tag)
    if cache_key in _archive_cache:
        return _archive_cache[cache_key]

    ctx = _get_auth_context()
    if not ctx:
        return None
    base, headers = ctx

    try:
        resp = requests.get(
            f"{base}/archive-tags/by-name",
            headers=headers,
            params={"archiveName": archive_name, "tagName": tag},
            timeout=10,
        )
        resp.raise_for_status()
        tag_data = _unwrap_response(resp.json())
        if not isinstance(tag_data, dict):
            return None
        manifests = tag_data.get("manifests", []) or []
        manifest = next(
            (m for m in manifests if m.get("platform") == platform_str),
            None,
        )
        if not manifest:
            return None

        archive_id = manifest.get("archiveId")
        if not archive_id:
            return None

        resp2 = requests.get(
            f"{base}/archives/{archive_id}",
            headers=headers,
            timeout=10,
        )
        resp2.raise_for_status()
        archive = _unwrap_response(resp2.json())
        if not isinstance(archive, dict):
            return None

        result = (
            archive.get("packages", []),
            archive.get("id"),
            archive.get("version"),
        )
        _archive_cache[cache_key] = result
        return result

    except requests.HTTPError as e:
        status = getattr(getattr(e, "response", None), "status_code", None)
        if status == 404:
            return None
        if status == 401 and _retry:
            # Cached token likely expired — clear it, re-authenticate and try
            # once more. Without this, an expired token would surface as a
            # misleading "tag not found" error.
            _clear_cached_token()
            if authenticate():
                print("🔄 Re-authenticated with OTA server, retrying tag lookup...")
                return _fetch_archive_by_tag(
                    archive_name, platform_str, tag, _retry=False
                )
        print(f"⚠️ OTA server error fetching tag '{tag}': {e}")
        return None
    except requests.RequestException as e:
        print(f"⚠️ OTA server unreachable: {e}")
        return None


_STABLE_FALLBACK_TAG = "stable"


def _fetch_archive_with_stable_fallback(
    archive_name: str,
    platform_str: str,
    tag: str,
):
    """Resolve ``tag`` against OTA, falling back to 'stable' before giving up.

    Resolution order:
      1. The requested ``tag`` (e.g. 'latest', 'beta', etc.).
      2. 'stable' — skipped if ``tag`` is already 'stable'.
      3. None — no tagged archive resolved; the caller reports it.

    This keeps tagged installs resilient: a devel user whose 'latest' tag
    hasn't been promoted yet still lands on the OTA-blessed 'stable' archive,
    while explicit `--tag X` requests still try X first.

    It deliberately stops there rather than reaching for the newest untagged
    archive. Taking the newest regardless of tags is already expressible, and
    `--tag none` is how an operator asks for it. Doing it implicitly would
    answer a different question than the one asked -- and the difference is the
    promotion gate: a `user_type: user` machine asking for 'stable' would get
    an unpromoted build, including the one a rollback in flight is moving away
    from. A tag that resolves to nothing is an answer, not a problem to route
    around.
    """
    manifest = _fetch_archive_by_tag(archive_name, platform_str, tag)
    if manifest is not None:
        return manifest

    if tag != _STABLE_FALLBACK_TAG:
        print(
            f"↪️  Tag '{tag}' not found on OTA — trying "
            f"'{_STABLE_FALLBACK_TAG}' as a fallback..."
        )
        manifest = _fetch_archive_by_tag(
            archive_name, platform_str, _STABLE_FALLBACK_TAG
        )
        if manifest is not None:
            print(
                f"  ✓ Using '{_STABLE_FALLBACK_TAG}' archive for "
                f"'{archive_name}' on {platform_str}."
            )
            return manifest

    return None


def _stream_download(url: str, download_path: Path, error_context: str = "") -> tuple:
    """Stream download a file from a URL, with resume, verification and retry.

    Args:
        url: Full URL to download from.
        download_path: Local path to save the file.
        error_context: Context string for error messages (e.g., package name).

    Returns:
        (ok, error_code); error_code is None on success and otherwise a member
        of the install-event error taxonomy.
    """
    ctx = _get_auth_context()
    if not ctx:
        return (False, ERROR_UNKNOWN)
    _, headers = ctx
    return _download_to_path(
        url, download_path, headers=headers, error_context=error_context
    )


def _robot_auth_headers(install_session_id: Optional[str] = None) -> Optional[dict]:
    """Build robot-authenticated headers, or return None when unconfigured."""
    robot = _ctx().robot
    if robot is None:
        return None

    session_id = install_session_id or get_install_session_id()
    return {
        "Authorization": f"Robot {robot.api_key}",
        "X-Client-Version": robot.client_version,
        "X-Install-Session-Id": session_id,
        "X-Robot-Node": robot.node_key,
    }


_ROBOT_CREDENTIAL_ALREADY_PINNED = "ROBOT_CREDENTIAL_ALREADY_PINNED"


_ROBOT_SCOPE_MISSING = "ROBOT_CREDENTIAL_SCOPE_MISSING"
_ROBOT_NODE_MISMATCH = "ROBOT_CREDENTIAL_NODE_MISMATCH"
_ROBOT_CREDENTIAL_EXPIRED = "ROBOT_CREDENTIAL_EXPIRED"
_ROBOT_CREDENTIAL_REVOKED = "ROBOT_CREDENTIAL_REVOKED"
_GONE = "GONE"


def _api_error_field(response, field: str) -> Optional[str]:
    """Read one field of the API error envelope without trusting its shape."""
    try:
        body = response.json()
    except (TypeError, ValueError):
        return None
    if not isinstance(body, dict):
        return None
    error = body.get("error")
    if not isinstance(error, dict):
        return None
    value = error.get(field)
    return value if isinstance(value, str) else None


def _api_error_code(response) -> Optional[str]:
    """Read the stable API error code, which is the part that is a contract."""
    return _api_error_field(response, "code")


def _with_server_detail(guidance: str, detail: Optional[str]) -> str:
    """Client-owned action, plus whatever specifics the server named.

    The split matters. The **code** is the contract and is what earns a
    particular sentence; the **message** is prose that may change, and is quoted
    only once a recognised code has already decided what the sentence says. So
    an unrecognised code never gets its message shown -- otherwise an unreviewed
    server string would reach an operator as though it were an instruction.

    Worth carrying because the server names the thing the code cannot: which
    scope is missing out of four, or which node the credential is pinned to.
    "Issue one with the required OTA scope" leaves an operator guessing between
    `ota:pull`, `ota:report`, `inventory:report` and `node:register`.
    """
    if not detail:
        return guidance
    return f"{guidance} ({detail})"


def _robot_auth_refusal_detail(response) -> str:
    """Turn a machine-auth refusal into the corrective action it names.

    Old servers only expose the HTTP class, so unknown codes retain the existing
    generic 403 message. New stable codes let the client distinguish two valid
    credentials without parsing human prose.
    """
    code = _api_error_code(response)
    if response.status_code == 401:
        if code == _ROBOT_CREDENTIAL_EXPIRED:
            return (
                "the OTA server says this robot credential has expired; "
                "issue and deploy a replacement credential"
            )
        if code == _ROBOT_CREDENTIAL_REVOKED:
            # The third of the three the generic sentence lists without
            # choosing, and the one that sends a reader furthest wrong: an
            # expiry is a date somebody controls, a revocation means this robot
            # was taken out of the fleet or its key was replaced by hand. Told
            # "mistyped", they inspect a file that is perfectly correct.
            return (
                "the OTA server says this robot credential has been revoked; "
                "somebody took this robot out of the fleet, or replaced its "
                "key by hand; deploy the current credential, or enroll this "
                "robot again"
            )
        return (
            "the OTA server says this robot credential is not valid "
            "(mistyped, expired or revoked)"
        )

    if code == _ROBOT_SCOPE_MISSING:
        return _with_server_detail(
            "the OTA server says this robot credential is missing a required "
            "scope; issue one that holds it",
            _api_error_field(response, "message"),
        )
    if code == _ROBOT_NODE_MISMATCH:
        return _with_server_detail(
            "the OTA server says this robot credential is pinned to a different "
            "node; use the credential issued for this node or correct "
            "X-Robot-Node",
            _api_error_field(response, "message"),
        )
    return (
        "the OTA server says this robot credential is not permitted for this "
        "node (the server did not identify whether a scope or node pin denied it)"
    )


@dataclass(frozen=True)
class RobotCallResult(RobotCallOutcome):
    """What a robot-facing call produced, and why it did not.

    A CLI only ever needed "did I get a document" — every failure meant "no
    opinion, carry on". A resident agent has to act differently for each, so
    the reason travels with the result.

    The mechanism reports; deciding what to do is the caller's.
    """

    value: Optional[dict] = None

    @property
    def ok(self) -> bool:
        return self.value is not None

    def __bool__(self) -> bool:
        return self.ok


def fetch_robot_desired_state() -> RobotCallResult:
    """Ask the OTA server what this robot node is supposed to be running.

    Never raises — desired state is an optional refinement of the caller's own
    archive selection — but the reason for an empty answer is carried on the
    result rather than discarded.
    """
    headers = _robot_auth_headers()
    if not headers:
        return RobotCallResult(detail="no robot credential configured")

    base = get_ota_endpoint().rstrip("/")
    try:
        resp = requests.get(
            f"{base}/robots/me/desired-state", headers=headers, timeout=10
        )
        if resp.status_code == 404:
            # Either the node is not registered or the server predates the
            # endpoint. Both mean "no opinion", not "install nothing" — and
            # neither is a reason to stop asking.
            return RobotCallResult(status=404, detail="no desired state for this node")
        if resp.status_code in (429, 502, 503, 504):
            return RobotCallResult(
                status=resp.status_code,
                throttled=True,
                retry_after=_retry_after_seconds(resp),
                detail="throttled by the OTA server",
            )
        if resp.status_code in (401, 403):
            return RobotCallResult(
                status=resp.status_code,
                unauthorized=True,
                detail=_robot_auth_refusal_detail(resp),
                credential_expires=_credential_expires(resp),
            )
        resp.raise_for_status()
        state = _unwrap_response(resp.json())
        return RobotCallResult(
            value=state if isinstance(state, dict) else None,
            status=resp.status_code,
            credential_expires=_credential_expires(resp),
        )
    except (requests.ConnectionError, requests.Timeout) as e:
        return RobotCallResult(unreachable=True, detail=str(e))
    except (requests.RequestException, ValueError) as e:
        print(f"⚠️ Failed to fetch OTA desired state: {e}")
        return RobotCallResult(detail=str(e))


@dataclass(frozen=True)
class RotatedCredential(RobotCallOutcome):
    """The credential a rotation minted, or why none was.

    `plain_key` is returned once and never again, so a caller that loses it has
    to rotate again — which is safe, because the old credential is still live
    until `retire_superseded_credentials` says otherwise.

    `expires_at` is the *replacement's* expiry, not the header's. On a rotation
    the header still describes the credential that authenticated the call, and
    an agent that scheduled against it would aim at the key it just replaced.
    """

    key_id: Optional[str] = None
    plain_key: Optional[str] = None
    node_id: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    expires_at: Optional[str] = None

    @property
    def ok(self) -> bool:
        # The secret, not the status. A 201 carrying no key is a server that
        # answered and gave the robot nothing to write.
        return bool(self.plain_key)

    def __bool__(self) -> bool:
        return self.ok


@dataclass(frozen=True)
class ExchangedCredential(RobotCallOutcome):
    """The node-pinned credential returned for a legacy robot-wide one."""

    node_key: Optional[str] = None
    node_id: Optional[str] = None
    plain_key: Optional[str] = None

    @property
    def ok(self) -> bool:
        return bool(self.plain_key and self.node_id and self.node_key)

    @property
    def already_pinned(self) -> bool:
        return self.error_code == _ROBOT_CREDENTIAL_ALREADY_PINNED

    def __bool__(self) -> bool:
        return self.ok


@dataclass(frozen=True)
class RetiredCredentials(RobotCallOutcome):
    """What a retirement stopped.

    `retired` rather than reading `retired_key_ids`: an empty list is the
    ordinary answer on a retry — the agent crashed after retiring and tried
    again — and treating it as a failure would make a healthy rotation look
    broken every time it recovered.
    """

    retired: bool = False
    retired_key_ids: Tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.retired

    def __bool__(self) -> bool:
        return self.ok


def _robot_post(path: str, json_body: Optional[dict] = None):
    """POST to a machine route, and say why if it did not happen.

    Returns `(payload, outcome)`. `payload` is None when the call did not
    produce one, and `outcome` always carries the fields every robot call
    shares, so each caller builds its own result type without repeating the
    failure mapping.
    """
    headers = _robot_auth_headers()
    if not headers:
        return None, {"detail": "no robot credential configured"}

    base = get_ota_endpoint().rstrip("/")
    try:
        request_options = {"headers": headers, "timeout": 10}
        if json_body is not None:
            request_options["json"] = json_body
        resp = requests.post(f"{base}/{path}", **request_options)
        shared = {
            "status": resp.status_code,
            "credential_expires": _credential_expires(resp),
            "error_code": _api_error_code(resp),
        }
        if resp.status_code == 429:
            return None, {
                **shared,
                "throttled": True,
                "retry_after": _retry_after_seconds(resp),
                "detail": "throttled by the OTA server",
            }
        if resp.status_code in (401, 403):
            # Kept apart for the same reason the poll keeps them apart. A 403 on
            # these routes is usually a credential without `credential:rotate`,
            # which an operator fixes by issuing one that has it; a 401 is a
            # credential that is gone, which they cannot fix from a unit file.
            return None, {
                **shared,
                "unauthorized": True,
                "detail": _robot_auth_refusal_detail(resp),
            }
        if resp.status_code == 404:
            # A partial deploy, and the only way to reach these routes on one:
            # a server old enough to lack them sends no `X-Credential-Expires`
            # either, and a caller reading that as "cannot tell" never asks. So
            # this is a server new enough to send the header and old enough to
            # lack the routes.
            #
            # Named rather than left as `404 Client Error`, which is the
            # standard the rest of this module's refusals were held to. Neither
            # a refusal nor an outage: nothing about the credential is wrong and
            # the server answered.
            return None, {
                **shared,
                "detail": (
                    "the OTA server does not support this credential operation; "
                    "it answered 404 for this route, so it needs upgrading "
                    "before this robot can continue"
                ),
            }
        if resp.status_code >= 400:
            return None, {
                **shared,
                "detail": _with_server_detail(
                    "the OTA server returned an error for this credential operation",
                    (
                        _api_error_field(resp, "message")
                        if shared["error_code"] == _GONE
                        else None
                    ),
                ),
            }
        resp.raise_for_status()
        payload = _unwrap_response(resp.json())
        return (payload if isinstance(payload, dict) else {}), shared
    except (requests.ConnectionError, requests.Timeout) as e:
        return None, {"unreachable": True, "detail": str(e)}
    except (requests.RequestException, ValueError) as e:
        # The status where there is one. `raise_for_status` discards it into a
        # string otherwise, and a caller that wants to tell a 500 from a
        # malformed body has to parse prose to do it.
        status = getattr(getattr(e, "response", None), "status_code", None)
        return None, {"status": status, "detail": str(e)}


def rotate_robot_credential() -> RotatedCredential:
    """Ask for a replacement for the credential making this call.

    Mints and nothing else: the credential in use stays live, so a robot that
    cannot write the replacement to disk has lost an attempt rather than its
    access. Retiring the old one is the separate call below, made *with the new
    credential* — reaching it is the server's proof the replacement works.

    No body. Everything the rotation needs — which robot, which node, which
    scopes, what lifetime — comes from the credential presented, and sending
    anything would only offer a caller the chance to ask for more than it holds.
    """
    payload, outcome = _robot_post("robots/me/credentials/rotate")
    if payload is None:
        return RotatedCredential(**outcome)

    plain_key = payload.get("plainKey")
    if not plain_key:
        # The server answered and gave the robot nothing to write. `ok` already
        # reads false off the missing key, but a result that is not ok and
        # carries no `detail` makes the caller log "could not obtain a
        # replacement credential: None" — the one failure message here that
        # names nothing at all.
        outcome = {
            **outcome,
            "detail": (
                "the OTA server accepted the rotation and returned no "
                "credential, so there is nothing to store; the credential in "
                "use is unchanged"
            ),
        }

    return RotatedCredential(
        key_id=payload.get("keyId"),
        plain_key=plain_key,
        node_id=payload.get("nodeId"),
        scopes=tuple(payload.get("scopes") or ()),
        expires_at=payload.get("expiresAt"),
        **outcome,
    )


def exchange_robot_credential(
    *, node_key: str, platform: str, hardware_id: str
) -> ExchangedCredential:
    """Trade a legacy robot-wide credential for this node's pinned one.

    The mechanism owns the wire format only. Deciding whether the credential is
    legacy, which durable hardware identity to use, and when to adopt the
    returned secret remain agent policy.
    """
    # Folded, not merely trimmed, and for the same reason the hardware id below
    # is: the server matches by equality and its `RobotNodeKey.create` is
    # `trim().toLowerCase()`, so the spelling is part of the identity. Comparing
    # an unfolded request against the folded key that comes back rejected the
    # exchange for a spelling -- after the server had minted the pinned
    # credential, retired what it supersedes and dated the legacy one. The
    # one-time secret was dropped and every retry failed identically, so the
    # robot ran out its grace period without ever adopting (raisin_master#109).
    key = (node_key or "").strip().lower()
    platform_name = (platform or "").strip()
    identity = (hardware_id or "").strip().lower()
    if not key or not platform_name or not identity:
        return ExchangedCredential(
            detail=(
                "credential exchange requires a node key, platform and durable "
                "hardware identity"
            )
        )

    payload, outcome = _robot_post(
        "robots/me/credentials/exchange",
        {
            "nodes": [
                {
                    "nodeKey": key,
                    "platform": platform_name,
                    "hardwareId": identity,
                }
            ]
        },
    )
    if payload is None:
        return ExchangedCredential(**outcome)

    credentials = payload.get("credentials")
    if not isinstance(credentials, list) or len(credentials) != 1:
        return ExchangedCredential(
            **outcome,
            detail=(
                "the OTA server accepted credential exchange but did not return "
                "exactly one node credential; the credential in use is unchanged"
            ),
        )
    credential = credentials[0]
    if not isinstance(credential, dict):
        credential = {}
    returned_key = _response_optional_string(credential.get("nodeKey"))
    plain_key = _response_optional_string(credential.get("secret"))
    node_id = _response_optional_string(credential.get("nodeId"))
    credential_type = _response_optional_string(credential.get("type"))
    if (
        returned_key != key
        or credential_type != "api_key"
        or not plain_key
        or not node_id
    ):
        return ExchangedCredential(
            **outcome,
            detail=(
                "the OTA server accepted credential exchange but returned an "
                "unusable or mismatched node credential; the credential in use "
                "is unchanged"
            ),
        )

    return ExchangedCredential(
        node_key=returned_key,
        node_id=node_id,
        plain_key=plain_key,
        **outcome,
    )


def retire_superseded_credentials() -> RetiredCredentials:
    """Stop every other live credential for this node.

    Call it with the credential a rotation produced. Authenticating it is the
    proof the replacement works, so nothing else has to be sent — and a robot
    that could not write the replacement simply never gets here, leaving the old
    credential working.

    Idempotent, and worth knowing which way: it keeps the credential that made
    the call. Sent with the *old* one it retires the replacement and undoes the
    rotation, so an agent must call it with the key it just wrote.
    """
    payload, outcome = _robot_post("robots/me/credentials/retire-superseded")
    if payload is None:
        return RetiredCredentials(**outcome)

    return RetiredCredentials(
        retired=True,
        retired_key_ids=tuple(payload.get("retiredKeyIds") or ()),
        **outcome,
    )


#: Reasons that mean nothing was assigned, as opposed to something was and this
#: machine cannot act on it. Only the second kind is an instruction, and only an
#: instruction can be misunderstood — so only the second kind refuses.
#:
#: No reason at all belongs here, and an unrecognised one does not: a word this
#: client has not learned is still the server saying something, while a missing
#: field is a null target with nothing behind it. The agent draws the line in
#: the same place, and it has to be the same line — a server that stopped
#: sending the field would otherwise refuse the CLI on a robot whose agent was
#: calling the identical answer normal.
_MEANS_NOTHING_ASSIGNED = frozenset({"no_target", "unconfigured", None, ""})


def _unusable(reason: str) -> None:
    """The server answered and the answer cannot be acted on.

    Always raised, and caught immediately by `download_all_from_archive`, which
    is the only caller and the only place that knows whether anything else could
    follow. Raising here rather than returning a fourth kind of empty tuple
    keeps the reason attached to the thing that produced it — the reason is what
    the fleet is eventually told, and a reason reconstructed later is a reason
    that drifts.
    """
    raise OtaDesiredStateUnusable(reason)


def _give_up_on_the_assignment(unusable: "OtaDesiredStateUnusable"):
    """Raise, having first written down why — this is the last frame that knows.

    `install_command` catches this one frame up and turns it into a return
    value, and the terminal event is closed after that. Without the note the
    attempt reports `unknown` for the one failure whose cause was in hand all
    along.
    """
    # `ERROR_UNKNOWN`, not `ERROR_SERVER_ERROR`: that one is in the retryable
    # set, and an archive assigned for another platform answers the same way on
    # every attempt. It would also blame a server that answered correctly.
    note_install_failure("desired_state", ERROR_UNKNOWN, str(unusable))
    raise unusable


def _resolve_desired_state(platform_str: str) -> tuple:
    """Fold the server's desired state into an archive selection.

    Returns (halted, archive_name, archive_version, manifest). Name and version
    are None whenever the server has no usable opinion, leaving the caller's own
    selection untouched.

    `manifest` is the same `(packages, archive_id, version)` tuple
    `_fetch_archive_manifest` produces, built from `target.packages`. That field
    is what lets a robot install with its API key alone: the per-package
    download endpoint needs a packageId, and every manifest route is closed to a
    robot credential. A server that does not send it yields None here, and the
    caller falls back to the JWT route.
    """
    result = fetch_robot_desired_state()
    if result.unauthorized:
        # Said before it is raised, because the run may legitimately continue:
        # a person whose robot credential is broken can still install as
        # themselves, and should be told which of the two it was.
        print(f"⚠️ {result.detail} (HTTP {result.status}).")
        # Not "no opinion". The server answered, and the answer was no. Letting
        # that fall through is a silent downgrade to the user route on any
        # machine that has one — the install succeeds, attributed to a person,
        # and the credential stays broken because nothing ever failed.
        _unusable(result.detail or "the OTA server refused this robot credential")
    state = result.value
    if not state:
        return (False, None, None, None)

    if state.get("halt"):
        sources = ", ".join(state.get("haltSources") or []) or "an unknown scope"
        print(f"⛔ OTA installs are halted for this node by: {sources}.")
        return (True, None, None, None)

    target = state.get("target")
    if not isinstance(target, dict):
        reason = state.get("reason")
        if reason == "target_unresolved":
            detail = state.get("unresolvedDetail") or "no detail given"
            print(
                "⚠️ The OTA server has an archive assigned to this node but "
                f"could not resolve it: {detail}."
            )
        elif reason in _MEANS_NOTHING_ASSIGNED:
            # Say this plainly: an unassigned node is in a normal state, but
            # the legacy-route warnings that follow read as a broken
            # credential rather than as "nobody told this robot what to run".
            if reason == "unconfigured":
                print(
                    "ℹ️  This robot node is not configured on the OTA server "
                    "yet. Register it before assigning an archive; continuing "
                    "on the legacy route, which authenticates as a user."
                )
            else:
                print(
                    "ℹ️  No archive is assigned to this robot node yet. "
                    "Assign one on the OTA server to install as this robot; "
                    "continuing on the legacy route, which authenticates as a "
                    "user."
                )
            # And then do that, which the refusal below would not. Nothing was
            # assigned, so nothing was misunderstood: the sentence this raises
            # for is "you were told what to run and cannot use the answer", and
            # a node the fleet has no plan for was told nothing. Refusing here
            # made a normal state end the install as a reported failure, and
            # said the opposite of the line above it while doing so.
            return (False, None, None, None)
        else:
            # The server has more reasons than this client knows, and it gains
            # them faster than a fleet updates. A reason we cannot interpret is
            # still information — reporting it unrecognised is what keeps a new
            # server state from arriving as silence, which is how `unconfigured`
            # went unnoticed until a migration produced it.
            print(
                f"ℹ️  The OTA server reports no target for this node "
                f"(reason: {reason or 'none given'}), which this client does "
                f"not recognise. Nothing will be installed as this robot; a "
                f"user credential, if this machine has one, continues on the "
                f"legacy route."
            )
        # After the branch, not before it: each line above is what a caller with
        # a user credential does next, and it is accurate for them. The refusal
        # only bites where nothing can follow.
        _unusable(
            f"the OTA server has no usable target for this node "
            f"(reason: {reason or 'none given'})"
        )
        return (False, None, None, None)

    target_platform = _normalize_optional_string(target.get("platform"))
    if target_platform and target_platform != platform_str:
        print(
            f"⚠️ OTA desired state targets '{target_platform}' but this node "
            f"is '{platform_str}'. Ignoring it."
        )
        _unusable(
            f"the OTA server assigned an archive for '{target_platform}' but "
            f"this node is '{platform_str}'"
        )
        return (False, None, None, None)

    name = _normalize_optional_string(target.get("name"))
    version = _normalize_optional_string(target.get("version"))
    if not name or not version:
        _unusable("the OTA server assigned a target with no archive name or version")
        return (False, None, None, None)

    print(
        f"🛰️  OTA desired state ({state.get('reason')}): "
        f"{name} v{version} on {target_platform or platform_str}"
    )

    manifest = None
    packages = target.get("packages")
    archive_id = _normalize_optional_string(target.get("archiveId"))
    if isinstance(packages, list) and packages and archive_id:
        manifest = (packages, archive_id, version)

    return (False, name, version, manifest)


class ContentHashMismatch(Exception):
    """Downloaded bytes did not match the digest the server advertised."""


class ContentHashMissing(Exception):
    """A caller requiring integrity metadata received no advertised digest."""


class OtaDesiredStateUnusable(Exception):
    """The machine was told what to run and cannot use the answer.

    Raised for the same reason `OtaInstallHalted` is, and the sibling docstring
    below makes the argument: an instruction and an absence must not share a
    representation. Returning "no opinion" here let the caller continue down
    `archive_version > tag > legacy latest` and install something nobody
    assigned — or, on a machine with no user credential, fail with `No archive
    found`, which names neither the assignment nor why it was unusable.

    Only when a robot identity is configured. A person at a terminal who runs an
    install wants software, and the fleet's opinion is advisory to them; the
    fall-through is the right default for that caller and is unchanged.

    Raised here rather than returned as a flag, unlike a halt: this function is
    only reached when the caller pinned nothing, so there is no decision left
    for the caller to make.
    """


class OtaInstallHalted(Exception):
    """The OTA server told this node to stop installing.

    Raised rather than returned so no caller can mistake it for "no archive
    available" and go looking somewhere else. A halt is an instruction; an
    empty result is an absence, and the two must not share a representation.
    """


# Error codes from the server's install-event contract
# (docs/ota-install-event-contract.md). The server treats these as data and
# never branches on them — classification is the client's job, because the
# client is the only party that knows what actually happened.
ERROR_NETWORK = "network"
ERROR_TIMEOUT = "timeout"
ERROR_HASH_MISMATCH = "hash_mismatch"
ERROR_DISK_FULL = "disk_full"
ERROR_SERVER_ERROR = "server_error"
ERROR_UNKNOWN = "unknown"

# Retrying only helps when the cause is transient. A 4xx, a full disk or an
# unclassified failure will answer the same way on the next attempt.
_RETRYABLE_ERROR_CODES = frozenset(
    {ERROR_NETWORK, ERROR_TIMEOUT, ERROR_SERVER_ERROR, ERROR_HASH_MISMATCH}
)


def classify_download_error(exc: BaseException) -> str:
    """Map a download failure onto the install-event error taxonomy."""
    if isinstance(exc, ContentHashMismatch):
        return ERROR_HASH_MISMATCH
    # ConnectTimeout subclasses both Timeout and ConnectionError, so timeout
    # must be tested first to keep the more specific answer.
    if isinstance(exc, requests.Timeout):
        return ERROR_TIMEOUT
    if isinstance(exc, requests.ConnectionError):
        return ERROR_NETWORK
    if isinstance(exc, requests.HTTPError):
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if isinstance(status, int) and 500 <= status < 600:
            return ERROR_SERVER_ERROR
        return ERROR_UNKNOWN
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return ERROR_DISK_FULL
    return ERROR_UNKNOWN


def is_retryable_error_code(error_code: str) -> bool:
    """Whether backoff should spend another attempt on this failure."""
    return error_code in _RETRYABLE_ERROR_CODES


# Retry/backoff tuning. A synchronised fleet reboots together, so jitter is
# what keeps the retry burst from arriving in lockstep.
_BACKOFF_BASE_SECONDS = 1.0
_BACKOFF_MAX_SECONDS = 30.0
_MAX_DOWNLOAD_ATTEMPTS = 4
_ROBOT_BUSY_ATTEMPTS = 7
_ROBOT_RETRY_WAIT_SECONDS = 120.0
# A socket timeout alone permits a peer to drip data indefinitely.
_ROBOT_PROGRESS_SECONDS = 20.0
_ROBOT_PROGRESS_BYTES_PER_SECOND = 4096
_DOWNLOAD_CHUNK_BYTES = 8192


class _DownloadOutcome(Enum):
    COMPLETE = auto()
    RECONNECT_SLOW_BODY = auto()


# Partial downloads live beside the target under this suffix, never at the
# final path — the installer must never see a half-written archive.
_PART_SUFFIX = ".part"

# A partial nobody came back for is not worth resuming: the archive may have
# moved on, and nothing else ever removes it.
_PART_MAX_AGE_SECONDS = 24 * 60 * 60

# Refuse a download that would leave no room to unpack what it just fetched.
_DISK_HEADROOM_BYTES = 16 * 1024 * 1024


def _part_state_path(part_path: Path) -> Path:
    return part_path.with_name(part_path.name + ".json")


def _write_part_state(part_path: Path, content_hash: Optional[str]) -> None:
    """Record the digest a partial file belongs to, so a later process can resume."""
    if not content_hash:
        return
    try:
        _part_state_path(part_path).write_text(
            json.dumps({"contentHash": content_hash}), encoding="utf-8"
        )
    except OSError:
        pass


def _read_part_state(part_path: Path) -> Optional[str]:
    try:
        data = json.loads(_part_state_path(part_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    value = data.get("contentHash")
    return value if isinstance(value, str) and value else None


def _discard_part(part_path: Path) -> None:
    for path in (part_path, _part_state_path(part_path)):
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass


def _digest_of_prefix(path: Path, length: int):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        remaining = length
        while remaining > 0:
            chunk = f.read(min(8192, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest


def _content_range_start(response_headers) -> Optional[int]:
    """First byte offset of a 206 slice, per `Content-Range: bytes <s>-<e>/<t>`."""
    raw = response_headers.get("Content-Range")
    if not isinstance(raw, str):
        return None
    match = re.match(r"\s*bytes\s+(\d+)-", raw)
    return int(match.group(1)) if match else None


def _announced_body_length(response_headers) -> Optional[int]:
    """Bytes the server says this response body carries, if it says."""
    try:
        return int(response_headers.get("Content-Length"))
    except (TypeError, ValueError):
        return None


def _assert_disk_space(part_path: Path, response_headers) -> None:
    """Fail before writing rather than filling the disk and dying mid-stream."""
    incoming = _announced_body_length(response_headers)
    if incoming is None:
        return

    try:
        free = shutil.disk_usage(part_path.parent).free
    except OSError:
        return

    if free < incoming + _DISK_HEADROOM_BYTES:
        raise OSError(
            errno.ENOSPC,
            f"needs {incoming + _DISK_HEADROOM_BYTES} bytes, {free} free",
        )


def _attempt_download(
    url: str,
    part_path: Path,
    download_path: Path,
    headers: Optional[dict],
    params: Optional[dict],
    timeout: int,
    require_content_hash: bool = False,
    robot_package: bool = False,
    retry_slow_body: bool = False,
) -> _DownloadOutcome:
    """Complete the file or keep a slow partial for reconnection. Raise on failure."""
    known_hash = _read_part_state(part_path)
    try:
        existing = part_path.stat().st_size
    except OSError:
        existing = 0

    # A partial with no recorded digest cannot be validated after resuming, so
    # it is cheaper to discard it than to risk splicing two different objects.
    if existing and not known_hash:
        _discard_part(part_path)
        existing = 0

    if existing:
        try:
            age = time.time() - part_path.stat().st_mtime
        except OSError:
            age = 0
        if age > _PART_MAX_AGE_SECONDS:
            _discard_part(part_path)
            existing = 0

    request_headers = dict(headers or {})
    # Both checks that make a download trustworthy count decoded bytes: the
    # Content-Length comparison and the sha256 of the body. A proxy applying
    # transparent compression satisfies neither, and a resumed `Range` against a
    # re-compressed body splices two different objects together. Nothing in
    # front of this server compresses today; asking costs one header.
    request_headers.setdefault("Accept-Encoding", "identity")
    if existing:
        request_headers["Range"] = f"bytes={existing}-"
        request_headers["If-Range"] = f'"{known_hash}"'

    part_path.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(
        url, headers=request_headers, params=params, stream=True, timeout=timeout
    ) as resp:
        # 416 answers a Range we should not have asked for: the partial is
        # already the whole object — a crash between the digest check and the
        # rename leaves exactly that — or longer than the server's copy. It is
        # our request that was wrong, not the server that is unwell, so it
        # classifies as `unknown` and is never retried. Start over now rather
        # than spending an attempt, or the package fails identically on every
        # run until the partial ages out.
        if resp.status_code == 416 and existing:
            _discard_part(part_path)
            # `existing` is 0 on the way back in, so no Range is sent and this
            # branch cannot be taken again.
            return _attempt_download(
                url, part_path, download_path, headers, params, timeout,
                require_content_hash, robot_package=robot_package,
                retry_slow_body=retry_slow_body,
            )
        resp.raise_for_status()

        # A 200 in response to a Range request means the object changed and the
        # server is sending the whole thing — the partial is now garbage.
        resume_from = existing
        if resume_from and resp.status_code != 206:
            _discard_part(part_path)
            resume_from = 0

        # A slice that does not begin where we asked would be appended at the
        # wrong offset; the hash check catches it only after the whole body has
        # been written, and blames the wrong thing.
        if resume_from:
            start = _content_range_start(resp.headers)
            if start != resume_from and (robot_package or start is not None):
                _discard_part(part_path)
                raise requests.ConnectionError(
                    f"server resumed at byte {start}, expected {resume_from}"
                )

        expected = _expected_content_hash(resp.headers)
        if robot_package and resume_from:
            if not expected:
                _discard_part(part_path)
                raise ContentHashMissing("no digest on resumed robot response")
            if expected != known_hash:
                _discard_part(part_path)
                raise ContentHashMismatch("digest changed on resumed robot response")
        if not expected:
            if require_content_hash:
                _discard_part(part_path)
                raise ContentHashMissing(
                    f"server sent no content hash for '{download_path.name}'"
                )
            print(
                f"⚠️ OTA server sent no content hash for "
                f"'{download_path.name}'; download integrity was not verified."
            )
        _assert_disk_space(part_path, resp.headers)
        _write_part_state(part_path, expected)

        digest = (
            _digest_of_prefix(part_path, resume_from)
            if resume_from
            else hashlib.sha256()
        )
        received = 0
        announced = _announced_body_length(resp.headers)
        # Only interrupt a resumable robot body. Count this response alone,
        # after hashing the saved prefix. The final chunk always gets verified.
        monitor = (
            retry_slow_body
            and robot_package
            and bool(expected)
            and resp.headers.get("Accept-Ranges", "").strip().lower() != "none"
        )
        window_start = time.monotonic() if monitor else 0.0
        window_start_bytes = 0
        with open(part_path, "ab" if resume_from else "wb") as f:
            for chunk in resp.iter_content(chunk_size=_DOWNLOAD_CHUNK_BYTES):
                digest.update(chunk)
                received += len(chunk)
                f.write(chunk)
                if monitor and announced is not None and received < announced:
                    now = time.monotonic()
                    elapsed = now - window_start
                    if elapsed >= _ROBOT_PROGRESS_SECONDS:
                        # A read in flight can be one chunk short of the
                        # nominal rate even on a steady connection.
                        minimum = elapsed * _ROBOT_PROGRESS_BYTES_PER_SECOND
                        if received - window_start_bytes + _DOWNLOAD_CHUNK_BYTES < minimum:
                            return _DownloadOutcome.RECONNECT_SLOW_BODY
                        window_start, window_start_bytes = now, received

        # A connection cut cleanly between chunks raises nothing, so without
        # this a truncated body would be renamed into place whenever the server
        # sends no digest to check it against.
        if announced is not None and received < announced:
            raise requests.ConnectionError(
                f"incomplete body: got {received} of {announced} bytes"
            )

    if expected and digest.hexdigest() != expected:
        _discard_part(part_path)
        raise ContentHashMismatch(f"expected {expected}, got {digest.hexdigest()}")

    part_path.replace(download_path)
    _discard_part(part_path)
    return _DownloadOutcome.COMPLETE


def _download_backoff_limit(attempt: int) -> float:
    return min(_BACKOFF_BASE_SECONDS * 2**attempt, _BACKOFF_MAX_SECONDS)


def _can_retry_slow_body(
    *,
    retry_available: bool,
    attempt: int,
    max_attempts: int,
    wait_left: float,
) -> bool:
    """Only interrupt a live transfer if another attempt and its full backoff fit."""
    return (
        retry_available
        and attempt + 1 < min(max_attempts, _MAX_DOWNLOAD_ATTEMPTS)
        and wait_left >= _download_backoff_limit(attempt)
    )


def _download_backoff_seconds(attempt: int) -> float:
    window = _download_backoff_limit(attempt)
    return random.uniform(window / 2, window)


def _download_to_path(
    url: str,
    download_path: Path,
    headers: Optional[dict] = None,
    params: Optional[dict] = None,
    error_context: str = "",
    max_attempts: int = _MAX_DOWNLOAD_ATTEMPTS,
    timeout: int = 60,
    require_content_hash: bool = False,
    robot_package: bool = False,
) -> tuple:
    """Download to `download_path` with resume, verification and bounded retry.

    `robot_package` selects the resume and retry rules for the robot-authenticated
    package endpoint. Only that path can reconnect once for slow progress.

    Returns `(ok, error_code)`; `error_code` is None on success and otherwise a
    member of the install-event taxonomy, ready to attach to a failed event.
    """
    part_path = download_path.with_name(download_path.name + _PART_SUFFIX)
    context = f" for '{error_context}'" if error_context else ""
    error_code = ERROR_UNKNOWN
    reason = "no download attempts available"
    wait_left = _ROBOT_RETRY_WAIT_SECONDS
    slow_body_retry_available = robot_package

    for attempt in range(max_attempts):
        try:
            outcome = _attempt_download(
                url, part_path, download_path, headers, params, timeout,
                require_content_hash, robot_package=robot_package,
                retry_slow_body=_can_retry_slow_body(
                    retry_available=slow_body_retry_available,
                    attempt=attempt,
                    max_attempts=max_attempts,
                    wait_left=wait_left,
                ),
            )
        except (
            requests.RequestException,
            OSError,
            ContentHashMismatch,
            ContentHashMissing,
        ) as e:
            # iter_content can raise before we reach the short-body length
            # check, even on a fixed-length response. Use the same bounded
            # network retry and the partial file already saved by the robot.
            if robot_package and isinstance(e, requests.ChunkedEncodingError):
                error_code = ERROR_NETWORK
            else:
                error_code = classify_download_error(e)
            reason = f"[{error_code}]: {e}"

            if attempt == max_attempts - 1:
                break
            response = getattr(e, "response", None)
            if (robot_package and isinstance(e, requests.HTTPError)
                    and getattr(response, "status_code", None) in (429, 503)):
                # Give other robots time to finish. Never shorten a server wait
                # to fit the remaining budget, or retry the whole archive.
                floor = max(_retry_after_seconds(response) or 0,
                            min(4.0 * 2**attempt, _BACKOFF_MAX_SECONDS))
                if floor > wait_left:
                    break
                delay = random.uniform(floor, min(floor * 1.15, wait_left))
            else:
                if not is_retryable_error_code(error_code):
                    break
                if robot_package and attempt + 1 >= _MAX_DOWNLOAD_ATTEMPTS:
                    break
                delay = _download_backoff_seconds(attempt)
            if robot_package and delay > wait_left:
                break
        else:
            if outcome is _DownloadOutcome.COMPLETE:
                return (True, None)
            # Keep the next connection even on a consistently slow link.
            # A real interruption can still use the remaining network retries.
            slow_body_retry_available = False
            reason = "slow robot package transfer"
            delay = _download_backoff_seconds(attempt)

        if robot_package:
            wait_left -= delay
        print(
            f"OTA download{context} {reason}, retrying in {delay:.1f}s "
            f"({attempt + 2}/{max_attempts})"
        )
        time.sleep(delay)

    print(f"⚠️ OTA download failed{context} {reason}")
    return (False, error_code)


def _expected_content_hash(response_headers) -> Optional[str]:
    """Extract the sha256 the server claims for a download body.

    The by-key endpoints send the blob digest as `X-Content-Hash` and reuse it
    as the ETag, so fall back to the ETag when the explicit header is absent.
    """
    for header in ("X-Content-Hash", "ETag"):
        raw = response_headers.get(header)
        if not isinstance(raw, str):
            continue
        candidate = raw.strip().removeprefix("W/").strip('"')
        candidate = candidate.removeprefix("sha256:").lower()
        if re.fullmatch(r"[a-f0-9]{64}", candidate):
            return candidate
    return None


def _stream_robot_package_download(
    package_id: str,
    package_name: str,
    archive_name: str,
    archive_version: str,
    platform_str: str,
    download_path: Path,
    headers: dict,
) -> tuple:
    """Download a package through the robot-authenticated by-key endpoint."""
    base = get_ota_endpoint().rstrip("/")
    url = f"{base}/robots/me/archives/by-key/packages/{package_id}/download"
    params = {
        "name": archive_name,
        "platform": platform_str,
        "version": archive_version.lstrip("vV"),
    }
    return _download_to_path(
        url,
        download_path,
        headers=headers,
        params=params,
        error_context=package_name,
        max_attempts=_ROBOT_BUSY_ATTEMPTS,
        robot_package=True,
    )


def _download_package_blob(
    archive_id: str,
    package_id: str,
    package_name: str,
    download_path: Path,
    archive_name: Optional[str] = None,
    archive_version: Optional[str] = None,
    platform_str: Optional[str] = None,
    install_session_id: Optional[str] = None,
) -> tuple:
    """Download a single package blob from an archive.

    Returns (ok, error_code); error_code is None on success.
    """
    robot_headers = _robot_auth_headers(install_session_id)
    if robot_headers and archive_name and archive_version and platform_str:
        return _stream_robot_package_download(
            package_id=package_id,
            package_name=package_name,
            archive_name=archive_name,
            archive_version=archive_version,
            platform_str=platform_str,
            download_path=download_path,
            headers=robot_headers,
        )

    base = get_ota_endpoint().rstrip("/")
    url = f"{base}/archives/{archive_id}/packages/{package_id}/download"
    return _stream_download(url, download_path, package_name)


def _write_install_metadata(
    install_dir: Path, metadata: Optional[dict], *, strict: bool = False
) -> None:
    """Persist OTA install metadata next to the extracted package.

    This is written after extraction, so it does not affect the archive blob hash.
    Strict transactions require persistence before package activation.
    """
    if not metadata:
        return

    metadata_path = install_dir / _INSTALL_METADATA_FILE
    try:
        metadata_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"📝 Recorded OTA metadata: {metadata_path}")
    except OSError as e:
        if strict:
            raise
        print(
            f"⚠️ Failed to write OTA metadata for '{install_dir.absolute().as_posix()}': {e}"
        )


def _extract_and_read_deps(
    download_file: Path,
    staging: Path,
    install_dir: Path,
    package_name: str,
    version: str,
    install_metadata: Optional[dict] = None,
    strict: bool = False,
) -> Optional[dict]:
    """Extract downloaded package and read dependencies.

    `install_dir` is the package's place under the staged tree `staging`.
    Returns dict with 'version' and 'dependencies' on success, None on failure.
    """
    try:
        with zipfile.ZipFile(download_file, "r") as zip_ref:
            checked_members(zip_ref)
            # Remove, never overwrite: the staged tree shares inodes with the live one.
            install_tree.replace_package_dir(staging, install_dir)
            zip_ref.extractall(install_dir)
            restore_modes(zip_ref, install_dir)
        download_file.unlink()
    except (zipfile.BadZipFile, OSError) as e:
        print(f"⚠️ Failed to extract OTA package '{package_name}': {e}")
        if download_file.exists():
            download_file.unlink()
        return None

    # Read dependencies from release.yaml. The file ships inside the package,
    # so it is not necessarily well formed: `safe_load` happily returns a str
    # or a list, and `or {}` does not catch either — the install then died on
    # AttributeError instead of installing.
    dependencies = []
    release_info = None
    release_yaml = install_dir / "release.yaml"
    if release_yaml.is_file():
        try:
            with open(release_yaml, "r") as f:
                release_info = yaml.safe_load(f)
        except (OSError, yaml.YAMLError) as e:
            print(f"⚠️ Could not read release.yaml for '{package_name}': {e}")
            release_info = None

        if isinstance(release_info, dict):
            declared = release_info.get("dependencies", [])
            if isinstance(declared, list):
                dependencies = declared
            elif declared:
                print(
                    f"⚠️ Ignoring malformed 'dependencies' in release.yaml for "
                    f"'{package_name}': expected a list."
                )
        elif release_info is not None:
            print(
                f"⚠️ Ignoring release.yaml for '{package_name}': expected a " "mapping."
            )

    if strict:
        from packaging.version import Version

        try:
            if not isinstance(release_info, dict):
                raise ValueError("a readable release.yaml mapping is required")
            if Version(str(release_info.get("version", ""))) != Version(str(version)):
                raise ValueError(
                    "release.yaml version does not match the selected OTA package"
                )
            declared = release_info.get("dependencies", [])
            if not isinstance(declared, list):
                raise ValueError("dependencies must be a list of package specifiers")
            for dependency in declared:
                match = _dependency_parts(dependency)
                if match is None or parse_version_specifier(match.group(2)) is None:
                    raise ValueError(f"invalid dependency specifier: {dependency!r}")
        except ValueError as error:
            print(f"❌ Invalid OTA metadata for '{package_name}': {error}.")
            return None

    _write_install_metadata(install_dir, install_metadata, strict=strict)
    action = "Prepared" if strict else "Successfully installed"
    print(f"✅ {action} '{package_name}=={version}' from OTA server.")

    result = {"version": version, "dependencies": dependencies}
    if install_metadata:
        result["otaMetadata"] = install_metadata
    return result


def _build_archive_install_metadata(
    package_name: str,
    package_id: str,
    package_tag: str,
    version: str,
    build_type: str,
    platform_str: str,
    archive_name: str,
    archive_id: str,
    actual_version: Optional[str],
    requested_archive_version: Optional[str],
    manifest_hash: Optional[str],
    blob_hash: Optional[str],
    install_session_id: Optional[str] = None,
) -> dict:
    """Build install metadata for archive-based OTA downloads."""
    return {
        "schemaVersion": 1,
        "source": "archive",
        "installedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "otaEndpoint": get_ota_endpoint(),
        "platform": platform_str,
        "buildType": build_type,
        "archiveName": archive_name,
        "archiveId": archive_id,
        "archiveVersion": actual_version,
        "requestedArchiveVersion": requested_archive_version,
        "installSessionId": install_session_id,
        "packageName": package_name,
        "packageId": package_id,
        "packageVersion": version,
        "packageTag": package_tag or f"v{version}",
        "manifestHash": manifest_hash,
        "blobHash": blob_hash,
    }


def manifest_hashes_by_package_id(packages: Optional[list]) -> dict:
    """Map packageId → manifestHash from an archive manifest package list."""
    hashes_by_id = {}
    for pkg in packages or []:
        if not isinstance(pkg, dict):
            continue
        pkg_id = str(pkg.get("packageId") or pkg.get("id") or "").strip()
        manifest_hash = str(pkg.get("manifestHash") or "").strip()
        if pkg_id and manifest_hash:
            hashes_by_id[pkg_id] = manifest_hash
    return hashes_by_id


def _snapshot_package_from_metadata(
    metadata: dict, manifest_hashes: Optional[dict] = None
) -> Optional[dict]:
    """Convert one ota-install.json document into a snapshot package item.

    `manifestHash` is required by the server for archive packages and must
    match the archive manifest exactly. Installs recorded before the field was
    written lack it, so recover it from the archive manifest rather than
    dropping the package: the server clears and replaces the node's whole
    package set on every snapshot, so an omission is recorded as "not
    installed" rather than "unknown".
    """
    package_id = str(metadata.get("packageId") or "").strip()
    package_name = str(metadata.get("packageName") or "").strip()
    version = str(metadata.get("packageVersion") or "").strip().lstrip("vV")
    manifest_hash = str(metadata.get("manifestHash") or "").strip()
    if not package_id or not package_name or not version:
        return None

    if not manifest_hash:
        manifest_hash = (manifest_hashes or {}).get(package_id, "")
        if manifest_hash:
            print(
                f"ℹ️  '{package_name}' has no recorded manifest hash; "
                "recovered it from the archive manifest for snapshot reporting."
            )

    if not manifest_hash:
        # Reporting it as a custom package is not an option: the server rejects
        # customPackages entries whose packageId is in the archive manifest.
        print(
            f"⚠️ Excluding '{package_name}=={version}' from the OTA software "
            "snapshot: no manifest hash on disk or in the archive manifest. "
            "The server will not show it as installed on this node."
        )
        return None

    return {
        "packageId": package_id,
        "packageName": package_name,
        "version": version,
        "manifestHash": manifest_hash,
    }


def _collect_archive_snapshot_packages(
    install_base_path: Path,
    archive_id: str,
    platform_str: str,
    build_type: str,
    manifest_hashes: Optional[dict] = None,
) -> list:
    """Collect currently installed package metadata for an archive."""
    metadata_pattern = f"*/*/*/*/{build_type}/{_INSTALL_METADATA_FILE}"
    packages_by_id = {}
    for metadata_path in sorted(install_base_path.glob(metadata_pattern)):
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if not isinstance(metadata, dict):
                continue
        except (OSError, ValueError):
            continue

        if metadata.get("source") != "archive":
            continue
        if metadata.get("archiveId") != archive_id:
            continue
        if metadata.get("platform") != platform_str:
            continue
        if metadata.get("buildType") != build_type:
            continue

        package = _snapshot_package_from_metadata(metadata, manifest_hashes)
        if package:
            packages_by_id[package["packageId"]] = package

    return list(packages_by_id.values())


def report_software_snapshot(
    archive_id: str,
    archive_name: Optional[str],
    archive_version: Optional[str],
    platform_str: str,
    packages: list,
    install_session_id: Optional[str] = None,
) -> bool:
    """Report the robot's installed software snapshot to the OTA server."""
    if not packages:
        return False

    headers = _robot_auth_headers(install_session_id)
    if not headers:
        return False

    session_id = install_session_id or get_install_session_id()
    payload = {
        "archiveId": archive_id,
        "archivePackages": packages,
        "installSessionId": session_id,
        "clientVersion": _client_version(),
    }
    if archive_name:
        payload["name"] = archive_name
    if archive_version:
        payload["version"] = archive_version.lstrip("vV")
    if platform_str:
        payload["platform"] = platform_str

    request_headers = dict(headers)
    request_headers["Content-Type"] = "application/json"
    base = get_ota_endpoint().rstrip("/")
    try:
        resp = requests.post(
            f"{base}/robots/me/software-snapshot",
            headers=request_headers,
            json=payload,
            timeout=10,
        )
        if resp.status_code in (401, 403):
            # This endpoint sits behind `inventory:report`, a different scope
            # from the poll (`ota:pull`) and the event flush (`ota:report`). A
            # credential missing only that one polls fine and installs fine, and
            # fails here -- and nothing about this failure reaches the server,
            # so it keeps showing the node on its previous version. The fleet
            # then reads a converged node as permanently behind, and this line
            # is the only clue anyone gets. `403 Client Error` is not a clue.
            print(
                "⚠️ Failed to report OTA software snapshot: "
                f"{_robot_auth_refusal_detail(resp)}"
            )
            return False
        resp.raise_for_status()
        return True
    except requests.RequestException as e:
        print(f"⚠️ Failed to report OTA software snapshot: {e}")
        return False


def _queue_snapshot_report(
    install_base_path: Path,
    archive_id: str,
    archive_name: str,
    archive_version: Optional[str],
    platform_str: str,
    build_type: str,
    install_session_id: str,
    manifest_hashes: Optional[dict] = None,
) -> None:
    key = (archive_id, platform_str, build_type, install_session_id)
    pending = _pending_snapshot_reports.get(key)
    # Successive single-package installs each contribute the slice of the
    # archive manifest they resolved; keep the union so the deferred report can
    # still backfill hashes for packages installed earlier in this process.
    merged_hashes = dict(pending["manifest_hashes"]) if pending else {}
    merged_hashes.update(manifest_hashes or {})
    _pending_snapshot_reports[key] = {
        "install_base_path": install_base_path,
        "archive_id": archive_id,
        "archive_name": archive_name,
        "archive_version": archive_version,
        "platform_str": platform_str,
        "build_type": build_type,
        "install_session_id": install_session_id,
        "manifest_hashes": merged_hashes,
    }


def flush_pending_snapshot_reports() -> None:
    reports = list(_pending_snapshot_reports.values())
    _pending_snapshot_reports.clear()
    for report in reports:
        _report_snapshot_from_install_metadata(**report)


def _report_snapshot_from_install_metadata(
    install_base_path: Path,
    archive_id: str,
    archive_name: str,
    archive_version: Optional[str],
    platform_str: str,
    build_type: str,
    install_session_id: str,
    manifest_hashes: Optional[dict] = None,
) -> bool:
    packages = _collect_archive_snapshot_packages(
        install_base_path=install_base_path,
        archive_id=archive_id,
        platform_str=platform_str,
        build_type=build_type,
        manifest_hashes=manifest_hashes,
    )
    if not packages:
        return False

    if report_software_snapshot(
        archive_id=archive_id,
        archive_name=archive_name,
        archive_version=archive_version,
        platform_str=platform_str,
        packages=packages,
        install_session_id=install_session_id,
    ):
        print(
            "🛰️  Reported OTA software snapshot "
            f"({len(packages)} packages, session {install_session_id})."
        )
        return True
    return False


def _ota_zip_path(cache_dir: Optional[Path], name: str, key: str) -> Path:
    """Calculate a ZIP path without creating directories or granting isolation."""
    cache = _ctx().workspace / "install" if cache_dir is None else Path(cache_dir)
    return cache / f"{name}-ota-{key}.zip"


class PackageInstallTransaction:
    """One staged tree and one commit for a package dependency closure.

    Staging is lazy: retaining sources or binaries creates no version unless
    archive metadata needs refreshing. Downloaded ZIPs supply dependencies;
    unpacking never changes the live tree. Snapshots are queued after commit.
    The caller holds the workspace install-state lock.

    download_cache_dir selects where this transaction downloads ZIPs and their
    partial/state companions. None retains the configured workspace/install.
    The directory is caller-controlled, not a security boundary; callers must
    supply an exclusively owned stable path for private preparation. Files are
    created lazily by the existing transport, with no fallback on failure.
    Completed ZIPs are consumed by extraction; interrupted partials are retained
    for resume. Context, credentials and install_base_path are not redirected.
    """

    def __init__(
        self,
        install_base_path: Path,
        *,
        upgrade: bool = False,
        download_cache_dir: Optional[Path] = None,
    ):
        # Cache only within this install attempt. A later command must observe
        # a moved tag or a newly published archive, even in the same process.
        _archive_cache.clear()
        self.install_base_path = Path(install_base_path)
        self.download_cache_dir = (
            Path(download_cache_dir) if download_cache_dir is not None else None
        )
        self.release = install_tree.release_for(self.install_base_path)
        self.staging = None
        self.version = None
        self.committed = False
        self.packages = {}
        self.metadata_packages = {}
        self.selected_packages = {}
        self.resolved_sources = set()
        self.reports = {}
        self.upgrade = upgrade
        self.selected_archive = None
        self.selected_archive_name = None
        self.archive_roots = set()
        self.archive_prepared = False

    def __enter__(self):
        return self

    def __exit__(self, _kind, _error, _traceback):
        if self.staging is not None and not self.committed:
            install_tree.discard_staging(self.release, self.version)
        return False

    @property
    def package_base(self) -> Path:
        return self.staging if self.staging is not None else self.install_base_path

    def stage(self, version: Optional[str] = None) -> Path:
        if self.staging is None:
            if self.install_base_path.name != "install":
                raise InstallTreeUnusable(
                    "a package transaction requires a release/install path"
                )
            if self.install_base_path.is_symlink() and not install_tree._is_our_link(
                self.install_base_path
            ):
                raise InstallTreeUnusable(
                    "release/install points outside release/versions; move the "
                    "whole release directory to use versioned package installs"
                )
            repaired = install_tree.ensure_tree(self.release)
            if repaired:
                print(f"🔧 {repaired}")
            self.version = version or "packages"
            self.staging = install_tree.stage_version(self.release, self.version)
            print(
                f"📦 Preparing packages in '{self.staging}'; the live tree is unchanged."
            )
        return self.staging

    def record_package(self, name: str, build_type: str) -> None:
        self.packages.setdefault(build_type, set()).add(name)

    def record_archive(self, **report) -> None:
        key = (report["archive_id"], report["platform_str"], report["build_type"])
        previous = self.reports.get(key)
        if previous:
            report["manifest_hashes"] = {
                **previous["manifest_hashes"],
                **report["manifest_hashes"],
            }
        self.reports[key] = report

    def commit(self, *, source_packages=None) -> bool:
        sources = self.resolved_sources if source_packages is None else source_packages
        build_types = self.packages.keys() | self.metadata_packages.keys()
        build_types.update(self.selected_packages)
        for build_type in build_types:
            names = self.packages.get(build_type, set()) | self.metadata_packages.get(
                build_type, set()
            )
            # Only selected packages and their dependencies trigger a check. Setup may
            # still use any active checkout as the other half of a core/app pair.
            selected = names | self.selected_packages.get(build_type, set())
            error = _logging_compatibility_error(
                self.package_base, selected, build_type, sources
            )
            # The CLI resolves dependencies before passing its active sources.
            # Direct downloads and cached providers shadowed by sources need a separate check.
            binaries = names | (selected - sources)
            # A source checkout can also hide a cached consumer of an updated library.
            check_cache = not _BINARY_RUNTIME.isdisjoint(sources) or (
                not _BINARY_RUNTIME.isdisjoint(names)
                and any(_ctx().package_dir(self.package_base, name, build_type).is_dir()
                        for name in sources)
            )
            if not error and binaries and (source_packages is None or check_cache):
                error = _binary_logging_error(
                    self.package_base, build_type, binaries, names, source_packages=sources
                )
                if error and check_cache:
                    error = f"Cached binaries are incompatible. {error}"
            if error:
                note_install_failure("unpack", "unpack_failed", error)
                print(f"❌ {error}")
                return False
            if not names:
                continue
            broken = _unusable_packages(self.staging, names, build_type)
            if broken:
                note_install_failure(
                    "unpack", "unpack_failed", f"unusable packages: {', '.join(broken)}"
                )
                print(f"❌ Staged packages are unusable: {', '.join(broken)}.")
                return False
        if self.staging is None:
            return True
        committed = install_tree.commit_version(self.release, self.version)
        if committed is None:
            note_install_failure("unpack", ERROR_UNKNOWN, "package tree commit failed")
            print(
                "❌ Could not switch release/install; the previous tree remains active."
            )
            return False
        self.committed = True
        print(
            f"🔀 Switched release/install to '{committed}'; the previous version is retained."
        )
        for report in self.reports.values():
            _queue_snapshot_report(install_base_path=self.install_base_path, **report)
        try:
            install_tree.prune_versions(self.release, keep=_version_retention())
        except OSError as error:
            print(
                f"⚠️ Packages were activated, but old versions could not be pruned: {error}."
            )
        return True


def download_package(
    package_name: str,
    spec_str: str,
    build_type: str,
    install_base_path: Path,
    archive_version: Optional[str] = None,
    archive_name: Optional[str] = None,
    tag: Optional[str] = "stable",
    *,
    transaction: Optional[PackageInstallTransaction] = None,
) -> Optional[dict]:
    """Fetch a package into a shared transaction, or commit it independently.

    A dependency resolver passes one transaction for the entire closure and
    commits after every requirement succeeds. Independent callers receive the
    same versioned-tree protection for the single package they request.
    """
    if transaction is not None:
        return _download_package(
            package_name,
            spec_str,
            build_type,
            install_base_path,
            archive_version,
            archive_name,
            tag,
            transaction,
        )
    with PackageInstallTransaction(install_base_path) as transaction:
        result = _download_package(
            package_name,
            spec_str,
            build_type,
            install_base_path,
            archive_version,
            archive_name,
            tag,
            transaction,
        )
        return result if result and transaction.commit() else None


def _download_package(
    package_name: str,
    spec_str: str,
    build_type: str,
    install_base_path: Path,
    archive_version: Optional[str],
    archive_name: Optional[str],
    tag: Optional[str],
    transaction: PackageInstallTransaction,
) -> Optional[dict]:
    """Download a single package from the OTA server's archive.

    Looks up the package in the archive manifest for the current platform,
    checks version compatibility, downloads and extracts to install_base_path.

    Args:
        package_name: Name of the package to download.
        spec_str: Version specifier string (e.g. ">=1.0", "==1.1.0", "" for any).
        build_type: "debug" or "release".
        install_base_path: Path to release/install/ directory.
        archive_version: Optional specific archive version (e.g., 'v2024.01').
            When set, takes precedence over `tag`.
        archive_name: Optional archive base name override. If set, this takes
            precedence over RAISIN_ARCHIVE_NAME.
        tag: Tag name to resolve (default 'stable'). When set and
            `archive_version` is None, the archive is fetched via the tag.
            Pass None to fall back to legacy latest-by-time selection.

    Returns:
        dict with 'version' and 'dependencies' on success, None on failure.
    """
    from packaging.version import parse as parse_version, InvalidVersion

    platform_str = _ctx().platform
    archive_name = transaction.selected_archive_name or get_archive_name(
        build_type, archive_name
    )

    # Selection priority mirrors download_all_from_archive:
    # archive_version > tag > legacy latest-by-time.
    if transaction.selected_archive is not None:
        manifest = transaction.selected_archive
    elif archive_version:
        manifest = _fetch_archive_manifest(archive_name, platform_str, archive_version)
    elif tag:
        manifest = _fetch_archive_with_stable_fallback(archive_name, platform_str, tag)
        if manifest is None:
            # Neither the requested tag nor 'stable' resolved on OTA. There is
            # nowhere else to look, so say what was missing rather than
            # promising another attempt.
            print(
                f"❌ No OTA archive found for '{archive_name}' on {platform_str} "
                f"with tag '{tag}' or 'stable'."
            )
            return None
    else:
        manifest = _fetch_archive_manifest(archive_name, platform_str, None)

    if manifest is None:
        return None

    packages, archive_id, actual_version = manifest
    if not archive_id:
        return None
    if not isinstance(packages, list) or any(
        not isinstance(pkg, dict) for pkg in packages
    ):
        print("❌ Invalid OTA archive package list; nothing was installed.")
        return None
    transaction.selected_archive = manifest
    transaction.selected_archive_name = archive_name

    # Parse version specifier
    spec = parse_version_specifier(spec_str)
    if spec is None:
        return None

    safe_component(package_name, "package name")
    install_session_id = get_install_session_id()
    prefetched = {}

    def fetch_candidate(pkg, label, version=None):
        package_id = pkg.get("packageId") or pkg.get("id")
        if not package_id:
            return None
        # An archive may omit tagName or use an alias. Its immutable ZIP is
        # then the version authority; never substitute 0.0.0 for an unknown.
        key = version or hashlib.sha256(str(pkg).encode()).hexdigest()[:16]
        path = _ota_zip_path(transaction.download_cache_dir, package_name, key)
        record_install_event(
            "started",
            archive_id=archive_id,
            archive_name=archive_name,
            archive_version=actual_version,
            platform=platform_str,
            install_session_id=install_session_id,
        )
        print(f"⬇️  Downloading '{package_name}' {label} from OTA server...")
        ok, error = _download_package_blob(
            archive_id,
            package_id,
            package_name,
            path,
            archive_name=archive_name,
            archive_version=actual_version,
            platform_str=platform_str,
            install_session_id=install_session_id,
        )
        if not ok:
            note_install_failure(
                "download", error, f"download of '{package_name}' failed"
            )
            return None
        prefetched[id(pkg)] = path
        return path

    # Find the best candidate. Jenkins archives usually record tagName, but
    # the public archive contract makes it optional and omits blobHash.
    best_pkg = None
    best_version = None
    available_versions = []
    for pkg in packages:
        name = pkg.get("packageName") or pkg.get("name", "")
        if name != package_name:
            continue
        tag = pkg.get("tagName") or pkg.get("version", "")
        if not isinstance(tag, str):
            continue
        pkg_version_str = tag.lstrip("vV") if tag else ""
        try:
            pkg_version = parse_version(pkg_version_str)
        except InvalidVersion:
            installed = (
                _read_compatible_installed_package(
                    _ctx().package_dir(
                        transaction.package_base, package_name, build_type
                    ),
                    SpecifierSet(),
                )
                if transaction.upgrade
                else None
            )
            if installed and _matches_archive_content(installed[2], pkg):
                pkg_version = installed[0]
            else:
                path = fetch_candidate(pkg, "to read its ZIP-declared version")
                if path is None:
                    return None
                version = _read_zip_package_version(path, package_name)
                if version is None:
                    return None
                pkg_version = parse_version(version)
                print(
                    f"ℹ️ Archive has no version tag for '{package_name}'; "
                    f"using ZIP release.yaml version '{version}'."
                )
        available_versions.append(pkg_version)
        if spec.contains(pkg_version):
            if best_version is None or pkg_version > best_version:
                best_version = pkg_version
                best_pkg = pkg

    if not best_pkg:
        if transaction.upgrade and available_versions:
            installed = _read_compatible_installed_package(
                _ctx().package_dir(transaction.package_base, package_name, build_type),
                spec,
            )
            if installed is not None:
                print(
                    f"✅ Keeping installed '{package_name}=={installed[0]}': "
                    f"the selected OTA archive has no update satisfying '{spec}'. "
                    "OTA lookup completed; download skipped."
                )
                return {"version": str(installed[0]), "dependencies": installed[1]}
        return None

    # Download the package
    pkg_id = best_pkg.get("packageId") or best_pkg.get("id")
    if not pkg_id:
        return None
    tag = best_pkg.get("tagName") or best_pkg.get("version", "")
    version = str(best_version)

    if transaction.upgrade:
        installed = _read_compatible_installed_package(
            _ctx().package_dir(transaction.package_base, package_name, build_type),
            spec,
        )
        if installed is not None:
            installed_version, dependencies, metadata = installed
            if installed_version > best_version or (
                installed_version == best_version
                and _matches_archive_content(metadata, best_pkg)
            ):
                reason = (
                    "already newer than the selected OTA package"
                    if installed_version > best_version
                    else "already matches the selected OTA content hashes"
                )
                if (
                    installed_version == best_version
                    and metadata.get("archiveId") != archive_id
                ):
                    refreshed = _build_archive_install_metadata(
                        package_name=package_name,
                        package_id=pkg_id,
                        package_tag=tag,
                        version=version,
                        build_type=build_type,
                        platform_str=platform_str,
                        archive_name=archive_name,
                        archive_id=archive_id,
                        actual_version=actual_version,
                        requested_archive_version=archive_version,
                        manifest_hash=best_pkg.get("manifestHash"),
                        blob_hash=metadata["blobHash"],
                        install_session_id=install_session_id,
                    )
                    if metadata.get("installedAt"):
                        refreshed["installedAt"] = metadata["installedAt"]
                    directory = _ctx().package_dir(
                        transaction.stage(actual_version), package_name, build_type
                    )
                    # Staging hardlinks unchanged files to the previous tree.
                    # Replace the metadata inode so a failed closure cannot
                    # mutate the active or retained generation.
                    temporary = directory / (
                        ".ota-install-" + uuid.uuid4().hex + ".tmp"
                    )
                    try:
                        temporary.write_text(
                            json.dumps(refreshed, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8",
                        )
                        os.replace(temporary, directory / _INSTALL_METADATA_FILE)
                    finally:
                        temporary.unlink(missing_ok=True)
                    transaction.metadata_packages.setdefault(build_type, set()).add(
                        package_name
                    )
                    transaction.record_archive(
                        archive_id=archive_id,
                        archive_name=archive_name,
                        archive_version=actual_version,
                        platform_str=platform_str,
                        build_type=build_type,
                        install_session_id=install_session_id,
                        manifest_hashes=manifest_hashes_by_package_id(packages),
                    )
                    print(
                        f"📝 Prepared archive metadata for reused '{package_name}': "
                        f"'{archive_name}' v{actual_version}; content unchanged."
                    )
                print(
                    f"✅ Keeping installed '{package_name}=={installed_version}': {reason}. "
                    "OTA lookup completed; download skipped."
                )
                return {"version": str(installed_version), "dependencies": dependencies}
        else:
            # A stricter requirement may force a lower candidate than a package
            # previously chosen in this run. Upgrade never silently downgrades.
            path = _ctx().package_dir(
                transaction.package_base, package_name, build_type
            )
            current = _read_compatible_installed_package(path, SpecifierSet())
            if current is not None and current[0] > best_version:
                print(
                    f"❌ Upgrading '{package_name}' would downgrade {current[0]} to {best_version} "
                    f"to satisfy '{spec}'. Use an explicit install to restore an older version."
                )
                return None

    download_file = prefetched.get(id(best_pkg)) or fetch_candidate(
        best_pkg, f"v{version}", version
    )
    if download_file is None:
        return None
    blob_hash = _digest_of_prefix(
        download_file, download_file.stat().st_size
    ).hexdigest()

    staging = transaction.stage(actual_version)
    install_dir = _ctx().package_dir(staging, package_name, build_type)

    install_metadata = _build_archive_install_metadata(
        package_name=package_name,
        package_id=pkg_id,
        package_tag=tag,
        version=version,
        build_type=build_type,
        platform_str=platform_str,
        archive_name=archive_name,
        archive_id=archive_id,
        actual_version=actual_version,
        requested_archive_version=archive_version,
        manifest_hash=best_pkg.get("manifestHash"),
        blob_hash=best_pkg.get("blobHash") or blob_hash,
        install_session_id=install_session_id,
    )

    result = _extract_and_read_deps(
        download_file,
        staging,
        install_dir,
        package_name,
        version,
        install_metadata=install_metadata,
        strict=True,
    )
    if not result:
        note_install_failure(
            "unpack", "unpack_failed", f"could not unpack '{package_name}'"
        )
    if result:
        transaction.record_package(package_name, build_type)
        transaction.record_archive(
            archive_id=archive_id,
            archive_name=archive_name,
            archive_version=actual_version,
            platform_str=platform_str,
            build_type=build_type,
            install_session_id=install_session_id,
            manifest_hashes=manifest_hashes_by_package_id(packages),
        )
    return result


def _matches_archive_content(metadata: dict, package: dict) -> bool:
    """A manifest is immutable and includes its blob digest in its content hash."""
    return bool(package.get("manifestHash")) and (
        metadata.get("manifestHash") == package["manifestHash"]
        and bool(metadata.get("blobHash"))
        and (not package.get("blobHash") or metadata["blobHash"] == package["blobHash"])
    )


def _read_zip_package_version(path: Path, package_name: str) -> Optional[str]:
    from packaging.version import Version

    try:
        with zipfile.ZipFile(path) as archive:
            info = yaml.safe_load(archive.read("release.yaml"))
        if not isinstance(info, dict):
            raise ValueError("release.yaml must contain a mapping")
        return str(Version(str(info.get("version", ""))))
    except (OSError, ValueError, KeyError, yaml.YAMLError, zipfile.BadZipFile) as error:
        print(f"❌ Cannot read the ZIP-declared version of '{package_name}': {error}.")
        return None


def _read_compatible_installed_package(path: Path, spec: SpecifierSet):
    """Read a reusable binary's dependency metadata for an upgrade comparison."""
    from packaging.version import Version

    try:
        info = yaml.safe_load((path / "release.yaml").read_text(encoding="utf-8"))
        if not isinstance(info, dict):
            return None
        version = Version(str(info.get("version", "")))
        dependencies = info.get("dependencies", [])
        if not spec.contains(version) or not isinstance(dependencies, list):
            return None
        for dependency in dependencies:
            match = _dependency_parts(dependency)
            if not match or parse_version_specifier(match.group(2)) is None:
                return None
        try:
            metadata = json.loads(
                (path / _INSTALL_METADATA_FILE).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            metadata = {}
        if isinstance(metadata, dict) and metadata.get("packageVersion"):
            try:
                same_version = Version(str(metadata["packageVersion"])) == version
            except ValueError:
                same_version = False
            if not same_version:
                # An edited local release.yaml cannot prove archive identity.
                metadata = {}
        return version, dependencies, metadata if isinstance(metadata, dict) else {}
    except (OSError, ValueError, yaml.YAMLError):
        return None


def _drop_empty_parents(directory: Path, stop_at: Path) -> None:
    """Walk back up removing what is now empty, and stop at the first thing that is not.

    Removing a build leaves the platform components above it holding nothing.
    Nothing here reads those — every reader globs through to the build type —
    but a package directory that survives with no build under it says the
    package is installed to anyone who looks, and the shortest way to keep the
    tree honest is not to leave it.
    """
    while directory != stop_at and stop_at in directory.parents:
        try:
            directory.rmdir()
        except OSError:
            return
        directory = directory.parent


def _prune_packages_the_archive_dropped(
    staging: Path, keep: set, build_type: str
) -> None:
    """Remove archive-installed packages this archive does not name.

    Staging is cloned from the live tree so a version can be built without
    touching what is running, and the download loop only writes the packages the
    new archive lists. Without this, a package archive A had and archive B does
    not stayed installed after switching to B — on `LD_LIBRARY_PATH`, visible to
    `index` and `deploy_install_packages`, and reported in the snapshot as part
    of B. `stage_version` promises "one complete package tree"; it was the union
    of every archive the machine had ever run.

    Only packages carrying archive metadata. One a person installed by hand has
    none, nobody claimed it was part of this archive, and removing what someone
    put there is not this function's business. Unreadable metadata is left alone
    for the same reason: not knowing where a directory came from is not grounds
    for deleting it.

    The build, not the package directory above it. `package_dir` ends in the
    build type and `install.py` gives debug and release the same install base,
    so a package directory holds both — and the platform components in between
    mean it can also hold a tree carried over from another machine. This archive
    speaks for one build on one platform; the rest of that directory is not its
    to drop.

    Staging only, so nothing the machine is running changes — a failure after
    this still commits nothing.
    """
    dropped = []
    for entry in sorted(staging.iterdir()):
        if not entry.is_dir() or entry.name in keep:
            continue
        installed = _ctx().package_dir(staging, entry.name, build_type)
        try:
            recorded = json.loads(
                (installed / _INSTALL_METADATA_FILE).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            continue
        if isinstance(recorded, dict) and recorded.get("source") == "archive":
            shutil.rmtree(installed, ignore_errors=True)
            _drop_empty_parents(installed.parent, stop_at=staging)
            dropped.append(entry.name)

    if dropped:
        print(
            f"🧹 Removed {len(dropped)} package(s) this archive no longer "
            f"includes: {', '.join(dropped)}."
        )


def _session_for(archive_id: str) -> str:
    """The install session to report this archive under, retiring a stale one.

    A session is kept across a failed run on purpose, so a retry finishes the
    partial download instead of starting it again. What it must not survive is
    the node being given something else: the server pins a session to the first
    archive downloaded under it and refuses the rest, so a resumed session is
    not merely useless for a different archive — it is refused, on every
    package, until the session ages out a day later. Measured against a running
    server, the second archive answers 403 `is downloading a different archive`,
    which classifies as `unknown` and is therefore not even retried.

    A session that never said which archive it was for is left alone: an older
    client wrote none, and not knowing is not grounds for retiring one.
    """
    session_id = get_install_session_id()
    was = (_session_archive(session_id) or {}).get("archiveId")
    if not was or was == archive_id:
        return session_id

    print(
        "ℹ️  This node was assigned a different archive since the last install "
        "attempt; starting a new install session."
    )
    # Closed, not dropped. Its `started` already reached the server, and an
    # attempt with no terminal event stays in progress there forever.
    note_install_failure(
        "desired_state",
        ERROR_UNKNOWN,
        "abandoned: this node was assigned a different archive",
    )
    report_install_outcome(False)
    clear_install_session()
    return get_install_session_id()


@dataclass
class PreparedArchiveInstall:
    """An archive downloaded and staged, not yet switched to (`prepare_archive_install`).

    Holds what the switch needs. Valid while the staged generation it names is
    on disk and the caller still holds the install-state lock it prepared under;
    kept past that lock, ask `prepared_install_usable` before switching to it.
    """

    release: Path
    install_base_path: Path
    build_type: str
    staging: Path
    version: str
    archive_id: str
    archive_name: str
    platform_str: str
    install_session_id: Optional[str]
    event_context: dict
    packages: list
    requested: frozenset
    results: dict
    report_snapshot: bool
    #: The live generation the staged tree was cloned from, None if there was none.
    base: Optional[str] = None
    filtered: bool = False


def download_all_from_archive(
    build_type: str,
    install_base_path: Path,
    archive_version: Optional[str] = None,
    package_filter: Optional[list] = None,
    archive_name: Optional[str] = None,
    tag: Optional[str] = "stable",
    report_snapshot: bool = True,
    *,
    transaction: Optional[PackageInstallTransaction] = None,
    source_packages: Optional[set] = None,
    require_desired_state: bool = False,
    _defer_commit: bool = False,
) -> Union[dict, "PreparedArchiveInstall"]:
    """Download all packages from an archive.

    Args:
        build_type: "debug" or "release".
        install_base_path: Path to release/install/ directory.
        archive_version: Optional specific archive version (e.g., 'v2024.01').
            When set, takes precedence over `tag`.
        package_filter: Optional list of package names to download. If None,
            downloads all packages in the archive.
        archive_name: Optional archive base name override. If set, this takes
            precedence over RAISIN_ARCHIVE_NAME.
        tag: Tag name to resolve (default 'stable'). When set and
            `archive_version` is None, the archive is fetched via the tag
            and a missing tag aborts the install with a SystemExit.
            Pass None to fall back to legacy latest-by-time selection.
        report_snapshot: whether to tell the server what is installed once
            the switch is done. True is right for a caller whose work ends
            here: `commands/install.py` runs this and stops, so the switch
            *is* the final state and this is its only report.

            A caller with more to do should pass False and report when it is
            actually done. The OTA agent has eight steps after this one --
            dependencies, stop the node, deploy, build, start, health check --
            and rolls back when the last fails, so a snapshot sent here can
            describe a version the robot never runs. Measured on a robot:
            reported, and thirty-one seconds later the health check failed
            and the tree was rolled back. It reports at the end of its own
            cycle instead, reading the archive identity back out of the
            installed tree, which is after recovery and so describes what is
            actually there.

            Default True because taking the report away from a caller with no
            later moment is worse than sending it early to one that has.
        require_desired_state: Require a usable inline desired-state manifest,
            with no legacy tag/latest/user-manifest fallback. False preserves
            existing selection behavior. True conflicts with explicit or ambient
            archive pins (ValueError before tree repair); missing/unusable desired
            state raises OtaDesiredStateUnusable and halt remains OtaInstallHalted.
            Once selected, package validation/download/preparation failures keep
            their existing empty-dict result; they do not trigger fallback.
            This restricts selection, not writes: callers needing private
            preparation still supply a private install path and download cache.

    Returns:
        dict mapping package_name to {'version': str, 'dependencies': list}
        for successfully downloaded packages. Empty dict on complete failure.
    """
    if type(require_desired_state) is not bool:
        raise ValueError("require_desired_state must be a bool")
    if require_desired_state and archive_is_pinned(archive_name, archive_version):
        raise ValueError("desired-state-only selection cannot use archive pins")
    platform_str = _ctx().platform

    release = install_tree.release_for(install_base_path)
    repaired = install_tree.ensure_tree(release)
    if repaired:
        print(f"🔧 {repaired}")

    # An explicit name or version from the caller is a deliberate pin and
    # outranks whatever the fleet has assigned. Only ask the server what to run
    # when the caller expressed no preference.
    caller_pinned_archive = archive_is_pinned(archive_name, archive_version)
    archive_name = get_archive_name(build_type, archive_name)

    desired_manifest = None
    # Kept so the failure this machine reports is the one that actually
    # happened. An assignment that cannot be used is not "no archive found for
    # 'raisin-robot'", which is what the chain below says when it comes up
    # empty, and which names neither the assignment nor why it was unusable.
    unusable_desired_state = None
    if not caller_pinned_archive:
        try:
            halted, desired_name, desired_version, desired_manifest = (
                _resolve_desired_state(platform_str)
            )
        except OtaDesiredStateUnusable as unusable:
            if require_desired_state:
                raise
            # Not fatal on its own. A caller with a user credential can still
            # resolve an archive the ordinary way, and for a person at a
            # terminal that is the right default — they ran a command and want
            # software. It becomes fatal below only if nothing else answers,
            # which on a machine with no user credential is guaranteed: every
            # route past this point needs a JWT.
            halted, desired_name, desired_version = False, None, None
            unusable_desired_state = unusable
        if halted:
            raise OtaInstallHalted("the OTA server has halted installs for this node")
        if desired_name and desired_version:
            archive_name, archive_version = desired_name, desired_version

    if require_desired_state and not (
        desired_name and desired_version and desired_manifest
    ):
        print(
            "❌ A usable desired-state manifest is required; refusing legacy selection."
        )
        raise OtaDesiredStateUnusable("a usable desired-state manifest is required")

    # Selection priority: desired state > archive_version > tag > legacy latest.
    # The desired-state manifest comes first because it is the only route a
    # robot credential can read; everything below it needs a user token.
    if desired_manifest:
        manifest = desired_manifest
    elif archive_version:
        manifest = _fetch_archive_manifest(archive_name, platform_str, archive_version)
    elif tag:
        manifest = _fetch_archive_with_stable_fallback(archive_name, platform_str, tag)
        if manifest is None:
            # Neither the requested tag nor 'stable' resolved on OTA. There is
            # nowhere else to look; the caller reports the empty result.
            if unusable_desired_state:
                _give_up_on_the_assignment(unusable_desired_state)
            print(
                f"❌ No OTA archive found for '{archive_name}' on {platform_str} "
                f"with tag '{tag}' or 'stable'."
            )
            return {}
    else:
        manifest = _fetch_archive_manifest(archive_name, platform_str, None)

    if manifest is None:
        # The assignment is the better answer when there is one: it says what
        # this machine was told to run and why that could not happen, where the
        # line below names an archive nobody chose for it.
        if unusable_desired_state:
            _give_up_on_the_assignment(unusable_desired_state)
        print(f"⚠️ No archive found for '{archive_name}' on {platform_str}")
        return {}

    packages, archive_id, actual_version = manifest
    if not archive_id:
        return {}

    # The version names the directory this install commits into, and the
    # generation pattern needs a non-empty one. `None` produces a directory
    # called `0002-None` that `commit_version` can never resolve; an empty
    # string produces `0002-`, which the pattern cannot see at all, so the next
    # run stages into the same name. Neither can be committed or rolled back to.
    if not actual_version:
        print(
            f"⚠️ Archive '{archive_name}' came back without a version; "
            f"refusing to install an archive that cannot be named."
        )
        return {}

    if transaction is not None:
        # The developer CLI resolves ZIP-declared dependencies before one
        # shared commit. The agent's independent full-archive path below keeps
        # its deployment/health-check lifecycle and pruning policy.
        if not isinstance(packages, list) or any(
            not isinstance(pkg, dict) for pkg in packages
        ):
            print(
                "❌ Invalid OTA archive package list; refusing to prepare an incomplete archive."
            )
            return {}
        transaction.selected_archive = manifest
        transaction.selected_archive_name = archive_name
        names = [pkg.get("packageName") or pkg.get("name", "") for pkg in packages]
        if any(
            not isinstance(name, str)
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", name)
            for name in names
        ):
            print("❌ Invalid package name in the OTA archive; nothing was installed.")
            return {}
        transaction.archive_roots = set(names)
        if not transaction.archive_roots:
            print(
                f"❌ Archive '{archive_name}' v{actual_version} contains no packages."
            )
            return {}
        print(f"📦 Using archive: {archive_name} v{actual_version}")
        results = {}
        requested = transaction.archive_roots - set(source_packages or ())
        for name in sorted(requested):
            result = download_package(
                name,
                "",
                build_type,
                install_base_path,
                archive_version=archive_version,
                archive_name=archive_name,
                tag=tag,
                transaction=transaction,
            )
            if result:
                results[name] = result
        missing = sorted(requested - set(results))
        if missing:
            print(
                f"❌ Not activating archive '{archive_name}': missing packages {', '.join(missing)}."
            )
            return {}
        transaction.archive_prepared = True
        return results

    print(f"📦 Using archive: {archive_name} v{actual_version}")
    install_session_id = _session_for(archive_id)
    event_context = {
        "archive_id": archive_id,
        "archive_name": archive_name,
        "archive_version": actual_version,
        "platform": platform_str,
        "install_session_id": install_session_id,
    }
    record_install_event("started", **event_context)

    # Everything below lands in a staging tree cloned from the live one.
    # Nothing the robot runs changes until commit_version() moves the symlink.
    base = install_tree.current_generation(release)
    staging = install_tree.stage_version(release, actual_version)
    requested = (
        set(package_filter)
        if package_filter
        else {(pkg.get("packageName") or pkg.get("name", "")) for pkg in packages}
        - {""}
    )

    results = {}
    for pkg in packages:
        name = pkg.get("packageName") or pkg.get("name", "")
        if not name:
            continue
        if package_filter and name not in package_filter:
            continue

        pkg_id = pkg.get("packageId") or pkg.get("id")
        if not pkg_id:
            continue

        tag = pkg.get("tagName") or pkg.get("version", "")
        version = tag.lstrip("vV") if tag else "0.0.0"

        # _extract_and_read_deps removes this directory before unpacking, which
        # is what breaks the hardlink shared with the previous version.
        install_dir = _ctx().package_dir(staging, name, build_type)

        download_file = _ota_zip_path(None, name, version)

        print(f"⬇️  Downloading '{name}' v{version} from OTA server...")
        download_ok, _download_error = _download_package_blob(
            archive_id,
            pkg_id,
            name,
            download_file,
            archive_name=archive_name,
            archive_version=actual_version,
            platform_str=platform_str,
            install_session_id=install_session_id,
        )
        if not download_ok:
            note_install_failure(
                "download", _download_error, f"download of '{name}' failed"
            )
            continue

        install_metadata = _build_archive_install_metadata(
            package_name=name,
            package_id=pkg_id,
            package_tag=tag,
            version=version,
            build_type=build_type,
            platform_str=platform_str,
            archive_name=archive_name,
            archive_id=archive_id,
            actual_version=actual_version,
            requested_archive_version=archive_version,
            manifest_hash=pkg.get("manifestHash"),
            blob_hash=pkg.get("blobHash"),
            install_session_id=install_session_id,
        )

        result = _extract_and_read_deps(
            download_file,
            staging,
            install_dir,
            name,
            version,
            install_metadata=install_metadata,
        )
        if result:
            results[name] = result
        else:
            note_install_failure(
                "unpack", "unpack_failed", f"could not unpack '{name}'"
            )

    missing = sorted(requested - set(results))
    if missing:
        # A partial archive is not an installed archive: leave the previous
        # version live and report why, rather than committing something the
        # robot was never asked to run.
        print(
            f"⚠️ Not committing '{archive_name}' v{actual_version}: "
            f"{len(missing)} package(s) missing ({', '.join(missing[:3])}"
            f"{'…' if len(missing) > 3 else ''})."
        )
        install_tree.discard_staging(release, actual_version)
        note_install_failure(
            *(pending_install_failure() or ("unpack", "unpack_failed")),
            f"incomplete archive install: missing {', '.join(missing)}",
        )
        return {}

    # After the completeness check and before the commit: a tree that is not
    # going live is not worth tidying, and one that is must not carry a package
    # nobody asked for. Skipped for a filtered install, which is deliberately
    # partial — `--package` names what to refresh, not what the tree should
    # contain.
    if not package_filter:
        _prune_packages_the_archive_dropped(staging, requested, build_type)

    prepared = PreparedArchiveInstall(
        release=release,
        install_base_path=Path(install_base_path),
        build_type=build_type,
        staging=staging,
        version=actual_version,
        archive_id=archive_id,
        archive_name=archive_name,
        platform_str=platform_str,
        install_session_id=install_session_id,
        event_context=dict(event_context),
        packages=list(packages),
        requested=frozenset(requested),
        results=dict(results),
        report_snapshot=report_snapshot,
        base=base,
        filtered=bool(package_filter),
    )
    if _defer_commit:
        # Everything up to the switch is done and nothing the robot runs has
        # changed. The caller commits when it may take the robot
        # (`commit_prepared_install`), or discards (`discard_prepared_install`).
        return prepared
    return commit_prepared_install(prepared)


def _archive_logging_error(prepared: PreparedArchiveInstall) -> Optional[str]:
    """Check the staged runtime and the consumers affected by an archive switch."""
    staging = prepared.staging
    build = prepared.build_type
    requested = prepared.requested
    # A full replacement can remove a provider even if it is absent from the
    # manifest. A filtered install only replaces explicitly selected packages.
    changed = requested if prepared.filtered else requested | _BINARY_RUNTIME
    return _binary_logging_error(staging, build, requested, changed)


def _binary_logging_error(
    staging: Path, build: str, requested, changed, *, source_packages=frozenset()
) -> Optional[str]:
    """Validate binary requirements and the runtime pairs used by selected consumers."""
    affected = set(changed) | set(requested)
    try:
        consumers = set(requested)
        if not _BINARY_RUNTIME.isdisjoint(changed):
            consumers.update(
                entry.name for entry in staging.iterdir() if entry.is_dir()
            )
        versions = {}
        for consumer in sorted(consumers):
            path = _ctx().package_dir(staging, consumer, build) / "release.yaml"
            if not path.is_file():
                continue
            # Read the staged declaration directly. The legacy extractor treats
            # a non-list as empty, which can silently discard a version floor.
            info = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(info, dict):
                return f"Invalid release.yaml for {consumer}."
            dependencies = info.get("dependencies")
            if dependencies is None:
                continue
            if not isinstance(dependencies, list):
                return f"Invalid dependencies for {consumer}."
            for dependency in dependencies:
                match = _dependency_parts(dependency)
                if not match:
                    return f"Invalid dependency for {consumer}: {dependency!r}."
                if match[1] not in _BINARY_RUNTIME:
                    continue
                name, constraint = match.groups()
                if consumer not in requested and name not in changed:
                    continue
                if consumer in requested:
                    affected.add(name)
                if name not in versions:
                    directory = _ctx().package_dir(staging, name, build)
                    # A source-only provider is valid. An existing cached copy must also match.
                    if name in source_packages and not directory.exists():
                        continue
                    provider = directory / "release.yaml"
                    if not provider.is_file():
                        return (
                            f"{consumer} requires {dependency}, but {name} is missing."
                        )
                    manifest = yaml.safe_load(provider.read_text(encoding="utf-8"))
                    if not isinstance(manifest, dict):
                        return f"Invalid release.yaml for {name}."
                    versions[name] = str(manifest.get("version", ""))
                spec = parse_version_specifier(constraint)
                if spec is None or not spec.contains(versions[name]):
                    return f"{consumer} requires {dependency}, found {name} {versions[name]}."
    except (OSError, ValueError, yaml.YAMLError) as error:
        return f"Cannot verify binary runtime dependencies: {error}"
    return _logging_compatibility_error(
        staging, affected, build, require_core="raisin" not in source_packages
    )


def commit_prepared_install(prepared: "PreparedArchiveInstall") -> dict:
    """Switch `release/install` to a prepared archive, then check and report it.

    The second half of `download_all_from_archive`, unchanged: the commit, the
    post-switch usability check with its rollback, the snapshot when the
    preparation asked for one, and pruning. Returns the per-package results, or
    {} when nothing was switched (the staged tree is discarded) or the switch
    was rolled back.
    """
    release = prepared.release
    install_base_path = prepared.install_base_path
    build_type = prepared.build_type
    actual_version = prepared.version
    archive_id = prepared.archive_id
    archive_name = prepared.archive_name
    platform_str = prepared.platform_str
    install_session_id = prepared.install_session_id
    event_context = dict(prepared.event_context)
    packages = prepared.packages
    requested = set(prepared.requested)
    results = dict(prepared.results)
    report_snapshot = prepared.report_snapshot

    if not prepared_install_usable(prepared):
        print(
            f"⚠️ The prepared {archive_name} v{actual_version} no longer matches "
            "release/install; nothing was switched."
        )
        discard_prepared_install(prepared)
        note_install_failure(
            "switch",
            ERROR_UNKNOWN,
            f"prepared {archive_name} v{actual_version} is stale",
        )
        return {}

    error = _archive_logging_error(prepared)
    if error:
        note_install_failure("unpack", "unpack_failed", error)
        print(f"❌ {error}")
        discard_prepared_install(prepared)
        return {}

    # Moving the symlink is what makes an install real. If it did not move,
    # nothing was installed — and the health check below would read the tree
    # that is still live and pass, so silence here reports the previous
    # version's packages as a successful install of this one.
    committed = install_tree.commit_version(release, actual_version)
    if committed is None:
        print(
            f"⚠️ Could not switch release/install to '{archive_name}' "
            f"v{actual_version}; the previous version keeps running."
        )
        install_tree.discard_staging(release, actual_version)
        note_install_failure(
            "unpack",
            ERROR_UNKNOWN,
            f"commit failed for {archive_name} v{actual_version}",
        )
        return {}

    print(f"🔀 Switched release/install to {archive_name} v{actual_version}.")

    broken = _unusable_packages(install_base_path, requested, build_type)
    if broken:
        outcome, restored = install_tree.undo_last_commit(release)
        note_install_failure(
            "health_check",
            "health_check_failed",
            f"unusable after switch: {', '.join(broken)}",
        )
        if restored:
            print(
                f"↩️  Rolled back to v{restored}: {len(broken)} package(s) "
                "unusable after the switch."
            )
            record_install_event(
                "rolled_back",
                stage="health_check",
                error_code="health_check_failed",
                error_message=f"unusable after switch: {', '.join(broken)}",
                **event_context,
            )
            _report_restored_snapshot(install_base_path, build_type, install_session_id)
        else:
            # Nothing restored, so this is not a rollback — the contract
            # reserves `rolled_back` for an attempt that came back.
            if outcome is install_tree.RollbackOutcome.REFUSED:
                print(
                    f"⚠️ {len(broken)} package(s) unusable after the switch, and "
                    "release/install changed since the commit, so it was left as "
                    "it is: the failed version may still be live."
                )
            elif outcome is install_tree.RollbackOutcome.UNUSABLE:
                print(
                    f"⚠️ {len(broken)} package(s) unusable after the switch, and "
                    "the rollback record could not be used (unreadable or "
                    "malformed), so release/install was left as it is: the "
                    "failed version is still live."
                )
            else:
                print(
                    f"⚠️ {len(broken)} package(s) unusable after the switch and no "
                    "previous version to restore."
                )
            record_install_event(
                "failed",
                stage="health_check",
                error_code="health_check_failed",
                error_message=f"unusable after switch: {', '.join(broken)}",
                **event_context,
            )
        return {}

    # The caller decides when "installed" is true, because the callers do not
    # agree on it. `commands/install.py` ends here, so this is its final state.
    # The OTA agent has eight steps left and a rollback behind them, and reports
    # from the tree once its own cycle is done -- so telling the server now
    # would be describing a version it may never run.
    if report_snapshot:
        _report_snapshot_from_install_metadata(
            install_base_path=install_base_path,
            archive_id=archive_id,
            archive_name=archive_name,
            archive_version=actual_version,
            platform_str=platform_str,
            build_type=build_type,
            install_session_id=install_session_id,
            manifest_hashes=manifest_hashes_by_package_id(packages),
        )
    install_tree.prune_versions(release, keep=_version_retention())

    return results


def discard_prepared_install(prepared: "PreparedArchiveInstall") -> None:
    """Drop a prepared archive that will not be committed. The live tree is untouched.

    The session it opened stays: a later attempt at the same archive resumes
    it, as after any failure that switched nothing.

    By its path, not its version: kept past its lock, the version may by now
    name another install's tree. Removed only while it is still an uncommitted
    generation of this release, so a tree somebody committed stays.
    """
    staging = Path(prepared.staging)
    release = Path(prepared.release)
    if (
        staging.parent == install_tree.versions_dir(release)
        and staging.is_dir()
        and not staging.is_symlink()
        and install_tree._is_staging(staging)
        and staging.name != install_tree.current_generation(release)
    ):
        shutil.rmtree(staging, ignore_errors=True)


def prepared_install_usable(prepared: "PreparedArchiveInstall") -> bool:
    """Whether a prepared archive can still be switched to as it was prepared.

    Always, within the install-state lock it was prepared under. A caller that
    keeps it past that lock -- one that waited for its machine and will try
    again later -- has let anything holding the lock in between change what it
    was prepared against: another install commits and prunes the staged tree,
    or moves the live version, and switching to a tree cloned from the old one
    would undo that install. So: the staged tree is still there and still
    uncommitted, its version resolves to it and to nothing newer, and the live
    generation is the one it was cloned from.
    """
    staging = Path(prepared.staging)
    release = Path(prepared.release)
    try:
        return (
            staging.is_dir()
            and not staging.is_symlink()
            and install_tree._is_staging(staging)
            and install_tree._resolve_version_dir(release, prepared.version) == staging
            and install_tree.current_generation(release) == prepared.base
        )
    except OSError:
        return False


def prepare_archive_install(
    build_type: str,
    install_base_path: Path,
    *,
    archive_name: Optional[str] = None,
    archive_version: Optional[str] = None,
    tag: Optional[str] = "stable",
    report_snapshot: bool = True,
    require_desired_state: bool = False,
) -> Optional["PreparedArchiveInstall"]:
    """`download_all_from_archive` up to, and not including, the switch.

    Selection, the `started` event, the download, unpacking and the
    completeness check all happen here, into a staged generation; the live
    `release/install` does not change. For a caller that may not take the
    machine yet -- a robot that is turned on -- and wants the download done
    before it asks. None when nothing was prepared (the reasons are reported
    and noted exactly as `download_all_from_archive` does).

    Staged trees left by earlier preparations are removed first
    (`install_tree.discard_abandoned_staging`). A caller keeping one it means to
    switch to does not call this; it asks `prepared_install_usable` instead.
    """
    abandoned = install_tree.discard_abandoned_staging(
        install_tree.release_for(install_base_path)
    )
    if abandoned:
        print(f"🧹 Removed {len(abandoned)} abandoned staged tree(s): {', '.join(abandoned)}.")
    result = download_all_from_archive(
        build_type,
        install_base_path,
        archive_version=archive_version,
        archive_name=archive_name,
        tag=tag,
        report_snapshot=report_snapshot,
        require_desired_state=require_desired_state,
        _defer_commit=True,
    )
    return result if isinstance(result, PreparedArchiveInstall) else None


# `GET /packages` caps `limit` at 100 and rejects anything larger outright.
_PACKAGE_PAGE_SIZE = 100


def _rejection_detail(response) -> str:
    """The server's own words for why it refused the request."""
    try:
        body = response.json()
    except ValueError:
        return (getattr(response, "text", "") or "").strip()[:200]

    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return str(body)[:200]

    reasons = [
        item["message"]
        for item in error.get("validationErrors") or []
        if isinstance(item, dict) and item.get("message")
    ]
    return "; ".join(reasons) or str(error.get("message", ""))[:200]


def _get_packages_page(base, headers, params: dict, purpose: str) -> Optional[dict]:
    """One page of ``GET /packages``, or None if the request did not succeed.

    A refusal is announced rather than folded into an empty result. This
    endpoint validates its query strictly — an unexpected parameter is a 400,
    not an empty page — and reporting that as "no such package" sends whoever
    is reading the output to look on the wrong side of the wire.
    """
    try:
        resp = requests.get(
            f"{base}/packages", headers=headers, params=params, timeout=10
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
        if status is not None and 400 <= status < 500:
            print(f"⚠️ OTA server rejected {purpose} ({status}):")
            detail = _rejection_detail(response)
            if detail:
                print(f"   {detail}")
        else:
            print(f"⚠️ OTA server unreachable for {purpose}: {exc}")
        return None

    result = _unwrap_response(resp.json())
    if isinstance(result, list):  # an older server that returned a bare array
        return {"packages": result, "totalPages": 1}
    if not isinstance(result, dict):
        return {"packages": [], "totalPages": 1}

    packages = result.get("packages")
    return {
        "packages": packages if isinstance(packages, list) else [],
        "totalPages": result.get("totalPages") or 1,
    }


def _paginate_packages(
    base, headers, search: Optional[str], page_size: int, purpose: str
) -> Optional[list]:
    """Every matching package, or None if any page was refused.

    Returning what arrived before a refusal would present a truncated list as
    the complete one, which is the same failure this is here to remove.
    """
    collected = []
    page = 1
    while True:
        params = {"page": page, "limit": min(page_size, _PACKAGE_PAGE_SIZE)}
        if search is not None:
            params["search"] = search

        result = _get_packages_page(base, headers, params, purpose)
        if result is None:
            return None

        collected.extend(result["packages"])
        if page >= result["totalPages"] or not result["packages"]:
            return collected
        page += 1


def _search_packages(
    base, headers, search: str, page_size: int = _PACKAGE_PAGE_SIZE
) -> Optional[list]:
    return _paginate_packages(
        base, headers, search, page_size, f"the lookup for '{search}'"
    )


def _list_all_packages(page_size: int = _PACKAGE_PAGE_SIZE) -> Optional[list]:
    """Every package on the server, or None if it could not be listed."""
    ctx = _get_auth_context()
    if not ctx:
        return None
    base, headers = ctx
    return _paginate_packages(base, headers, None, page_size, "the package list")


def _fetch_package_id_by_name(
    package_name: str, page_size: int = _PACKAGE_PAGE_SIZE
) -> Optional[str]:
    """Package UUID for an exact name, or None if there is no such package.

    ``GET /packages`` offers no exact-name lookup: ``search`` is a substring
    match over name *and* description, so searching ``raisin`` also returns
    ``raisin_gui``, ``raisin_plugin`` and anything merely mentioning it. Taking
    the first hit would install a different package than the one asked for, so
    the name has to match exactly.
    """
    ctx = _get_auth_context()
    if not ctx:
        return None
    base, headers = ctx

    found = _search_packages(base, headers, package_name, page_size)
    if found is None:
        return None  # refused, and _get_packages_page has already said why

    package_id = next(
        (p.get("id") for p in found if p.get("name") == package_name),
        None,
    )
    if package_id is None:
        # Only claimed once the server actually answered. Saying "not found"
        # for a request the server refused points at the wrong problem.
        print(f"⚠️ Package '{package_name}' not found on OTA server.")
    return package_id


def _download_blob_by_hash(blob_hash: str, download_path: Path) -> bool:
    """Download a blob directly by its hash."""
    base = get_ota_endpoint().rstrip("/")
    url = f"{base}/blobs/{blob_hash}/download"
    ok, _error_code = _stream_download(url, download_path, f"blob {blob_hash[:8]}")
    return ok


def download_package_at_timestamp(
    package_name: str,
    timestamp: str,
    build_type: str,
    install_base_path: Path,
    *,
    transaction: Optional[PackageInstallTransaction] = None,
) -> Optional[dict]:
    """Fetch a timestamped package without modifying the live tree until commit."""
    if transaction is not None:
        return _download_package_at_timestamp(
            package_name,
            timestamp,
            build_type,
            install_base_path,
            transaction,
        )
    with PackageInstallTransaction(install_base_path) as transaction:
        result = _download_package_at_timestamp(
            package_name,
            timestamp,
            build_type,
            install_base_path,
            transaction,
        )
        return result if result and transaction.commit() else None


def _download_package_at_timestamp(
    package_name: str,
    timestamp: str,
    build_type: str,
    install_base_path: Path,
    transaction: PackageInstallTransaction,
) -> Optional[dict]:
    """Download a package at a specific timestamp (time-travel).

    Uses the /packages/:id/manifests/at API to find the manifest that was
    current at the given timestamp, then downloads the blob directly.

    Args:
        package_name: Name of the package to download.
        timestamp: ISO 8601 timestamp (e.g., '2024-01-15' or '2024-01-15T10:00:00Z').
        build_type: "debug" or "release".
        install_base_path: Path to release/install/ directory.

    Returns:
        dict with 'version' and 'dependencies' on success, None on failure.
    """
    # Get package ID first (this handles its own auth)
    package_id = _fetch_package_id_by_name(package_name)
    if not package_id:
        return None

    ctx = _get_auth_context()
    if not ctx:
        return None
    base, headers = ctx
    platform_str = _ctx().platform

    try:
        # Fetch manifest at timestamp
        resp = requests.get(
            f"{base}/packages/{package_id}/manifests/at",
            headers=headers,
            params={
                "timestamp": timestamp,
                "platform": platform_str,
                "buildType": build_type,
            },
            timeout=10,
        )
        resp.raise_for_status()
        manifest = _unwrap_response(resp.json())

        if not manifest:
            print(f"⚠️ No manifest found for '{package_name}' at {timestamp}")
            return None

        blob_hash = manifest.get("blobHash")
        raw_version = manifest.get("version", "0.0.0")
        version = raw_version.lstrip("vV") if raw_version else "0.0.0"

        if not blob_hash:
            print(f"⚠️ Manifest for '{package_name}' has no blob hash")
            return None

        download_file = _ota_zip_path(
            transaction.download_cache_dir, package_name, version
        )

        print(f"⬇️  Downloading '{package_name}' v{version} (at {timestamp})...")
        if not _download_blob_by_hash(blob_hash, download_file):
            return None

        if not manifest.get("version"):
            version = _read_zip_package_version(download_file, package_name)
            if version is None:
                return None
            print(
                f"ℹ️ Timestamp manifest has no version for '{package_name}'; "
                f"using ZIP release.yaml version '{version}'."
            )

        staging = transaction.stage()
        install_dir = _ctx().package_dir(staging, package_name, build_type)

        install_metadata = {
            "schemaVersion": 1,
            "source": "timestamp",
            "installedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "otaEndpoint": get_ota_endpoint(),
            "platform": platform_str,
            "buildType": build_type,
            "requestedTimestamp": timestamp,
            "packageName": package_name,
            "packageId": package_id,
            "packageVersion": version,
            "packageTag": f"v{version}",
            "manifestHash": manifest.get("manifestHash") or manifest.get("hash"),
            "blobHash": blob_hash,
            "manifestId": manifest.get("id"),
            "manifestCreatedAt": manifest.get("createdAt"),
        }

        result = _extract_and_read_deps(
            download_file,
            staging,
            install_dir,
            package_name,
            version,
            install_metadata=install_metadata,
            strict=True,
        )
        if result:
            transaction.record_package(package_name, build_type)
        return result

    except requests.HTTPError as e:
        if e.response is not None and e.response.status_code == 404:
            print(f"⚠️ No manifest found for '{package_name}' at {timestamp}")
        else:
            print(f"⚠️ OTA error: {e}")
        return None
    except requests.RequestException as e:
        print(f"⚠️ OTA server unreachable: {e}")
        return None
