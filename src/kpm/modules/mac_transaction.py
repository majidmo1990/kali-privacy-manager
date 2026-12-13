import fcntl
from contextlib import contextmanager
import json
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path


BASE = Path("/var/lib/kpm")
STATE = BASE / "mac-transaction.json"
DNS_STATE = BASE / "dns-transaction.json"
LOCK = BASE / "mac-transaction.lock"

HELPER = "/usr/local/libexec/kpm/mac-rollback"
SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"

DEFAULT_ROLLBACK_SECONDS = 120
MAX_STATE_SIZE = 16 * 1024

MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
RANDOMIZATION = {
    "", "--", "default", "never", "preserve",
    "permanent", "stable", "stable-ssid",
}


def _run(args, timeout=30):
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        cwd="/",
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
        shell=False,
        close_fds=True,
    )
    if result.returncode:
        raise RuntimeError(
            result.stderr.strip() or "Transaction command failed."
        )
    return result.stdout.strip()


def _check_root():
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required.")


def _check_directory():
    try:
        info = BASE.lstat()
    except OSError as exc:
        raise RuntimeError("KPM transaction directory is unavailable.") from exc

    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError("Unsafe KPM transaction directory.")


def _is_safe_root_file(fd, expected_mode=None):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_nlink != 1
    ):
        return False
    if expected_mode is not None:
        return stat.S_IMODE(info.st_mode) == expected_mode
    return True


def _assert_no_existing_transaction(path, label, safe_check):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RuntimeError(f"Unsafe {label} transaction state file.") from exc

    try:
        info = os.fstat(fd)
        if (
            not safe_check(fd, 0o600)
            or info.st_size > MAX_STATE_SIZE
        ):
            raise RuntimeError(f"Unsafe {label} transaction state file.")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = None
            try:
                data = json.load(stream)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise RuntimeError(
                    f"Invalid {label} transaction state file."
                ) from exc
        if not isinstance(data, dict):
            raise RuntimeError(f"Invalid {label} transaction state file.")
    finally:
        if fd is not None:
            os.close(fd)

    raise RuntimeError(
        f"An existing {label} transaction must be resolved first."
    )


def _transaction_unit(transaction_id):
    return f"kpm-mac-rollback-{transaction_id}"


def _validate_id(transaction_id):
    try:
        parsed = uuid.UUID(transaction_id)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Invalid transaction ID.")

    if str(parsed) != transaction_id:
        raise ValueError("Transaction ID must be canonical.")

    return transaction_id


def _validate_profile_uuid(value):
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Invalid NetworkManager profile UUID.")

    if str(parsed) != value:
        raise ValueError("Profile UUID must be canonical.")


def _validate_transaction_inputs(
    interface,
    profile_uuid,
    previous_mac,
    new_mac,
    previous_cloned_mac,
    previous_randomization,
):
    if not isinstance(interface, str) or not IFACE_RE.fullmatch(interface):
        raise ValueError("Invalid interface name.")

    _validate_profile_uuid(profile_uuid)

    for name, value in (
        ("previous_mac", previous_mac),
        ("new_mac", new_mac),
    ):
        if not isinstance(value, str) or not MAC_RE.fullmatch(value):
            raise ValueError(f"Invalid {name}.")

    if not isinstance(previous_cloned_mac, str) or (
        previous_cloned_mac not in ("", "--")
        and not MAC_RE.fullmatch(previous_cloned_mac)
    ):
        raise ValueError("Invalid previous cloned MAC.")

    if (
        not isinstance(previous_randomization, str)
        or previous_randomization not in RANDOMIZATION
    ):
        raise ValueError("Invalid MAC randomization setting.")


def _validate_state(data):
    required = {
        "transaction_id", "status", "interface", "profile_uuid",
        "previous_mac", "new_mac", "previous_cloned_mac",
        "previous_randomization",
    }

    if not isinstance(data, dict) or set(data) != required:
        raise RuntimeError("Invalid transaction state schema.")

    try:
        _validate_id(data["transaction_id"])
        _validate_transaction_inputs(
            interface=data["interface"],
            profile_uuid=data["profile_uuid"],
            previous_mac=data["previous_mac"],
            new_mac=data["new_mac"],
            previous_cloned_mac=data["previous_cloned_mac"],
            previous_randomization=data["previous_randomization"],
        )
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Invalid transaction state data.") from exc

    if data["status"] != "pending":
        raise RuntimeError("Transaction is not pending.")

    return data


def _locked():
    class Lock:
        def __enter__(self):
            self.fd = os.open(
                LOCK,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                0o600,
            )
            try:
                if not _is_safe_root_file(self.fd, 0o600):
                    raise RuntimeError("Unsafe transaction lock.")
                fcntl.flock(self.fd, fcntl.LOCK_EX)
            except BaseException:
                os.close(self.fd)
                self.fd = None
                raise
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None

    return Lock()


def _write_state(data):
    if STATE.exists() or STATE.is_symlink():
        raise RuntimeError("An existing KPM transaction must be resolved first.")

    temp = BASE / f".mac-transaction-{uuid.uuid4().hex}.tmp"
    payload = json.dumps(data, sort_keys=True).encode("utf-8")

    fd = os.open(
        temp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temp, STATE)

        dir_fd = os.open(BASE, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    except Exception:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
        raise



def _create_transaction_locked(
    *,
    interface,
    profile_uuid,
    previous_mac,
    new_mac,
    previous_cloned_mac,
    previous_randomization,
    rollback_seconds=DEFAULT_ROLLBACK_SECONDS,
):
    if type(rollback_seconds) is not int or not 30 <= rollback_seconds <= 600:
        raise ValueError("Rollback delay must be between 30 and 600 seconds.")

    _validate_transaction_inputs(
        interface=interface,
        profile_uuid=profile_uuid,
        previous_mac=previous_mac,
        new_mac=new_mac,
        previous_cloned_mac=previous_cloned_mac,
        previous_randomization=previous_randomization,
    )

    _assert_no_existing_transaction(
        DNS_STATE,
        "DNS",
        lambda fd, expected_mode=None: _is_safe_root_file(fd, 0o600),
    )
    _assert_no_existing_transaction(
        STATE,
        "MAC",
        lambda fd, expected_mode=None: _is_safe_root_file(fd, 0o600),
    )

    transaction_id = str(uuid.uuid4())

    data = {
        "transaction_id": transaction_id,
        "status": "pending",
        "interface": interface,
        "profile_uuid": profile_uuid,
        "previous_mac": previous_mac.lower(),
        "new_mac": new_mac.lower(),
        "previous_cloned_mac": previous_cloned_mac,
        "previous_randomization": previous_randomization,
    }

    _write_state(data)

    try:
        _run([
            SYSTEMD_RUN,
            f"--unit={_transaction_unit(transaction_id)}",
            f"--on-active={rollback_seconds}s",
            HELPER,
            "rollback",
            transaction_id,
        ])
    except Exception:
        try:
            STATE.unlink()
        except FileNotFoundError:
            pass
        raise

    return {
        "transaction_id": transaction_id,
        "rollback_seconds": rollback_seconds,
        "timer_unit": _transaction_unit(transaction_id) + ".timer",
        "status": "pending",
    }


def create_transaction(**kwargs):
    _check_root()
    _check_directory()

    with _locked():
        return _create_transaction_locked(**kwargs)


@contextmanager
def begin_transaction(**kwargs):
    """Create a rollback timer and hold the shared lock during the operation."""
    _check_root()
    _check_directory()

    with _locked():
        transaction = _create_transaction_locked(**kwargs)
        yield transaction


def confirm_transaction(transaction_id):
    _check_root()
    _check_directory()
    _validate_id(transaction_id)

    return _run([
        HELPER,
        "confirm",
        transaction_id,
    ], timeout=60)


def rollback_transaction(transaction_id):
    _check_root()
    _check_directory()
    _validate_id(transaction_id)

    return _run([
        HELPER,
        "rollback",
        transaction_id,
    ], timeout=60)


def transaction_status():
    _check_root()
    _check_directory()

    try:
        STATE.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError("Unable to inspect transaction state file.") from exc

    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise RuntimeError("Unsafe transaction state file.") from exc

    try:
        info = os.fstat(fd)
        if (
            not _is_safe_root_file(fd, 0o600)
            or info.st_size > MAX_STATE_SIZE
        ):
            raise RuntimeError("Unsafe transaction state file.")

        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            raw = stream.read(MAX_STATE_SIZE + 1)

        if len(raw.encode("utf-8")) > MAX_STATE_SIZE:
            raise RuntimeError("Transaction state file is too large.")

        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RuntimeError("Invalid transaction state file.") from exc

        return _validate_state(data)
    except UnicodeDecodeError as exc:
        raise RuntimeError("Invalid transaction state file encoding.") from exc
    finally:
        if fd >= 0:
            os.close(fd)
