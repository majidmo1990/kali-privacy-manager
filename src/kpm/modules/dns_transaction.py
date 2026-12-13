import fcntl
import ipaddress
from contextlib import contextmanager
import json
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path


BASE = Path("/var/lib/kpm")
STATE = BASE / "dns-transaction.json"
MAC_STATE = BASE / "mac-transaction.json"
LOCK = BASE / "mac-transaction.lock"

HELPER = "/usr/local/libexec/kpm/dns-rollback"
SYSTEMD_RUN = "/usr/bin/systemd-run"

DEFAULT_ROLLBACK_SECONDS = 120
MAX_STATE_SIZE = 16 * 1024
DNS_FIELDS = {
    "ipv4.method",
    "ipv4.dns",
    "ipv4.ignore-auto-dns",
    "ipv6.method",
    "ipv6.dns",
    "ipv6.ignore-auto-dns",
}

METHODS = {
    "ipv4.method": {"auto", "manual", "link-local", "shared", "disabled"},
    "ipv6.method": {
        "auto", "dhcp", "manual", "link-local", "shared",
        "disabled", "ignore",
    },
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
            result.stderr.strip() or "DNS transaction command failed."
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
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError("Unsafe KPM transaction directory.")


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


def _validate_settings(settings):
    if not isinstance(settings, dict) or set(settings) != DNS_FIELDS:
        raise ValueError("Invalid DNS profile settings.")

    for key, value in settings.items():
        if not isinstance(value, str) or len(value) > 512:
            raise ValueError(f"Invalid value for {key}.")
        if any(char in value for char in ("\\r", "\\n", "\\0")):
            raise ValueError(f"Invalid characters in {key}.")

        if key in METHODS and value not in METHODS[key]:
            raise ValueError(f"Unsupported method in {key}.")

        if key.endswith("ignore-auto-dns") and value not in ("yes", "no"):
            raise ValueError(f"Invalid boolean value in {key}.")

        if key.endswith(".dns") and value:
            for item in re.split(r"[,;\s]+", value):
                if item:
                    try:
                        ipaddress.ip_address(item)
                    except ValueError as exc:
                        raise ValueError(
                            f"Invalid DNS address in {key}."
                        ) from exc

def _locked():
    class Lock:
        def __enter__(self):
            self.fd = os.open(
                LOCK,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                0o600,
            )
            try:
                info = os.fstat(self.fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != 0
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                ):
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


def _state_exists():
    try:
        STATE.lstat()
    except FileNotFoundError:
        return False
    return True


def _write_state(data):
    if _state_exists():
        raise RuntimeError("An existing DNS transaction must be resolved first.")

    temp = BASE / f".dns-transaction-{uuid.uuid4().hex}.tmp"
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
    previous_settings,
    new_settings,
    rollback_seconds=DEFAULT_ROLLBACK_SECONDS,
):
    if type(rollback_seconds) is not int or not 30 <= rollback_seconds <= 600:
        raise ValueError("Rollback delay must be between 30 and 600 seconds.")

    if (
        not isinstance(interface, str)
        or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", interface)
    ):
        raise ValueError("Invalid network interface.")

    _validate_profile_uuid(profile_uuid)
    _validate_settings(previous_settings)
    _validate_settings(new_settings)

    _assert_no_existing_transaction(
        MAC_STATE, "MAC", _is_safe_state_file
    )
    _assert_no_existing_transaction(
        STATE, "DNS", _is_safe_state_file
    )

    transaction_id = str(uuid.uuid4())
    data = {
        "transaction_id": transaction_id,
        "status": "pending",
        "interface": interface,
        "profile_uuid": profile_uuid,
        "previous_settings": previous_settings,
        "new_settings": new_settings,
    }

    _write_state(data)

    try:
        _run([
            SYSTEMD_RUN,
            f"--unit=kpm-dns-rollback-{transaction_id}",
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
        "timer_unit": f"kpm-dns-rollback-{transaction_id}.timer",
        "status": "pending",
    }


def create_transaction(**kwargs):
    _check_root()
    _check_directory()

    with _locked():
        return _create_transaction_locked(**kwargs)


@contextmanager
def begin_transaction(**kwargs):
    """Create a rollback timer and hold the shared lock during DNS changes."""
    _check_root()
    _check_directory()

    with _locked():
        transaction = _create_transaction_locked(**kwargs)
        yield transaction


def confirm_transaction(transaction_id):
    _check_root()
    _check_directory()
    _validate_id(transaction_id)
    return _run([HELPER, "confirm", transaction_id], timeout=60)


def rollback_transaction(transaction_id):
    _check_root()
    _check_directory()
    _validate_id(transaction_id)
    return _run([HELPER, "rollback", transaction_id], timeout=60)



def _is_safe_state_file(fd):
    info = os.fstat(fd)
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_nlink == 1
        and info.st_size <= MAX_STATE_SIZE
    )


def _assert_no_existing_transaction(path, label, safe_check):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RuntimeError(f"Unsafe {label} transaction state file.") from exc

    try:
        if not safe_check(fd):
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


def transaction_status():
    _check_root()
    _check_directory()

    if not _state_exists():
        return None

    fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        if not _is_safe_state_file(stream.fileno()):
            raise RuntimeError("Unsafe DNS transaction state file.")
        try:
            data = json.load(stream)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RuntimeError("Invalid DNS transaction state file.") from exc

    required = {
        "transaction_id", "status", "interface", "profile_uuid",
        "previous_settings", "new_settings",
    }
    if not isinstance(data, dict) or set(data) != required:
        raise RuntimeError("Invalid DNS transaction state schema.")

    _validate_id(data["transaction_id"])
    _validate_profile_uuid(data["profile_uuid"])

    if data["status"] != "pending":
        raise RuntimeError("DNS transaction is not pending.")

    if (
        not isinstance(data["interface"], str)
        or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", data["interface"])
    ):
        raise RuntimeError("Invalid DNS transaction interface.")

    _validate_settings(data["previous_settings"])
    _validate_settings(data["new_settings"])
    return data
