"""Secure local persistence for KPM authorization grants."""

import fcntl
import json
import os
import stat
import uuid
from contextlib import contextmanager
from dataclasses import fields
from pathlib import Path

from kpm.modules.tool_authorization import (
    AuthorizationGrant,
    revoke_authorization_grant,
)


class AuthorizationStoreError(RuntimeError):
    pass


class AuthorizationStore:
    MAX_FILE_SIZE = 65536

    def __init__(self, directory: Path | str | None = None):
        self.directory = Path(
            directory or Path.home() / ".local/state/kpm/authorizations"
        ).absolute()
        self.uid = os.geteuid()

    def _prepare_directory(self):
        directory_fd = self._open_directory()
        os.close(directory_fd)

    def _open_directory(self):
        parts = self.directory.parts
        if not parts or parts[0] != "/" or any(
            part in {".", ".."} for part in parts[1:]
        ):
            raise AuthorizationStoreError("Unsafe authorization directory path.")

        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory_fd = os.open("/", flags)

        try:
            for part in parts[1:]:
                try:
                    next_fd = os.open(part, flags, dir_fd=directory_fd)
                except FileNotFoundError:
                    try:
                        os.mkdir(part, mode=0o700, dir_fd=directory_fd)
                    except FileExistsError:
                        pass

                    next_fd = os.open(part, flags, dir_fd=directory_fd)

                os.close(directory_fd)
                directory_fd = next_fd

            info = os.fstat(directory_fd)
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise AuthorizationStoreError(
                    "Authorization directory is unsafe."
                )

            result_fd = directory_fd
            directory_fd = None
            return result_fd
        except OSError as exc:
            raise AuthorizationStoreError(
                "Cannot safely open authorization directory."
            ) from exc
        finally:
            if directory_fd is not None:
                os.close(directory_fd)

    @contextmanager
    def _locked_directory(self):
        directory_fd = self._open_directory()
        lock_fd = None

        try:
            flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
            lock_fd = os.open(
                ".lock", flags, 0o600, dir_fd=directory_fd
            )
            info = os.fstat(lock_fd)

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise AuthorizationStoreError("Unsafe authorization lock.")

            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield directory_fd
        finally:
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            os.close(directory_fd)

    @staticmethod
    def _filename(grant_id):
        try:
            parsed = uuid.UUID(grant_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise AuthorizationStoreError("Invalid grant ID.") from exc

        if str(parsed) != grant_id:
            raise AuthorizationStoreError("Non-canonical grant ID.")

        return f"{grant_id}.json"

    def _read_unlocked(self, directory_fd, grant_id):
        filename = self._filename(grant_id)

        try:
            fd = os.open(
                filename,
                os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
        except FileNotFoundError:
            return None

        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or info.st_size > self.MAX_FILE_SIZE
            ):
                raise AuthorizationStoreError("Unsafe authorization file.")

            chunks = []
            remaining = self.MAX_FILE_SIZE + 1
            while remaining:
                chunk = os.read(fd, min(8192, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)

            raw = b"".join(chunks)
            if len(raw) > self.MAX_FILE_SIZE:
                raise AuthorizationStoreError("Authorization file is too large.")
        finally:
            os.close(fd)

        try:
            data = json.loads(raw)
            expected = {field.name for field in fields(AuthorizationGrant)}
            if not isinstance(data, dict) or set(data) != expected:
                raise ValueError("Invalid grant fields.")

            grant = AuthorizationGrant(**data)
            if grant.grant_id != grant_id:
                raise ValueError("Grant ID mismatch.")
            if type(grant.approved_by_uid) is not int or grant.approved_by_uid < 0:
                raise ValueError("Invalid approving UID.")
            if type(grant.created_at) is not int or type(grant.expires_at) is not int:
                raise ValueError("Invalid timestamps.")
            ttl = grant.expires_at - grant.created_at
            if not 30 <= ttl <= 3600:
                raise ValueError("Invalid authorization TTL.")
            if type(grant.revoked) is not bool:
                raise ValueError("Invalid revocation state.")
            if grant.scope_kind not in {"target", "path"}:
                raise ValueError("Invalid scope kind.")
            if not all(
                isinstance(value, str) and value
                for value in (
                    grant.operation_id,
                    grant.scope_value,
                    grant.scope_kind,
                )
            ):
                raise ValueError("Invalid grant scope.")

            return grant
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise AuthorizationStoreError(
                "Authorization data is invalid or corrupted."
            ) from exc

    def _validate_grant_for_storage(self, grant):
        if not isinstance(grant, AuthorizationGrant):
            raise AuthorizationStoreError("Expected AuthorizationGrant.")

        try:
            self._filename(grant.grant_id)

            if not isinstance(grant.operation_id, str) or not grant.operation_id:
                raise ValueError("Invalid operation ID.")
            if grant.scope_kind not in {"target", "path"}:
                raise ValueError("Invalid scope kind.")
            if not isinstance(grant.scope_value, str) or not grant.scope_value:
                raise ValueError("Invalid scope value.")
            if type(grant.approved_by_uid) is not int or grant.approved_by_uid < 0:
                raise ValueError("Invalid approving UID.")
            if type(grant.created_at) is not int or type(grant.expires_at) is not int:
                raise ValueError("Invalid timestamps.")
            ttl = grant.expires_at - grant.created_at
            if not 30 <= ttl <= 3600:
                raise ValueError("Invalid authorization TTL.")
            if type(grant.revoked) is not bool:
                raise ValueError("Invalid revocation state.")

            payload = json.dumps(
                grant.to_dict(),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        except (ValueError, TypeError, AttributeError, UnicodeError) as exc:
            raise AuthorizationStoreError(
                "Authorization grant is invalid."
            ) from exc

        if len(payload) > self.MAX_FILE_SIZE:
            raise AuthorizationStoreError("Authorization grant is too large.")

        return payload

    def _write_unlocked(self, directory_fd, grant):
        filename = self._filename(grant.grant_id)
        payload = self._validate_grant_for_storage(grant)

        try:
            existing = os.stat(
                filename, dir_fd=directory_fd, follow_symlinks=False
            )
        except FileNotFoundError:
            existing = None

        if existing is not None:
            if (
                not stat.S_ISREG(existing.st_mode)
                or existing.st_uid != self.uid
                or stat.S_IMODE(existing.st_mode) != 0o600
                or existing.st_nlink != 1
            ):
                raise AuthorizationStoreError("Existing grant file is unsafe.")

        temp_name = f".tmp-{uuid.uuid4().hex}"
        fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )

        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(fd)
        except Exception:
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except OSError:
                pass
            raise
        finally:
            os.close(fd)

        try:
            os.replace(
                temp_name,
                filename,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        except Exception:
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except OSError:
                pass
            raise

    def save(self, grant: AuthorizationGrant):
        with self._locked_directory() as directory_fd:
            self._write_unlocked(directory_fd, grant)

    def load(self, grant_id: str):
        with self._locked_directory() as directory_fd:
            return self._read_unlocked(directory_fd, grant_id)

    def list(self):
        with self._locked_directory() as directory_fd:
            names = sorted(os.listdir(directory_fd))
            grants = []

            for name in names:
                if not name.endswith(".json"):
                    continue
                grant_id = name[:-5]
                grant = self._read_unlocked(directory_fd, grant_id)
                if grant is not None:
                    grants.append(grant)

            return grants

    def revoke(self, grant_id: str):
        with self._locked_directory() as directory_fd:
            grant = self._read_unlocked(directory_fd, grant_id)
            if grant is None:
                raise AuthorizationStoreError("Authorization grant not found.")

            revoked = revoke_authorization_grant(grant)
            self._write_unlocked(directory_fd, revoked)
            return revoked
