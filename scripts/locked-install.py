#!/usr/bin/env python3

import fcntl
import os
import stat
import subprocess
import tempfile
import sys
from pathlib import Path


BASE = Path("/var/lib/kpm")
LOCK = BASE / "mac-transaction.lock"
MAX_SOURCE_FILE_SIZE = 256 * 1024
MAX_TOTAL_SOURCE_SIZE = 512 * 1024


def fail(message):
    print(f"[ERROR] {message}", file=sys.stderr)
    raise SystemExit(1)




def validate_path_chain(path, expected_owner):
    unsafe_write = stat.S_IWGRP | stat.S_IWOTH
    current = path.parent

    while True:
        try:
            info = current.lstat()
        except OSError:
            fail(f"Cannot inspect installer path: {current}")

        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid not in (0, expected_owner)
            or (
                info.st_mode & unsafe_write
                and not (
                    info.st_uid == 0
                    and info.st_mode & stat.S_ISVTX
                )
            )
        ):
            fail(f"Unsafe installer path component: {current}")

        if current == current.parent:
            break

        current = current.parent

def validate_installer_sources(installer):
    installer_dir = installer.parent
    sources = (
        installer,
        installer_dir / "kpm-mac-rollback",
        installer_dir / "kpm-dns-rollback",
        installer_dir / "kpm-dns-recovery.service",
        installer_dir / "kpm-mac-recovery.service",
    )
    unsafe_write = stat.S_IWGRP | stat.S_IWOTH

    try:
        directory_info = installer_dir.lstat()
        validate_path_chain(installer, directory_info.st_uid)

        if (
            not stat.S_ISDIR(directory_info.st_mode)
            or stat.S_ISLNK(directory_info.st_mode)
            or directory_info.st_mode & unsafe_write
        ):
            fail("Unsafe installer source directory.")

        installer_info = None

        for source in sources:
            info = source.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or info.st_uid != directory_info.st_uid
                or info.st_mode & unsafe_write
            ):
                fail(f"Unsafe installer source: {source}")

            if source == installer:
                installer_info = info

        if installer_info is None or not installer_info.st_mode & stat.S_IXUSR:
            fail("System installer is not executable.")

    except OSError:
        fail("Installer source is missing or unsafe.")


def stage_installer_sources(installer, staging_parent=None):
    installer = Path(installer).absolute()
    installer_dir = installer.parent
    names = (
        "install-system.sh",
        "kpm-mac-rollback",
        "kpm-dns-rollback",
        "kpm-dns-recovery.service",
        "kpm-mac-recovery.service",
    )
    unsafe_write = stat.S_IWGRP | stat.S_IWOTH
    directory_fd = None
    opened = []
    stage = None

    try:
        directory_info = installer_dir.lstat()
        validate_path_chain(installer, directory_info.st_uid)

        if (
            not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_mode & unsafe_write
        ):
            fail("Unsafe installer source directory.")

        directory_fd = os.open(
            installer_dir,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        opened_dir = os.fstat(directory_fd)

        if (
            not stat.S_ISDIR(opened_dir.st_mode)
            or opened_dir.st_dev != directory_info.st_dev
            or opened_dir.st_ino != directory_info.st_ino
            or opened_dir.st_uid != directory_info.st_uid
        ):
            fail("Installer source directory changed during validation.")

        contents = {}
        total_size = 0

        for name in names:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            opened.append(fd)
            before = os.fstat(fd)

            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != opened_dir.st_uid
                or before.st_mode & unsafe_write
                or before.st_nlink != 1
            ):
                fail(f"Unsafe installer source: {name}")

            if name == "install-system.sh" and not before.st_mode & stat.S_IXUSR:
                fail("System installer is not executable.")

            if before.st_size > MAX_SOURCE_FILE_SIZE:
                fail(f"Installer source exceeds size limit: {name}")

            if total_size + before.st_size > MAX_TOTAL_SOURCE_SIZE:
                fail("Installer sources exceed total size limit.")

            data = bytearray()
            while True:
                remaining_file = MAX_SOURCE_FILE_SIZE - len(data)
                remaining_total = MAX_TOTAL_SOURCE_SIZE - total_size - len(data)
                read_size = min(131072, remaining_file + 1, remaining_total + 1)
                chunk = os.read(fd, read_size)
                if not chunk:
                    break
                if (
                    len(data) + len(chunk) > MAX_SOURCE_FILE_SIZE
                    or total_size + len(data) + len(chunk) > MAX_TOTAL_SOURCE_SIZE
                ):
                    fail(f"Installer source exceeds size limit: {name}")
                data.extend(chunk)

            after = os.fstat(fd)
            signature_before = (
                before.st_dev, before.st_ino, before.st_mode,
                before.st_uid, before.st_gid, before.st_nlink,
                before.st_size, before.st_mtime_ns, before.st_ctime_ns,
            )
            signature_after = (
                after.st_dev, after.st_ino, after.st_mode,
                after.st_uid, after.st_gid, after.st_nlink,
                after.st_size, after.st_mtime_ns, after.st_ctime_ns,
            )

            if signature_before != signature_after or len(data) != after.st_size:
                fail(f"Installer source changed while being read: {name}")

            contents[name] = bytes(data)
            total_size += len(data)

        stage = tempfile.TemporaryDirectory(
            prefix="kpm-installer-",
            dir=staging_parent,
        )
        stage_dir = Path(stage.name)

        for name, data in contents.items():
            destination = stage_dir / name
            destination.write_bytes(data)
            destination.chmod(0o755 if name in (
                "install-system.sh",
                "kpm-mac-rollback",
                "kpm-dns-rollback",
            ) else 0o644)

        return stage

    except OSError:
        if stage is not None:
            stage.cleanup()
        fail("Cannot safely stage installer sources.")
    except BaseException:
        if stage is not None:
            stage.cleanup()
        raise
    finally:
        for fd in opened:
            os.close(fd)
        if directory_fd is not None:
            os.close(directory_fd)

def main():
    if os.geteuid() != 0:
        fail("Run this installer with sudo.")

    try:
        parent = BASE.parent.lstat()
    except OSError:
        fail("KPM state parent directory is unavailable.")

    if (
        not stat.S_ISDIR(parent.st_mode)
        or stat.S_ISLNK(parent.st_mode)
        or parent.st_uid != 0
    ):
        fail("Unsafe KPM state parent directory.")

    created = False
    try:
        BASE.mkdir(mode=0o700)
        created = True
    except FileExistsError:
        pass
    except OSError:
        fail("Cannot create KPM state directory.")

    if created:
        try:
            os.chmod(BASE, 0o700, follow_symlinks=False)
        except OSError:
            fail("Cannot secure KPM state directory permissions.")

    try:
        directory = BASE.lstat()
    except OSError:
        fail("KPM state directory is unavailable.")

    if (
        not stat.S_ISDIR(directory.st_mode)
        or stat.S_ISLNK(directory.st_mode)
        or directory.st_uid != 0
        or stat.S_IMODE(directory.st_mode) != 0o700
    ):
        fail("Unsafe KPM state directory.")

    try:
        fd = os.open(
            LOCK,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
        )
    except OSError:
        fail("Cannot safely open transaction lock.")

    try:
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            fail("Unsafe transaction lock (expected root-owned regular file, mode 600, nlink 1).")

        fcntl.flock(fd, fcntl.LOCK_EX)

        installer = Path(__file__).absolute().with_name("install-system.sh")
        stage = stage_installer_sources(installer, staging_parent=BASE)

        try:
            staged_installer = Path(stage.name) / "install-system.sh"

            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", str(staged_installer)],
                check=False,
                # Lock remains held by the parent process.
                env={
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME": "/root",
                    "LANG": "C",
                },
                cwd="/",
            )
            return result.returncode
        finally:
            stage.cleanup()

    finally:
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())
