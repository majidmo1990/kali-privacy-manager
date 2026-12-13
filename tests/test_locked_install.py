import os
import importlib.util
import importlib.machinery
from pathlib import Path

import pytest

HELPER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "locked-install.py"

loader = importlib.machinery.SourceFileLoader("kpm_locked_install", str(HELPER_PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


def test_installer_rejects_non_root(monkeypatch):
    monkeypatch.setattr(helper.os, "geteuid", lambda: 1000)

    with pytest.raises(SystemExit):
        helper.main()


def test_installer_rejects_symlink_parent(monkeypatch, tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(real_dir, target_is_directory=True)

    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "BASE", link / "kpm")

    with pytest.raises(SystemExit):
        helper.main()



def test_installer_rejects_symlink_lock(monkeypatch, tmp_path):
    import os

    base = tmp_path / "kpm"
    base.mkdir(mode=0o700)
    base.chmod(0o700)
    target = tmp_path / "target"
    target.write_text("unsafe")
    lock = base / "mac-transaction.lock"
    lock.symlink_to(target)

    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "BASE", base)
    monkeypatch.setattr(helper, "LOCK", lock)

    with pytest.raises(SystemExit):
        helper.main()


def test_installer_rejects_wrong_lock_permissions(monkeypatch, tmp_path):
    base = tmp_path / "kpm"
    base.mkdir(mode=0o700)
    base.chmod(0o700)
    lock = base / "mac-transaction.lock"
    lock.touch(mode=0o600)
    lock.chmod(0o644)

    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "BASE", base)
    monkeypatch.setattr(helper, "LOCK", lock)

    with pytest.raises(SystemExit):
        helper.main()



def _prepare_installer_environment(monkeypatch, tmp_path):
    base = tmp_path / "kpm"
    base.mkdir(mode=0o700)
    base.chmod(0o700)

    lock = base / "mac-transaction.lock"
    lock.touch(mode=0o600)
    lock.chmod(0o600)

    scripts = tmp_path / "scripts"
    scripts.mkdir(mode=0o755)
    scripts.chmod(0o755)

    installer = scripts / "install-system.sh"
    installer.write_text("#!/bin/bash\\n")
    installer.chmod(0o755)

    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "BASE", base)
    monkeypatch.setattr(helper, "LOCK", lock)
    monkeypatch.setattr(helper, "__file__", str(scripts / "locked-install.py"))

    return scripts, installer


def test_installer_rejects_writable_installer_directory(monkeypatch, tmp_path):
    scripts, installer = _prepare_installer_environment(monkeypatch, tmp_path)
    scripts.chmod(0o775)

    with pytest.raises(SystemExit):
        helper.main()


def test_installer_rejects_world_writable_installer(monkeypatch, tmp_path):
    scripts, installer = _prepare_installer_environment(monkeypatch, tmp_path)
    installer.chmod(0o757)

    with pytest.raises(SystemExit):
        helper.main()



def _prepare_source_tree(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir(mode=0o755)
    scripts.chmod(0o755)

    names = (
        "install-system.sh",
        "kpm-mac-rollback",
        "kpm-dns-rollback",
        "kpm-dns-recovery.service",
        "kpm-mac-recovery.service",
    )

    for name in names:
        source = scripts / name
        source.write_text("test source\\n")
        source.chmod(0o755 if name == "install-system.sh" else 0o644)

    return scripts


def test_installer_sources_accept_safe_files(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    helper.validate_installer_sources(scripts / "install-system.sh")


def test_installer_sources_reject_group_writable_file(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    source = scripts / "kpm-dns-recovery.service"
    source.chmod(0o664)

    with pytest.raises(SystemExit):
        helper.validate_installer_sources(scripts / "install-system.sh")


def test_installer_sources_reject_symlink(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    source = scripts / "kpm-dns-rollback"
    source.unlink()
    target = scripts / "target"
    target.write_text("unsafe")
    source.symlink_to(target)

    with pytest.raises(SystemExit):
        helper.validate_installer_sources(scripts / "install-system.sh")



def test_installer_sources_reject_symlink_directory(tmp_path):
    real_dir = _prepare_source_tree(tmp_path)
    link_dir = tmp_path / "linked-scripts"
    link_dir.symlink_to(real_dir, target_is_directory=True)

    with pytest.raises(SystemExit):
        helper.validate_installer_sources(link_dir / "install-system.sh")


def test_installer_sources_reject_group_writable_system_installer(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    installer = scripts / "install-system.sh"
    installer.chmod(0o775)

    with pytest.raises(SystemExit):
        helper.validate_installer_sources(installer)


def test_installer_sources_reject_symlink_system_installer(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    installer = scripts / "install-system.sh"
    installer.unlink()

    target = scripts / "real-installer.sh"
    target.write_text("#!/bin/bash\n")
    target.chmod(0o755)
    installer.symlink_to(target)

    with pytest.raises(SystemExit):
        helper.validate_installer_sources(installer)



def test_staged_installer_preserves_sources_and_permissions(tmp_path):
    scripts = _prepare_source_tree(tmp_path)

    stage = helper.stage_installer_sources(scripts / "install-system.sh")
    try:
        staged = Path(stage.name)

        expected = {
            "install-system.sh": 0o755,
            "kpm-mac-rollback": 0o755,
            "kpm-dns-rollback": 0o755,
            "kpm-dns-recovery.service": 0o644,
            "kpm-mac-recovery.service": 0o644,
        }

        for name, mode in expected.items():
            source = scripts / name
            destination = staged / name

            assert destination.is_file()
            assert destination.read_bytes() == source.read_bytes()
            assert destination.stat().st_mode & 0o777 == mode
    finally:
        stage.cleanup()

    assert not staged.exists()


def test_staged_installer_rejects_symlink_source(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    source = scripts / "kpm-dns-rollback"
    source.unlink()

    target = scripts / "target"
    target.write_text("unsafe source")
    source.symlink_to(target)

    with pytest.raises(SystemExit):
        helper.stage_installer_sources(scripts / "install-system.sh")


def test_staging_rejects_source_modified_during_read(tmp_path, monkeypatch):
    scripts = _prepare_source_tree(tmp_path)
    real_read = helper.os.read
    modified = False

    def changing_read(fd, size):
        nonlocal modified
        data = real_read(fd, size)
        if data and not modified:
            modified = True
            path = scripts / "install-system.sh"
            path.write_text("#!/bin/bash\nchanged source with a different size")
        return data

    monkeypatch.setattr(helper.os, "read", changing_read)

    with pytest.raises(SystemExit):
        helper.stage_installer_sources(scripts / "install-system.sh")

    assert modified


def test_staging_rejects_hardlinked_source(tmp_path):
    scripts = _prepare_source_tree(tmp_path)
    source = scripts / "kpm-dns-rollback"
    linked = scripts / "hardlink-target"
    os.link(source, linked)

    with pytest.raises(SystemExit):
        helper.stage_installer_sources(scripts / "install-system.sh")



def test_staging_cleans_temporary_directory_when_write_fails(
    tmp_path, monkeypatch
):
    scripts = _prepare_source_tree(tmp_path)
    staging_parent = tmp_path / "staging"
    staging_parent.mkdir()

    real_write_bytes = Path.write_bytes
    failed = False

    def failing_write_bytes(path, data):
        nonlocal failed
        if path.name == "kpm-dns-rollback" and not failed:
            failed = True
            raise OSError("simulated staging write failure")
        return real_write_bytes(path, data)

    monkeypatch.setattr(Path, "write_bytes", failing_write_bytes)

    with pytest.raises(SystemExit) as exc_info:
        helper.stage_installer_sources(
            scripts / "install-system.sh",
            staging_parent=staging_parent,
        )

    assert failed
    assert exc_info.value.code == 1
    assert list(staging_parent.iterdir()) == []


def test_staging_rejects_oversized_source_file(tmp_path, monkeypatch):
    scripts = _prepare_source_tree(tmp_path)
    monkeypatch.setattr(helper, "MAX_SOURCE_FILE_SIZE", 8)

    with pytest.raises(SystemExit):
        helper.stage_installer_sources(scripts / "install-system.sh")


def test_staging_rejects_aggregate_source_size_limit(tmp_path, monkeypatch):
    scripts = _prepare_source_tree(tmp_path)
    monkeypatch.setattr(helper, "MAX_SOURCE_FILE_SIZE", 1024)
    monkeypatch.setattr(helper, "MAX_TOTAL_SOURCE_SIZE", 30)

    with pytest.raises(SystemExit):
        helper.stage_installer_sources(scripts / "install-system.sh")
