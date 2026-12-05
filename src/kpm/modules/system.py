import os
import platform
import pwd
import shutil
from pathlib import Path


def get_system_info():
    try:
        username = pwd.getpwuid(os.getuid()).pw_name
    except (KeyError, ImportError):
        username = "unknown"

    os_release = {}

    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                os_release[key] = value.strip('"')
    except OSError:
        pass

    return {
        "os": os_release.get("PRETTY_NAME", platform.system()),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "hostname": platform.node(),
        "username": username,
        "is_root": os.geteuid() == 0,
        "package_manager": detect_package_manager(),
    }


def detect_package_manager():
    managers = ("apt", "dpkg", "pacman", "dnf", "yum", "zypper")

    for manager in managers:
        if shutil.which(manager):
            return manager

    return "unknown"
