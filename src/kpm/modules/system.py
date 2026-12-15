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
        "cpu": get_cpu_info(),
        "memory": get_memory_info(),
        "storage": get_storage_info(),
    }


def get_cpu_info():
    model = "unknown"

    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("model name", "hardware")):
                model = line.split(":", 1)[1].strip()
                break
    except (OSError, IndexError):
        pass

    return {
        "model": model,
        "logical_cores": os.cpu_count() or 0,
    }


def get_memory_info():
    values = {}

    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            values[key] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return {}

    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", 0)

    return {
        "total_bytes": total,
        "available_bytes": available,
        "used_bytes": max(0, total - available),
        **get_resource_status(total, available),
    }


def get_resource_status(total_bytes, available_bytes):
    available_percent = (
        available_bytes / total_bytes * 100
        if total_bytes > 0 else 0.0
    )
    return {
        "available_percent": round(available_percent, 2),
        "status": "warning" if total_bytes > 0 and available_percent < 10 else "ok",
    }


def get_storage_status(total_bytes, free_bytes):
    resource_status = get_resource_status(total_bytes, free_bytes)
    return {
        "free_percent": resource_status["available_percent"],
        "status": resource_status["status"],
    }



def get_storage_info():
    partitions = []
    seen = set()
    excluded = {
        "proc", "sysfs", "devtmpfs", "devpts", "tmpfs",
        "cgroup", "cgroup2", "securityfs", "pstore",
        "debugfs", "tracefs", "configfs", "mqueue",
        "fusectl", "rpc_pipefs", "autofs", "squashfs",
    }

    try:
        mounts = Path("/proc/mounts").read_text().splitlines()
    except OSError:
        return partitions

    for line in mounts:
        fields = line.split()
        if len(fields) < 3:
            continue

        device, mountpoint, fs_type = fields[:3]

        if not device.startswith("/dev/") or device.startswith("/dev/loop"):
            continue

        if fs_type in excluded or (device, mountpoint) in seen:
            continue

        seen.add((device, mountpoint))
        mountpoint = (
            mountpoint.replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\134", "\\")
        )

        try:
            usage = shutil.disk_usage(mountpoint)
        except OSError:
            continue

        storage_status = get_storage_status(usage.total, usage.free)

        partitions.append({
            "device": device,
            "mountpoint": mountpoint,
            "filesystem": fs_type,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            **storage_status,
        })

    return partitions


def detect_package_manager():
    managers = ("apt", "dpkg", "pacman", "dnf", "yum", "zypper")

    for manager in managers:
        if shutil.which(manager):
            return manager

    return "unknown"
