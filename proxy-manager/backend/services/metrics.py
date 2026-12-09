
import os
import time
from pathlib import Path


def read_cpu_times():
    with open("/proc/stat", "r", encoding="utf-8") as file:
        values = file.readline().split()

    times = [int(value) for value in values[1:]]

    idle = times[3] + times[4]
    total = sum(times)

    return idle, total


def get_cpu_usage():
    idle_start, total_start = read_cpu_times()

    time.sleep(0.2)

    idle_end, total_end = read_cpu_times()

    idle_delta = idle_end - idle_start
    total_delta = total_end - total_start

    if total_delta <= 0:
        return 0.0

    usage = 100 * (1 - idle_delta / total_delta)

    return round(max(0, min(100, usage)), 1)


def read_memory_info():
    memory = {}

    with open("/proc/meminfo", "r", encoding="utf-8") as file:
        for line in file:
            key, value = line.split(":", 1)
            memory[key] = int(value.strip().split()[0]) * 1024

    return memory


def get_memory_metrics():
    info = read_memory_info()

    total = info["MemTotal"]
    available = info["MemAvailable"]

    swap_total = info["SwapTotal"]
    swap_free = info["SwapFree"]

    return {
        "total": total,
        "used": total - available,
        "available": available,
        "percent": round((total - available) / total * 100, 1),
        "swap_total": swap_total,
        "swap_used": swap_total - swap_free,
        "swap_percent": (
            round((swap_total - swap_free) / swap_total * 100, 1)
            if swap_total > 0 else 0.0
        ),
    }


def get_disk_metrics(path):
    stats = os.statvfs(path)

    total = stats.f_blocks * stats.f_frsize
    available = stats.f_bavail * stats.f_frsize
    used = (stats.f_blocks - stats.f_bfree) * stats.f_frsize

    return {
        "total": total,
        "used": used,
        "available": available,
        "percent": round(used / total * 100, 1) if total else 0.0,
    }


def get_uptime():
    with open("/proc/uptime", "r", encoding="utf-8") as file:
        seconds = float(file.read().split()[0])

    return int(seconds)


def get_system_metrics():
    return {
        "cpu": {
            "percent": get_cpu_usage()
        },
        "memory": get_memory_metrics(),
        "disks": {
            "root": get_disk_metrics("/"),
            "var": get_disk_metrics("/var"),
        },
        "uptime_seconds": get_uptime(),
    }
