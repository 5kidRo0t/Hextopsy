#!/usr/bin/env python3
"""Validate the live isolation boundary before dispatching ONE tool."""
import errno
import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TOOL_PATHS = {
    "binwalk": "/usr/bin/binwalk",
    "pecheck.py": "/usr/local/bin/pecheck.py",
    "peframe": "/opt/peframe/bin/peframe",
    "exiftool": "/usr/bin/exiftool",
    "floss": "/opt/floss/bin/floss",
    "strings": "/usr/bin/strings",
    "yara": "/usr/bin/yara",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def mount_flags(path, flags):
    value = os.statvfs(path).f_flag
    for flag in flags:
        require(value & flag, f"Missing mount restriction on {path}: {flag}")


def verify_mounts(require_rules):
    mount_flags("/", [os.ST_RDONLY])
    mount_flags("/input", [os.ST_RDONLY, os.ST_NOSUID, os.ST_NODEV, os.ST_NOEXEC])
    if require_rules:
        mount_flags("/rules", [os.ST_RDONLY, os.ST_NOSUID, os.ST_NODEV, os.ST_NOEXEC])
    for path in ("/tmp", "/var/tmp", "/run", "/dev/shm"):
        mount_flags(path, [os.ST_NOSUID, os.ST_NODEV, os.ST_NOEXEC])
    allowed = {
        "/", "/input", "/rules", "/tmp", "/var/tmp", "/run", "/run/.containerenv",
        "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/proc", "/sys", "/dev",
        "/dev/pts", "/dev/shm", "/dev/mqueue", "/dev/null", "/dev/zero",
        "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/ptmx",
        "/dev/console",
    }
    targets = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        target = line.split()[4]
        targets.add(target)
        # Runtime-specific masked/read-only kernel paths are allowed under proc/sys.
        require(target in allowed or target.startswith(("/proc/", "/sys/")),
                f"Unexpected mount: {target}")
    require("/input" in targets, "Sample is not mounted")
    require(("/rules" in targets) == require_rules, "Unexpected or missing rule mount")


def verify_cgroups():
    root = Path("/sys/fs/cgroup")
    relative = Path("/proc/self/cgroup").read_text().strip().split(":", 2)[2].lstrip("/")
    scope = root / relative
    # The limits may live at the cgroup namespace root or an ancestor of the process.
    candidates = [scope, *[p for p in scope.parents if p == root or root in p.parents]]
    def limits(name):
        return [(p / name).read_text().strip() for p in candidates if (p / name).is_file()]
    def bounded(name, ceiling):
        return any(v.isdigit() and int(v) <= ceiling for v in limits(name))
    require(bounded("memory.max", 2 * 1024**3), "Memory limit is not active")
    require(bounded("memory.swap.max", 0), "Swap limit is not active")
    require(bounded("pids.max", 128), "PID limit is not active")
    require(any(q.isdigit() and p.isdigit() and int(q) <= 2 * int(p)
                for q, p in (v.split() for v in limits("cpu.max"))), "CPU limit is not active")


def verify_isolation(expected, require_rules):
    require(os.getuid() == os.geteuid() == 65532 and os.getgid() == 65532,
            "Container is not running as the dedicated non-root user")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(status["NoNewPrivs"].strip() == "1", "no-new-privileges is not active")
    require(status["Seccomp"].strip() == "2", "Seccomp filtering is not active")
    for name in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"):
        require(int(status[name], 16) == 0, f"Unexpected capabilities: {name}")
    for namespace in ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup"):
        require(os.readlink(f"/proc/self/ns/{namespace}") != expected[namespace],
                f"Host {namespace} namespace is shared")
    require({name for _, name in socket.if_nameindex()} <= {"lo"},
            "External network interface found")
    verify_mounts(require_rules)
    verify_cgroups()
    Path("/tmp/home").mkdir(mode=0o700, exist_ok=True)


def denied_write(path):
    try:
        with open(path, "ab"):
            pass
    except OSError as error:
        require(error.errno in (errno.EROFS, errno.EACCES, errno.EPERM),
                f"Unexpected error when checking {path}: {error}")
    else:
        raise RuntimeError(f"Unexpected write access: {path}")


def probe(marker):
    require(Path("/input/probe.txt").read_text() == "HEXTOPSY_PROBE\n", "Cannot read sample")
    denied_write("/input/probe.txt")
    denied_write("/rules/probe.yar")
    denied_write("/rootfs-write-test")
    require(not Path(marker).exists(), "Host-only canary is visible")
    for path in ("/run/podman/podman.sock", "/var/run/docker.sock", "/dev/kvm", "/dev/fuse"):
        require(not Path(path).exists(), f"Unexpected host socket/device: {path}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(1)
        try:
            conn.connect(("192.0.2.1", 443))  # documentation-only TEST-NET address
        except OSError as error:
            require(error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM),
                    f"Unexpected network error: {error}")
        else:
            raise RuntimeError("Network connection unexpectedly succeeded")
    for name, path in TOOL_PATHS.items():
        require(os.access(path, os.X_OK), f"Missing tool: {name}")
    strings = subprocess.run([TOOL_PATHS["strings"], "/input/probe.txt"],
                             capture_output=True, check=True, text=True, timeout=5)
    require("HEXTOPSY_PROBE" in strings.stdout, "strings smoke test failed")
    yara = subprocess.run([TOOL_PATHS["yara"], "/rules/probe.yar", "/input/probe.txt"],
                          capture_output=True, check=True, text=True, timeout=5)
    require(yara.stdout.startswith("probe "), "YARA smoke test failed")
    print("[OK] Dedicated non-root user, separate namespaces, no capabilities, seccomp and NNP")
    print("[OK] Root filesystem and input/rule mounts read-only; temporary mounts noexec")
    print("[OK] No external network, host-only file, runtime sockets or KVM/FUSE devices")
    print("[OK] CPU, memory, swap and PID limits active")
    print("[OK] All seven tools present; strings and YARA smoke tests passed")
    # Report the exact package inventory from inside the verified sandbox.
    packages = ("binwalk", "python3-binwalk", "binutils", "libimage-exiftool-perl",
                "yara", "python3-pefile", "python3-yara")
    output = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\n", *packages],
        text=True, timeout=5)
    versions = dict(line.split("\t", 1) for line in output.splitlines())
    for python, names in (
        ("/opt/peframe/bin/python", ("peframe-ds",)),
        ("/opt/floss/bin/python", ("flare-floss", "platformdirs")),
    ):
        output = subprocess.check_output(
            [python, "-c", "import importlib.metadata as m,json,sys; print(json.dumps({n:m.version(n) for n in sys.argv[1:]}))", *names],
            text=True, timeout=5)
        versions.update(json.loads(output))
    versions["pecheck.py SHA256"] = hashlib.sha256(
        Path(TOOL_PATHS["pecheck.py"]).read_bytes()).hexdigest()
    print("HEXTOPSY VERSIONS " + json.dumps(versions, sort_keys=True))
    print("HEXTOPSY ISOLATION OK")


def main():
    try:
        expected = json.loads(sys.argv[1])
        tool = sys.argv[2]
        args = sys.argv[3:]
        verify_isolation(expected, tool in ("yara", "--probe"))
        if tool == "--probe":
            probe(args[0])
            return 0
        executable = TOOL_PATHS[tool]
        os.execv(executable, [executable, *args])
    except (OSError, RuntimeError, KeyError, ValueError, IndexError, subprocess.SubprocessError) as error:
        print(f"[ISOLATION REFUSED] {error}", file=sys.stderr)
        return 124


if __name__ == "__main__":
    sys.exit(main())
