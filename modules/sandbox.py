"""Rootless Podman execution boundary for Hextopsy (GPL-3.0-or-later)."""
import json
import fcntl
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from .engine_state import resolve_image, ID
from .image_update import open_lock

IMAGE = "localhost/hextopsy-tools:0.4"
MAX_SAMPLE = 100 * 1024 * 1024
MEMORY = 2 * 1024**3
PIDS = 128
CPUS = 2
NAMESPACES = ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup")
TOOLS = ("binwalk", "pecheck.py", "peframe", "exiftool", "floss", "strings", "yara")


class SandboxError(RuntimeError):
    pass


@dataclass
class Result:
    status: str
    exit_code: int
    stdout: str
    stderr: str


def atomic_write(path, data):
    """Replace the directory entry, never follow an existing report symlink."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=".hextopsy-report-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def protect_sample(sample, outputs):
    for output in outputs:
        if Path(output).resolve() == Path(sample).resolve():
            raise SandboxError(f"Output would overwrite the sample: {output}")


def terminal_safe(value):
    """Do not interpret control characters from filenames or child output on a TTY."""
    return "".join(ch if ch in "\n\t" or ch.isprintable() else repr(ch)[1:-1]
                   for ch in str(value))


class Sandbox:
    def __init__(self, *, image=None):
        if os.getuid() == 0 or os.geteuid() == 0:
            raise SandboxError("Run as a normal user, never with sudo or as root.")
        if not (podman := shutil.which("podman")):
            raise SandboxError("Podman is missing. Run ./install.sh first.")
        self.base = [podman, "--remote=false"]
        self.env = os.environ.copy()
        for key in ("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST"):
            self.env.pop(key, None)
        try:
            info = json.loads(self.command(["info", "--format", "json"]).stdout)
            host = info["host"]
            if host["security"]["rootless"] is not True:
                raise SandboxError("Podman is not rootless.")
            if host["cgroupVersion"] != "v2":
                raise SandboxError("Rootless cgroups v2 are required; analysis refused.")
            # The live container guard verifies actual cgroup limits.
        except (ValueError, KeyError, TypeError) as error:
            raise SandboxError(f"Cannot verify Podman configuration: {error}") from error
        profiles = (Path("/usr/share/containers/seccomp.json"),
                    Path("/etc/containers/seccomp.json"))
        self.seccomp = next((p for p in profiles if p.is_file()), None)
        if self.seccomp is None:
            raise SandboxError("The Podman seccomp profile is missing; analysis refused.")
        try:
            # Candidate overrides are only accepted as immutable local image IDs.
            if image is not None and not ID.fullmatch(image):
                raise ValueError("Invalid candidate image ID")
            if image is None:
                # The shared lock lives as long as this Sandbox instance.
                # Updates/rollbacks hold the exclusive lock; other analyses may share it.
                self._analysis_lock = os.fdopen(open_lock(), "a")
                try:
                    fcntl.flock(self._analysis_lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except OSError:
                    self._analysis_lock.close()
                    raise SandboxError("An image update is in progress. Try again after it completes.")
            selected = image if image is not None else resolve_image(IMAGE)
        except (OSError, ValueError, KeyError) as error:
            raise SandboxError(f"Cannot resolve tools image: {error}") from error
        result = self.command(["image", "inspect", "--format", "{{.Id}}", selected])
        self.image = result.stdout.strip()
        if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", self.image):
            raise SandboxError("Cannot resolve the local tools image ID.")
        self.namespaces = {key: os.readlink(f"/proc/self/ns/{key}") for key in NAMESPACES}
        # With nomap the runtime's root UID is a subordinate UID, not our UID.
        # Grant only that UID and the dedicated tool UID traversal of staging.
        # Never chmod the private staging parent to make it world-accessible.
        self.setfacl = shutil.which("setfacl")
        if not self.setfacl:
            raise SandboxError("setfacl is missing. Run ./install.sh (acl package).")
        mapping = self.command(["unshare", "cat", "/proc/self/uid_map"]).stdout
        try:
            rows = [tuple(map(int, line.split())) for line in mapping.splitlines()]
            def host_uid(intermediate):
                return next(outside + intermediate - inside for inside, outside, count in rows
                            if inside <= intermediate < inside + count)
            # nomap excludes intermediate UID 0: container root -> 1, tool -> 65533.
            self.mount_uids = {host_uid(1), host_uid(65533)}
            if 0 in self.mount_uids or os.getuid() in self.mount_uids:
                raise ValueError("Invalid subordinate UID mapping")
        except (ValueError, StopIteration) as error:
            raise SandboxError("Unable to verify subordinate UID mappings.") from error

    def grant_staging_access(self, directory):
        acl = ",".join(f"u:{uid}:--x" for uid in sorted(self.mount_uids))
        try:
            subprocess.run([self.setfacl, "-m", acl, str(directory)], check=True,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as error:
            raise SandboxError("Cannot set private staging ACL; analysis refused.") from error

    def command(self, args, timeout=30, check=True):
        try:
            result = subprocess.run(self.base + args, env=self.env,
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SandboxError(f"Podman command failed: {error}") from error
        if check and result.returncode:
            raise SandboxError(terminal_safe(result.stderr.strip() or result.stdout.strip()
                               or f"Podman exited {result.returncode}"))
        return result

    def flags(self, name, input_dir, timeout, rules_dir=None):
        # The staging directory uses a fixed /tmp prefix, not a user-supplied path.
        # :Z only relabels the disposable copy (not the original or output folder).
        args = [
            "run", "--rm", "--name", name, "--label", "io.hextopsy.managed=true",
            "--pull=never", "--network=none", "--userns=nomap", "--user=65532:65532",
            "--pid=private", "--ipc=private", "--uts=private", "--cgroupns=private",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            f"--security-opt=seccomp={self.seccomp}",
            "--read-only", "--read-only-tmpfs=true", "--image-volume=ignore",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777",
            "--tmpfs=/var/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777",
            "--tmpfs=/run:rw,noexec,nosuid,nodev,size=16m,mode=755",
            "--shm-size=64m", f"--memory={MEMORY}", f"--memory-swap={MEMORY}",
            f"--cpus={CPUS}", f"--pids-limit={PIDS}",
            "--ulimit=core=0:0", "--ulimit=nofile=1024:1024",
            "--log-driver=none", "--http-proxy=false", "--env-host=false",
            "--no-hosts", "--hostname=hextopsy", "--no-healthcheck",
            "--systemd=false", "--init=false", "--stop-timeout=0",
            # Independent conmon watchdog if the host Python process dies.
            f"--timeout={timeout + 15}", "--workdir=/tmp",
            "--env=HOME=/tmp/home", "--env=PYTHONDONTWRITEBYTECODE=1",
            "--env=PATH=/usr/local/bin:/usr/bin:/bin",
            "--volume", f"{input_dir}:/input:ro,Z,nosuid,nodev,noexec,rprivate",
        ]
        if rules_dir is not None:
            args += ["--volume", f"{rules_dir}:/rules:ro,Z,nosuid,nodev,noexec,rprivate"]
        return self.base + args + [
            "--entrypoint=/usr/bin/python3", self.image, "/opt/hextopsy/guard.py",
            json.dumps(self.namespaces, separators=(",", ":")),
        ]

    def run(self, input_dir, tool, args=(), *, timeout=60, max_output=1024**2,
            rules_dir=None):
        if tool not in (*TOOLS, "--probe"):
            raise SandboxError(f"Unknown sandbox tool: {tool}")
        self.grant_staging_access(Path(input_dir).parent)
        name = "hextopsy-" + uuid.uuid4().hex
        command = self.flags(name, input_dir, timeout, rules_dir) + [tool, *args]
        process = None
        try:
            process = subprocess.Popen(command, env=self.env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True)
            result = collect(process, timeout, max_output)
        except OSError as error:
            raise SandboxError(f"Unable to launch Podman: {error}") from error
        finally:
            # Kill the local client first so it cannot race creation with rm.
            # Removing the named container terminates all contained descendants.
            if process is not None:
                try:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                except ProcessLookupError:
                    pass
                except subprocess.TimeoutExpired:
                    # Still attempt container cleanup before reporting a stuck client.
                    pass
                finally:
                    process.stdout.close()
                    process.stderr.close()
                self.command(["rm", "--force", "--ignore", "--time=0", name], timeout=20)
                alive = self.command(["container", "exists", name], check=False)
                if alive.returncode != 1 or process.poll() is None:
                    raise SandboxError(f"Could not confirm cleanup of {name}. Stop analysis.")
        # 125 is a Podman error; 124 is reserved by the trusted guard.
        # Do not continue with a broken containment configuration.
        if result.status == "ERROR" and result.exit_code in (124, 125, 126, 127):
            raise SandboxError(terminal_safe(result.stderr or f"Container error {result.exit_code}"))
        return result

    def probe(self):
        # Use a harmless staged file before any real sample is passed to the image.
        with tempfile.TemporaryDirectory(prefix="hextopsy-probe-", dir="/tmp") as tmp:
            root = Path(tmp)
            data = root / "input"
            data.mkdir(mode=0o755)
            data.chmod(0o755)
            sample = data / "probe.txt"
            sample.write_text("HEXTOPSY_PROBE\n", encoding="utf-8")
            sample.chmod(0o444)
            marker = root / "host-only.txt"
            marker.write_text("not mounted", encoding="utf-8")
            rules = root / "rules"
            rules.mkdir(mode=0o755)
            rules.chmod(0o755)
            rule = rules / "probe.yar"
            rule.write_text('rule probe { strings: $a = "HEXTOPSY_PROBE" condition: $a }\n',
                            encoding="utf-8")
            rule.chmod(0o444)
            result = self.run(data, "--probe", [str(marker)], rules_dir=rules, timeout=30)
            if result.status != "COMPLETED" or "HEXTOPSY ISOLATION OK" not in result.stdout.splitlines():
                raise SandboxError(terminal_safe(result.stderr or result.stdout or result.status))
            return result.stdout


def collect(process, timeout, limit):
    """Drain both pipes with a strict combined byte cap and a wall-clock deadline."""
    buffers = [bytearray(), bytearray()]
    total = 0
    deadline = time.monotonic() + timeout
    status = "COMPLETED"
    with selectors.DefaultSelector() as selector:
        for i, stream in enumerate((process.stdout, process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, i)
        while selector.get_map() or process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                status = "TIMEOUT"
                break
            if not selector.get_map():
                try:
                    process.wait(timeout=min(remaining, 0.1))
                except subprocess.TimeoutExpired:
                    pass
                continue
            for key, _ in selector.select(min(0.1, remaining)):
                try:
                    chunk = os.read(key.fd, min(65536, limit - total + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                take = min(len(chunk), limit - total)
                buffers[key.data].extend(chunk[:take])
                total += take
                if take < len(chunk):
                    status = "OUTPUT LIMIT"
                    break
            if status != "COMPLETED":
                break
    code = process.poll()
    if status == "COMPLETED":
        code = process.wait()
        if code:
            status = "ERROR"
    if code is None:
        code = -signal.SIGKILL
    return Result(status, code, *(data.decode("utf-8", errors="replace") for data in buffers))


class StagedSample:
    """Copy one regular file into a private directory; never mount the original."""
    def __init__(self, path):
        self.original = Path(path)
        self.temp = None

    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hextopsy-", dir="/tmp")
        try:
            self.root = Path(self.temp.name)
            self.input = self.root / "input"
            self.input.mkdir(mode=0o755)
            self.input.chmod(0o755)
            self.path = self.input / self.original.name
            self.container_path = "/input/" + self.original.name
            # Open nonblocking so a replaced FIFO cannot hang the host.
            fd = os.open(self.original, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as source:
                before = os.fstat(source.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise SandboxError("Only regular files are accepted.")
                if before.st_size > MAX_SAMPLE:
                    raise SandboxError("Sample exceeds the 100 MiB limit.")
                with self.path.open("xb") as target:
                    remaining = MAX_SAMPLE
                    while chunk := source.read(min(1024**2, remaining + 1)):
                        remaining -= len(chunk)
                        if remaining < 0:
                            raise SandboxError("Sample exceeds the 100 MiB limit.")
                        target.write(chunk)
                after = os.fstat(source.fileno())
                if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                        after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                    raise SandboxError("Sample changed while staging; retry with a stable file.")
            self.path.chmod(0o444)
            return self
        except BaseException:
            self.temp.cleanup()
            raise

    def stage_rule(self, text):
        rules = self.root / "rules"
        rules.mkdir(mode=0o755, exist_ok=True)
        rules.chmod(0o755)
        path = rules / "generated.yar"
        atomic_write(path, text)
        path.chmod(0o444)
        return rules

    def __exit__(self, *exc):
        self.temp.cleanup()
