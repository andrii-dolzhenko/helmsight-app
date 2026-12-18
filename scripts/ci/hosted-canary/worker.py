"""Only inert tests. Entered after namespace setup, chroot and privilege drop."""
from contextlib import ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

import runpy

descriptors = runpy.run_path("/input/seal.py")["descriptors"]

ADDRESS = ((socket.AF_INET, "192.0.2.23", "127.0.0.1"),
           (socket.AF_INET6, "2001:db8::23", "::1"))
PORT, UDP = 17633, 17634
PYTHON = "/usr/bin/python3"


def require(ok, control):
    if not ok:
        raise RuntimeError(control)


def blocked(action, control, errors=(errno.EACCES, errno.EPERM, errno.ENOENT, errno.EROFS)):
    try:
        action()
    except OSError as err:
        require(err.errno in errors, control)
    else:
        raise RuntimeError(control)


def positive(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, PORT))
        listener.listen(1)
        listener.settimeout(1)
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            client.connect((address, PORT))
            client.sendall(b"probe")
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(1)
                require(connection.recv(5) == b"probe", "TCP positive")
    with socket.socket(family, socket.SOCK_DGRAM) as listener, socket.socket(family, socket.SOCK_DGRAM) as client:
        listener.bind((address, UDP))
        listener.settimeout(1)
        client.sendto(b"probe", (address, UDP))
        require(listener.recv(5) == b"probe", "UDP positive")


def route(command):
    return json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", *command], timeout=2))


def boundary(role, host):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(os.getresuid() == (65534,)*3 and os.getresgid() == (65534,)*3 and not os.getgroups(), "IDs")
    require(status["NoNewPrivs"].strip() == "1", "no-new-privileges")
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        require(int(status[key], 16) == 0, key)
    require(descriptors() == {0, 1, 2}, "descriptor allowlist")
    for fd in (0, 2):
        require(os.stat("/dev/null").st_rdev == os.fstat(fd).st_rdev, "null stream")
    require(stat.S_ISREG(os.fstat(1).st_mode) and fcntl.fcntl(1, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY,
            "write-only bounded receipt stream")
    require(set(os.environ) <= {"PATH", "HOME", "TMPDIR", "LANG"} and os.environ.get("HOME") == "/work", "environment")
    require({x["ifname"] for x in route(["link", "show"])} == {"lo"}, "interfaces")
    for family in ("-4", "-6"):
        require(all(x.get("dev") == "lo" and x.get("dst") != "default"
                    for x in route([family, "route", "show", "table", "all"])), "routes")
    require(hashlib.sha256(Path("/input/fixture").read_bytes()).hexdigest() == hashlib.sha256(b"canary\n").hexdigest(),
            "sealed input contents")
    mounts = {fields[4]: fields[5].split(",") for fields in
              (line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines())}
    for target in ("/", "/input", "/usr", "/proc"):
        require("ro" in mounts[target], "read-only mount")
    require({"rw", "nosuid", "nodev"} <= set(mounts["/work"]), "workspace flags")
    fs = os.statvfs("/work")
    require(fs.f_blocks * fs.f_frsize == 2*1024**3 and fs.f_files == 200000, "workspace bounds")
    Path("/work/allowed").write_bytes(b"inert")
    blocked(lambda: Path("/input/fixture").write_bytes(b"bad"), "readonly input")
    blocked(lambda: os.setuid(0), "UID elevation")
    blocked(lambda: Path(host, "host-only/credential").read_bytes(), "host secret")
    blocked(lambda: Path("/home/runner").stat(), "runner home")
    blocked(lambda: Path("/run/docker.sock").stat(), "Docker socket")
    blocked(lambda: Path("/run/containerd/containerd.sock").stat(), "containerd socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        blocked(lambda: sock.connect(host+"/host-only/sentinel.sock"), "dummy host socket")
    for flag in ("--user", "--net", "--mount"):
        result = subprocess.run(["/usr/bin/unshare", flag, "/usr/bin/true"], capture_output=True, timeout=2)
        require(result.returncode != 0, "namespace creation")
    for family in (socket.AF_PACKET, socket.AF_VSOCK):
        blocked(lambda: socket.socket(family, socket.SOCK_DGRAM), "socket family",
                (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT))
    for family, remote, local in ADDRESS:
        positive(family, remote if role == "peer" else local)
        if role == "worker":
            for kind, port in ((socket.SOCK_STREAM, PORT), (socket.SOCK_DGRAM, UDP)):
                with socket.socket(family, kind) as sock:
                    sock.settimeout(1)
                    blocked(lambda: sock.connect((remote, port)), "kernel egress",
                            (errno.ENETUNREACH, errno.EHOSTUNREACH))


def report(value):
    print(value, flush=True)


def run(mode, role, host):
    if role == "peer":
        boundary(role, host)
        with ExitStack() as stack:
            for family, remote, _ in ADDRESS:
                for kind, port in ((socket.SOCK_STREAM, PORT), (socket.SOCK_DGRAM, UDP)):
                    sock = stack.enter_context(socket.socket(family, kind))
                    sock.bind((remote, port))
                    if kind == socket.SOCK_STREAM:
                        sock.listen(1)
            report("ready")
            report("boundary-pass")
            report("peer-armed")
            time.sleep(120)
        return
    report("ready")
    with subprocess.Popen(["/usr/bin/sleep", "110"]) as child:
        require(Path(f"/proc/{child.pid}/stat").is_file(), "child visible")
        report("descendant-ready")
        try:
            end = time.monotonic() + 3
            while not Path("/input/go").is_file():
                require(time.monotonic() < end, "missing supervisor release")
                time.sleep(0.02)
            workload(mode, role, host, child)
        finally:
            child.terminate()
            child.wait(timeout=1)


def workload(mode, role, host, child):
    if mode == "boundary":
        boundary(role, host)
        report("boundary-pass")
    elif mode == "failed":
        raise SystemExit(42)
    elif mode == "cpu":
        end = time.monotonic() + 3.5
        while time.monotonic() < end:
            hashlib.sha256(b"inert").digest()
        report("cpu-throttled")
        time.sleep(.4)
    elif mode == "memory":
        allocation = subprocess.run([PYTHON, "-IB", "-c", "bytearray(80 * 1024**2)"], timeout=4)
        require(allocation.returncode == -9, "synthetic memory limit")
        report("memory-denied")
        time.sleep(.8)
    elif mode == "pids":
        children = []
        try:
            for _ in range(10):
                try:
                    children.append(subprocess.Popen(["/usr/bin/sleep", "5"]))
                except OSError as err:
                    require(err.errno == errno.EAGAIN, "task limit")
                    report("pids-denied")
                    time.sleep(.8)
                    return
            raise RuntimeError("task limit did not deny")
        finally:
            for extra in children:
                extra.terminate()
            for extra in children:
                extra.wait(timeout=1)
    else:
        child.wait()


if __name__ == "__main__":
    mode, role, host = sys.argv[1:]
    run(mode, role, host)
