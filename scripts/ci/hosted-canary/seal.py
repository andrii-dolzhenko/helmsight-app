"""Seal inherited descriptors before executing the reviewed offline entry point."""
import errno
import os
import sys


def descriptors():
    opened = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            os.fstat(int(name))
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
        else:
            opened.add(int(name))
    return opened


if __name__ == "__main__":
    path, mode, role, host = sys.argv[1:]
    if path != "/input/worker.py" or 9 not in descriptors():
        raise SystemExit(2)
    for fd in descriptors() - {0, 1, 2}:
        os.close(fd)
    os.execve("/usr/bin/python3", ["/usr/bin/python3", "-IB", path, mode, role, host], os.environ)
