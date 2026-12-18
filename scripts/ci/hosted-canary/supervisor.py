"""Review-only systemd supervisor. Unit operations are never used by local tests."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

from policy import (CASES, CLEANUP, COUNTERS, EXPECTED_FAILURES, JOB, NORMAL, PEER, SCHEMA,
                    SIGNAL_NUMBER, Deadline, cleanup, digest, owned_name, scenario_valid)

CGROOT = Path("/sys/fs/cgroup")
ETC = Path("/run")
NAMESPACES = ("mnt", "pid", "net", "ipc", "uts")
FIELDS = "LoadState,ActiveState,SubState,Description,InvocationID,ControlGroup,Result,ExecMainStatus,RuntimeMaxUSec,RestrictAddressFamilies,RestrictNamespaces,KillMode"


def run(*args, clock, timeout=3):
    allowed = clock.remaining(timeout)
    try:
        return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=True, timeout=allowed).stdout
    except (subprocess.SubprocessError, OSError) as error:
        raise RuntimeError("System operation failed: "+args[0]) from error


def props(name, clock):
    return dict(line.split("=", 1) for line in run("/usr/bin/systemctl", "show", "--no-pager",
                "-p", FIELDS, name, clock=clock).splitlines() if "=" in line)


def process_fields(pid, *, include_zombie=False):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except FileNotFoundError:
        return None
    return None if not include_zombie and fields[0] in {"Z", "X"} else (int(fields[19]), int(fields[1]))


def process(pid, *, include_zombie=False):
    fields = process_fields(pid, include_zombie=include_zombie)
    return fields[0] if fields else None


def namespace(pid):
    return {name: os.readlink(f"/proc/{pid}/ns/{name}") for name in NAMESPACES}


def effective_uid(pid):
    for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
        if ln.startswith("Uid:"):
            return int(ln.split()[2])
    raise ValueError("UID unavailable")


def counts(file):
    try:
        return dict(line.split(maxsplit=1) for line in file.read_text().splitlines())
    except FileNotFoundError:
        return {}


@dataclass
class Unit:
    name: str
    description: str
    output: Path
    invocation: str = ""

    @property
    def path(self):
        return CGROOT/"system.slice"/self.name

    def current(self, clock, absent=False):
        info = props(self.name, clock)
        if info.get("LoadState") == "not-found" and absent and self.invocation:
            return info
        if (info.get("Description") != self.description or
                not re.fullmatch(r"[0-9a-f]{32}", info.get("InvocationID", "")) or
                (self.invocation and info["InvocationID"] != self.invocation) or
                info.get("ControlGroup") not in ("", f"/system.slice/{self.name}")):
            raise ValueError("Unverified unit identity")
        self.invocation = info["InvocationID"]
        return info

    def cgroup_observation(self):
        if not self.path.exists():
            return "absent"
        state = counts(self.path/"cgroup.events").get("populated")
        return {"0":"unpopulated", "1":"populated"}.get(state, "unknown")

    def empty(self):
        return self.cgroup_observation() in ("absent", "unpopulated")

    def pids(self):
        return {int(value) for path in self.path.rglob("cgroup.procs")
                for value in path.read_text().split()}

    def log(self):
        if not self.output.exists():
            return set()
        with self.output.open("rb") as file:
            data = file.read(4097)
        if len(data) > 4096:
            raise ValueError("Worker output exceeded receipt contract")
        return set(data.decode("ascii").splitlines())


def start(unit, base, mode, role, limits, entry, work):
    if work.remaining(limits.seconds+5) < limits.seconds+5:
        raise TimeoutError("Unit cannot finish within work interval")
    with unit.output.open("xb"):
        pass
    options = limits.properties() | {
        "Type": "exec", "Slice": "system.slice", "RemainAfterExit": "yes", "KillMode": "control-group",
        "TimeoutStopSec": "10", "SendSIGKILL": "yes", "LimitNOFILE": "1024", "LimitCORE": "0",
        "OOMPolicy": "continue", "LimitFSIZE": "1048576", "StandardInput": "null", "StandardOutput": f"file:{unit.output}",
        "StandardError": "null", "RestrictNamespaces": "ipc mnt net pid uts",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    }
    run("/usr/bin/systemd-run", "--quiet", "--unit="+unit.name, "--description="+unit.description,
        *("--property="+k+"="+v for k, v in options.items()),
        "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "/usr/bin/unshare", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child",
        "--net", "--ipc", "--uts", "/bin/bash", "--noprofile", "--norc", str(entry), str(base), mode, role,
        clock=work, timeout=5)


def applied(unit, limits, work):
    info = unit.current(work)
    if not info.get("ControlGroup"):
        return False
    quota, period = (unit.path/"cpu.max").read_text().split()
    runtime = re.fullmatch(r"(?:(\d+)min)?\s*(?:(\d+)s)?", info["RuntimeMaxUSec"])
    seconds = 60*int(runtime[1] or 0)+int(runtime[2] or 0) if runtime else -1
    return (quota != "max" and int(quota)*100 == limits.cpu*int(period)
            and int((unit.path/"memory.max").read_text()) == limits.memory*1024**2
            and (unit.path/"memory.swap.max").read_text().strip() == "0"
            and int((unit.path/"pids.max").read_text()) == limits.tasks
            and seconds == limits.seconds and info["KillMode"] == "control-group"
            and set(info["RestrictAddressFamilies"].split()) == {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"}
            and set(info["RestrictNamespaces"].split()) == {"ipc", "mnt", "net", "pid", "uts"})


def observed_processes(unit, tracker, clock):
    clock.remaining(1)
    alive = {}
    for pid in unit.pids():
        clock.remaining(1)
        fields = process_fields(pid)
        if not fields:
            continue
        key, parent = fields
        try:
            value = namespace(pid), effective_uid(pid)
        except FileNotFoundError:
            if process(pid) == key:
                raise
        else:
            tracker.add((pid, key))
            if value[1] == 65534:
                alive[pid] = (key, parent, value[0])
    return alive


def isolation(peers, workers):
    host = namespace(os.getpid())
    return bool(peers and workers and all(
        p[2][k] != host[k] and w[2][k] != host[k] and p[2][k] != w[2][k]
        for p in peers.values() for w in workers.values() for k in NAMESPACES
    ))


def pair_in(workers):
    for child, (key, parent, _) in sorted(workers.items()):
        if parent in workers:
            return [parent, workers[parent][0]], [child, key]
    return None


class Lease:
    """A root-owned supervisor's private, scenario-scoped client channel."""
    def __init__(self, scope, clock):
        clock.remaining(2)
        self.scope = scope
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self.client = subprocess.Popen(
                ["/usr/bin/python3", "-IB", "-c",
                 "import os,sys,time; os.write(int(sys.argv[1]),sys.argv[2].encode()); time.sleep(30)",
                 str(writer), scope], pass_fds=(writer,), env={"PATH":"/usr/bin:/bin"},
                user=65534, group=65534, extra_groups=[],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except BaseException:
            os.close(reader)
            raise
        finally:
            os.close(writer)
        self.reader = reader
        self.identity = [self.client.pid, process(self.client.pid)]
        self.buffer = b""
        self.ack = False
        self.eof = False

    def poll(self):
        if not self.eof and select.select([self.reader], [], [], 0)[0]:
            data = os.read(self.reader, 512)
            if not data:
                self.eof = True
            else:
                self.buffer += data
                if not self.scope.encode().startswith(self.buffer):
                    raise ValueError("Lease binding mismatch")
                self.ack = self.buffer == self.scope.encode()
        return self.ack and not self.eof and process(self.identity[0]) == self.identity[1]

    def close(self, clock):
        try:
            if self.client.poll() is None:
                clock.remaining(1)
                self.client.kill()
                self.client.wait(timeout=clock.remaining(2))
        finally:
            os.close(self.reader)


def cleanup_owned(units, deadline, lease=None, observations=None):
    """Give each exact unit an independent slice, including after auxiliary failure."""
    clocks = {}

    def auxiliary():
        lease.close(deadline.clipped(3))

    def inspection(name):
        unit = units[name]
        local = deadline.clipped(19)
        clocks[name] = local
        info = unit.current(local, absent=True)
        if info.get("LoadState") == "not-found" and not unit.empty():
            raise ValueError("Missing unit with populated cgroup")
        return unit.description

    def stop(name):
        local = clocks[name]
        info = units[name].current(local, absent=True)
        if info.get("LoadState") != "not-found":
            run("/usr/bin/systemctl", "stop", name, clock=local, timeout=12)

    def empty(name):
        clocks[name].remaining(1)
        if observations is None:
            return units[name].empty()
        observations[name] = units[name].cgroup_observation()
        return observations[name] in ("absent", "unpopulated")

    return cleanup({n: u.description for n, u in units.items()}, inspection, stop, empty,
                   auxiliary if lease is not None else None)


def sample(unit, mode, stamp):
    if mode not in COUNTERS:
        return None
    key = COUNTERS[mode][0]
    controller = {"cpu": "cpu.stat", "memory": "memory.events", "pids": "pids.events"}[mode]
    value = counts(unit.path/controller).get(key)
    return (int(value), stamp()) if value is not None else None


def scenario(root, mode, config, entry, deadline):
    limits = CASES[mode]
    deadline.admit(8 + max(PEER.seconds, limits.seconds))
    work = Deadline(deadline.end-CLEANUP, deadline.now)
    stamp = lambda: int((deadline.now()-config["start"])*1000)
    began = stamp()
    base = root/mode
    base.mkdir()
    for name in ("worker-root", "peer-root", "input", "host-only"):
        (base/name).mkdir()
    for file in ("seal.py", "worker.py"):
        shutil.copyfile(entry.parent/file, base/"input"/file)
    (base/"input/fixture").write_bytes(b"canary\n")
    (base/"host-only/credential").write_bytes(b"dummy")
    sentinel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with sentinel:
        sentinel.bind(str(base/"host-only/sentinel.sock"))
        sentinel.listen(1)
        return observe(base, root, mode, config, entry, deadline, work, stamp, began, limits)


def observe(base, root, mode, config, entry, deadline, work, stamp, began, limits):
    token = config["token"]
    units = {role: Unit(owned_name(token, mode, role), f"HelmSight {token} {mode} {role}", base/(role+".out"))
             for role in ("peer","worker")}
    started, confirmed = {}, {}
    tracker = {"peer":set(), "worker":set()}
    reason, proc, client, service = "unobserved", {}, None, {}
    peer_markers, markers = set(), set()
    terminal = began
    lease = baseline = reading = signal_at = live_at = None
    released = granted = False
    isolated = False
    cleaned = {}
    cgroups = {}
    try:
        for role, target in (("peer", PEER), ("worker", limits)):
            unit = units[role]
            if props(unit.name, work).get("LoadState") != "not-found" or unit.path.exists():
                raise ValueError("Existing resource")
            started[unit.name] = unit
            start(unit, base, mode, role, target, entry, work)
            confirmed[role] = applied(unit, target, work)
            if not confirmed[role]:
                raise ValueError("Effective unit limits differ")
            if role == "peer":
                ready_clock = work.clipped(7)
                while True:
                    ready_clock.remaining(1)
                    peer_markers = unit.log()
                    if "peer-armed" in peer_markers:
                        break
                    time.sleep(ready_clock.remaining(.05))
        worker = units["worker"]
        if mode in SIGNAL_NUMBER:
            lease = Lease(worker.name+":"+worker.invocation, work)
        bound = None
        while True:
            work.remaining(1)
            observed = {r: observed_processes(u, tracker[r], work) for r,u in units.items()}
            info = worker.current(work)
            service = {"state":info["SubState"], "result":info["Result"], "status":int(info["ExecMainStatus"])}
            markers = worker.log()
            terminal = stamp()
            pair = pair_in(observed["worker"])
            if bound is None:
                if lease is not None and lease.poll():
                    bound = stamp()
                elif lease is None:
                    bound = began
            if not released and pair and markers >= {"ready","descendant-ready"} and bound is not None:
                isolated = isolation(observed["peer"], observed["worker"])
                if not isolated:
                    raise ValueError("Expected isolated namespace set")
                w, child = pair
                proc = dict(worker=w, descendant=child, alive_ms=stamp(), invocation=worker.invocation)
                baseline = sample(worker, mode, stamp)
                if mode in COUNTERS and baseline is None:
                    raise ValueError("Missing baseline controller sample")
                work.remaining(1)
                (base/"input/go").write_text("go\n")
                released = True
            latest = sample(worker, mode, stamp)
            if latest is not None and released:
                reading = latest
                terminal = stamp()
            alive = bool(proc) and all(process(pid) == key for pid,key in (proc["worker"],proc["descendant"]))
            if mode in SIGNAL_NUMBER and released:
                live = lease.poll()
                if signal_at is None and live and alive and service["state"] == "running":
                    live_at = stamp()
                    work.remaining(1)
                    signal_at = stamp()
                    lease.client.send_signal(SIGNAL_NUMBER[mode])
                if lease.eof:
                    code = lease.client.poll()
                    if code is not None:
                        if (signal_at is None or not alive or service["state"] != "running"
                                or process(lease.identity[0]) == lease.identity[1]):
                            raise ValueError("No attached client termination")
                        terminal = stamp()
                        client = dict(identity=lease.identity, kind="lease-client", trigger="lease-eof",
                                      scope=worker.name, invocation=worker.invocation, bound_ms=bound,
                                      lost_ms=terminal, signal=SIGNAL_NUMBER[mode], exit_status=code,
                                      signal_ms=signal_at, worker_live_at_signal_ms=live_at,
                                      worker_live_at_loss_ms=terminal)
                        reason = "lease-eof"
                        break
            hosted = config["admission"]["hosted_client"]
            if mode == "hosted-cancel" and released and alive and not granted:
                (root.parent/"ready").write_text("ready\n")
                granted = True
            if process(hosted[0]) != hosted[1]:
                if not (mode == "hosted-cancel" and granted and alive and service["state"] == "running"):
                    raise ValueError("Unexpected client loss")
                terminal = stamp()
                client = dict(identity=hosted, kind="hosted-client", trigger="client-disappeared",
                              scope=worker.name, invocation=worker.invocation, bound_ms=bound, lost_ms=terminal,
                              signal=None, exit_status=None, worker_live_at_loss_ms=terminal)
                reason = "client-disappeared"
                break
            if service["state"] in ("exited", "failed"):
                reason = service["result"]
                break
            time.sleep(work.remaining(.06))
    except EXPECTED_FAILURES as error:
        reason = type(error).__name__
        terminal = stamp()
    finally:
        cleanup_start = stamp()
        cleaned = cleanup_owned(started, deadline, lease, cgroups)
    deadline.remaining(1)
    gone = [[pid,key] for pid,key in (proc.get("worker"),proc.get("descendant")) if process(pid, include_zombie=True) != key] if proc else []
    descendants = bool(proc) and len(gone) == 2 and all(
        process(pid, include_zombie=True) != key for records in tracker.values() for pid,key in records)
    if proc:
        proc.update(gone=gone, gone_ms=stamp())
    evidence = {r:dict(name=u.name, invocation=u.invocation, cgroup=f"/system.slice/{u.name}",
                       empty=cleaned.get(u.name) == "clean", cgroup_observation=cgroups.get(u.name), limits=limit.properties() if confirmed.get(r) else {})
                for r,u,limit in (("peer",units["peer"],PEER),("worker",units["worker"],limits))}
    counter = None
    if baseline is not None and reading is not None:
        counter = dict(key=COUNTERS[mode][0], before=baseline[0], after=reading[0],
                       before_ms=baseline[1], after_ms=reading[1])
    record = dict(result="PASS", reason=reason, cleanup=cleaned, descendants_gone=descendants,
                  limits_observed=confirmed, isolated=isolated, ready=bool(proc), service=service,
                  processes=proc, units=evidence, markers=sorted(markers), peer_markers=sorted(peer_markers),
                  client=client, counter=counter, started_ms=began, terminal_ms=terminal,
                  cleanup_ms=cleanup_start, finalized_ms=stamp())
    if not scenario_valid(record, mode, token, config["admission"]):
        record["result"] = "FAIL"
    return record


def supervise(control):
    config = json.loads((control/"claim.json").read_text())
    if control != ETC/f"helmsight-canary-{config['token']}":
        raise ValueError("Control directory ownership mismatch")
    deadline = Deadline(config["start"]+JOB, time.monotonic)
    deadline.remaining(1, reserve=CLEANUP)
    root = control/"work"
    root.mkdir(mode=0o700)
    outcomes = {}
    removed = False
    completed = False
    try:
        cases = ("hosted-cancel",) if config["identity"]["suite"] == "cancel" else NORMAL
        hosted = config["admission"]["hosted_client"]
        for mode in cases:
            if process(hosted[0]) != hosted[1]:
                break
            outcomes[mode] = scenario(root, mode, config, control/"source/isolate.sh", deadline)
            if outcomes[mode]["result"] != "PASS":
                break
        completed = True
    finally:
        deadline.remaining(1)
        if completed and len(outcomes) == len(cases) and all(
            len(x["cleanup"]) == 2 and set(x["cleanup"].values()) == {"clean"} and x["descendants_gone"]
            for x in outcomes.values()
        ):
            shutil.rmtree(root)
            shutil.rmtree(control/"source")
            for name in ("claim.json","receipt-ticket.json","ready"):
                (control/name).unlink(missing_ok=True)
            removed = not root.exists() and not (control/"source").exists()
        payload = dict(schema=SCHEMA, identity=config["identity"], token=config["token"], scenarios=outcomes,
                       workspace_removed=removed, source=config["source"], runner=config["runner"],
                       admission=config["admission"])
        envelope = dict(receipt=payload, sha256=digest(payload))
        # Explicit retained evidence, rather than a privileged recovery command.
        final = None
        if removed:
            final = dict(token=config["token"], receipt_sha256=envelope["sha256"],
                         work_scope_removed=True, receipt_slot_retained=True)
        deadline.remaining(1)
        temp = control/"evidence.new"
        temp.write_text(json.dumps(dict(envelope=envelope, final=final), sort_keys=True)+"\n")
        temp.chmod(0o444)
        temp.replace(control/"evidence.json")


if __name__ == "__main__":
    supervise(Path(sys.argv[1]))
