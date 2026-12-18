"""Pure policy for the hosted isolation proposal."""
import hashlib
import json
import math
import subprocess
import re
from dataclasses import dataclass

CLEANUP = 60
JOB = 720
SIGNALS = ("client-loss", "sigterm")
NORMAL = ("boundary", "cpu", "memory", "pids", "deadline", "failed", *SIGNALS)
NETWORK = {"v4": "192.0.2.23", "v6": "2001:db8::23"}
TCP_PORT = 17633
UDP_PORT = 17634


@dataclass(frozen=True)
class Limits:
    cpu: int
    memory: int
    tasks: int
    seconds: int

    def properties(self):
        return {
            "CPUQuota": f"{self.cpu}%",
            "MemoryMax": str(self.memory * 1024**2),
            "MemorySwapMax": "0",
            "TasksMax": str(self.tasks),
            "RuntimeMaxSec": str(self.seconds),
        }


OFFLINE = Limits(200, 3072, 128, 540)
PEER = Limits(100, 256, 16, 180)
CASES = {
    "boundary": Limits(200, 3072, 128, 18),
    "cpu": Limits(10, 64, 8, 8),
    "memory": Limits(100, 64, 8, 8),
    "pids": Limits(100, 64, 8, 8),
    "deadline": Limits(100, 64, 8, 5),
    "failed": Limits(100, 64, 8, 10),
    "client-loss": Limits(100, 64, 8, 15),
    "sigterm": Limits(100, 64, 8, 15),
    "hosted-cancel": Limits(100, 64, 8, 95),
}


def identity(repo, ref, sha, workflow_ref, workflow_sha, run, attempt, workflow_hash, expected_sha, expected_hash):
    prefix = "refs/heads/ci-reviewed/hosted-canary-"
    if repo != "andrii-dolzhenko/helmsight-app":
        raise ValueError("Unexpected repository")
    if not re.fullmatch(prefix + r"(normal|cancel)/[a-z0-9-]+", ref):
        raise ValueError("Unexpected ref")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or workflow_sha != sha or sha != expected_sha:
        raise ValueError("Unreviewed event or workflow revision")
    if workflow_ref != f"{repo}/.github/workflows/hosted-isolation-canary.yml@{ref}":
        raise ValueError("Unexpected workflow path")
    if not re.fullmatch(r"[0-9a-f]{64}", workflow_hash) or workflow_hash != expected_hash:
        raise ValueError("Unreviewed workflow bytes")
    if not all(re.fullmatch(r"[1-9][0-9]{0,19}", v) for v in (run, attempt)):
        raise ValueError("Invalid run identity")
    return dict(repo=repo, ref=ref, event_sha=sha, workflow_ref=workflow_ref, workflow_sha=workflow_sha,
                run_id=run, attempt=attempt, workflow_hash=workflow_hash,
                suite="cancel" if ref.startswith(prefix+"cancel/") else "normal")


def owned_name(token, scenario, role):
    if not re.fullmatch(r"[a-f0-9]{24}", token) or scenario not in CASES or role not in ("peer", "worker"):
        raise ValueError("Invalid owned unit identity")
    return f"helmsight-canary-{token}-{scenario}-{role}.service"


def budget(start, now, seconds):
    if not start <= now or now + seconds + CLEANUP > start + JOB:
        raise ValueError("Insufficient remaining scenario time and cleanup reserve")


@dataclass(frozen=True)
class Deadline:
    end: float
    now: object

    def remaining(self, cap, *, reserve=0):
        left = self.end - reserve - self.now()
        if not math.isfinite(left) or left <= 0 or cap <= 0:
            raise TimeoutError("Absolute canary deadline exhausted")
        return min(left, cap)

    def admit(self, seconds):
        if self.remaining(seconds, reserve=CLEANUP) < seconds:
            raise TimeoutError("Scenario cannot fit with cleanup reserved")

    def clipped(self, seconds):
        return Deadline(self.now() + self.remaining(seconds), self.now)


EXPECTED_FAILURES = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)


def cleanup(units, inspect, stop, empty, auxiliary=None):
    outcomes = {}
    if auxiliary is not None:
        try:
            auxiliary()
        except EXPECTED_FAILURES as error:
            outcomes["auxiliary"] = type(error).__name__
    for unit, owner in units.items():
        try:
            observed = inspect(unit)
            if observed != owner:
                raise ValueError("Unexpected resource ownership")
            stop(unit)
            if not empty(unit):
                raise ValueError("Owned cgroup is still populated")
        except EXPECTED_FAILURES as error:
            outcomes[unit] = type(error).__name__
        else:
            outcomes[unit] = "clean"
    return outcomes


def digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


SCHEMA = 2
ROLES = ("peer", "worker")
BOUNDARY_MARKER = "boundary-pass"
PEER_MARKERS = {"boundary-pass", "peer-armed", "ready"}
SIGNAL_NUMBER = {"client-loss": 9, "sigterm": 15}
COUNTERS = {
    "cpu": ("nr_throttled", "cpu-throttled"),
    "memory": ("oom_kill", "memory-denied"),
    "pids": ("max", "pids-denied"),
}


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= 2**63-1


def process_identity(value):
    return (isinstance(value, list) and len(value) == 2 and integer(value[0], 1)
            and integer(value[1], 1))


def unit_evidence(token, scenario, evidence, proc):
    if not isinstance(evidence, dict) or set(evidence) != set(ROLES):
        return False
    seen = set()
    for role, unit in evidence.items():
        if not isinstance(unit, dict):
            return False
        name = owned_name(token, scenario, role)
        invocation = unit.get("invocation")
        limit = PEER if role == "peer" else CASES[scenario]
        if (unit.get("name") != name or unit.get("cgroup") != "/system.slice/"+name
                or not isinstance(invocation, str) or not re.fullmatch(r"[0-9a-f]{32}", invocation)
                or invocation == "0"*32 or invocation in seen or unit.get("empty") is not True
                or unit.get("cgroup_observation") not in ("absent", "unpopulated")
                or unit.get("limits") != limit.properties()):
            return False
        seen.add(invocation)
    return proc.get("invocation") == evidence["worker"]["invocation"]


def process_evidence(evidence, cleanup_start, finalized):
    if not isinstance(evidence, dict):
        return False
    worker, child = evidence.get("worker"), evidence.get("descendant")
    gone, ready, checked = evidence.get("gone"), evidence.get("alive_ms"), evidence.get("gone_ms")
    return (process_identity(worker) and process_identity(child) and worker[0] != child[0]
            and gone == [worker, child] and all(integer(n) for n in (ready, checked))
            and ready <= cleanup_start <= checked <= finalized)


def client_evidence(scenario, link, proc, token, cleanup_start, admission):
    if not isinstance(link, dict):
        return False
    client = link.get("identity")
    bound, lost, last_seen = (link.get("bound_ms"), link.get("lost_ms"),
                              link.get("worker_live_at_loss_ms"))
    if (not process_identity(client) or client[0] in (proc["worker"][0], proc["descendant"][0])
            or link.get("scope") != owned_name(token, scenario, "worker")
            or link.get("invocation") != proc["invocation"]
            or not all(integer(n) for n in (bound, lost, last_seen))
            or not bound <= proc["alive_ms"] <= last_seen <= lost <= cleanup_start):
        return False
    if scenario == "hosted-cancel":
        return (link.get("kind") == "hosted-client" and link.get("trigger") == "client-disappeared"
                and link.get("signal") is None and link.get("exit_status") is None
                and isinstance(admission, dict) and admission.get("hosted_client") == client)
    signal_number = SIGNAL_NUMBER[scenario]
    sent, last_live = link.get("signal_ms"), link.get("worker_live_at_signal_ms")
    return (link.get("kind") == "lease-client" and link.get("trigger") == "lease-eof"
            and integer(link.get("signal"), 1) and link["signal"] == signal_number
            and type(link.get("exit_status")) is int and link["exit_status"] == -signal_number
            and all(integer(n) for n in (sent, last_live)) and proc["alive_ms"] <= last_live <= sent <= last_seen)


def scenario_valid(record, scenario, token, admission):
    windows = ("started_ms", "terminal_ms", "cleanup_ms", "finalized_ms")
    stamp = tuple(record.get(name) for name in windows)
    if (not all(integer(n) and n <= JOB*1000 for n in stamp) or tuple(sorted(stamp)) != stamp
            or stamp[1] > (JOB-CLEANUP)*1000):
        return False
    started, terminal, cleanup_start, finalized = stamp
    proc = record.get("processes")
    if (not process_evidence(proc, cleanup_start, finalized) or not started <= proc["alive_ms"] <= terminal
            or not unit_evidence(token, scenario, record.get("units"), proc)):
        return False
    owned = {owned_name(token, scenario, role): "clean" for role in ROLES}
    if (record.get("cleanup") != owned or record.get("descendants_gone") is not True
            or record.get("ready") is not True or record.get("isolated") is not True
            or record.get("limits_observed") != {"peer": True, "worker": True}
            or record.get("peer_markers") != sorted(PEER_MARKERS)):
        return False
    service, markers = record.get("service"), record.get("markers")
    if (not isinstance(service, dict) or not integer(service.get("status"))
            or not isinstance(markers, list) or not all(isinstance(m, str) for m in markers)
            or len(set(markers)) != len(markers)):
        return False
    expected_markers = {"ready", "descendant-ready"}
    if scenario == "boundary":
        expected_markers.add(BOUNDARY_MARKER)
    if scenario in COUNTERS:
        expected_markers.add(COUNTERS[scenario][1])
    if set(markers) != expected_markers:
        return False
    if scenario in SIGNALS or scenario == "hosted-cancel":
        reason = "client-disappeared" if scenario == "hosted-cancel" else "lease-eof"
        return (record.get("reason") == reason and service == {"state": "running", "result": "success", "status": 0}
                and client_evidence(scenario, record.get("client"), proc, token, cleanup_start, admission)
                and record["client"]["lost_ms"] == terminal and record.get("counter") is None)
    if record.get("client") is not None:
        return False
    if scenario == "deadline":
        return (record.get("reason") == "timeout" and service["state"] == "failed"
                and service["result"] == "timeout" and service["status"] in (9, 15)
                and record.get("counter") is None)
    if scenario == "failed":
        return (record.get("reason") == "exit-code" and service == {"state": "failed", "result": "exit-code", "status": 42}
                and record.get("counter") is None)
    if record.get("reason") != "success" or service != {"state": "exited", "result": "success", "status": 0}:
        return False
    counter = record.get("counter")
    if scenario == "boundary":
        return counter is None
    if not isinstance(counter, dict) or counter.get("key") != COUNTERS[scenario][0]:
        return False
    before, after = counter.get("before"), counter.get("after")
    first, last = counter.get("before_ms"), counter.get("after_ms")
    return (all(integer(n) for n in (before, after, first, last))
            and before < after and proc["alive_ms"] <= first < last <= terminal)


def normal_sequence_valid(cases):
    """Check cross-scenario evidence after all individual records have been validated."""
    previous_start, previous_finish = -1, 0
    invocations, processes = set(), set()
    for name in NORMAL:
        record = cases[name]
        started = record["started_ms"]
        if started <= previous_start or started < previous_finish:
            return False
        previous_start, previous_finish = started, record["finalized_ms"]

        unit_ids = {record["units"][role]["invocation"] for role in ROLES}
        proc_ids = {tuple(record["processes"][role]) for role in ("worker", "descendant")}
        if invocations & unit_ids or processes & proc_ids:
            return False
        invocations.update(unit_ids)
        processes.update(proc_ids)
    return True


def verify_receipt(envelope, expected_identity, expected_token, hosted_cancelled=None,
                   expected_source=None, expected_runner=None, expected_admission=None):
    if not isinstance(envelope, dict):
        return "INCOMPLETE"
    receipt = envelope.get("receipt")
    if not isinstance(receipt, dict) or receipt.get("schema") != SCHEMA or digest(receipt) != envelope.get("sha256"):
        return "INCOMPLETE"
    if receipt.get("identity") != expected_identity or receipt.get("token") != expected_token:
        return "INCOMPLETE"
    if (not expected_source or not expected_runner or not expected_admission or receipt.get("source") != expected_source
            or receipt.get("runner") != expected_runner or receipt.get("admission") != expected_admission):
        return "INCOMPLETE"
    if (not process_identity(expected_admission.get("hosted_client"))
            or expected_identity.get("attempt") != "1" or expected_admission.get("ref") != expected_identity.get("ref")
            or expected_admission.get("source_manifest") != digest(expected_source)
            or not integer(expected_admission.get("expires"), 1)
            or not re.fullmatch(r"[1-9][0-9]*", str(expected_admission.get("actor_id","")))):
        return "INCOMPLETE"
    if not re.fullmatch(r"[a-f0-9]{24}", expected_token) or receipt.get("workspace_removed") is not True:
        return "INCOMPLETE"
    required = ("hosted-cancel",) if expected_identity["suite"] == "cancel" else NORMAL
    cases = receipt.get("scenarios")
    if not isinstance(cases, dict) or set(cases) != set(required):
        return "INCOMPLETE"
    for scenario in required:
        record = cases[scenario]
        if not isinstance(record, dict):
            return "INCOMPLETE"
        if record.get("result") == "FAIL":
            return "FAIL"
        if record.get("result") != "PASS" or not scenario_valid(record, scenario, expected_token, expected_admission):
            return "INCOMPLETE"
    if expected_identity["suite"] == "cancel":
        if hosted_cancelled is not True:
            return "INCOMPLETE"
    elif not normal_sequence_valid(cases):
        return "INCOMPLETE"
    return "PASS"


def hosted_run_matches(record, wanted, conclusion, actor_id=None, *, event="workflow_dispatch"):
    """Evaluate an independent GitHub readback, never a runner's claim."""
    return (isinstance(record, dict) and record.get("status") == "completed" and record.get("conclusion") == conclusion
            and (actor_id is None or (str((record.get("actor") or {}).get("id")) == actor_id
                                    and str((record.get("triggering_actor") or {}).get("id")) == actor_id))
            and str(record.get("id")) == wanted["run_id"]
            and str(record.get("run_attempt")) == wanted["attempt"]
            and record.get("repository", {}).get("full_name") == wanted["repo"]
            and record.get("head_sha") == wanted["event_sha"]
            and record.get("head_branch") == wanted["ref"].removeprefix("refs/heads/")
            and str(record.get("path", "")).split("@", 1)[0] == ".github/workflows/hosted-isolation-canary.yml"
            and record.get("event") == event)


def hosted_cancelled(record, wanted):
    # Retain the historical push cancellation fixture contract, separate from ADR-091.
    return hosted_run_matches(record, wanted, "cancelled", event="push")


def final_cleanup_matches(record, token, envelope):
    return (record.get("token") == token and record.get("work_scope_removed") is True
            and record.get("receipt_slot_retained") is True
            and isinstance(envelope.get("sha256"), str)
            and record.get("receipt_sha256") == envelope["sha256"])
