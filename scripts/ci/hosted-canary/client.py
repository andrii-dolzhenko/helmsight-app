"""Trusted client, executed only from the sealed root-owned snapshot."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

from policy import CLEANUP, JOB, Deadline, identity, verify_receipt, digest
from supervisor import process, props, run

SUPERVISE = "import runpy,sys; p=sys.argv.pop(1); sys.path.insert(0,p); runpy.run_path(p+'/supervisor.py',run_name='__main__')"


def read_regular(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("Expected regular input")
        data = file.read(maximum+1)
        if len(data)>maximum:
            raise ValueError("Input size exceeded")
        return data


def start(control, started, source):
    env = os.environ
    info = identity(env["GITHUB_REPOSITORY"], env["GITHUB_REF"], env["GITHUB_SHA"], env["GITHUB_WORKFLOW_REF"],
                    env["GITHUB_WORKFLOW_SHA"], env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"],
                    env["CANARY_WORKFLOW_ACTUAL"], env["CANARY_REVIEWED_SHA"], env["CANARY_WORKFLOW_EXPECTED"])
    if (env["GITHUB_EVENT_NAME"] != "workflow_dispatch" or env["RUNNER_OS"] != "Linux" or env["RUNNER_ARCH"] != "X64"
            or info["ref"] != env.get("CANARY_REVIEWED_REF") or info["attempt"] != "1" or info["suite"] != "normal"
            or env.get("GITHUB_ACTOR_ID") != env.get("CANARY_REVIEWED_ACTOR")
            or env.get("CANARY_REVIEWED_ACTOR") != "164556809"
            or env.get("CANARY_ADMISSION") != "owner-authorized-synthetic-normal-only"
            or not int(env["CANARY_GRANT_ISSUED"]) <= time.time() < int(env["CANARY_GRANT_EXPIRES"])):
        raise ValueError("External grant and event binding required")
    directory = control/"source"
    for name, expected in source.items():
        target = directory/name
        st = target.lstat()
        if st.st_uid != 0 or st.st_mode & 0o222 or not stat.S_ISREG(st.st_mode):
            raise ValueError("Snapshot ownership or write protection changed")
        if hashlib.sha256(read_regular(target,65536)).hexdigest() != expected:
            raise ValueError("Snapshot byte verification failed")
    if directory.lstat().st_uid != 0 or directory.stat().st_mode & 0o222:
        raise ValueError("Snapshot directory changed")
    if digest(source) != env["CANARY_SOURCE_EXPECTED"]:
        raise ValueError("Snapshot manifest changed")
    token = control.name.removeprefix("helmsight-canary-")
    service = f"helmsight-canary-{token}-supervisor.service"
    deadline = Deadline(started+JOB,time.monotonic)
    work = Deadline(deadline.end-CLEANUP, time.monotonic)
    work.remaining(2)
    if props(service,work).get("LoadState") != "not-found":
        raise ValueError("Existing supervisor unit")
    if not {"cpu","memory","pids"} <= set(Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()):
        raise ValueError("Required cgroup controllers unavailable")
    runner = dict(kernel=os.uname().release, machine=os.uname().machine,
                  systemd=run("/usr/bin/systemctl","--version", clock=work).splitlines()[0],
                  image_version=env["CANARY_RUNNER_IMAGE"])
    admission = dict(ref=info["ref"], source_manifest=digest(source),
                     actor_id=env["GITHUB_ACTOR_ID"], issued=int(env["CANARY_GRANT_ISSUED"]),
                     expires=int(env["CANARY_GRANT_EXPIRES"]), external_review_sha256=env["CANARY_EXTERNAL_REVIEW"],
                     hosted_client=[os.getpid(),process(os.getpid())])
    config = dict(identity=info,token=token,start=started,source=source,runner=runner,admission=admission)
    claim = control/"claim.json"
    claim.write_text(json.dumps(config))
    claim.chmod(0o400)
    public = dict(identity=info,token=token,source=source,runner=runner,admission=admission,deadline=deadline.end)
    ticket = control/"receipt-ticket.json"
    ticket.write_text(json.dumps(public,sort_keys=True)+"\n")
    ticket.chmod(0o444)
    control.chmod(0o755)
    locator = Path("/run")/f"helmsight-canary-ticket-{info['run_id']}-{info['attempt']}.json"
    fd = os.open(locator,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
    with os.fdopen(fd,"w") as file:
        file.write(json.dumps(public,sort_keys=True)+"\n")
    print("CANARY_TICKET "+json.dumps(public,sort_keys=True),flush=True)
    remaining = int(deadline.remaining(JOB))-10
    if remaining <= CLEANUP:
        raise TimeoutError("Insufficient supervisor service allowance")
    run("/usr/bin/systemd-run","--quiet","--unit="+service,
        "--description=HelmSight independent supervisor "+token,"--property=Type=exec",
        "--property=RuntimeMaxSec="+str(remaining),"--property=TimeoutStopSec=5",
        "--property=KillMode=control-group","--property=StandardInput=null",
        "--property=StandardOutput=null","--property=StandardError=null","/usr/bin/env","-i",
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin","/usr/bin/python3","-IB","-c",SUPERVISE,str(directory),str(control),
        clock=work, timeout=5)
    announced = False
    while True:
        wait = deadline.remaining(.1)
        if (control/"evidence.json").is_file():
            data=json.loads(read_regular(control/"evidence.json",65536))
            print("CANARY_EVIDENCE "+json.dumps(data,sort_keys=True),flush=True)
            return 0 if verify_receipt(data["envelope"],info,token,expected_source=source,
                                       expected_runner=runner,expected_admission=admission)=="PASS" else 2
        if not announced and (control/"ready").is_file():
            print("CANARY_HOSTED_CANCELLATION_READY "+token,flush=True)
            announced=True
        time.sleep(wait)


if __name__ == "__main__":
    root, epoch, source_hashes = sys.argv[1:]
    sys.exit(start(Path(root),float(epoch),json.loads(source_hashes)))
