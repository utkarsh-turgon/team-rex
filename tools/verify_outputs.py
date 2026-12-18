"""Post-run check used by Turgon runtime.verify (exit 0 = verified).

Usage (from the agent workspace root): python3 <repo>/tools/verify_outputs.py scan|fix [client]
Checks <client>-reports/ when a client is given (or VERIFY_CLIENT is set). Otherwise it checks the
folder whose run record (run-record.json / remediation-run-record.json) was written most recently.
Overwriting files does not change a folder's own mtime, so the folder mtime is never used.
"""
import glob
import json
import os
import sys

stage = sys.argv[1] if len(sys.argv) > 1 else "scan"
client = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("VERIFY_CLIENT", "")
record = "run-record.json" if stage == "scan" else "remediation-run-record.json"
if client:
    d = client + "-reports"
    if not os.path.isdir(d):
        sys.exit("no %s/ folder in the workspace" % d)
else:
    dirs = [x for x in glob.glob("*-reports") if os.path.exists(os.path.join(x, record))]
    if not dirs:
        sys.exit("no <client>-reports/%s in the workspace" % record)
    d = max(dirs, key=lambda x: os.path.getmtime(os.path.join(x, record)))

# The run record is written at the end of a run, so it must be fresh: a run that did
# nothing must not pass on reports left over from an earlier run.
max_age = int(os.environ.get("VERIFY_MAX_AGE_S", "1200"))
rec_path = os.path.join(d, record)
if os.path.exists(rec_path):
    import time
    age = time.time() - os.path.getmtime(rec_path)
    if age > max_age:
        print("UNVERIFIED (%s):" % d)
        print(" - %s is %d s old (limit %d s): this run did not write new outputs" % (record, age, max_age))
        sys.exit(1)
errors = []


def load(name):
    p = os.path.join(d, name)
    if not os.path.exists(p):
        errors.append("missing " + p)
        return None
    try:
        return json.load(open(p)) if name.endswith(".json") else open(p).read()
    except ValueError as e:
        errors.append("bad json %s: %s" % (p, e))


if stage == "scan":
    findings = load("findings.json")
    load("cbom.json")
    load("findings.md")
    summary = load("exec-summary.md")
    rr = load("run-record.json")
    need = {"id", "file", "line", "category", "severity", "risk_score", "deadline", "area", "recommended_fix"}
    if isinstance(findings, list):
        if not findings:
            errors.append("findings.json is empty")
        for f in findings:
            miss = need - set(f)
            if miss:
                errors.append("%s missing %s" % (f.get("id", "?"), sorted(miss)))
                break
            if f["severity"] not in ("P1", "P2", "P3", "P4"):
                errors.append("%s bad severity %s" % (f["id"], f["severity"]))
                break
    if isinstance(rr, dict) and not rr.get("scanned_sha"):
        errors.append("run-record.json has no scanned_sha")
    if isinstance(summary, str) and "2030" not in summary:
        errors.append("exec-summary.md does not map findings to the 2030/2035 deadlines")
elif stage == "fix":
    rem = load("remediation.json")
    rr = load("remediation-run-record.json")
    if isinstance(rr, dict):
        t = rr.get("final_tests") or {}
        if not t.get("ran") or t.get("failed"):
            errors.append("final tests not green: %s" % t)
        if not rr.get("branch"):
            errors.append("no branch recorded")
    if isinstance(rem, dict):
        rem = rem.get("fixes", [])
    if isinstance(rem, list) and not any(x.get("status") == "done" for x in rem):
        errors.append("no fix with status done")
else:
    sys.exit("stage must be scan or fix")

if errors:
    print("UNVERIFIED (%s):" % d)
    for e in errors:
        print(" -", e)
    sys.exit(1)
print("VERIFIED %s %s" % (stage, d))
