"""Manage PR metadata from trusted main-branch code only."""
import json
import os
import re
import subprocess
from urllib.parse import quote

AREAS = {
    "cache": r"cache",
    "resolution": r"resol|recurs|iteration|referral|routes|roots|machine|hierarchy|answer",
    "transport": r"transport|network|udp|tcp",
    "wire": r"message|dns-names|/name\.|edns|opcode|rcode|writer|response|flags|header",
    "policy": r"special|minimis|reverse|/policy\.",
    "limits": r"limits|deadline|budget",
    "verification": r"^(proofs|verification|evals|scripts)/|specs/evidence",
    "performance": r"^benchmarks/",
    "workflow": r"^\.github/|^agents.md$|^contributing.md$",
    "docs": r"^readme|^examples/|^docs/",
}
PASSED = "ci: passed"


def api(path, method="GET", pages=False, **data):
    cmd = ["gh", "api", "repos/" + os.environ["GITHUB_REPOSITORY"] + path, "-X", method]
    if pages:
        cmd += ["--paginate", "--slurp"]
    if data:
        cmd += ["--input", "-"]
    output = subprocess.check_output(cmd, input=json.dumps(data) if data else None, text=True)
    result = json.loads(output) if output.strip() else None
    return [item for page in result for item in page] if pages else result


def features(paths):
    matches = {"feature: " + area for area, pattern in AREAS.items()
               if any(re.search(pattern, path.lower()) for path in paths)}
    return matches or {"feature: core"}


def update(number):
    pr = api(f"/pulls/{number}")
    if pr["state"] != "open" or pr["base"]["ref"] != "main":
        return
    sha = pr["head"]["sha"]
    files = api(f"/pulls/{number}/files?per_page=100", pages=True)
    desired = features([file["filename"] for file in files])
    runs = api(f"/actions/workflows/kani.yml/runs?event=pull_request&head_sha={sha}&per_page=100")
    latest = next((run for run in runs["workflow_runs"]
                   if run["head_branch"] == pr["head"]["ref"]
                   and run["head_repository"] and pr["head"]["repo"]
                   and run["head_repository"]["id"] == pr["head"]["repo"]["id"]
                   and (not run["pull_requests"] or any(
                       p["number"] == number for p in run["pull_requests"]))), None)
    if latest and latest["status"] == "completed" and latest["conclusion"] == "success":
        desired.add(PASSED)
    current = api(f"/pulls/{number}")
    if current["head"]["sha"] != sha:
        return
    managed = {"feature: " + area for area in (*AREAS, "core")} | {PASSED}
    existing = {label["name"] for label in current["labels"]} & managed
    path = f"/issues/{number}/labels"
    for label in existing - desired:
        api(path + "/" + quote(label, safe=""), "DELETE")
    if desired - existing:
        api(path, "POST", labels=sorted(desired - existing))


def main(event):
    if "comment" in event:
        number = event["issue"]["number"]
        comment = event["comment"]
        pr = api(f"/pulls/{number}")
        sha = pr["head"]["sha"]
        user = comment["user"]["login"]
        if (pr["state"] == "open" and pr["base"]["ref"] == "main"
                and comment["body"].strip() == f"/reviewed {sha}"
                and api(f"/collaborators/{user}/permission")["permission"] in ("admin", "write")):
            api(f"/statuses/{sha}", "POST", state="success", context="Independent review",
                description=f"Review confirmed by {user}", target_url=comment["html_url"])
    elif "workflow_run" in event:
        run = event["workflow_run"]
        # Fork runs may omit the associated PR.
        pulls = run["pull_requests"] or api("/pulls?base=main&state=open&per_page=100", pages=True)
        for pr in pulls:
            if pr["head"]["sha"] == run["head_sha"]:
                update(pr["number"])
    else:
        update(event["number"])


if __name__ == "__main__":
    with open(os.environ["GITHUB_EVENT_PATH"]) as payload:
        main(json.load(payload))
