"""Maintain one GitHub incident for a failed published-feed check."""
import json
import os
import subprocess

REPOSITORY = "LIT-Protocol/boxcop"
ISSUES = f"repos/{REPOSITORY}/issues"
MAINTAINER = "glitch003"
MARKER = "<!-- boxcop:package-feed-health -->"


def api(path, method="GET", **data):
    args = ["gh", "api", path, "--method", method]
    if method == "GET":
        args.extend(["--paginate", "--slurp"])
    else:
        args.extend(["--input", "-"])
    return json.loads(subprocess.check_output(
        args, text=True, input=json.dumps(data) if data else None, timeout=60,
    ))


def sync_incident(result, run_id):
    if result not in ("success", "failure"):
        raise ValueError("Expected a completed feed check")
    # The issues endpoint includes PRs. Never modify a user-created lookalike.
    pages = api(f"{ISSUES}?state=open&creator=github-actions%5Bbot%5D&per_page=100")
    incidents = [
        issue["number"] for page in pages for issue in page
        if "pull_request" not in issue and issue["user"]["login"] == "github-actions[bot]"
        and (issue["body"] or "").startswith(MARKER)
    ]
    if result == "success":
        for number in incidents:
            api(f"{ISSUES}/{number}", "PATCH", state="closed", state_reason="completed")
            print(f"Feed recovered. Closed #{number}.")
    elif incidents:
        print(f"Incident #{incidents[0]} is still open.")
    else:
        repo = f"https://github.com/{REPOSITORY}"
        body = (
            f"{MARKER}\n@{MAINTAINER} The [feed check]({repo}/actions/runs/{run_id}) could "
            "not verify both signed feeds. The package snapshot must be at most one hour old "
            "and the skill list at most twelve hours old.\n\n"
            f"Check the [publisher runs]({repo}/actions/workflows/package-feed.yml) and "
            f"[feed branch]({repo}/tree/package-feed-v2) for failures or a pending review. "
            f"Follow the [review instructions]({repo}/blob/main/docs/package-registry-firewall.md"
            "#where-the-list-comes-from) before approving any digest.\n\n"
            "The next successful check will close this issue."
        )
        issue = api(ISSUES, "POST", title="Published malware feed check failed",
                    body=body, assignees=[MAINTAINER])
        print(f"Opened incident #{issue['number']}.")


if __name__ == "__main__":
    if os.environ["GITHUB_REPOSITORY"] != REPOSITORY or os.environ["GITHUB_REF"] != "refs/heads/main":
        raise SystemExit("Feed notifications run only on the official main branch")
    sync_incident(os.environ["CHECK_RESULT"], int(os.environ["GITHUB_RUN_ID"]))
