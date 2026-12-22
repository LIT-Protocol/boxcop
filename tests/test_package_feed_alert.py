"""Exercise feed outage notifications without sending requests to GitHub."""
import importlib.util
import json
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("feed_alert", ROOT / ".github/scripts/package_feed_alert.py")
alert = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(alert)


def test_one_notification_per_outage_and_automatic_recovery(monkeypatch):
    def issue(number, author="github-actions[bot]", body=alert.MARKER):
        return {"number": number, "user": {"login": author}, "body": body}

    unrelated = [issue(1, author="someone"), issue(2, body=None), issue(3, body="Other task"),
                 dict(issue(4), pull_request={})]
    incidents = []
    writes = []

    def github(args, *, text, input, timeout):
        assert args[:2] == ["gh", "api"]
        path, method = args[2], args[4]
        if method == "GET":
            assert path.startswith(alert.ISSUES + "?state=open&")
            assert "--paginate" in args and "--slurp" in args
            return json.dumps([unrelated, incidents])
        data = json.loads(input)
        writes.append((method, path))
        if method == "POST":
            assert data["assignees"] == ["glitch003"]
            assert "@glitch003" in data["body"]
            assert "/actions/runs/123" in data["body"]
            incidents.append(issue(5, body=data["body"]))
            return json.dumps(incidents[0])
        assert method == "PATCH" and path == alert.ISSUES + "/5"
        assert data == {"state": "closed", "state_reason": "completed"}
        return json.dumps(incidents.pop())

    monkeypatch.setattr(subprocess, "check_output", github)
    for result in ("success", "failure", "failure", "success", "success", "failure"):
        alert.sync_incident(result, 123)
    assert writes == [("POST", alert.ISSUES), ("PATCH", alert.ISSUES + "/5"), ("POST", alert.ISSUES)]


def test_issue_lookup_failure_does_not_open_duplicates(monkeypatch):
    def unavailable(path):
        raise subprocess.CalledProcessError(1, ["gh", "api", path])

    monkeypatch.setattr(alert, "api", unavailable)
    with pytest.raises(subprocess.CalledProcessError):
        alert.sync_incident("failure", 123)
    with pytest.raises(ValueError):
        alert.sync_incident("cancelled", 123)
