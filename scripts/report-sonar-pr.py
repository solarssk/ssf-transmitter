"""Report current SonarCloud quality gate and issue details without exposing credentials."""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

logger = logging.getLogger(__name__)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_api(endpoint: str, **params):
    url = "https://sonarcloud.io/api/" + endpoint + "?" + urlencode(params)
    request = Request(url, headers={"Authorization": "Bearer " + os.environ["SONAR_TOKEN"]})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        return json.load(response)


def main():
    report = dict(
        line.split("=", 1) for line in Path(".scannerwork/report-task.txt").read_text().splitlines() if "=" in line
    )
    for _ in range(60):
        task = read_api("ce/task", id=report["ceTaskId"])["task"]
        if task["status"] in {"SUCCESS", "FAILED", "CANCELED"}:
            break
        time.sleep(3)
    else:
        raise RuntimeError("SonarCloud analysis timed out")
    if task["status"] != "SUCCESS":
        raise RuntimeError("SonarCloud analysis did not complete successfully")
    gate = read_api("qualitygates/project_status", analysisId=task["analysisId"])["projectStatus"]
    logger.info("Quality gate: %s", gate["status"])
    for condition in gate["conditions"]:
        logger.info(
            "%s",
            json.dumps({key: condition.get(key) for key in ("metricKey", "status", "actualValue", "errorThreshold")}),
        )
    issues = read_api(
        "issues/search",
        componentKeys="solarssk_ssf-transmitter",
        pullRequest=os.environ["PR_NUMBER"],
        resolved="false",
        ps="100",
    )
    for issue in issues["issues"]:
        logger.info(
            "%s",
            json.dumps({key: issue.get(key) for key in ("component", "line", "rule", "severity", "type", "message")}),
        )
    logger.info("Open SonarCloud issues: %s", issues.get("total", len(issues["issues"])))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    main()
