"""Prepare an immutable PR diff and publish only completed, current AI reviews."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".ai-review"
MAX_DIFF_BYTES = 400_000
MAX_BLOB_BYTES = 1_000_000
MAX_RECONSTRUCTION_BYTES = 4_000_000
SHA = re.compile(r"[a-f0-9]{40}")
BOT = "github-actions[bot]"
SECRET_PATTERN = re.compile(r"sk-ant-|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|-----BEGIN")
logger = logging.getLogger(__name__)


class ReviewValidationError(ValueError):
    """A validation failure with a message safe to log publicly."""


def api(path: str, method: str = "GET", body: dict | None = None):
    """Use the job token only for GitHub's fixed API origin."""
    if not path.startswith("repos/"):
        raise ReviewValidationError("Unexpected GitHub API path")
    req = Request(
        "https://api.github.com/" + path,
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urlopen(req, timeout=30) as response:  # noqa: S310 -- fixed GitHub API origin
        data = response.read()
    return json.loads(data) if data else None


def prefix() -> str:
    repo = os.environ["GITHUB_REPOSITORY"]
    number = os.environ["PR_NUMBER"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not re.fullmatch(r"[1-9][0-9]*", number):
        raise ReviewValidationError("Invalid repository or PR number")
    return f"repos/{repo}/pulls/{number}"


def eligible(pr: dict) -> bool:
    repo = os.environ["GITHUB_REPOSITORY"]
    owner = repo.split("/")[0]
    return (
        pr["state"] == "open"
        and not pr["draft"]
        and pr["head"]["repo"]["full_name"] == repo
        and pr["base"]["repo"]["full_name"] == repo
        and pr["base"]["ref"] == os.environ["DEFAULT_BRANCH"]
        and pr["user"]["login"] in {owner, "dependabot[bot]"}
        and bool(re.fullmatch(r"[a-f0-9]{40}", pr["head"]["sha"]))
        and bool(re.fullmatch(r"[a-f0-9]{40}", pr["base"]["sha"]))
    )


def snapshot(pr: dict) -> dict:
    return {"head": pr["head"]["sha"], "base": pr["base"]["sha"], "base_ref": pr["base"]["ref"]}


def pages(path: str) -> list:
    result = []
    for page in range(1, 32):
        batch = api(f"{path}?per_page=100&page={page}")
        result.extend(batch)
        if len(batch) < 100:
            return result
    raise ReviewValidationError("GitHub pagination limit reached")


def dismiss(head: str) -> None:
    for review in pages(prefix() + "/reviews"):
        if (
            review["user"]["login"] == BOT
            and review["state"] == "APPROVED"
            and review["commit_id"] == head
            and review.get("body", "").startswith(("[ssf-ai-review]", "<!-- ssf-ai-review:"))
        ):
            api(
                prefix() + f"/reviews/{review['id']}/dismissals",
                "PUT",
                {"message": "A new review attempt invalidates this bot's previous approval."},
            )


def complete_patch(file: dict, patch: object) -> bool:
    # GitHub can omit or truncate large patches; never approve unseen changes.
    return (
        isinstance(patch, str)
        and bool(patch)
        and sum(line.startswith("+") for line in patch.splitlines()) == file["additions"]
        and sum(line.startswith("-") for line in patch.splitlines()) == file["deletions"]
    )


def comparison_trees(target: dict) -> tuple[list[dict], list[dict]]:
    """Resolve the same merge base as the PR diff using immutable commit SHAs."""
    repository = prefix().rsplit("/pulls/", 1)[0]
    base, head = target["base"], target["head"]
    if not SHA.fullmatch(base) or not SHA.fullmatch(head):
        raise ReviewValidationError("Invalid comparison identities")
    comparison = api(f"{repository}/compare/{base}...{head}?per_page=1")
    if not isinstance(comparison, dict) or comparison.get("base_commit", {}).get("sha") != base:
        raise ReviewValidationError("Comparison base does not match the reviewed base")
    merge_base = comparison.get("merge_base_commit", {}).get("sha")
    if not isinstance(merge_base, str) or not SHA.fullmatch(merge_base):
        raise ReviewValidationError("Unable to resolve the PR merge base")

    def read_tree(commit: str) -> list[dict]:
        tree = api(f"{repository}/git/trees/{commit}?recursive=1")
        if not isinstance(tree, dict) or tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
            raise ReviewValidationError("Incomplete comparison tree")
        return tree["tree"]

    return read_tree(merge_base), read_tree(head)


def regular_blob(tree: list[dict], filename: str) -> dict:
    entries = [entry for entry in tree if entry.get("path") == filename]
    if len(entries) != 1:
        raise ReviewValidationError("Missing or ambiguous comparison blob")
    entry = entries[0]
    sha, size = entry.get("sha"), entry.get("size")
    if (
        entry.get("type") != "blob"
        or entry.get("mode") not in {"100644", "100755"}
        or not isinstance(sha, str)
        or not SHA.fullmatch(sha)
        or type(size) is not int
        or not 0 <= size <= MAX_BLOB_BYTES
    ):
        raise ReviewValidationError("Comparison blob is not a bounded regular file")
    return entry


def blob_bytes(entry: dict) -> bytes:
    repository = prefix().rsplit("/pulls/", 1)[0]
    blob = api(f"{repository}/git/blobs/{entry['sha']}")
    if (
        not isinstance(blob, dict)
        or blob.get("sha") != entry["sha"]
        or blob.get("encoding") != "base64"
        or blob.get("size") != entry["size"]
        or not isinstance(blob.get("content"), str)
    ):
        raise ReviewValidationError("GitHub blob metadata does not match the comparison tree")
    content = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    identity = hashlib.sha1(f"blob {len(content)}\0".encode() + content, usedforsecurity=False).hexdigest()
    if len(content) != entry["size"] or identity != entry["sha"]:
        raise ReviewValidationError("GitHub blob content does not match its identity")
    if b"\0" in content:
        raise ReviewValidationError("Comparison blob is not readable text")
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReviewValidationError("Comparison blob is not readable UTF-8 text") from exc
    return content


def text_diff(before: bytes, after: bytes) -> str:
    """Diff bytes as data, outside the checkout, without repo config or secrets."""
    with tempfile.TemporaryDirectory(prefix="ssf-review-") as directory:
        root = Path(directory)
        (root / "before").write_bytes(before)
        (root / "after").write_bytes(after)
        try:
            completed = subprocess.run(
                [
                    "/usr/bin/git",
                    "diff",
                    "--no-index",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--no-renames",
                    "--diff-algorithm=myers",
                    "--indent-heuristic",
                    "--unified=3",
                    "--",
                    "before",
                    "after",
                ],
                cwd=root,
                env={
                    "PATH": os.defpath,
                    "HOME": directory,
                    "XDG_CONFIG_HOME": directory,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_ATTR_NOSYSTEM": "1",
                    "LC_ALL": "C",
                },
                capture_output=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ReviewValidationError("Text diff reconstruction timed out") from exc
    output = completed.stdout.decode("utf-8")
    first_hunk = output.find("\n@@ ")
    if completed.returncode != 1 or first_hunk < 0:
        raise ReviewValidationError("Unable to reconstruct a readable text patch")
    return output[first_hunk + 1 :].removesuffix("\n")


def reconstruct_patch(file: dict, trees: tuple[list[dict], list[dict]], remaining: int) -> tuple[str, int]:
    before = regular_blob(trees[0], file["filename"])
    after = regular_blob(trees[1], file["filename"])
    if before["mode"] != after["mode"] or after["sha"] != file.get("sha"):
        raise ReviewValidationError("Comparison blob does not match the changed regular file")
    size = before["size"] + after["size"]
    if size > remaining:
        raise ReviewValidationError("Blob reconstruction exceeds the automated review limit")
    patch = text_diff(blob_bytes(before), blob_bytes(after))
    if not complete_patch(file, patch):
        raise ReviewValidationError("Reconstructed patch does not cover all reported changes")
    return patch, size


def build_diff(files: list[dict], expected_count: int, target: dict | None = None) -> str:
    if not files or len(files) != expected_count or len(files) > 100:
        raise ReviewValidationError("Incomplete or oversized changed-file list")
    parts = []
    trees = None
    remaining = MAX_RECONSTRUCTION_BYTES
    for file in files:
        patch = file.get("patch")
        if not complete_patch(file, patch):
            sha = file.get("sha")
            if target is not None and file.get("status") == "modified" and isinstance(sha, str) and SHA.fullmatch(sha):
                if trees is None:
                    trees = comparison_trees(target)
                patch, size = reconstruct_patch(file, trees, remaining)
                remaining -= size
            elif not isinstance(patch, str) or not patch:
                raise ReviewValidationError("A changed file has no readable patch")
            else:
                raise ReviewValidationError("Patch does not cover all reported changes")
        parts.append(json.dumps({k: file[k] for k in ("filename", "status", "previous_filename") if k in file}))
        parts.append(patch)
    diff = "\n".join(parts)
    size = len(diff.encode())
    if size > MAX_DIFF_BYTES:
        raise ReviewValidationError(
            f"Diff exceeds the automated review limit ({size} bytes; limit {MAX_DIFF_BYTES} bytes)"
        )
    return diff


def prepare() -> None:
    pr = api(prefix())
    # Re-review failure must not leave an older approval of the same head alive.
    dismiss(pr["head"]["sha"])
    if not eligible(pr) or snapshot(pr)["base"] != os.environ["CHECKOUT_SHA"]:
        raise ReviewValidationError("PR is ineligible or base checkout changed")
    files = pages(prefix() + "/files")
    diff = build_diff(files, pr["changed_files"], snapshot(pr))
    logger.info("Review diff: %d files, %d bytes (limit %d bytes)", len(files), len(diff.encode()), MAX_DIFF_BYTES)
    if snapshot(api(prefix())) != snapshot(pr):
        raise ReviewValidationError("PR changed while collecting the diff")
    STATE.mkdir(exist_ok=True)
    (STATE / "pr.diff").write_text(diff)
    (STATE / "files.json").write_text(
        json.dumps([{key: file[key] for key in ("additions", "deletions")} for file in files])
    )
    (STATE / "target.json").write_text(
        json.dumps(
            {
                **snapshot(pr),
                "files": [f["filename"] for f in files],
                "digest": hashlib.sha256(diff.encode()).hexdigest(),
            }
        )
    )


def verdict(raw: str, files: list[str], outcome: str) -> tuple[bool, str]:
    if outcome != "success":
        raise ReviewValidationError("Model did not complete successfully")
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {
        "verdict",
        "complete",
        "reviewed_files",
        "summary",
        "blocking_findings",
    }:
        raise ReviewValidationError("Invalid model result")
    if value["verdict"] not in {"approve", "comment"} or type(value["complete"]) is not bool:
        raise ReviewValidationError("Invalid verdict")
    reviewed = value["reviewed_files"]
    if not isinstance(reviewed, list) or any(not isinstance(item, str) for item in reviewed):
        raise ReviewValidationError("Invalid reviewed-file list")
    if not value["complete"]:
        raise ReviewValidationError("Model reported an incomplete review")
    if sorted(reviewed) != sorted(files):
        expected, actual = set(files), set(reviewed)
        raise ReviewValidationError(
            f"Review file coverage mismatch (missing: {len(expected - actual)}, "
            f"unexpected: {len(actual - expected)}, duplicates: {len(reviewed) - len(actual)})"
        )
    summary = value["summary"]
    findings = value["blocking_findings"]
    if not isinstance(summary, str) or not summary.strip() or not isinstance(findings, list):
        raise ReviewValidationError("Missing review summary or findings")
    lines = [summary]
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != {"file", "issue"}:
            raise ReviewValidationError("Invalid finding")
        if finding["file"] not in files or not isinstance(finding["issue"], str) or not finding["issue"].strip():
            raise ReviewValidationError("Invalid finding target")
        lines.append(f"- {finding['file']}: {finding['issue']}")
    body = "\n\n".join(lines)
    if len(body) > 12_000 or SECRET_PATTERN.search(body):
        raise ReviewValidationError("Review text is unsafe or oversized")
    return value["verdict"] == "approve" and not findings, body


def check_target() -> None:
    target = json.loads((STATE / "target.json").read_text())
    current = api(prefix())
    if not eligible(current) or snapshot(current) != {key: target[key] for key in ("head", "base", "base_ref")}:
        raise ReviewValidationError("PR target changed; no fallback requested")


def provider_verdict(target: dict) -> tuple[bool, str, str]:
    raw = os.environ.get("STRUCTURED", "")
    if os.environ.get("CLAUDE_STATUS") != "unavailable":
        approve, text = verdict(raw, target["files"], os.environ.get("MODEL_OUTCOME", ""))
        return approve, "Automated Claude review", text

    # A provider outage is not a second chance to discard actual model findings.
    if raw or os.environ.get("CODEX_OUTCOME") != "success":
        raise ReviewValidationError("Provider fallback failed or a Claude result exists")
    status = os.environ.get("CODEX_STATUS")
    if status in {"clean", "findings"}:
        result_id = os.environ.get("CODEX_RESULT_ID", "")
        kind = os.environ.get("CODEX_RESULT_KIND")
        expected_kind = "comment" if status == "clean" else "review"
        if not re.fullmatch(r"[1-9][0-9]*", result_id) or kind != expected_kind:
            raise ReviewValidationError("Invalid Codex result reference")
        anchor = "issuecomment" if kind == "comment" else "pullrequestreview"
        repo = os.environ["GITHUB_REPOSITORY"]
        number = os.environ["PR_NUMBER"]
        url = f"https://github.com/{repo}/pull/{number}#{anchor}-{result_id}"
        text = (
            "Claude was unavailable. The official Codex connector reported no major issues for this commit. "
            if status == "clean"
            else "Claude was unavailable. Codex reported findings; address them before merging. "
        )
        return status == "clean", "Codex subscription fallback", text + url

    if status != "unavailable":
        raise ReviewValidationError("No verified Codex result or confirmed provider unavailability")

    # Same explicit maintainer policy as Admitto: never describe this as a completed review.
    # This path covers provider unavailability only; unknown/validation/API failures fail closed.
    reason = os.environ.get("CLAUDE_REASON", "")
    codex_reason = os.environ.get("CODEX_REASON", "")
    transient_reasons = {
        "rate_limit",
        "overloaded",
        "server_error",
        "usage_limit",
        "provider_service",
        "no_model_response",
    }
    if reason not in transient_reasons or codex_reason != "review_timeout":
        raise ReviewValidationError("Provider configuration or unconfirmed outage; no policy approval")
    return (
        True,
        "Conditional approval by maintainer policy (no completed AI review)",
        f"Claude was unavailable ({reason}); Codex was unavailable ({codex_reason}). "
        "This approval satisfies only the review gate and does not confirm code correctness. "
        "The maintainer must review the full diff manually before merging. Required CI checks still apply.",
    )


def submit() -> bool:
    target = json.loads((STATE / "target.json").read_text())
    current = api(prefix())
    if not eligible(current) or snapshot(current) != {k: target[k] for k in ("head", "base", "base_ref")}:
        raise ReviewValidationError("PR target changed; no review published")
    files = pages(prefix() + "/files")
    diff = build_diff(files, current["changed_files"], snapshot(current))
    if hashlib.sha256(diff.encode()).hexdigest() != target["digest"]:
        raise ReviewValidationError("Diff changed; no review published")
    approve, source, text = provider_verdict(target)
    heading = "AI review" if source == "Automated Claude review" else source
    body = (
        f"<!-- ssf-ai-review:{target['head']} -->\n"
        f"**{heading}** of `{target['head'][:7]}` (automated, second identity; the maintainer merges). "
        f"Model, coverage and run details are in the AI review status comment.\n\n{text}"
    )
    # Full comparison immediately before posting, including the base commit.
    final = api(prefix())
    if not eligible(final) or snapshot(final) != snapshot(current):
        raise ReviewValidationError("PR changed before publication")
    posted = api(
        prefix() + "/reviews",
        "POST",
        {"commit_id": target["head"], "event": "APPROVE" if approve else "COMMENT", "body": body},
    )
    if approve:
        # GitHub has no base-SHA precondition on review creation. Revoke this exact
        # review if a concurrent change or failed read prevents confirmation.
        try:
            published = api(prefix())
            if not eligible(published) or snapshot(published) != snapshot(current):
                raise ReviewValidationError("PR changed during publication")
        except ValueError, KeyError, OSError, TypeError:
            api(
                prefix() + f"/reviews/{posted['id']}/dismissals",
                "PUT",
                {"message": "Unable to confirm the reviewed target after publication; approval withdrawn."},
            )
            raise
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        if source == "Codex subscription fallback":
            state = "codex-clean" if approve else "codex-findings"
        elif source.startswith("Conditional approval"):
            state = "no-provider"
        else:
            state = "approved" if approve else "findings"
        try:
            with Path(output_file).open("a") as output:
                output.write(f"state={state}\n")
        except OSError:
            logger.warning("Unable to record the review status for the status comment")
    return approve


def main() -> int:
    try:
        if sys.argv[1:] == ["prepare"]:
            prepare()
            return 0
        if sys.argv[1:] == ["check-target"]:
            check_target()
            return 0
        if sys.argv[1:] == ["submit"]:
            return 0 if submit() else 1
        raise ReviewValidationError("Expected prepare, check-target or submit")
    except ReviewValidationError as exc:
        logger.error("AI review validation failed: %s", exc)
        return 1
    except ValueError, KeyError, OSError, TypeError:
        # Never echo raw provider/API errors or untrusted model output into public logs.
        logger.error("AI review failed due to an API, input or I/O error. Inspect any review it published.")
        return 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    raise SystemExit(main())
