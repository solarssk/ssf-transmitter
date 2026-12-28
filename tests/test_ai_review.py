"""Fail-closed review publication and immutable target regression tests."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("review", Path(__file__).resolve().parents[1] / "scripts/ai-review.py")
assert SPEC is not None
assert SPEC.loader is not None
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)

CHANGED_WORKFLOW = ".github/workflows/ci.yml"
CONTEXT_GUIDE = "AGENTS.md"
REPOSITORY_API = "repos/solarssk/ssf-transmitter"


def result(**changes):
    return json.dumps(
        {
            "verdict": "approve",
            "complete": True,
            "reviewed_files": ["app/main.py"],
            "summary": "Checked the complete patch and its base context.",
            "blocking_findings": [],
            **changes,
        }
    )


def pr(**changes):
    return {
        "state": "open",
        "draft": False,
        "user": {"login": "solarssk"},
        "head": {"sha": "a" * 40, "repo": {"full_name": "solarssk/ssf-transmitter"}},
        "base": {"sha": "b" * 40, "ref": "main", "repo": {"full_name": "solarssk/ssf-transmitter"}},
        "changed_files": 1,
        **changes,
    }


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "solarssk/ssf-transmitter")
    monkeypatch.setenv("PR_NUMBER", "12")
    monkeypatch.setenv("DEFAULT_BRANCH", "main")
    monkeypatch.setenv("CHECKOUT_SHA", "b" * 40)


def test_complete_clean_review_can_approve():
    assert review.verdict(result(), ["app/main.py"], "success")[0]


@pytest.mark.parametrize("outcome", ["", "failure", "cancelled", "skipped"])
def test_provider_failure_is_never_an_approval(outcome):
    raw = result()
    with pytest.raises(ValueError):
        review.verdict(raw, ["app/main.py"], outcome)


@pytest.mark.parametrize("raw", ["", "{}", "[]", "null", "not json"])
def test_invalid_provider_result_is_rejected(raw):
    with pytest.raises(ValueError):
        review.verdict(raw, ["app/main.py"], "success")


@pytest.mark.parametrize(
    "changes",
    [
        {"complete": False},
        {"reviewed_files": []},
        {"reviewed_files": ["other.py"]},
        {"reviewed_files": ["app/main.py", "app/main.py"]},
        {"summary": ""},
        {"complete": "true"},
        {"summary": "sk-ant-fake-token"},
    ],
)
def test_incomplete_or_unsafe_review_is_rejected(changes):
    raw = result(**changes)
    with pytest.raises(ValueError):
        review.verdict(raw, ["app/main.py"], "success")


def test_changed_file_review_can_describe_base_context_in_summary():
    approved, body = review.verdict(
        result(
            reviewed_files=[CHANGED_WORKFLOW],
            summary=f"Reviewed the entire patch and read {CONTEXT_GUIDE} as base context.",
        ),
        [CHANGED_WORKFLOW],
        "success",
    )
    assert approved
    assert CONTEXT_GUIDE in body


@pytest.mark.parametrize(
    "paths,reason",
    [
        ([CHANGED_WORKFLOW, CONTEXT_GUIDE], "missing: 0, unexpected: 1, duplicates: 0"),
        ([CONTEXT_GUIDE], "missing: 1, unexpected: 1, duplicates: 0"),
        ([CHANGED_WORKFLOW, CHANGED_WORKFLOW], "missing: 0, unexpected: 0, duplicates: 1"),
        ([], "missing: 1, unexpected: 0, duplicates: 0"),
    ],
)
def test_inexact_changed_file_coverage_is_rejected_without_logging_paths(paths, reason):
    raw = result(reviewed_files=paths)
    with pytest.raises(review.ReviewValidationError, match=reason) as exc:
        review.verdict(raw, [CHANGED_WORKFLOW], "success")
    assert CONTEXT_GUIDE not in str(exc.value)
    assert CHANGED_WORKFLOW not in str(exc.value)


def test_findings_override_approve_verdict():
    assert not review.verdict(
        result(blocking_findings=[{"file": "app/main.py", "issue": "Concrete broken path"}]), ["app/main.py"], "success"
    )[0]


def test_fork_draft_and_untrusted_author_are_ineligible():
    assert review.eligible(pr())
    assert not review.eligible(pr(draft=True))
    assert not review.eligible(pr(user={"login": "unknown"}))
    assert not review.eligible(pr(head={"sha": "a" * 40, "repo": {"full_name": "other/fork"}}))
    assert review.eligible(pr(user={"login": "dependabot[bot]"}))


def file_patch(**changes):
    return {
        "filename": "app/main.py",
        "status": "modified",
        "patch": "@@ -1 +1 @@\n-old\n+new",
        "additions": 1,
        "deletions": 1,
        **changes,
    }


@pytest.mark.parametrize(
    "files,count",
    [
        ([], 1),
        ([file_patch()], 2),
        ([file_patch(patch=None)], 1),
        ([file_patch(additions=2)], 1),
        ([file_patch(deletions=0)], 1),
    ],
)
def test_unreadable_or_incomplete_diff_is_rejected(files, count):
    with pytest.raises(ValueError):
        review.build_diff(files, count)


def git_blob(path: str, content: bytes) -> tuple[dict, dict]:
    sha = hashlib.sha1(f"blob {len(content)}\0".encode() + content, usedforsecurity=False).hexdigest()
    entry = {"path": path, "type": "blob", "mode": "100644", "sha": sha, "size": len(content)}
    blob = {"sha": sha, "size": len(content), "encoding": "base64", "content": base64.b64encode(content).decode()}
    return entry, blob


@pytest.fixture
def omitted_patch(monkeypatch):
    path = "uv.lock"
    old, old_blob = git_blob(path, b"old\n")
    new, new_blob = git_blob(path, b"new\n")
    target = review.snapshot(pr())
    repo = REPOSITORY_API
    merge_base = "c" * 40
    responses = {
        f"{repo}/compare/{target['base']}...{target['head']}?per_page=1": {
            "base_commit": {"sha": target["base"]},
            "merge_base_commit": {"sha": merge_base},
        },
        f"{repo}/git/trees/{merge_base}?recursive=1": {"truncated": False, "tree": [old]},
        f"{repo}/git/trees/{target['head']}?recursive=1": {"truncated": False, "tree": [new]},
        f"{repo}/git/blobs/{old['sha']}": old_blob,
        f"{repo}/git/blobs/{new['sha']}": new_blob,
    }
    calls = []

    def fake_api(path, method="GET", body=None):
        calls.append((path, method, body))
        if path.endswith("/pulls/12"):
            return pr()
        if path.endswith("/pulls/12/reviews") and method == "POST":
            return {"id": 123}
        return responses[path]

    monkeypatch.setattr(review, "api", fake_api)
    return file_patch(filename=path, sha=new["sha"], patch=None), target, responses, calls


@pytest.mark.parametrize("patch", [None, "@@ -1 +1 @@\n-old"])
def test_missing_or_truncated_text_patch_is_reconstructed(omitted_patch, patch):
    file, target, responses, calls = omitted_patch
    file["patch"] = patch

    diff = review.build_diff([file], 1, target)

    assert diff.endswith("@@ -1 +1 @@\n-old\n+new")
    assert set(responses) == {path for path, method, body in calls}
    assert all(method == "GET" for path, method, body in calls)


def test_large_omitted_lockfile_patch_is_reconstructed(omitted_patch):
    file, target, responses, _ = omitted_patch
    before = ("".join(f"old-{i:03d} " + "x" * 300 + "\n" for i in range(200))).encode()
    after = ("".join(f"new-{i:03d} " + "y" * 300 + "\n" for i in range(200))).encode()
    old, old_blob = git_blob(file["filename"], before)
    new, new_blob = git_blob(file["filename"], after)
    responses[f"{REPOSITORY_API}/git/trees/{'c' * 40}?recursive=1"]["tree"] = [old]
    responses[f"{REPOSITORY_API}/git/trees/{target['head']}?recursive=1"]["tree"] = [new]
    responses[f"{REPOSITORY_API}/git/blobs/{old['sha']}"] = old_blob
    responses[f"{REPOSITORY_API}/git/blobs/{new['sha']}"] = new_blob
    file.update(sha=new["sha"], additions=200, deletions=200)

    diff = review.build_diff([file], 1, target)

    assert 100_000 < len(diff.encode()) <= review.MAX_DIFF_BYTES
    assert "-old-000 " in diff
    assert "+new-199 " in diff


def test_reconstruction_does_not_inherit_external_diff_or_token(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "test-token")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "/unavailable")
    run = review.subprocess.run
    environments = []

    def record(*args, **kwargs):
        environments.append(kwargs["env"])
        return run(*args, **kwargs)

    monkeypatch.setattr(review.subprocess, "run", record)
    diff = review.text_diff(b"old\n", b"new\n")

    assert diff.endswith("-old\n+new")
    assert len(environments) == 1
    assert "GH_TOKEN" not in environments[0]
    assert "GIT_EXTERNAL_DIFF" not in environments[0]
    assert environments[0]["GIT_CONFIG_NOSYSTEM"] == "1"


def test_complete_patch_does_not_fetch_blobs(monkeypatch):
    def unexpected(path):
        pytest.fail("A complete API patch must not trigger reconstruction")

    monkeypatch.setattr(review, "api", unexpected)
    diff = review.build_diff([file_patch()], 1, review.snapshot(pr()))
    assert diff.endswith("@@ -1 +1 @@\n-old\n+new")


@pytest.mark.parametrize(
    "change,reason",
    [
        ("tree", "Incomplete comparison tree"),
        ("mode", "Comparison blob is not a bounded regular file"),
        ("size", "Comparison blob is not a bounded regular file"),
        ("sha", "Comparison blob does not match the changed regular file"),
        ("encoding", "GitHub blob metadata does not match"),
        ("content", "GitHub blob content does not match"),
        ("count", "Reconstructed patch does not cover all reported changes"),
        ("base", "Comparison base does not match"),
        ("budget", "Blob reconstruction exceeds the automated review limit"),
    ],
)
def test_invalid_reconstruction_is_rejected(monkeypatch, omitted_patch, change, reason):
    file, target, responses, _ = omitted_patch
    repo = REPOSITORY_API
    tree = responses[f"{repo}/git/trees/{target['head']}?recursive=1"]
    blob = responses[f"{repo}/git/blobs/{file['sha']}"]
    if change == "tree":
        tree["truncated"] = True
    elif change == "mode":
        tree["tree"][0]["mode"] = "120000"
    elif change == "size":
        tree["tree"][0]["size"] = review.MAX_BLOB_BYTES + 1
    elif change == "sha":
        file["sha"] = "f" * 40
    elif change == "encoding":
        blob["encoding"] = "utf-8"
    elif change == "content":
        blob["content"] = base64.b64encode(b"bad\n").decode()
    elif change == "count":
        file["additions"] = 2
    elif change == "base":
        responses[f"{repo}/compare/{target['base']}...{target['head']}?per_page=1"]["base_commit"]["sha"] = "f" * 40
    else:
        monkeypatch.setattr(review, "MAX_RECONSTRUCTION_BYTES", 1)
    with pytest.raises(review.ReviewValidationError, match=reason):
        review.build_diff([file], 1, target)


@pytest.mark.parametrize("binary", [b"\x00binary", b"\xff"])
def test_nontext_blob_is_not_reconstructed(monkeypatch, binary):
    entry, blob = git_blob("uv.lock", binary)
    monkeypatch.setattr(review, "api", lambda path: blob)
    with pytest.raises(review.ReviewValidationError, match="Comparison blob is not readable"):
        review.blob_bytes(entry)


def test_omitted_rename_patch_still_fails_closed(omitted_patch):
    file, target, _, calls = omitted_patch
    file["status"] = "renamed"
    with pytest.raises(review.ReviewValidationError, match="no readable patch"):
        review.build_diff([file], 1, target)
    assert not calls


def test_reconstructed_patch_is_rechecked_before_publication(monkeypatch, tmp_path, omitted_patch):
    file, _, responses, calls = omitted_patch
    monkeypatch.setattr(review, "STATE", tmp_path)
    monkeypatch.setattr(review, "dismiss", lambda head: None)
    monkeypatch.setattr(review, "pages", lambda path: [file])
    monkeypatch.setenv("STRUCTURED", result(reviewed_files=[file["filename"]]))
    monkeypatch.setenv("MODEL_OUTCOME", "success")

    review.prepare()

    diff = (tmp_path / "pr.diff").read_text()
    assert "+new" in diff
    assert review.submit()
    assert [path for path, method, _ in calls if method == "POST"] == [f"{REPOSITORY_API}/pulls/12/reviews"]
    assert sum(path.startswith(f"{REPOSITORY_API}/git/blobs/") for path, _, _ in calls) == 4

    calls.clear()
    responses[f"{REPOSITORY_API}/git/blobs/{file['sha']}"]["content"] = base64.b64encode(b"bad\n").decode()
    with pytest.raises(review.ReviewValidationError, match="GitHub blob content does not match"):
        review.submit()
    assert all(method == "GET" for _, method, _ in calls)


def test_review_accepts_large_complete_diff(monkeypatch, tmp_path):
    files = [
        file_patch(
            filename=f"app/module_{index}.py",
            status="added",
            patch="@@ -0,0 +1,100 @@\n" + "\n".join(["+" + "x" * 63] * 100),
            additions=100,
            deletions=0,
        )
        for index in range(41)
    ]
    target = pr(changed_files=len(files))
    monkeypatch.setattr(review, "api", lambda path: target)
    monkeypatch.setattr(review, "dismiss", lambda head: None)
    monkeypatch.setattr(review, "pages", lambda path: files)
    monkeypatch.setattr(review, "STATE", tmp_path)

    review.prepare()

    diff = (tmp_path / "pr.diff").read_text()
    assert 250_000 < len(diff.encode()) <= 400_000
    assert diff == review.build_diff(files, len(files))
    assert json.loads((tmp_path / "target.json").read_text())["files"] == [file["filename"] for file in files]


def test_diff_limit_is_enforced_in_utf8_bytes(monkeypatch):
    files = [file_patch(patch="@@ -1 +1 @@\n-old\n+ż")]
    diff = review.build_diff(files, 1)
    size = len(diff.encode())
    monkeypatch.setattr(review, "MAX_DIFF_BYTES", size)
    assert review.build_diff(files, 1) == diff
    monkeypatch.setattr(review, "MAX_DIFF_BYTES", size - 1)
    with pytest.raises(review.ReviewValidationError, match="Diff exceeds the automated review limit"):
        review.build_diff(files, 1)


def test_cli_reports_safe_validation_reason(monkeypatch, caplog):
    files = [file_patch(patch="@@ -1 +1 @@\n-old\n+untrusted-data")]
    monkeypatch.setattr(review, "MAX_DIFF_BYTES", 1)
    monkeypatch.setattr(review, "prepare", lambda: review.build_diff(files, 1))
    monkeypatch.setattr(sys, "argv", ["ai-review.py", "prepare"])
    assert review.main() == 1
    assert "Diff exceeds the automated review limit" in caplog.text
    assert "limit 1 bytes" in caplog.text
    assert "untrusted-data" not in caplog.text


def test_cli_does_not_log_untrusted_api_error(monkeypatch, caplog):
    def fail():
        raise ValueError("untrusted-api-response")

    monkeypatch.setattr(review, "prepare", fail)
    monkeypatch.setattr(sys, "argv", ["ai-review.py", "prepare"])
    assert review.main() == 1
    assert "API, input or I/O error" in caplog.text
    assert "untrusted-api-response" not in caplog.text


def test_prepare_dismisses_old_approval_before_unreadable_diff(monkeypatch):
    calls = []
    monkeypatch.setattr(review, "api", lambda path: pr())
    monkeypatch.setattr(review, "dismiss", lambda head: calls.append(head))
    monkeypatch.setattr(review, "pages", lambda path: [file_patch(patch=None)])
    with pytest.raises(ValueError):
        review.prepare()
    assert calls == ["a" * 40]


@pytest.mark.parametrize("change", ["head", "base"])
def test_changed_target_never_posts_review(monkeypatch, tmp_path, change):
    monkeypatch.setattr(review, "STATE", tmp_path)
    target = {**review.snapshot(pr()), "files": ["app/main.py"], "digest": "unused"}
    (tmp_path / "target.json").write_text(json.dumps(target))
    changed = pr()
    changed[change]["sha"] = "c" * 40
    calls = []

    def fake_api(path, method="GET", body=None):
        calls.append(method)
        return changed

    monkeypatch.setattr(review, "api", fake_api)
    with pytest.raises(ValueError):
        review.submit()
    assert calls == ["GET"]


def test_submit_binds_approval_to_exact_head(monkeypatch, tmp_path):
    monkeypatch.setattr(review, "STATE", tmp_path)
    files = [file_patch()]
    import hashlib

    digest = hashlib.sha256(review.build_diff(files, 1).encode()).hexdigest()
    (tmp_path / "target.json").write_text(
        json.dumps({**review.snapshot(pr()), "files": ["app/main.py"], "digest": digest})
    )
    monkeypatch.setenv("STRUCTURED", result())
    monkeypatch.setenv("MODEL_OUTCOME", "success")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setattr(review, "pages", lambda path: files)
    posts = []

    def fake_api(path, method="GET", body=None):
        if method == "POST":
            posts.append(body)
            return {"id": 123}
        return pr()

    monkeypatch.setattr(review, "api", fake_api)
    assert review.submit()
    assert posts[0]["commit_id"] == "a" * 40
    assert posts[0]["event"] == "APPROVE"
    assert posts[0]["body"].startswith(f"<!-- ssf-ai-review:{'a' * 40} -->\n**AI review**")
    assert (tmp_path / "output").read_text() == "state=approved\n"


def test_only_this_reviewers_approvals_are_dismissed(monkeypatch):
    records = [
        {
            "id": 1,
            "user": {"login": review.BOT},
            "state": "APPROVED",
            "commit_id": "a" * 40,
            "body": "[ssf-ai-review] old review",
        },
        {
            "id": 2,
            "user": {"login": review.BOT},
            "state": "APPROVED",
            "commit_id": "a" * 40,
            "body": "Other automation",
        },
        {
            "id": 3,
            "user": {"login": "human"},
            "state": "APPROVED",
            "commit_id": "a" * 40,
            "body": "[ssf-ai-review] quoted",
        },
        {
            "id": 4,
            "user": {"login": review.BOT},
            "state": "APPROVED",
            "commit_id": "a" * 40,
            "body": f"<!-- ssf-ai-review:{'a' * 40} -->",
        },
    ]
    monkeypatch.setattr(review, "pages", lambda path: records)
    calls = []
    monkeypatch.setattr(review, "api", lambda path, method, body: calls.append(path))
    review.dismiss("a" * 40)
    assert calls == [
        "repos/solarssk/ssf-transmitter/pulls/12/reviews/1/dismissals",
        "repos/solarssk/ssf-transmitter/pulls/12/reviews/4/dismissals",
    ]


def test_workflow_never_checks_out_pr_code():
    workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/ai-review.yml").read_text()
    assert "ref: ${{ steps.target.outputs.base_sha }}" in workflow
    assert "pull_request.head.sha" not in workflow
    assert "persist-credentials: false" in workflow
    assert '--tools "Read,Grep,Glob"' in workflow
    assert "--permission-mode dontAsk" in workflow
    assert "--strict-mcp-config" in workflow
    assert "MODEL_OUTCOME: ${{ steps.model.outcome }}" in workflow
    assert "STRUCTURED: ${{ steps.model.outputs.structured_output }}" in workflow


def test_workflow_uses_pinned_shared_provider_tools():
    workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/ai-review.yml").read_text()
    assert "repository: solarssk/admitto" in workflow
    assert "scripts/ai-review-status.mjs" in workflow
    assert "node scripts/ai-review-status.mjs" in workflow
    assert "ref: 9ac8caf3bcb811155d95a4f837bdec1c9ffba3d5" in workflow
    assert "steps.claude_status.outputs.status == 'unavailable'" in workflow
    assert "steps.model.outputs.structured_output == ''" in workflow
    assert "Configure the repository CLAUDE_CODE_OAUTH_TOKEN secret. No approval issued." in workflow
    assert "present=false" not in workflow
    assert "python3 scripts/ai-review.py check-target" in workflow
    codex_step = workflow.split("      - name: Request Codex subscription fallback")[1]
    codex_step = codex_step.split("      - name: Publish")[0]
    assert "BASE_SHA: ${{ steps.target.outputs.base_sha }}" in codex_step
    assert workflow.count("uses: anthropics/claude-code-action@") == 1
    assert workflow.count("run: python3 scripts/ai-review.py submit") == 1
    ci = (Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text()
    assert "ref: 9ac8caf3bcb811155d95a4f837bdec1c9ffba3d5" in ci
    assert "node --test scripts/ai-review-status.test.mjs" in ci
    assert "scripts/ai-review-codex.test.mjs" in ci


@pytest.fixture
def provider_outage(monkeypatch):
    monkeypatch.setenv("CLAUDE_STATUS", "unavailable")
    monkeypatch.setenv("CLAUDE_REASON", "no_model_response")
    monkeypatch.setenv("STRUCTURED", "")
    monkeypatch.setenv("CODEX_OUTCOME", "success")
    monkeypatch.setenv("CODEX_STATUS", "clean")
    monkeypatch.setenv("CODEX_RESULT_ID", "123")
    monkeypatch.setenv("CODEX_RESULT_KIND", "comment")


def test_codex_clean_result_is_distinct_from_claude_review(provider_outage):
    approve, source, text = review.provider_verdict({"files": []})
    assert approve
    assert source == "Codex subscription fallback"
    assert text.endswith("/pull/12#issuecomment-123")


def test_codex_findings_do_not_approve(provider_outage, monkeypatch):
    monkeypatch.setenv("CODEX_STATUS", "findings")
    monkeypatch.setenv("CODEX_RESULT_KIND", "review")
    approve, _, text = review.provider_verdict({"files": []})
    assert not approve
    assert text.endswith("/pull/12#pullrequestreview-123")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("CODEX_STATUS", "error"),
        ("CODEX_STATUS", "stale"),
        ("CODEX_STATUS", ""),
        ("CODEX_OUTCOME", "failure"),
        ("CODEX_RESULT_ID", "abc"),
        ("CODEX_RESULT_KIND", "review"),
        ("STRUCTURED", "{}"),
    ],
)
def test_fallback_errors_never_approve(provider_outage, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(review.ReviewValidationError):
        review.provider_verdict({"files": []})


@pytest.mark.parametrize(
    ("claude_reason", "codex_reason"),
    [
        ("rate_limit", "review_timeout"),
        ("overloaded", "review_timeout"),
        ("server_error", "review_timeout"),
        ("usage_limit", "review_timeout"),
        ("provider_service", "review_timeout"),
        ("no_model_response", ""),
        ("no_model_response", "review_timeout"),
        ("not_configured", "review_timeout"),
        ("authentication_failed", "review_timeout"),
        ("authentication", "review_timeout"),
        ("oauth_org_not_allowed", "review_timeout"),
        ("no_model_response", "trigger_not_configured"),
        ("no_model_response", "connector_not_linked"),
    ],
)
def test_unavailable_providers_never_approve(provider_outage, monkeypatch, claude_reason, codex_reason):
    monkeypatch.setenv("CODEX_STATUS", "unavailable")
    monkeypatch.setenv("CLAUDE_REASON", claude_reason)
    monkeypatch.setenv("CODEX_REASON", codex_reason)
    with pytest.raises(review.ReviewValidationError):
        review.provider_verdict({"files": []})


def test_fallback_rechecks_target_before_request(monkeypatch, tmp_path):
    monkeypatch.setattr(review, "STATE", tmp_path)
    (tmp_path / "target.json").write_text(json.dumps(review.snapshot(pr())))
    monkeypatch.setattr(review, "api", lambda path: pr())
    review.check_target()
    monkeypatch.setattr(review, "api", lambda path: pr(state="closed"))
    with pytest.raises(review.ReviewValidationError):
        review.check_target()


def test_closed_pr_between_validation_and_post_is_not_approved(monkeypatch, tmp_path):
    monkeypatch.setattr(review, "STATE", tmp_path)
    files = [file_patch()]
    import hashlib

    digest = hashlib.sha256(review.build_diff(files, 1).encode()).hexdigest()
    (tmp_path / "target.json").write_text(
        json.dumps({**review.snapshot(pr()), "files": ["app/main.py"], "digest": digest})
    )
    monkeypatch.setenv("STRUCTURED", result())
    monkeypatch.setenv("MODEL_OUTCOME", "success")
    monkeypatch.setattr(review, "pages", lambda path: files)
    reads = iter([pr(), pr(state="closed")])

    def fake_api(path, method="GET", body=None):
        assert method == "GET", "Closed PR must never receive an approval"
        return next(reads)

    monkeypatch.setattr(review, "api", fake_api)
    with pytest.raises(ValueError, match="changed before publication"):
        review.submit()


@pytest.mark.parametrize("failure", ["base", "ineligible"])
def test_prepare_dismisses_previous_approval_before_guard_failure(monkeypatch, failure):
    calls = []
    current = pr(draft=True) if failure == "ineligible" else pr()
    monkeypatch.setenv("CHECKOUT_SHA", "c" * 40)
    monkeypatch.setattr(review, "api", lambda path: current)
    monkeypatch.setattr(review, "dismiss", lambda head: calls.append(head))
    with pytest.raises(ValueError, match="ineligible or base checkout changed"):
        review.prepare()
    assert calls == ["a" * 40]


@pytest.mark.parametrize("failure", ["head", "base", "closed", "read"])
def test_post_publication_target_failure_withdraws_exact_new_approval(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(review, "STATE", tmp_path)
    files = [file_patch()]
    import hashlib

    digest = hashlib.sha256(review.build_diff(files, 1).encode()).hexdigest()
    (tmp_path / "target.json").write_text(
        json.dumps({**review.snapshot(pr()), "files": ["app/main.py"], "digest": digest})
    )
    monkeypatch.setenv("STRUCTURED", result())
    monkeypatch.setenv("MODEL_OUTCOME", "success")
    monkeypatch.setattr(review, "pages", lambda path: files)
    changed = pr()
    if failure in {"head", "base"}:
        changed[failure]["sha"] = "c" * 40
    elif failure == "closed":
        changed["state"] = "closed"
    reads = iter([pr(), pr(), changed])
    calls = []

    def fake_api(path, method="GET", body=None):
        calls.append((method, path))
        if method == "POST":
            return {"id": 987}
        if method == "PUT":
            return {}
        value = next(reads)
        if failure == "read" and len(calls) == 4:
            raise OSError("API read failed")
        return value

    monkeypatch.setattr(review, "api", fake_api)
    with pytest.raises((ValueError, OSError)):
        review.submit()
    assert calls[-1] == ("PUT", "repos/solarssk/ssf-transmitter/pulls/12/reviews/987/dismissals")
    assert sum(method == "POST" for method, _ in calls) == 1
