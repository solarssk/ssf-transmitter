# Automated pull-request review

The SSF reviewer reads changes and submits a commit-specific review as `github-actions[bot]`. It does not merge, push, or change labels. CI and the maintainer's final merge decision remain separate.

## Configure the repository

1. Generate a Claude subscription token on your workstation with `claude setup-token`. Store it as the repository Actions secret `CLAUDE_CODE_OAUTH_TOKEN`. Do not put it in chat, source files, or workflow logs. This uses the subscription and its shared usage limits, not an Anthropic API key. Keep the SSF secret separate from other repositories.
2. Under **Settings → Actions → General → Workflow permissions**, enable **Allow GitHub Actions to create and approve pull requests**. Keep the default token permissions read-only; this workflow grants only `contents: read` and `pull-requests: write` to its review job.
3. Merge the reviewer workflow through the existing PR process. It cannot validate itself before reaching the default branch: `pull_request_target` deliberately uses the trusted base definition.
4. Keep the **AI review** check required on main alongside the existing CI checks. The solo maintainer can merge with zero required approvals. Keep the PR requirement, current-branch checks, conversation resolution and administrator enforcement.
5. The workflow uses Claude only. No fallback token is needed.

## Read the review result

For completed reviews the same status comment format as Admitto shows commit, changes, reviewer, measured coverage, tools and workflow run, and updates in place. The status reporter is informational only; it cannot change the review verdict. Check both the **AI review** workflow run and the review attached to the current commit. A successful CI check alone does not establish that the bot approved the latest changes. After a new push, wait for a fresh review of that commit; an earlier approval does not cover the new diff.

## Run or retry a review

Owner and Dependabot PRs from this repository targeting the default branch trigger review automatically after a 30-second debounce. The workflow rejects untrusted PRs before loading credentials. Review external contributions manually and use a maintainer branch for integration.

To retry a failed required check, rerun the original PR job so the result stays on that commit. A manual dispatch on the default branch can request another review by PR number. Claude has a 15-minute timeout. A timeout without a classified provider response fails.

## What the check means

| Result | Check | GitHub approval |
|---|---|---|
| Complete clean review | Pass | Approved for the reviewed commit |
| Confirmed quota limit, service outage or empty pre-model provider failure | Pass with **not verified** warning | None. Inspect the diff before merging. |
| Findings, malformed or partial output, stale target, missing credentials or internal failure | Fail | None |

An unverified result requires an empty model output and a recognized availability reason. The workflow rechecks the head, base and diff before recording that state. It records a warning in the job summary and updates the PR status comment. It never submits an approval for that outcome.

A completed **Claude** approval requires all of the following:

- The model action completed successfully and returned valid structured output.
- The reviewer declared the review complete and listed exactly the changed files in the validated manifest (`.ai-review/target.json`), each once. Files read only as base context belong in the summary, not the coverage list.
- The verdict is approve with no blocking findings.
- The full file list and patches are readable, match GitHub's change counts, and fit the 100-file / 400,000-byte review limit (UTF-8, including file metadata).
- The head commit, base commit, and complete diff are unchanged before publication. A post-publication check confirms the head and base again; if the target changed or cannot be checked, the publisher withdraws the exact approval it created.

All changed patches, including lockfiles and tests, are included. When GitHub omits or truncates a modified regular text file's patch, the publisher can reconstruct it from the exact merge-base and head blobs. It verifies both blob identities, bounds each blob to 1,000,000 bytes and total reconstructed input to 4,000,000 bytes, and requires the reconstructed patch to match GitHub's addition and deletion counts. The existing 100-file / 400,000-byte diff limit still applies. Unsupported file types or mode changes, unavailable or invalid blobs, mismatched counts, remaining missing patches, incomplete coverage, findings, malformed results, or unclassified errors produce no approval. The model's coverage declaration is not proof of perfect analysis; this remains an automated review with limited context, not an independent human audit.

Once preparation reads the current head, it invalidates this reviewer's previous approval before checking eligibility and the base checkout. A new push also dismisses approvals under branch protection. Reviews carry a hidden `ssf-ai-review` marker with the exact commit, so other bots' reviews are not dismissed (older `[ssf-ai-review]` markers remain supported).

## Trust boundary

The workflow checks out the trusted base commit and fetches the PR patch as text. A second checkout fetches only the shared provider and status helper scripts from a full SHA of the maintainer's Admitto repository, not from either PR head. For an omitted or truncated modified text patch, it downloads verified blobs through the GitHub API and compares them as bytes in an isolated temporary directory using a fixed Git diff command with repository configuration, external diff drivers, text converters, and inherited credentials disabled. It executes no PR scripts, installs no PR dependencies, and does not check out the PR head. The model is restricted to read tools in that checkout, with shell, write, network/MCP tools unavailable. The prompt and output schema also come from the base commit.

PR content is untrusted input. Publication uses a separate deterministic script, validates the result, checks for credential-shaped text, and binds the review to the reviewed commit. Keep changes to this workflow, its prompt, schema, and publisher under close maintainer review.

CI runs the shared provider tests and the SSF adapter in an isolated, read-only job without secrets. The status adapter regression test can also be run locally with `node --test scripts/ai-review-status.test.mjs` after placing the pinned shared tools in `.ai-review-tools`, as the review workflow does.

Implementation: [workflow](../.github/workflows/ai-review.yml), [publisher](../scripts/ai-review.py), and [regression tests](../tests/test_ai_review.py).

GitHub review creation has no atomic base-commit condition. The post-publication check narrows the race window but cannot eliminate it, or prevent a brief approval before withdrawal. If withdrawal itself fails because GitHub is unavailable, inspect and dismiss the marked review before merging; the run fails and reports the need for inspection.
