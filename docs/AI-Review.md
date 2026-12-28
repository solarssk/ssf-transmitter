# Automated pull-request review

The SSF reviewer reads changes and submits a commit-specific review as `github-actions[bot]`. It does not merge, push, or change labels. CI and the maintainer's final merge decision remain separate.

## Configure the repository

1. Generate a Claude subscription token on your workstation with `claude setup-token`. Store it as the repository Actions secret `CLAUDE_CODE_OAUTH_TOKEN`. Do not put it in chat, source files, or workflow logs. This uses the subscription and its shared usage limits, not an Anthropic API key. Keep the SSF secret separate from other repositories.
2. Under **Settings → Actions → General → Workflow permissions**, enable **Allow GitHub Actions to create and approve pull requests**. Keep the default token permissions read-only; this workflow grants only `contents: read` and `pull-requests: write` to its review job.
3. Merge the reviewer workflow through the existing PR process. It cannot validate itself before reaching the default branch: `pull_request_target` deliberately uses the trusted base definition.
4. Open a same-repository test PR owned by the maintainer. Check that Claude completed the review and the resulting approval names the exact current head commit. Check a new push dismisses the approval and triggers another review. Check the Codex fallback on a recognised provider outage; any policy-only approval must explicitly require manual review.
5. Only after that validation, set required approvals to **1** and enable approval of the most recent push in both the classic branch protection and the active main ruleset. Retain all CI gates, administrator enforcement, strict up-to-date checks, and conversation resolution. No bypass is needed. Keep Code Owner review off while the sole CODEOWNER is also the PR author.

Do not turn on mandatory review before the first successful real review. Validate both provider paths before enabling mandatory review.

To enable Codex fallback, link this repository to the official Codex GitHub connector and add the repository Actions secret `CODEX_REVIEW_TRIGGER_TOKEN`: a fine-grained maintainer PAT limited to this repository with **Issues: write** (posting the review request) and **Pull requests: read**. Do not copy tokens through logs or source. The workflow verifies the trigger identity is the repository owner. The normal job token reads the connector result.

## Read the review result

The same status comment format as Admitto shows commit, changes, reviewer, measured coverage, tools and workflow run, and updates in place. The status reporter is informational only; it cannot change the review verdict. Check both the **AI review** workflow run and the review attached to the current commit. A successful CI check alone does not establish that the bot approved the latest changes. After a new push, wait for a fresh review of that commit; an earlier approval does not cover the new diff.

## Run or retry a review

Owner and Dependabot PRs from this repository targeting the default branch trigger review automatically after a 30-second debounce. Forks, drafts, other authors, and other base branches are excluded from this automation; they need manual review.

To rerun, use the **AI review** workflow in Actions, select the default branch, and enter the PR number. Only the repository owner may manually dispatch or rerun a review via that route. The same classifier and Codex connector used by Admitto distinguish confirmed provider outages (including an empty pre-model error) from malformed results and internal errors. A confirmed outage without a Claude result triggers Codex instead of repeatedly consuming the Claude subscription. A returned result is never discarded in favour of fallback. The preparation step logs the number of files and total diff size, or a safe validation reason if preparation fails. Split a PR that exceeds the limit; the reviewer never truncates the diff to fit. A file coverage mismatch reports only missing, unexpected, and duplicate path counts (not the raw path strings). Check that the reviewer used the changed-file manifest rather than including files read only for context. Rerun after correcting the cause; an inexact coverage list is never accepted. Raw API and provider errors are not logged.

Claude has a 15-minute timeout, Codex polls for up to eight minutes, and the full job has a 30-minute limit. Both use subscriptions, not a paid API key. The helper implementation is shared directly from Admitto at a reviewed, pinned commit; updates require review of that commit.

## Approval rules

A completed **Claude** approval requires all of the following:

- The model action completed successfully and returned valid structured output.
- The reviewer declared the review complete and listed exactly the changed files in the validated manifest (`.ai-review/target.json`), each once. Files read only as base context belong in the summary, not the coverage list.
- The verdict is approve with no blocking findings.
- The full file list and patches are readable, match GitHub's change counts, and fit the 100-file / 400,000-byte review limit (UTF-8, including file metadata).
- The head commit, base commit, and complete diff are unchanged before publication. A post-publication check confirms the head and base again; if the target changed or cannot be checked, the publisher withdraws the exact approval it created.

A **Codex** approval requires a verified clean response from the official connector for the exact current commit. It describes the Codex result rather than claiming Claude-style file coverage. Findings, stale replies and API errors do not approve. On a confirmed transient Claude outage only, after a configured Codex connector request times out, the same maintainer policy as Admitto permits an explicitly marked **conditional approval (no completed AI review)**. It is not a code review: the maintainer must review the diff manually. An empty pre-model response triggers Codex but is not sufficient evidence for a policy-only approval if Codex times out. Missing secrets, authentication/configuration errors, an unlinked Codex connector or unknown failures never grant a policy approval. Required checks, complete readable diff validation and pre/post-publication target checks remain in force.

All changed patches, including lockfiles and tests, are included. When GitHub omits or truncates a modified regular text file's patch, the publisher can reconstruct it from the exact merge-base and head blobs. It verifies both blob identities, bounds each blob to 1,000,000 bytes and total reconstructed input to 4,000,000 bytes, and requires the reconstructed patch to match GitHub's addition and deletion counts. The existing 100-file / 400,000-byte diff limit still applies. Unsupported file types or mode changes, unavailable or invalid blobs, mismatched counts, remaining missing patches, incomplete coverage, findings, malformed results, or unclassified errors produce no approval. The model's coverage declaration is not proof of perfect analysis; this remains an automated review with limited context, not an independent human audit.

Once preparation reads the current head, it invalidates this reviewer's previous approval before checking eligibility and the base checkout. A new push also dismisses approvals under branch protection. Reviews carry a hidden `ssf-ai-review` marker with the exact commit, so other bots' reviews are not dismissed (older `[ssf-ai-review]` markers remain supported).

## Trust boundary

The workflow checks out the trusted base commit and fetches the PR patch as text. A second checkout fetches only the shared provider and status helper scripts from a full SHA of the maintainer's Admitto repository, not from either PR head. For an omitted or truncated modified text patch, it downloads verified blobs through the GitHub API and compares them as bytes in an isolated temporary directory using a fixed Git diff command with repository configuration, external diff drivers, text converters, and inherited credentials disabled. It executes no PR scripts, installs no PR dependencies, and does not check out the PR head. The model is restricted to read tools in that checkout, with shell, write, network/MCP tools unavailable. The prompt and output schema also come from the base commit.

PR content is untrusted input. Publication uses a separate deterministic script, validates the result, checks for credential-shaped text, and binds the review to the reviewed commit. Keep changes to this workflow, its prompt, schema, and publisher under close maintainer review.

The status adapter regression test can be run with `node --test scripts/ai-review-status.test.mjs` after placing the pinned shared tools in `.ai-review-tools`, as the review workflow does.

Implementation: [workflow](../.github/workflows/ai-review.yml), [publisher](../scripts/ai-review.py), and [regression tests](../tests/test_ai_review.py).

GitHub review creation has no atomic base-commit condition. The post-publication check narrows the race window but cannot eliminate it, or prevent a brief approval before withdrawal. If withdrawal itself fails because GitHub is unavailable, inspect and dismiss the marked review before merging; the run fails and reports the need for inspection.
