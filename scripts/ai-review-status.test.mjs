import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { publishStatus, sectionsFromManifest } from './ai-review-status.mjs'

const diff = '{"filename":"a.py","status":"modified"}\n@@ -1 +1 @@\n-old\n+new\n{"filename":"b.py","status":"modified"}\n@@ -1 +1 @@\n-x\n+y'

test('SSF patch metadata supplies the shared renderer with exact line ranges', () => {
  assert.deepEqual(sectionsFromManifest(diff, ['a.py', 'b.py']), [
    { file: 'a.py', start: 1, end: 4 },
    { file: 'b.py', start: 5, end: 8 },
  ])
  assert.deepEqual(sectionsFromManifest(diff, ['b.py', 'a.py']), [])
})

test('shared status shows actual read coverage and refuses a stale target', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'ssf-status-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.ai-review'))
  const head = 'a'.repeat(40)
  const base = 'b'.repeat(40)
  const diffPath = join(root, '.ai-review/pr.diff')
  const logPath = join(root, 'log.json')
  writeFileSync(join(root, '.ai-review/target.json'), JSON.stringify({ head, base, base_ref: 'main', files: ['a.py', 'b.py'] }))
  writeFileSync(diffPath, diff)
  writeFileSync(join(root, '.ai-review/files.json'), JSON.stringify([{ additions: 1, deletions: 1 }, { additions: 1, deletions: 1 }]))
  writeFileSync(logPath, JSON.stringify([
    { type: 'system', subtype: 'init', model: 'claude-test', tools: ['Read'], permissionMode: 'dontAsk' },
    { type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Read', id: 'tool', input: { file_path: diffPath } }] } },
    { type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: 'tool' }] },
      tool_use_result: { file: { startLine: 1, numLines: 8 } } },
  ]))
  const env = {
    GITHUB_WORKSPACE: root, GITHUB_REPOSITORY: 'solarssk/ssf-transmitter', PR_NUMBER: '308',
    HEAD_SHA: head, BASE_SHA: base, BASE_REF: 'main', STATUS_STATE: 'approved', GITHUB_RUN_ID: '123',
    CLAUDE_EXECUTION_FILE: logPath,
  }
  let body = ''
  let calls = 0
  const api = {
    get: async () => ({ state: 'open', draft: false, head: { sha: head }, base: { sha: base, ref: 'main' } }),
    list: async () => [],
    post: async (_, data) => { body = data.body; calls++ },
  }
  await publishStatus(env, api)
  assert.equal(calls, 1)
  assert.match(body, /## ✅ AI review: approved/)
  assert.match(body, /2 files, \+2 -2/)
  assert.match(body, /saw 8 of 8 diff lines \(100%\)/)
  assert.match(body, /docs\/AI-Review.md/)
  assert.doesNotMatch(body, /\/ai-review cancel/)
  await publishStatus(env, { ...api, get: async () => ({ state: 'closed' }) })
  assert.equal(calls, 1)
  await publishStatus({ ...env, STATUS_STATE: 'unverified' }, api)
  assert.equal(calls, 2)
  assert.match(body, /AI review: not verified/)
  assert.match(body, /No approval was issued/)
  assert.ok(body.includes(head))
  assert.doesNotMatch(body, /approved|Codex/)
})
