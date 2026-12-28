// SSF uses JSON patch headers; Admitto owns the shared status renderer and API client.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { buildFacts, checkTarget, createApi, diffCoverage, renderStatus, STATUS_MARKER, upsertComment } from '../.ai-review-tools/scripts/ai-review-status.mjs'

export function sectionsFromManifest(diff, files) {
  const starts = []
  const lines = diff.split('\n')
  for (const [index, line] of lines.entries()) {
    if (!line.startsWith('{') || starts.length === files.length) continue
    try {
      const header = JSON.parse(line)
      if (header.filename === files[starts.length] && typeof header.status === 'string') {
        starts.push({ file: header.filename, start: index + 1 })
      }
    } catch { /* Patch content is not metadata. */ }
  }
  if (starts.length !== files.length) return []
  return starts.map((section, index) => {
    let end = (starts[index + 1]?.start ?? lines.length + 1) - 1
    while (end > section.start && lines[end - 1].trim() === '') end--
    return { ...section, end }
  })
}

export async function publishStatus(env = process.env, api = createApi(env.GH_TOKEN)) {
  checkTarget(env.GITHUB_REPOSITORY, env.PR_NUMBER)
  const workspace = env.GITHUB_WORKSPACE || process.cwd()
  const target = JSON.parse(readFileSync(join(workspace, '.ai-review/target.json'), 'utf8'))
  const current = await api.get(`/repos/${env.GITHUB_REPOSITORY}/pulls/${env.PR_NUMBER}`)
  if (current.state !== 'open' || current.draft || current.head.sha !== target.head ||
      current.base.sha !== target.base || current.base.ref !== target.base_ref) return
  const facts = buildFacts({ ...env, EVENT_NAME: 'workflow_dispatch' }, Date.now())
  const diff = readFileSync(join(workspace, '.ai-review/pr.diff'), 'utf8')
  const sections = sectionsFromManifest(diff, target.files)
  if (facts.log && sections.length > 0) {
    facts.coverage = facts.log.results === 0 ? 'unknown' :
      { ...diffCoverage(sections, facts.log.ranges), atLeast: facts.log.unmeasurable }
  }
  const body = env.STATUS_STATE === 'unverified'
    ? [STATUS_MARKER, '## ⚠️ AI review: not verified',
        'Claude was unavailable for this commit. No approval was issued. Review the diff before merging.',
        'Commit `' + target.head + '` · [Workflow run](https://github.com/' + env.GITHUB_REPOSITORY + '/actions/runs/' + env.GITHUB_RUN_ID + ')',
      ].join('\n\n')
    : renderStatus(facts).replace('/blob/main/docs/dev/ai-review.md', '/blob/main/docs/AI-Review.md')
  await upsertComment(api, { repository: env.GITHUB_REPOSITORY, number: env.PR_NUMBER, marker: STATUS_MARKER, body })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await publishStatus()
  } catch {
    // Status is informational only. Never change the review verdict or expose raw API errors.
    console.log('::warning::AI review status comment could not be updated.')
  }
}
