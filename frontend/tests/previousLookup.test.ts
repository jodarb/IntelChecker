import { test } from 'node:test'
import assert from 'node:assert/strict'
import { agoText, artifactKey, latestLookups } from '@/lib/previousLookup'
import { isLiveRun, LIVE_RUN } from '@/lib/rerun'

test('age in words', () => {
  assert.equal(agoText(5, 'en'), '1 minute ago')
  assert.equal(agoText(59.6 * 60, 'en'), '1 hour ago')
  assert.equal(agoText(2 * 3600, 'es'), 'hace 2 horas')
  assert.equal(agoText(72 * 3600, 'es'), 'hace 3 días')
})

test('answers are matched to their artifacts by position', async () => {
  const artifacts = [{ indicator: '1.1.1.1', type: 'ip' }, { indicator: 'a.com', type: 'domain' }]
  const sent: unknown[] = []
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    sent.push(JSON.parse(String(init.body)))
    return Response.json([null, { id: 7 }])
  }) as typeof fetch
  const found = await latestLookups(artifacts, 8)
  assert.deepEqual(sent, [{ artifacts, hours: 8 }])
  assert.deepEqual([...found.keys()], [artifactKey(artifacts[1])])
  assert.equal((await latestLookups([], 8)).size, 0)
  assert.equal(sent.length, 1)
})

test('only "run again" skips the notice', () => {
  assert.equal(isLiveRun(LIVE_RUN), true)
  assert.equal(isLiveRun(null), false)
})
