import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { addArtifacts, CATEGORIES, canFlagIds, fromHistory, newUuid, toArtifact, today, type HistoryArtifact } from '../src/lib/mispEvent.ts'

const entry = (id: number, type: string, indicator: string, score: number | null): HistoryArtifact =>
  ({ id, type, indicator, score, knowledge_score: 5, quadrant: null, timestamp: '2026-12-17 10:00:00' })

test('artifact to MISP attribute', () => {
  assert.equal(toArtifact('ip', '1.2.3.4')?.mispType, 'ip-dst')
  assert.equal(toArtifact('hash', 'a'.repeat(40))?.mispType, 'sha1')
  assert.equal(toArtifact('asn', 'AS13335')?.value, '13335')
  assert.equal(toArtifact('hash', 'abc'), null)
  assert.equal(toArtifact('threat-actor', 'APT28'), null)
  assert.equal(toArtifact('company', 'Iberia'), null)
})

test('IDS flag only from the risk threshold, never on context types', () => {
  const rows = fromHistory([entry(1, 'ip', '1.1.1.1', 5), entry(2, 'ip', '2.2.2.2', 4), entry(3, 'ip', '3.3.3.3', null),
    entry(4, 'cve', 'CVE-2021-44228', 9), entry(5, 'asn', 'AS1', 9)], 5, () => '')
  assert.deepEqual(Object.fromEntries(rows.map(r => [r.value, r.toIds])),
    { '1': false, 'CVE-2021-44228': false, '3.3.3.3': false, '2.2.2.2': false, '1.1.1.1': true })
})

test('repeated artifacts keep the latest lookup', () => {
  const rows = fromHistory([entry(1, 'domain', 'Evil.com', 2), entry(9, 'domain', 'evil.com', 8)], 5, e => `#${e.id}`)
  assert.equal(rows.length, 1)
  assert.equal(rows[0].historyId, 9)
  assert.equal(addArtifacts(rows, [toArtifact('domain', 'EVIL.com')!]).length, 1)
})

test('uuid v4 and local date', () => {
  assert.match(newUuid(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  assert.equal(today(new Date(2026, 0, 5, 0, 30)), '2026-01-05')
})

test('types and categories match the backend', () => {
  const py = readFileSync(new URL('../../backend/app/services/misp_push.py', import.meta.url), 'utf8')
  const tuple = (name: string) => [...py.match(new RegExp(`^${name} = \\((.*)\\)`, 'm'))![1].matchAll(/"([^"]+)"/g)].map(m => m[1])
  const body = py.match(/ATTRIBUTE_TYPES[^{]*\{([\s\S]*?)\n\}/)![1]
  const backend = Object.fromEntries([...body.matchAll(/"([^"]+)": (_NETWORK|_FILE|\([^)]*\))/g)].map(([, type, cats]) =>
    [type, cats.startsWith('_') ? tuple(cats) : [...cats.matchAll(/"([^"]+)"/g)].map(m => m[1])]))
  assert.deepEqual(CATEGORIES, backend)
  const noIds = [...py.match(/NO_IDS = \{(.*)\}/)![1].matchAll(/"([^"]+)"/g)].map(m => m[1])
  assert.deepEqual(Object.keys(CATEGORIES).filter(c => !canFlagIds(c)).sort(), noIds.sort())
})
