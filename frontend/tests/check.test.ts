import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import check from '@/i18n/messages/check'
import { chosenGroups, detectCheckType, summarize } from '@/lib/check'

// The tools' modules in the backend: TYPE and the names in FIELDS.
const dir = new URL('../../backend/app/services/checktools/', import.meta.url)
const tools = readdirSync(dir).filter(f => f.endsWith('.py') && !['__init__.py', 'common.py'].includes(f)).map(f => {
  const src = readFileSync(new URL(f, dir), 'utf8')
  return {
    type: src.match(/^TYPE = "(\w+)"/m)![1],
    fields: [...src.slice(src.indexOf('FIELDS = [')).matchAll(/\{"name": "(\w+)"/g)].map(m => m[1]),
  }
})

describe('check', () => {
  it('has help and field labels for every tool of the backend', () => {
    assert.ok(tools.length >= 4, 'backend tools parsed')
    for (const tool of tools) {
      assert.ok(`check.help.${tool.type}` in check.en, `help of ${tool.type}`)
      for (const f of tool.fields) assert.ok(`check.field.${f}` in check.en, `label of ${tool.type}.${f}`)
    }
  })

  it('detects only the types Check can search', () => {
    assert.deepEqual(detectCheckType('hxxps://evil[.]com/x'), { indicator: 'https://evil.com/x', type: 'url' })
    assert.equal(detectCheckType('8.8.8.8')?.type, 'ip')
    assert.equal(detectCheckType('AS15169'), null)
    assert.equal(detectCheckType('CVE-2021-44228'), null)
  })

  it('asks every group, or only the ones picked (none picked = none)', () => {
    const groups = [{ id: 'a' }, { id: 'b' }, { id: 'c' }]
    assert.deepEqual(chosenGroups(groups, { mode: 'all' }), groups)
    assert.deepEqual(chosenGroups(groups, { mode: 'pick', ids: new Set(['c', 'a']) }).map(g => g.id), ['a', 'c'])
    assert.deepEqual(chosenGroups(groups, { mode: 'pick', ids: new Set() }), [])
  })

  it('counts each tool once per kind found, leaving out those that don’t apply', () => {
    assert.deepEqual(summarize(['seen,block', 'none', 'na', 'error', 'detect', 'listed,alerts', 'seen,allow,partial']),
      { seen: 2, block: 1, allow: 1, listed: 2, none: 1, error: 1 })
  })
})
