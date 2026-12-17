import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import help from '@/i18n/messages/connectorHelp'

const core = (f: string) => readFileSync(new URL(`../../backend/app/core/${f}`, import.meta.url), 'utf8')
const connectors = [...core('connectors.py').matchAll(/\{"key": "(\w+)", "label": "[^"]*", "engines": \[([^\]]*)\]/g)]
const keys = connectors.map(m => m[1])
const keyed = new Set(connectors.flatMap(m => [...m[2].matchAll(/"(\w+)"/g)].map(e => e[1])))
const keyless = [...core('registry.py').matchAll(/^ {4}"(\w+)":\s+_engine\(.*, None\),$/gm)]
  .map(m => m[1]).filter(id => !keyed.has(id))

describe('connector help', () => {
  it('covers every connector of the backend, and nothing else', () => {
    assert.ok(keys.length > 15 && keyless.length > 10, 'backend lists parsed')
    const expected = [
      ...[...keys, 'misp', 'opencti', 'share'].flatMap(id => [`connectorHelp.${id}.about`, `connectorHelp.${id}.key`]),
      ...keyless.map(id => `connectorHelp.${id}.about`),
    ]
    assert.deepEqual(Object.keys(help.en).sort(), expected.sort())
  })
})
