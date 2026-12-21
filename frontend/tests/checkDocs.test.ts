import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { docsEn } from '@/i18n/docs/en'
import { docsEs } from '@/i18n/docs/es'
import { CHECK_CODE } from '@/i18n/docs/checkQueries'

// Docs page → "How each Check tool searches": every step shows a request or query of CHECK_CODE,
// the same ones in both languages.
describe('check docs', () => {
  it('every step points at a request that exists, in both languages', () => {
    const codes = (d: typeof docsEn) => d.checkTools.tools.map(t => t.steps.map(s => s.code))
    for (const d of [docsEn, docsEs]) {
      for (const step of d.checkTools.tools.flatMap(t => t.steps)) assert.ok(step.code in CHECK_CODE, step.code)
    }
    assert.deepEqual(codes(docsEs), codes(docsEn))
    const used = new Set(codes(docsEn).flat())
    assert.deepEqual(Object.keys(CHECK_CODE).filter(k => !used.has(k)), [], 'requests not shown anywhere')
  })
})
