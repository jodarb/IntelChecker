import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mergeLikelyActors, type LandscapeResponse } from '@/lib/landscape'
import { ok, failed } from './helpers.ts'

const landscape: LandscapeResponse = {
  found: true,
  ransomware: [
    { group: 'qilin', score: 19, tier: 'medium', sector_country: 2, sector: 87, country: 53, claims_90d: 305, last_claim: '2026-12-08', active: true },
    { group: 'thegentlemen', score: 24, tier: 'high', sector_country: 4, sector: 117, country: 26, claims_90d: 373, last_claim: '2026-12-04', active: true },
  ],
  apt: [
    { name: 'WIZARD SPIDER', aliases: ['TEMP.MixMaster'], origin: 'RU', score: 4, tier: 'medium', evidence: [{ source: 'MISP Galaxy', sector: true, country: true }], link: null },
    { name: 'APT41', aliases: ['Wicked Panda'], origin: 'CN', score: 2, tier: 'low', evidence: [{ source: 'MITRE ATT&CK', sector: true, country: false }], link: null },
  ],
}

describe('mergeLikelyActors', () => {
  it('puts the groups that claimed the company first, as high, with their claims', () => {
    const r = mergeLikelyActors({
      ransomwarelive: ok({ listed: true, matches: [
        { group: 'Qilin', discovered: '2026-03-01' }, { group: 'qilin', attack_date: '2026-05-02' }, { group: 'akira', discovered: '2025-01-01' },
      ] }),
    }, landscape)
    assert.deepEqual(r.groups.map(g => g.group), ['qilin', 'akira', 'thegentlemen'])
    assert.deepEqual(r.groups[0].claimed, { count: 2, last: '2026-05-02' })
    assert.equal(r.groups[0].tier, 'high')
    assert.equal(r.groups[1].score, undefined) // not in the landscape: only the claim
  })

  it('marks actors Recorded Future links to the company, by name or alias, and adds unknown ones', () => {
    const r = mergeLikelyActors({
      recordedfuture: ok({ kind: 'company', found: true, insikt_links: { actors: [{ name: 'Wicked Panda' }, { name: 'Scattered Spider' }, { name: 'The Gentlemen' }] } }),
    }, landscape)
    assert.deepEqual(r.actors.map(a => [a.name, a.tier, !!a.rfLinked]), [
      ['APT41', 'high', true], ['Scattered Spider', 'high', true], ['WIZARD SPIDER', 'medium', false],
    ])
    // "The Gentlemen" is the ransomware group "thegentlemen": marked there, not added as an actor.
    assert.equal(r.groups.find(g => g.group === 'thegentlemen')?.rfLinked, true)
  })

  it('works with no landscape and ignores failed sources', () => {
    const r = mergeLikelyActors({ ransomwarelive: failed('RateLimitExceeded'), recordedfuture: failed('MissingApiKey') }, null)
    assert.deepEqual(r, { groups: [], actors: [] })
  })
})
