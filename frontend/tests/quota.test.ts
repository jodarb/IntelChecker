import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fromForm, toDuration, toForm, toHours, toInt } from '@/lib/quota'

test('hours are shown as days when they are whole days', () => {
  assert.deepEqual(toDuration(72), { n: '3', unit: 'days' })
  assert.deepEqual(toDuration(36), { n: '36', unit: 'hours' })
})

test('settings survive a round trip through the form', () => {
  for (const q of [
    { amount: 20, period_hours: 24, carry_hours: 0 },
    { amount: 0, period_hours: 5, carry_hours: 36 },
  ]) assert.deepEqual(fromForm(toForm(q)), q)
})

test('unfinished or out of range values are refused', () => {
  const form = toForm({ amount: 20, period_hours: 24, carry_hours: 0 })
  assert.equal(fromForm({ ...form, amount: '' }), null)
  assert.equal(fromForm({ ...form, period: { n: '0', unit: 'days' } }), null)
  assert.equal(fromForm({ ...form, carries: true, carry: { n: '', unit: 'days' } }), null)
  assert.deepEqual(fromForm({ ...form, carry: { n: '', unit: 'days' } })?.carry_hours, 0)
  assert.equal(toHours({ n: '366', unit: 'days' }), null)
  for (const bad of ['1.5', '-1', '1e3', 'x']) assert.equal(toInt(bad, 0, 10000), null, bad)
})
