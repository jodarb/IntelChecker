// Artifact type detection for bulk lookups: one indicator per line, the type worked
// out from its shape. Defanged indicators (hxxp://, example[.]com) are refanged first.
import type { IndicatorType } from '@/registry'

export type ArtifactType = Extract<IndicatorType, 'ip' | 'domain' | 'url' | 'hash' | 'asn' | 'cve'>

/** At most this many artifacts per batch: each one queries every source for its type. */
export const MAX_BULK = 200

// "cve 2021 44228", "cve-2021-44228" → "CVE-2021-44228", so history entries group together.
export const normalizeIndicator = (value: string, type: string) =>
  type === 'cve' ? value.toUpperCase().replace(/^CVE[\s_‐-―-]+(\d{4})[\s_‐-―-]+(\d+)$/, 'CVE-$1-$2') : value

export function refang(value: string): string {
  return value
    .trim()
    .replace(/^["'<(\s]+|["'>),;\s]+$/g, '')
    .replace(/^hxxp(s?)/i, 'http$1')
    .replace(/^fxp/i, 'ftp')
    .replace(/\[:\/\/\]/g, '://')
    .replace(/\[:\]/g, ':')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i
const CVE = /^CVE[\s_‐-―-]+\d{4}[\s_‐-―-]+\d{4,}$/i
const ASN = /^ASN?\s*(\d{1,10})$/i
const DOMAIN = /^(?=.{1,253}$)(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}])?\.)+(?:[\p{L}]{2,63}|xn--[a-z0-9-]{1,59})$/iu
const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i

function isIpv6(value: string): boolean {
  if (!value.includes(':') || !/^[0-9a-f:.]+$/i.test(value)) return false
  try {
    new URL(`http://[${value}]/`)
    return true
  } catch {
    return false
  }
}

/** The artifact's type and the value to look up, or null when the shape isn't recognised. */
export function detectArtifact(raw: string): { indicator: string; type: ArtifactType } | null {
  const value = refang(raw)
  if (!value) return null
  if (CVE.test(value)) return { indicator: normalizeIndicator(value, 'cve'), type: 'cve' }
  const asn = value.match(ASN)
  if (asn) return { indicator: `AS${asn[1]}`, type: 'asn' }
  if (HASH.test(value)) return { indicator: value.toLowerCase(), type: 'hash' }
  if (IPV4.test(value) || isIpv6(value)) return { indicator: value.toLowerCase(), type: 'ip' }
  if (SCHEME.test(value)) {
    try {
      new URL(value)
      return { indicator: value, type: 'url' }
    } catch {
      return null
    }
  }
  // A host followed by a path, query or port: a URL without its scheme ("evil.com/x.php").
  const slash = value.search(/[/?#]|:\d/)
  if (slash > 0) {
    const host = value.slice(0, slash)
    return DOMAIN.test(host) || IPV4.test(host) ? { indicator: value, type: 'url' } : null
  }
  const host = value.replace(/\.$/, '')
  if (DOMAIN.test(host)) return { indicator: host.toLowerCase(), type: 'domain' }
  return null
}

export interface BulkLine {
  /** 1-based line in the editor */
  line: number
  raw: string
  /** null: not recognised */
  detected: { indicator: string; type: ArtifactType } | null
  /** Same indicator and type as an earlier line */
  duplicate: boolean
}

/** Every non-empty line (lines starting with # are comments). */
export function parseBulk(text: string): BulkLine[] {
  const seen = new Set<string>()
  const out: BulkLine[] = []
  text.split(/\r?\n/).forEach((raw, i) => {
    const trimmed = raw.trim()
    if (!trimmed || trimmed.startsWith('#')) return
    const detected = detectArtifact(trimmed)
    const key = detected ? `${detected.type}|${detected.indicator}` : ''
    const duplicate = !!detected && seen.has(key)
    if (detected) seen.add(key)
    out.push({ line: i + 1, raw: trimmed, detected, duplicate })
  })
  return out
}
