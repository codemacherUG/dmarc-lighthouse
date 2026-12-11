import { afterEach, describe, expect, it } from 'vitest'
import { describeDnsDrift, spfIncludes } from '../src/shared/dns-drift'
import { setLocale } from '../src/shared/i18n'
import { renderDnsHistory } from '../src/renderer/src/dns-history-view'
import type { DnsDriftEvent, DnsDriftKind, DnsHistoryResult } from '../src/shared/types'

function drift(kind: DnsDriftKind, overrides: Partial<DnsDriftEvent> = {}): DnsDriftEvent {
  return {
    id: 1,
    domain: 'example.com',
    kind,
    checkedAt: '2026-08-19T10:00:00.000Z',
    title: 'Gespeicherter Titel',
    detail: 'Gespeichertes Detail',
    before: null,
    after: null,
    ...overrides
  }
}

const ALL_KINDS: DnsDriftKind[] = [
  'dmarc-changed',
  'spf-changed',
  'spf-include-removed',
  'dkim-key-added',
  'dkim-key-removed',
  'dkim-key-changed',
  'bimi-changed',
  'tls-rpt-changed',
  'mta-sts-policy-changed'
]

afterEach(() => {
  setLocale('de')
})

describe('spfIncludes', () => {
  it('collects include targets case-insensitively, deduplicated and sorted', () => {
    expect(
      spfIncludes([
        'v=spf1 include:_spf.B.example ip4:192.0.2.1 include:a.example -all',
        'v=spf1 include:a.example'
      ])
    ).toEqual(['_spf.b.example', 'a.example'])
    expect(spfIncludes(['v=spf1 -all'])).toEqual([])
  })
})

describe('describeDnsDrift', () => {
  it('translates every drift kind instead of showing the stored German text', () => {
    setLocale('en')
    for (const kind of ALL_KINDS) {
      const text = describeDnsDrift(drift(kind, { selector: 's1' }))
      expect(text.title).not.toBe('Gespeicherter Titel')
      expect(text.title).not.toMatch(/^dns\.drift/)
      expect(text.detail).not.toMatch(/^dns\.drift/)
    }
  })

  it('keeps the German wording that older versions stored', () => {
    setLocale('de')
    expect(describeDnsDrift(drift('dmarc-changed')).title).toBe('DMARC geändert')
    expect(describeDnsDrift(drift('dkim-key-added', { selector: 's2' }))).toEqual({
      title: 'Neuer DKIM-Key',
      detail: 'Selector: s2'
    })
  })

  it('lists the removed SPF includes from the stored records', () => {
    setLocale('en')
    const text = describeDnsDrift(
      drift('spf-include-removed', {
        before: 'v=spf1 include:old.example include:keep.example -all',
        after: 'v=spf1 include:keep.example -all'
      })
    )
    expect(text).toEqual({ title: 'SPF include removed', detail: 'Removed: old.example' })
  })

  it('falls back to the stored text for an unknown kind or a missing selector', () => {
    setLocale('en')
    expect(describeDnsDrift(drift('future-kind' as DnsDriftKind))).toEqual({
      title: 'Gespeicherter Titel',
      detail: 'Gespeichertes Detail'
    })
    expect(describeDnsDrift(drift('dkim-key-changed')).detail).toBe('Gespeichertes Detail')
  })
})

describe('renderDnsHistory', () => {
  it('shows translated drift titles and details', () => {
    setLocale('en')
    const history = {
      snapshots: [{}, {}],
      drifts: [drift('dkim-key-removed', { selector: 's1', before: 'v=DKIM1; p=old' })],
      correlations: []
    } as unknown as DnsHistoryResult

    const html = renderDnsHistory(history)

    expect(html).toContain('DKIM key removed')
    expect(html).toContain('Selector: s1')
    expect(html).not.toContain('Gespeichert')
  })
})
