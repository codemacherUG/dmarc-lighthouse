import { describe, expect, it } from 'vitest'
import { de } from '../src/shared/locales/de'
import { en } from '../src/shared/locales/en'

function placeholders(text: string): string[] {
  return [...new Set([...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]!))].sort()
}

describe('locales', () => {
  it('have the same keys in German and English', () => {
    expect(Object.keys(en).filter((k) => !(k in de))).toEqual([])
    expect(Object.keys(de).filter((k) => !(k in en))).toEqual([])
  })

  it('use the same placeholders in German and English', () => {
    const mismatches = Object.keys(de)
      .filter((k) => k in en)
      .filter(
        (k) =>
          placeholders(de[k as keyof typeof de]).join() !==
          placeholders(en[k as keyof typeof en]).join()
      )
    expect(mismatches).toEqual([])
  })

  it('have no empty messages', () => {
    const empty = [...Object.entries(de), ...Object.entries(en)].filter(([, v]) => !v.trim())
    expect(empty.map(([k]) => k)).toEqual([])
  })
})
