import { readFileSync } from 'fs'
import { join } from 'path'
import { describe, expect, it } from 'vitest'
import { de } from '../src/shared/locales/de'
import { en } from '../src/shared/locales/en'

const html = readFileSync(join(__dirname, '../src/renderer/index.html'), 'utf8')

function i18nKeys(): string[] {
  const keys = new Set<string>()
  for (const m of html.matchAll(/\sdata-i18n(?:-[a-z]+)?="([^"]+)"/g)) keys.add(m[1]!)
  return [...keys]
}

describe('index.html translations', () => {
  it('references only keys that exist in both locales', () => {
    const keys = i18nKeys()
    expect(keys.length).toBeGreaterThan(100)
    expect(keys.filter((k) => !(k in de))).toEqual([])
    expect(keys.filter((k) => !(k in en))).toEqual([])
  })
})
