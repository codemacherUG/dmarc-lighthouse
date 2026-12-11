import { describe, expect, it } from 'vitest'
import { readBodyCapped } from '../src/main/http-body'

function streamed(chunks: string[], headers: Record<string, string> = {}): Response {
  let pulled = 0
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      const next = chunks[pulled++]
      if (next === undefined) controller.close()
      else controller.enqueue(new TextEncoder().encode(next))
    }
  })
  return new Response(body, { headers })
}

describe('readBodyCapped', () => {
  it('returns the whole body when it fits', async () => {
    const { bytes, truncated } = await readBodyCapped(streamed(['abc', 'def']), 6)
    expect(truncated).toBe(false)
    expect(bytes.toString()).toBe('abcdef')
  })

  it('stops reading once the limit is exceeded', async () => {
    const chunks = ['aaaa', 'bbbb', 'cccc', 'dddd']
    const { bytes, truncated } = await readBodyCapped(streamed(chunks), 6)
    expect(truncated).toBe(true)
    expect(bytes.toString()).toBe('aaaa')
  })

  it('rejects a body whose declared length is too large without reading it', async () => {
    const { bytes, truncated } = await readBodyCapped(
      streamed(['x'], { 'content-length': '1000000000' }),
      1024
    )
    expect(truncated).toBe(true)
    expect(bytes.byteLength).toBe(0)
  })

  it('handles an empty body', async () => {
    expect(await readBodyCapped(new Response(null), 10)).toEqual({
      bytes: Buffer.alloc(0),
      truncated: false
    })
  })
})
