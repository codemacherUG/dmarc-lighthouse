/** Body of a response read up to a limit; servers chosen by DNS data must not exhaust memory. */
export interface CappedBody {
  bytes: Buffer
  /** True when the body was longer than the limit; `bytes` then holds only the first part. */
  truncated: boolean
}

export async function readBodyCapped(response: Response, maxBytes: number): Promise<CappedBody> {
  const declared = Number(response.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined)
    return { bytes: Buffer.alloc(0), truncated: true }
  }
  if (!response.body) return { bytes: Buffer.alloc(0), truncated: false }

  const reader = response.body.getReader()
  const chunks: Buffer[] = []
  let size = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > maxBytes) {
        await reader.cancel().catch(() => undefined)
        return { bytes: Buffer.concat(chunks), truncated: true }
      }
      chunks.push(Buffer.from(value))
    }
  } finally {
    reader.releaseLock()
  }
  return { bytes: Buffer.concat(chunks), truncated: false }
}
