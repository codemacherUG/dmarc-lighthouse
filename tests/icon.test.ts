import { describe, expect, it, vi } from 'vitest'

interface FakeImage {
  bitmap: Buffer
  width: number
  height: number
  getSize: () => { width: number; height: number }
  toBitmap: () => Buffer
}

function fakeImage(
  width: number,
  height: number,
  bitmap = Buffer.alloc(width * height * 4)
): FakeImage {
  return {
    bitmap,
    width,
    height,
    getSize: () => ({ width, height }),
    toBitmap: () => bitmap
  }
}

vi.mock('electron', () => ({
  app: { isPackaged: false },
  nativeImage: {
    createFromBitmap: (bitmap: Buffer, size: { width: number; height: number }) =>
      fakeImage(size.width, size.height, bitmap)
  }
}))

import { overlayAttentionDot } from '../src/main/icon'

function pixel(image: FakeImage, x: number, y: number): number[] {
  const i = (y * image.width + x) * 4
  return [...image.bitmap.subarray(i, i + 4)]
}

describe('overlayAttentionDot', () => {
  it('paints a red dot with a white ring in the top-right corner (BGRA)', () => {
    const source = fakeImage(22, 22)
    const result = overlayAttentionDot(
      source as unknown as Electron.NativeImage
    ) as unknown as FakeImage

    expect(pixel(result, 17, 5)).toEqual([43, 58, 179, 255])
    expect(pixel(result, 21, 5)).toEqual([255, 255, 255, 230])
    expect(pixel(result, 2, 18)).toEqual([0, 0, 0, 0])
  })

  it('leaves the source bitmap untouched', () => {
    const source = fakeImage(22, 22)
    overlayAttentionDot(source as unknown as Electron.NativeImage)
    expect(source.bitmap.every((b) => b === 0)).toBe(true)
  })

  it('returns tiny images unchanged', () => {
    const source = fakeImage(6, 6)
    expect(overlayAttentionDot(source as unknown as Electron.NativeImage)).toBe(source)
  })
})
