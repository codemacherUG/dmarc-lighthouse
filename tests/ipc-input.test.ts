import { describe, expect, it } from 'vitest'
import { sendingServiceInput, stringArg, stringListArg } from '../src/main/ipc-input'

describe('IPC argument helpers', () => {
  it('keeps strings and turns everything else into an empty string', () => {
    expect(stringArg('example.com')).toBe('example.com')
    expect(stringArg(undefined)).toBe('')
    expect(stringArg({ toString: () => 'x' })).toBe('')
  })

  it('keeps only the strings of a list', () => {
    expect(stringListArg(['a', 1, null, 'b'])).toEqual(['a', 'b'])
    expect(stringListArg('a')).toEqual([])
  })
})

describe('sendingServiceInput', () => {
  it('passes a well-formed entry through', () => {
    const input = {
      id: 'svc-1',
      provider: 'Mailchimp',
      domain: 'example.com',
      cidr: '192.0.2.0/24',
      asn: 64500,
      status: 'investigate',
      note: 'newsletter',
      team: 'marketing'
    }
    expect(sendingServiceInput(input)).toEqual(input)
  })

  it('drops wrongly typed fields and defaults the status', () => {
    expect(
      sendingServiceInput({
        id: 42,
        provider: 'SES',
        domain: ['example.com'],
        cidr: 7,
        asn: 1.5,
        status: 'trusted',
        note: { text: 'x' },
        team: null
      })
    ).toEqual({
      id: undefined,
      provider: 'SES',
      domain: null,
      cidr: null,
      asn: null,
      status: 'known',
      note: null,
      team: null
    })
  })

  it('rejects entries without a provider', () => {
    expect(sendingServiceInput({ provider: '   ' })).toBeNull()
    expect(sendingServiceInput({ provider: 3 })).toBeNull()
    expect(sendingServiceInput(null)).toBeNull()
    expect(sendingServiceInput('Mailchimp')).toBeNull()
  })
})
