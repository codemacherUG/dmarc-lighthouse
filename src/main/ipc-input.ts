import type { SendingServiceInput } from '../shared/types'

/** Text field from an imported backup: other types would break service matching later. */
export function optionalString(value: unknown): string | null {
  return typeof value === 'string' ? value : null
}

/** Renderer arguments are untyped at runtime: anything but a string becomes ''. */
export function stringArg(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

export function stringListArg(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
}

/** Sending service from the renderer or a backup, reduced to well-typed fields; null without a provider. */
export function sendingServiceInput(value: unknown): SendingServiceInput | null {
  if (!value || typeof value !== 'object') return null
  const svc = value as Record<string, unknown>
  if (typeof svc.provider !== 'string' || !svc.provider.trim()) return null
  return {
    id: typeof svc.id === 'string' ? svc.id : undefined,
    provider: svc.provider,
    domain: optionalString(svc.domain),
    cidr: optionalString(svc.cidr),
    asn: typeof svc.asn === 'number' && Number.isInteger(svc.asn) ? svc.asn : null,
    status:
      svc.status === 'known' ||
      svc.status === 'unknown' ||
      svc.status === 'retired' ||
      svc.status === 'investigate'
        ? svc.status
        : 'known',
    note: optionalString(svc.note),
    team: optionalString(svc.team)
  }
}
