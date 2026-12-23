import type { AppLocale } from './i18n'

export interface ReportPeriod {
  /** Inclusive start (ISO). */
  from: string
  /** Exclusive end (ISO) — the first instant of the following month. */
  to: string
  /** `YYYY-MM` of the covered month. */
  month: string
}

/** Calendar month `monthIndex` (0 = January) in local time. */
function monthRange(year: number, monthIndex: number): ReportPeriod {
  const start = new Date(year, monthIndex, 1, 0, 0, 0, 0)
  const end = new Date(year, monthIndex + 1, 1, 0, 0, 0, 0)
  const month = `${start.getFullYear()}-${String(start.getMonth() + 1).padStart(2, '0')}`
  return { from: start.toISOString(), to: end.toISOString(), month }
}

/** Calendar month before `now`, in local time — the period a monthly run covers. */
export function previousMonthRange(now: Date = new Date()): ReportPeriod {
  return monthRange(now.getFullYear(), now.getMonth() - 1)
}

/**
 * Middle of a report's measurement window in ms, or null without a usable date. A report
 * belongs to the month this moment lies in: a daily window in UTC straddles the local
 * month boundary, and one that ends at midnight touches the next month. Counted by
 * overlap, such a report showed up in the PDFs of both months.
 */
export function reportWindowMiddle(dateBegin: string, dateEnd: string): number | null {
  const begin = Date.parse(dateBegin)
  const end = Date.parse(dateEnd)
  const start = Number.isNaN(begin) ? end : begin
  const stop = Number.isNaN(end) ? begin : end
  if (Number.isNaN(start) || Number.isNaN(stop)) return null
  return start + (stop - start) / 2
}

/**
 * Previous calendar month if any timestamp falls into it; otherwise the month
 * of the latest timestamp. Used by “generate now” so domains that only appeared
 * this month still get a PDF.
 */
export function periodForReports(
  timestamps: string[],
  now: Date = new Date()
): ReportPeriod | null {
  const prev = previousMonthRange(now)
  const from = Date.parse(prev.from)
  const to = Date.parse(prev.to)
  if (
    timestamps.some((iso) => {
      const t = Date.parse(iso)
      return !Number.isNaN(t) && t >= from && t < to
    })
  ) {
    return prev
  }
  let latest = 0
  for (const iso of timestamps) {
    const t = Date.parse(iso)
    if (!Number.isNaN(t) && t > latest) latest = t
  }
  if (!latest) return null
  const date = new Date(latest)
  return monthRange(date.getFullYear(), date.getMonth())
}

const DAY_MS = 86_400_000

/**
 * Days after the end of a month until the reports for its last days are in. Receivers
 * send the report for a day during the following day or two, so on the 1st the last
 * days of the month are still missing.
 */
const MONTHLY_REPORT_GRACE_DAYS = 3

/**
 * Days after the end of a month after which the report is written even when a mailbox
 * was not fetched since: a mailbox that is no longer fetched must not hold it back for good.
 */
const MONTHLY_REPORT_MAX_WAIT_DAYS = 7

/** First moment the period can be reported with its last days included. */
export function monthlyReportReadyAt(period: ReportPeriod): number {
  return new Date(period.to).getTime() + MONTHLY_REPORT_GRACE_DAYS * DAY_MS
}

/** Moment from which the period is reported with whatever data is there. */
export function monthlyReportDeadline(period: ReportPeriod): number {
  return new Date(period.to).getTime() + MONTHLY_REPORT_MAX_WAIT_DAYS * DAY_MS
}

/**
 * A monthly run is due once the previous month is complete, its last reports have had
 * time to arrive, and it was not written since. Without a last run we report immediately
 * so a freshly enabled schedule delivers something instead of waiting a month; that
 * early file is written again once the month is complete.
 */
export function isMonthlyReportDue(lastRunIso: string | null, now: Date = new Date()): boolean {
  const readyAt = monthlyReportReadyAt(previousMonthRange(now))
  const last = lastRunIso ? new Date(lastRunIso).getTime() : Number.NaN
  if (Number.isNaN(last)) return true
  // Written after the month was complete: done until the next one.
  if (last >= readyAt) return false
  return now.getTime() >= readyAt
}

/**
 * Retention that automatic cleanup may apply while the monthly PDF is on. The month that is
 * still to be reported, or the running one after that, stays complete: with 30 days kept,
 * a PDF written on the 4th would lack the first days of its month without saying so.
 */
export function retentionForMonthlyReport(
  retentionDays: number,
  monthly: { enabled: boolean; lastRun: string | null },
  now: Date = new Date()
): number {
  if (!(retentionDays > 0) || !monthly.enabled) return retentionDays
  const pending = previousMonthRange(now)
  const last = Date.parse(monthly.lastRun ?? '')
  const reported = Number.isFinite(last) && last >= monthlyReportReadyAt(pending)
  const keepFrom = new Date(reported ? pending.to : pending.from).getTime()
  return Math.max(retentionDays, Math.ceil((now.getTime() - keepFrom) / DAY_MS))
}

/** Localized month name plus year, e.g. "Juli 2026". */
export function monthLabel(month: string, locale: AppLocale): string {
  const [yearRaw, monthRaw] = month.split('-')
  const year = Number(yearRaw)
  const index = Number(monthRaw) - 1
  if (!Number.isFinite(year) || !Number.isFinite(index)) return month
  const date = new Date(year, index, 1)
  const name = new Intl.DateTimeFormat(locale === 'de' ? 'de-DE' : 'en-US', {
    month: 'long'
  }).format(date)
  return `${name} ${year}`
}

/** File name for a monthly PDF, e.g. `dmarc-report-example.com-2026-07.pdf`. */
export function monthlyReportFilename(domain: string | null, month: string): string {
  const slug = (domain ?? 'all-domains')
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return `dmarc-report-${slug || 'all-domains'}-${month}.pdf`
}
