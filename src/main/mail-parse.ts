import { simpleParser, type ParsedMail } from 'mailparser'

/**
 * Parse a report mail for its attachments. The bodies are of no interest, so nothing
 * converts them: turning HTML into text, text into HTML and looking for links are the
 * costly parts of the mail parser, and they would run on input that anyone can send to
 * the report address.
 */
export function parseReportMail(source: Buffer): Promise<ParsedMail> {
  return simpleParser(source, {
    skipHtmlToText: true,
    skipTextToHtml: true,
    skipTextLinks: true,
    skipImageLinks: true
  })
}
