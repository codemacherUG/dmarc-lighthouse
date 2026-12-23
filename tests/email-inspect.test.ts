import { createHash, generateKeyPairSync, sign } from 'crypto'
import { describe, expect, it } from 'vitest'
import { t, type MessageKey } from '../src/shared/i18n'
import {
  canonicalizeDkimBody,
  canonicalizeDkimHeaderLine,
  verifyDkimSignatureCryptographically
} from '../src/main/dkim-verify'
import {
  decodeEmailBytes,
  decodeEncodedWords,
  inspectEmail,
  looksLikeEmailMessage,
  normalizeTlsVersion,
  parseAuthResults,
  parseDkimSignature,
  parseReceivedHop,
  EmailInspectError
} from '../src/shared/email-inspect'

const GMAIL = `Return-Path: <newsletter@example.com>
Received: from mail-yw1-f177.google.com (mail-yw1-f177.google.com. [192.0.2.177])
        by mx.google.com with ESMTPS id abc123
        for <user@example.com>
        (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256 bits=128/128);
        Thu, 13 Aug 2026 10:01:00 -0700
Received: from smtp.example.com (smtp.example.com [192.0.2.10])
        by mx.google.com with ESMTPS id xyz
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Thu, 13 Aug 2026 10:00:58 -0700
Authentication-Results: mx.google.com;
       dkim=pass header.i=@example.com header.s=selector1 header.b=abcd;
       spf=pass (google.com: domain of newsletter@example.com designates 192.0.2.10 as permitted sender) smtp.mailfrom=newsletter@example.com;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com
Received-SPF: pass (google.com: domain of newsletter@example.com designates 192.0.2.10 as permitted sender) client-ip=192.0.2.10;
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector1; c=relaxed/relaxed;
        h=from:to:subject:date:message-id; bh=abc; b=def
From: Example News <newsletter@example.com>
To: User <user@example.com>
Subject: =?UTF-8?Q?August_Update?=
Date: Thu, 13 Aug 2026 17:00:00 +0000
Message-ID: <news@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello
`

const SPOOF = `Return-Path: <attacker@evil.example>
Received: from unknown (unknown [203.0.113.50])
        by mx.example.net (Postfix) with SMTP id 1
        for <user@example.com>; Thu, 13 Aug 2026 12:00:00 +0200
Authentication-Results: mx.example.net;
       spf=fail smtp.mailfrom=attacker@evil.example;
       dkim=none;
       dmarc=fail (p=reject dis=reject) header.from=example.com
From: "IT Support <it@example.com>" <attacker@evil.example>
Reply-To: it@example.com
To: user@example.com
Subject: Invoice
Date: Thu, 13 Aug 2026 12:00:00 +0200
MIME-Version: 1.0
Content-Type: text/plain

Pay now
`

const FORWARDED = `Return-Path: <forwarder@list.example>
Received: from lists.example.net (lists.example.net [198.51.100.8])
        by mx.google.com with ESMTPS
        (version=TLS1_2 cipher=ECDHE-RSA-AES128-GCM-SHA256);
        Thu, 13 Aug 2026 11:00:00 +0000
Authentication-Results: mx.google.com;
       dkim=pass header.i=@example.com header.s=selector1;
       spf=fail smtp.mailfrom=forwarder@list.example;
       dmarc=pass header.from=example.com;
       arc=pass
ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=arc
ARC-Authentication-Results: i=1; mx.google.com; spf=fail; dkim=pass; dmarc=pass
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector1; b=abc
From: Sender <person@example.com>
To: user@example.com
Subject: List copy
Date: Thu, 13 Aug 2026 11:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain

Hi
`

describe('decodeEncodedWords', () => {
  it('decodes Q-encoded UTF-8 words', () => {
    expect(decodeEncodedWords('=?UTF-8?Q?August_Update?=')).toBe('August Update')
  })

  it('joins adjacent encoded words', () => {
    expect(decodeEncodedWords('=?utf-8?Q?Hello?= =?utf-8?Q?_World?=')).toBe('Hello World')
  })
})

describe('parseReceivedHop', () => {
  it('reads Postfix TLS and the source IP', () => {
    const hop = parseReceivedHop(
      'from smtp.example.com (smtp.example.com [192.0.2.10]) (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256)) by mx.example.net (Postfix) with ESMTPS id ABC for <user@example.com>; Thu, 13 Aug 2026 12:00:00 +0200 (CEST)'
    )
    expect(hop.fromHost).toBe('smtp.example.com')
    expect(hop.fromIp).toBe('192.0.2.10')
    expect(hop.byHost).toBe('mx.example.net')
    expect(hop.protocol).toBe('ESMTPS')
    expect(hop.tlsVersion).toBe('TLS 1.3')
    expect(hop.tlsCipher).toBe('TLS_AES_256_GCM_SHA384')
    expect(hop.withTls).toBe(true)
    expect(hop.forAddr).toBe('user@example.com')
  })

  it('treats ESMTP without TLS as cleartext', () => {
    const hop = parseReceivedHop(
      'from unknown (unknown [203.0.113.50]) by mx.example.net with SMTP id 1; Thu, 13 Aug 2026 12:00:00 +0200'
    )
    expect(hop.withTls).toBe(false)
    expect(hop.tlsVersion).toBeNull()
    expect(hop.protocol).toBe('SMTP')
  })

  it('treats ESMTPS as TLS even without a version string', () => {
    const hop = parseReceivedHop(
      'from mail.example.com (mail.example.com [192.0.2.10]) by mx.example.net with ESMTPS id ABC; Thu, 13 Aug 2026 12:00:00 +0200'
    )
    expect(hop.protocol).toBe('ESMTPS')
    expect(hop.tlsVersion).toBeNull()
    expect(hop.withTls).toBe(true)
  })
})

describe('parseAuthResults', () => {
  it('reads Gmail-style methods and properties', () => {
    const block = parseAuthResults(
      'mx.google.com; dkim=pass header.i=@example.com header.s=selector1; spf=pass smtp.mailfrom=newsletter@example.com; dmarc=pass (p=REJECT) header.from=example.com'
    )
    expect(block.authservId).toBe('mx.google.com')
    expect(block.methods.map((m) => m.method)).toEqual(['dkim', 'spf', 'dmarc'])
    expect(block.methods[0].properties['header.i']).toBe('@example.com')
    expect(block.methods[1].properties['smtp.mailfrom']).toBe('newsletter@example.com')
  })

  it('accepts a missing authserv-id', () => {
    const block = parseAuthResults(
      'spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com'
    )
    expect(block.authservId).toBe('')
    expect(block.methods).toHaveLength(2)
  })

  it('treats a bare none as skipped checks', () => {
    const block = parseAuthResults('mail.example.com;\n\tnone')
    expect(block.authservId).toBe('mail.example.com')
    expect(block.methods).toHaveLength(0)
    expect(block.skipped).toBe(true)
  })
})

describe('canonicalizeDkimHeaderLine', () => {
  it('strips blanks only, not a trailing byte 0xA0', () => {
    expect(canonicalizeDkimHeaderLine('Subject:  voil\xc3\xa0 \t', 'relaxed')).toBe(
      'subject:voil\xc3\xa0'
    )
  })
})

describe('normalizeTlsVersion', () => {
  it('normalizes common spellings', () => {
    expect(normalizeTlsVersion('TLS1_3')).toBe('TLS 1.3')
    expect(normalizeTlsVersion('TLSv1.2')).toBe('TLS 1.2')
    expect(normalizeTlsVersion('TLS1_0')).toBe('TLS 1.0')
  })
})

describe('inspectEmail', () => {
  it('grades a fully authenticated Gmail-style message as ok', () => {
    const result = inspectEmail(GMAIL, 'ok.eml')
    expect(result.identity.from).toBe('newsletter@example.com')
    expect(result.identity.fromDomain).toBe('example.com')
    expect(result.identity.subject).toBe('August Update')
    expect(result.hops).toHaveLength(2)
    expect(result.hops[0].index).toBe(1)
    expect(result.hops[0].fromIp).toBe('192.0.2.10')
    expect(result.hops.every((h) => h.withTls)).toBe(true)
    expect(result.status).toBe('ok')
    expect(result.verdictKey).toBe('email.verdict.ok')
    expect(result.checks.find((c) => c.id === 'spf')?.status).toBe('ok')
    expect(result.checks.find((c) => c.id === 'dkim')?.status).toBe('ok')
    expect(result.checks.find((c) => c.id === 'dmarc')?.status).toBe('ok')
    expect(result.checks.find((c) => c.id === 'tls')?.status).toBe('ok')
  })

  it('flags spoofing, DMARC fail, missing TLS and a display-name trick', () => {
    const result = inspectEmail(SPOOF, 'spoof.eml')
    expect(result.status).toBe('bad')
    expect(result.verdictKey).toBe('email.verdict.bad')
    expect(result.checks.find((c) => c.id === 'dmarc')?.status).toBe('bad')
    expect(result.checks.find((c) => c.id === 'spf')?.status).toBe('bad')
    expect(result.checks.find((c) => c.id === 'tls')?.status).toBe('warn')
    expect(result.checks.find((c) => c.id === 'displayName')?.status).toBe('warn')
    expect(result.checks.find((c) => c.id === 'replyTo')?.status).toBe('warn')
  })

  it('treats ARC-pass forwarding as a warning, not a spoof', () => {
    const result = inspectEmail(FORWARDED, 'fwd.eml')
    expect(result.checks.find((c) => c.id === 'spf')?.detailKey).toBe('email.detail.spf.forwarded')
    expect(result.checks.find((c) => c.id === 'spf')?.status).toBe('warn')
    expect(result.checks.find((c) => c.id === 'dmarc')?.status).toBe('ok')
    expect(result.checks.find((c) => c.id === 'arc')?.status).toBe('ok')
    expect(result.status).toBe('warn')
  })

  it('does not treat local unsigned-auth mail as a spoof', () => {
    const local = `Return-Path: <git@example.com>
Received: from mail.example.com ([fd4d:6169:6c63:6f77::6])
	by mailbox with LMTP
	for <user@example.com>; Thu, 13 Aug 2026 19:08:00 +0200
Received: from b1cca2acf009 (unknown [172.22.1.1])
	by mail.example.com (Postcow) with ESMTP id ABC
	for <user@example.com>; Thu, 13 Aug 2026 19:07:59 +0200
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=dkim; b=abc
Authentication-Results: mail.example.com;
	none
From: "bot" <git@example.com>
To: user@example.com
Subject: PR comment
Date: Thu, 13 Aug 2026 19:07:57 +0200
MIME-Version: 1.0
Content-Type: text/plain

hi
`
    const result = inspectEmail(local, 'local.eml')
    expect(result.status).toBe('unknown')
    expect(result.checks.find((c) => c.id === 'spf')?.detailKey).toBe('email.detail.spf.skipped')
    expect(result.checks.find((c) => c.id === 'dkim')?.detailKey).toBe(
      'email.detail.dkim.unverifiedAligned'
    )
    expect(result.checks.find((c) => c.id === 'dmarc')?.detailKey).toBe(
      'email.detail.dmarc.skipped'
    )
    expect(result.checks.find((c) => c.id === 'alignment')?.status).toBe('unknown')
    expect(result.checks.find((c) => c.id === 'tls')?.detailKey).toBe('email.detail.tls.local')
    expect(result.hops.every((h) => h.local)).toBe(true)
    expect(result.checks.find((c) => c.id === 'authResults')?.detailKey).toBe(
      'email.detail.authResults.skipped'
    )
  })

  it('rejects empty input and non-email text', () => {
    expect(() => inspectEmail('')).toThrow(EmailInspectError)
    expect(() => inspectEmail('just some notes')).toThrow(EmailInspectError)
    expect(looksLikeEmailMessage(GMAIL)).toBe(true)
  })

  it('uses i18n keys that exist', () => {
    const result = inspectEmail(GMAIL)
    expect(t(result.verdictKey as MessageKey)).not.toBe(result.verdictKey)
    for (const check of result.checks) {
      expect(t(check.titleKey as MessageKey)).not.toBe(check.titleKey)
      expect(t(check.detailKey as MessageKey, check.params)).not.toBe(check.detailKey)
    }
  })

  it('rejects truncated Outlook MSG compound files', () => {
    const ole = Uint8Array.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
    expect(() => decodeEmailBytes(ole)).toThrow(EmailInspectError)
  })
})

describe('email inspector grading', () => {
  const base = (lines: string[]): string =>
    [
      'Return-Path: <bounce@mailer.example.net>',
      'Received: from out.mailer.example.net (out.mailer.example.net [203.0.113.20])',
      '        by mx.receiver.example with ESMTPS id abc',
      '        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);',
      '        Thu, 13 Aug 2026 10:00:58 -0700',
      ...lines,
      'From: Shop <news@shop.example>',
      'To: user@receiver.example',
      'Subject: Hello',
      'Date: Thu, 13 Aug 2026 10:00:00 -0700',
      'Message-ID: <1@shop.example>',
      'MIME-Version: 1.0',
      '',
      'Body'
    ].join('\r\n')
  const statusOf = (result: ReturnType<typeof inspectEmail>, id: string): string | undefined =>
    result.checks.find((c) => c.id === id)?.status

  it('does not call a message failed that passes DMARC through DKIM alone', () => {
    const result = inspectEmail(
      base([
        'Authentication-Results: mx.receiver.example;',
        '        dkim=pass header.i=@shop.example header.s=s1;',
        '        spf=fail smtp.mailfrom=bounce@mailer.example.net;',
        '        dmarc=pass (p=REJECT) header.from=shop.example'
      ])
    )
    expect(statusOf(result, 'spf')).toBe('bad')
    expect(statusOf(result, 'dmarc')).toBe('ok')
    expect(result.status).toBe('warn')
    expect(result.verdictKey).toBe('email.verdict.warn')
  })

  it('still calls a message failed when DMARC fails', () => {
    const result = inspectEmail(
      base([
        'Authentication-Results: mx.receiver.example;',
        '        dkim=fail header.i=@shop.example;',
        '        spf=fail smtp.mailfrom=bounce@mailer.example.net;',
        '        dmarc=fail (p=REJECT) header.from=shop.example'
      ])
    )
    expect(result.status).toBe('bad')
    expect(result.verdictKey).toBe('email.verdict.bad')
  })

  it('reads bestguesspass as a missing record, not as a failure', () => {
    const result = inspectEmail(
      base([]).replace(
        'Return-Path:',
        [
          // Microsoft writes its results above the hop that took the message in.
          'Authentication-Results: spf=pass (sender IP is 203.0.113.20)',
          ' smtp.mailfrom=shop.example; dkim=none (message not signed)',
          ' header.d=none;dmarc=bestguesspass action=none',
          ' header.from=shop.example;compauth=pass reason=109',
          'Return-Path:'
        ].join('\r\n')
      )
    )
    const dmarc = result.checks.find((c) => c.id === 'dmarc')
    expect(dmarc).toMatchObject({ status: 'warn', detailKey: 'email.detail.dmarc.bestguess' })
    expect(result.status).not.toBe('bad')
  })

  it('ignores results a sender wrote into the message under another name', () => {
    const result = inspectEmail(
      base([
        'Authentication-Results: mx.receiver.example;',
        '        spf=fail smtp.mailfrom=bounce@mailer.example.net;',
        '        dkim=none',
        // Below the receiver's own header: came with the message.
        'Authentication-Results: mx.trusted-bank.example;',
        '        dkim=pass header.d=shop.example;',
        '        dmarc=pass header.from=shop.example'
      ])
    )
    expect(statusOf(result, 'dkim')).not.toBe('ok')
    expect(statusOf(result, 'dmarc')).toBe('unknown')
    expect(result.status).toBe('bad')
    // All headers are still listed.
    expect(result.authResults).toHaveLength(2)
  })

  const above = (lines: string[], below: string[] = []): string =>
    `${lines.join('\r\n')}\r\n${base(below)}`
  const forged = [
    'Authentication-Results: mx.trusted.example; spf=pass smtp.mailfrom=news@shop.example;',
    '        dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example',
    'Received-SPF: pass (mx.trusted.example: domain of news@shop.example) receiver=mx.trusted.example'
  ]

  it('counts the results of filters that sign with a name of their own', () => {
    const result = inspectEmail(
      above([
        'Authentication-Results: OpenDMARC; dmarc=pass (p=reject) header.from=shop.example',
        'Authentication-Results: mx.receiver.example; dkim=pass header.d=shop.example'
      ])
    )
    expect(statusOf(result, 'dmarc')).toBe('ok')
    expect(statusOf(result, 'dkim')).toBe('ok')
  })

  it('trusts no result when the receiver wrote none', () => {
    const absent = inspectEmail(base(forged))
    for (const id of ['spf', 'dmarc']) expect(statusOf(absent, id)).toBe('unknown')
    expect(statusOf(absent, 'dkim')).not.toBe('ok')
    expect(absent.checks.find((c) => c.id === 'authResults')?.detailKey).toBe(
      'email.detail.authResults.untrusted'
    )

    const none = inspectEmail(above(['Authentication-Results: mx.receiver.example; none'], forged))
    expect(statusOf(none, 'dmarc')).toBe('unknown')
    expect(statusOf(none, 'dkim')).not.toBe('ok')
  })

  it('does not take a sender for an own server because of its HELO name', () => {
    const result = inspectEmail(
      base(forged).replace(
        'from out.mailer.example.net (out.mailer.example.net [',
        'from mx9.receiver.example (unknown ['
      )
    )
    expect(statusOf(result, 'dmarc')).toBe('unknown')
  })

  it('is not misled by a HELO name when the header holds only an address', () => {
    for (const from of [
      'from localhost (unknown [203.0.113.5])',
      'from localhost.localdomain ([203.0.113.5])',
      'from mx.receiver.example ([203.0.113.5])',
      'from mail.receiver.example (203.0.113.5)',
      'from 203.0.113.5 (EHLO [127.0.0.1])'
    ]) {
      const result = inspectEmail(
        base(forged).replace(
          'from out.mailer.example.net (out.mailer.example.net [203.0.113.20])',
          from
        )
      )
      expect(statusOf(result, 'dmarc'), from).toBe('unknown')
      expect(result.hops[0].fromIp, from).toBe('203.0.113.5')
    }
  })

  it('follows the internal hops of Exchange Online to its results', () => {
    const message = (below: string[]): string =>
      [
        'Received: from AM9PR04MB1.eurprd04.prod.outlook.com (2603:10a6:20b:1::5) by',
        ' DB9PR04MB2.eurprd04.prod.outlook.com with HTTPS; Thu, 13 Aug 2026 10:01:03 +0000',
        'Received: from DB8EUR05FT064.eop-eur05.prod.protection.outlook.com',
        ' (2603:10a6:10:2a:cafe::9d) by DB6PR07CA0017.outlook.office365.com',
        ' (2603:10a6:10:2a::27) with Microsoft SMTP Server; Thu, 13 Aug 2026 10:01:02 +0000',
        'Authentication-Results: spf=fail (sender IP is 203.0.113.20)',
        ' smtp.mailfrom=evil.example; dkim=none (message not signed) header.d=none;dmarc=fail',
        ' action=none header.from=shop.example;',
        'Received: from out.evil.example (203.0.113.20) by',
        ' DB8EUR05FT064.mail.protection.outlook.com (10.233.238.1) with Microsoft SMTP Server;',
        ' Thu, 13 Aug 2026 10:01:01 +0000',
        ...below,
        'From: Shop <news@shop.example>',
        'MIME-Version: 1.0',
        '',
        'Body'
      ].join('\r\n')
    const genuine = inspectEmail(message([]))
    expect(statusOf(genuine, 'spf')).toBe('bad')
    expect(statusOf(genuine, 'dmarc')).toBe('bad')
    // A header under Microsoft's name that came with the message does not outvote them.
    const mixed = inspectEmail(
      message(['Authentication-Results: protection.outlook.com; dkim=pass header.d=shop.example'])
    )
    expect(statusOf(mixed, 'dkim')).not.toBe('ok')
  })

  it('takes a DMARC pass for alignment when the header lists nothing else', () => {
    const result = inspectEmail(
      base(['Authentication-Results: mx.receiver.example; dmarc=pass header.from=shop.example'])
    )
    expect(statusOf(result, 'alignment')).toBe('ok')
    expect(result.status).not.toBe('bad')
  })

  it('does not call SPF neutral or a temporary error a failure', () => {
    const spf = (value: string): string | undefined =>
      statusOf(
        inspectEmail(
          base([`Authentication-Results: mx.receiver.example; spf=${value}; dkim=none`])
        ),
        'spf'
      )
    expect(spf('neutral')).toBe('warn')
    expect(spf('temperror')).toBe('unknown')
    expect(spf('permerror')).toBe('bad')
  })

  it('reads quoted text in results as text', () => {
    const { methods } = parseAuthResults(
      'mx.example; dkim=fail reason="bad (; dmarc=pass \\" x" header.d=a.example; spf=pass'
    )
    expect(methods.map((m) => `${m.method}=${m.result}`)).toEqual(['dkim=fail', 'spf=pass'])
  })

  it('cuts an .emlx file at the size it names', () => {
    const message = 'From: a@example.com\r\n\r\nBody\r\n'
    const file = `${message.length}      \n${message}<?xml version="1.0"?><plist/>`
    expect(decodeEmailBytes(new TextEncoder().encode(file))).toBe(message)
  })

  it('prefers the address the server saw over the one the sender claims', () => {
    const ip = (from: string): string | null =>
      parseReceivedHop(`from ${from} by mx.example with ESMTP; Thu, 13 Aug 2026 10:00:58 -0700`)
        .fromIp
    expect(ip('[192.168.1.5] (dsl.example.net [203.0.113.9])')).toBe('203.0.113.9')
    expect(ip('host.example ([203.0.113.9] helo=[10.0.0.5])')).toBe('203.0.113.9')
    expect(ip('a.prod.example (2001:db8:10a6::17)')).toBe('2001:db8:10a6::17')
    expect(ip('[203.0.113.9] (helo=x.example)')).toBe('203.0.113.9')
  })

  it('keeps results the receiving system spread over several headers', () => {
    const result = inspectEmail(
      base([
        'Authentication-Results: mx2.receiver.example; dmarc=pass header.from=shop.example',
        'Authentication-Results: mx1.receiver.example; dkim=pass header.d=shop.example',
        'Authentication-Results: mx1.receiver.example; spf=pass smtp.mailfrom=news@shop.example'
      ])
    )
    expect(statusOf(result, 'spf')).toBe('ok')
    expect(statusOf(result, 'dkim')).toBe('ok')
    expect(statusOf(result, 'dmarc')).toBe('ok')
  })

  it('reads the sending address of each hop on its own', () => {
    // The first header ends its search behind the address; the second must start afresh.
    const first = parseReceivedHop(
      'from a.example (a.example [198.51.100.200]) by mx.example with ESMTPS; Thu, 13 Aug 2026 10:00:58 -0700'
    )
    const second = parseReceivedHop(
      'from b.example (HELO 192.0.2.1) ([203.0.113.9]) by mx.example with ESMTPS; Thu, 13 Aug 2026 10:00:59 -0700'
    )
    expect(first.fromIp).toBe('198.51.100.200')
    expect(second.fromIp).toBe('203.0.113.9')
  })

  it('does not take a hand-over inside one system for a cleartext hop', () => {
    const pickup = parseReceivedHop(
      'by mail-ed1-x52a.receiver.example with SMTP id abc123; Thu, 13 Aug 2026 10:01:00 -0700'
    )
    expect(pickup).toMatchObject({ fromHost: null, fromIp: null })
    const local = parseReceivedHop(
      'by mx.example (Postfix, from userid 1000) id 4ABC; Thu, 13 Aug 2026 10:01:00 -0700'
    )
    expect(local).toMatchObject({ fromHost: null, fromIp: null })
    // The address of the receiving host is not the sender's.
    const noSenderIp = parseReceivedHop(
      'from client.example by mx.example ([192.0.2.77]) with ESMTPS; Thu, 13 Aug 2026 10:01:00 -0700'
    )
    expect(noSenderIp).toMatchObject({ fromHost: 'client.example', fromIp: null })

    const result = inspectEmail(
      base([
        'Received: by mx.receiver.example with SMTP id q1;',
        '        Thu, 13 Aug 2026 10:01:00 -0700',
        'Authentication-Results: mx.receiver.example; spf=pass smtp.mailfrom=news@shop.example;',
        '        dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example'
      ])
    )
    expect(result.checks.find((c) => c.id === 'tls')).toMatchObject({
      status: 'ok',
      detailKey: 'email.detail.tls.ok',
      params: { count: 1 }
    })
  })
})

describe('verifyDkimSignatureCryptographically', () => {
  it('cryptographically verifies a relaxed/relaxed RSA-SHA256 DKIM signature and detects tampering', () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 })
    const pubDerB64 = (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString(
      'base64'
    )
    const dnsRecord = `v=DKIM1; k=rsa; p=${pubDerB64}`

    const body = 'Hello DKIM world!   \r\n\r\n'
    const canonBody = canonicalizeDkimBody(body, 'relaxed')
    const bh = createHash('sha256').update(canonBody, 'utf8').digest('base64')

    const fromHeader = 'From: Sender <sender@example.com>'
    const toHeader = 'To: Receiver <rcpt@example.org>'
    const subjectHeader = 'Subject:   Test   Message  '
    const dateHeader = 'Date: Fri, 30 Oct 2026 12:00:00 +0000'
    const dkimHeaderWithoutB = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel1; h=from:to:subject:date; bh=${bh}; b=`

    const signingInput = Buffer.from(
      [
        `${canonicalizeDkimHeaderLine(fromHeader, 'relaxed')}\r\n`,
        `${canonicalizeDkimHeaderLine(toHeader, 'relaxed')}\r\n`,
        `${canonicalizeDkimHeaderLine(subjectHeader, 'relaxed')}\r\n`,
        `${canonicalizeDkimHeaderLine(dateHeader, 'relaxed')}\r\n`,
        canonicalizeDkimHeaderLine(dkimHeaderWithoutB, 'relaxed')
      ].join(''),
      'utf8'
    )

    const sigB64 = sign('sha256', signingInput, privateKey).toString('base64')
    const fullDkimHeader = `${dkimHeaderWithoutB}${sigB64}`
    const rawEmail = [
      fromHeader,
      toHeader,
      subjectHeader,
      dateHeader,
      fullDkimHeader,
      '',
      body
    ].join('\r\n')
    const sigInfo = parseDkimSignature(fullDkimHeader.replace(/^DKIM-Signature:\s*/i, ''))

    expect(verifyDkimSignatureCryptographically(rawEmail, sigInfo, dnsRecord)).toEqual({
      status: 'verified',
      detail: 'rsa-sha256'
    })

    // Body tampering -> bodyMismatch
    const tamperedBodyEmail = rawEmail.replace('Hello DKIM world!', 'Tampered body!')
    expect(verifyDkimSignatureCryptographically(tamperedBodyEmail, sigInfo, dnsRecord).status).toBe(
      'bodyMismatch'
    )

    // Header tampering -> signatureInvalid
    const tamperedHeaderEmail = rawEmail.replace('Test   Message', 'Altered Subject')
    expect(
      verifyDkimSignatureCryptographically(tamperedHeaderEmail, sigInfo, dnsRecord).status
    ).toBe('signatureInvalid')

    // Missing DNS record -> keyMissing
    expect(verifyDkimSignatureCryptographically(rawEmail, sigInfo, null).status).toBe('keyMissing')
  })
})
