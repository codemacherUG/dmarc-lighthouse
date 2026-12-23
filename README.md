<p align="center">
  <img src="docs/screenshots/icon.png" alt="DMARC Lighthouse" width="96" height="96" />
</p>

<h1 align="center">DMARC Lighthouse</h1>

<p align="center">
  <a href="./README.md">English</a> ·
  <a href="./README.de.md">Deutsch</a>
</p>

<p align="center">
  Desktop app for fetching, importing, and analyzing DMARC aggregate, forensic, and TLS-RPT reports.<br />
  IMAP mailbox or local files → KPIs, alignment charts, and detail tables — plus inspecting a single email’s path and authentication.
</p>

<p align="center">
  <a href="https://github.com/codemacherUG/dmarc-lighthouse/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/codemacherUG/dmarc-lighthouse?label=release" /></a>
  <a href="https://github.com/codemacherUG/dmarc-lighthouse/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/codemacherUG/dmarc-lighthouse/total" /></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-1f6f8b" />
  <img alt="Electron" src="https://img.shields.io/badge/Electron-43-47848F?logo=electron&logoColor=white" />
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="./CHANGELOG.md">Changelog</a> ·
  <a href="#download--installation">Download</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#development">Development</a>
</p>

---

## What does the app do?

DMARC aggregate reports (RUA) and failure reports (RUF) often land in a dedicated mailbox and are hard to read. **DMARC Lighthouse** fetches these emails via IMAP (or via file import), parses them locally, and shows at a glance:

- how many messages **passed** or **failed**, and which **dispositions** (`none` / `quarantine` / `reject`) were applied
- whether **DMARC, SPF, and DKIM alignment** hold
- which **sources (IPs)**, **From domains**, and **reporting organizations** stand out
- how volume and pass rate evolve **over time**
- which DNS records changed over time — including **DMARC/SPF/DKIM/BIMI/MTA-STS/TLS-RPT drift** and correlations with later report failures
- optional **alerts** for rising failures, a low pass rate, or newly seen source IPs
- **forensic / RUF** failure reports as a sanitized table (headers only — no message bodies)
- a saved **.eml** or Outlook **.msg** (or pasted headers): hop path, SPF/DKIM/DMARC/TLS/ARC, and an overall verdict

Everything runs locally on your machine: credentials and OAuth tokens stay in the Electron `userData` folder, encrypted with `safeStorage`. Report caches and the permanent DNS history use **SQLite**. There is no cloud account and no telemetry. The UI is available in **German** and **English**.

---

## Screenshots

### Dashboard

KPIs, alignment charts (including disposition), time series, filters (including Reject / Not reject and optional mailbox noise), and domain-health tiles:

![Dashboard with KPIs, alignment charts, and DNS check](docs/screenshots/en/dashboard.png)

Same dashboard in dark mode (Settings → Appearance; follows the OS when set to System):

![Dashboard in dark mode](docs/screenshots/en/dashboard-dark.png)

For rollout planning, choose one domain and switch **Simulation** to `p=reject`, strict DKIM alignment, or `sp=reject`. The dashboard background turns orange and all KPIs, charts, tables, dispositions, and problem sources are recalculated from simulated local report data:

![Dashboard simulation mode for p=reject](docs/screenshots/en/simulation.png)

### Aggregation & details

Reporting organizations, source IPs (including reverse DNS), From domains, individual reports and record details — click a table row to drill down; download a report as ZIP:

![Tables with organizations, IPs, domains, and report details](docs/screenshots/en/tables.png)

### TLS-RPT reports

Import TLS-RPT reports as JSON, JSON.GZ, or EML/MIME, or fetch them from the configured IMAP mailbox. The list has one row per policy. The domain filter also applies to TLS-RPT; its options include domains found in aggregate, forensic, and TLS-RPT reports. Totals reflect only policies matching the selected domain.

Click a row, or focus it and press Enter or Space, to open the detail dialog. It shows the report ID and period, policy strings, MX hosts, session totals, and parsed failure details (result type, reason code, session count, sending/receiving hosts and IPs, and additional information). Only fields supported by the parser are stored; the original JSON and unknown extension fields are not retained. A [sample report](docs/examples/tlsrpt-sample.json) is available to import.

![TLS-RPT reports with the domain filter](docs/screenshots/en/tlsrpt.png)

![TLS-RPT detail dialog with policy and failure data](docs/screenshots/en/tlsrpt-details.png)

### New source IPs & sending services

A newly observed source IP is not automatically a new sending service. Reverse DNS (PTR) only describes the IP's hostname; the **From domain** is the sender identity relevant to DMARC. Infrastructure IPs from Microsoft 365, Infomaniak, or hosting providers can change. Mark isolated, unremarkable IPs as seen, and save only a confirmed provider as a sending service for a From domain.

Sending services are managed in the affected domain's settings. Open the gear on a domain-health tile to edit that domain's DKIM selectors and sending services; the service editor expands inline, while the add form stays available.

### Diagnosis — “why did this fail?”

Click the **?** next to a problem source’s cause badge for a plain-language diagnosis: a verdict (likely legitimate, possibly legitimate, forwarded, or suspicious), the detected sending service, raw SPF/DKIM authentication results and alignment, and a concrete next step (e.g. “set up DKIM signing for `example.com`”). New-source details also summarize DMARC pass/fail, disposition, and authentication outcomes by message count. Everything is derived from existing report data — no AI involved.

Problem sources are delivered DMARC failures, evaluated separately for each source IP and From domain. Messages already rejected or quarantined do not count. For receiver overrides, only confirmed forwarding (`trusted_forwarder` or `local_policy` with `ARC pass`) is not a problem; `ARC fail` remains visible.

When the receiver reports the recipient domain (`envelope_to`, e.g. Microsoft), it is shown with the problem source and in the diagnosis. From it Lighthouse recognizes a **recipient relay**: the report shows that the same recipient domain got the mail directly with a DMARC pass, and the failure then comes from an IP of the mailbox provider, with the envelope sender unchanged and no foreign DKIM signature — typical for a security filter that hands the mail in a second time at the recipient. This cannot be fixed in DNS; the diagnosis names the recipients to clarify it with before a stricter policy. With “Hide mail noise” these records count as noise. Reports cached before this version carry the recipient domain only after they are read again: after the update Lighthouse offers once to read the report mails from the mailbox again; the cache is kept. Imported files have to be imported again.

![Diagnosis dialog explaining why a source failed DMARC](docs/screenshots/en/diagnosis.png)

### Source map

Source IPs on OpenStreetMap (GeoIP coordinates); click a marker to filter by IP:

![Source IPs on an OpenStreetMap](docs/screenshots/en/map.png)

### DNS check & transport security

DMARC, SPF, DKIM selectors, and BIMI straight from the authoritative nameserver — plus optional, disableable DNSSEC validation through a configurable DNS-over-HTTPS resolver, TLS-RPT, MTA-STS (including the policy file and MX coverage), and DANE/TLSA of the MX hosts. Missing records can be generated step by step under **Tools** (DMARC, SPF, TLS-RPT, MTA-STS, BIMI):

DMARC policy discovery follows the RFC 9989 DNS tree walk (climbing to the organizational domain when a subdomain has no `_dmarc` record) and reads `t=`, `np=`, and `psd=` in addition to `p=`, `rua=`, and `ruf=`.

Every real DNS and transport check is stored as a permanent local version, separate from the cache. The app detects drift such as “DMARC changed”, “SPF include removed”, “new DKIM key”, “TLS-RPT changed”, and “MTA-STS policy changed”, then correlates it with locally stored DMARC reports when a later fail-rate increase is visible.

When `rua=` or `ruf=` points to an address in a foreign domain, the DNS check also verifies that the destination authorizes the reports (`<domain>._report._dmarc.<destination>` with `v=DMARC1`, RFC 7489 §7.1). Receivers that verify this send no reports there without that record; others deliver anyway, so reports arrive only in part. If you collect reports for several domains, publish `*._report._dmarc.<destination>` with `v=DMARC1` once in the destination domain.

**Test MX servers** in the transport security block connects to each MX host on port 25, runs `EHLO` and `STARTTLS`, and ends the session again — no mail is sent. It shows the TLS version, the certificate, its expiry date, and the comparison with TLSA records and the MTA-STS mode. The test runs only on click and is not stored in the DNS history. Many internet connections and company networks block outbound port 25; then no MX is reachable and the result says nothing about the servers.

![DNS check with transport security](docs/screenshots/en/dns.png)

### Policy rollout

Reviews the last 30 days of a domain, recommends the next step towards `p=reject`, simulates policy variants, and lays out the staging plan with ready-to-copy records:

The staging plan follows RFC 9989: `none` → `quarantine;t=y` → `quarantine` → `reject;t=y` → `reject`. The what-if simulator estimates “what happens with `p=reject`?”, strict DKIM alignment, and `sp=reject`, including which legitimate sources would be affected and how much risk remains after fixing the top senders first. Recipient relays are not part of the risk share and hold up no step; the assistant shows their share separately and names the recipients to clarify with before the step whether mail still arrives there. The historical `pct=` tag is still read from existing records, but the DMARC record wizard warns when it is used to build a new one — use `t=y` for a test rollout stage instead.

![Policy rollout assistant with recommendation and staging plan](docs/screenshots/en/rollout.png)

### Email inspection

Under **Tools → Inspect email**, open a saved `.eml` or Outlook `.msg` (or paste headers, e.g. Gmail “Show original”). The app shows the hop path, SPF/DKIM/DMARC, live cryptographic DKIM signature verification against DNS, TLS per hop, ARC, and an overall verdict. The result can be saved as a **PDF**. Message bodies are not displayed or stored (for `.eml` files, the body is hashed locally in memory only to verify the DKIM `bh=` tag). Internal hops (LMTP, Docker/private IPs) are marked **local**, not as missing TLS. A `.msg` without transport headers (e.g. unsent drafts) has no path or auth results.

![Email inspection with path and authentication verdict](docs/screenshots/en/email.png)

### Settings

Multiple IMAP accounts, fetch/archive folders, auto-fetch, alerts, enrichment (GeoIP / DNSBL / RDAP), report retention, configuration backup, system tray, UI language, and appearance (light / dark / system). Domain-specific DKIM and sending-service settings are managed from the domain-health view:

![Settings dialog with account management](docs/screenshots/en/settings.png)

![Domain settings with DKIM selectors and an expanded sending-service editor](docs/screenshots/en/domain-settings.png)

#### DKIM selectors of a domain

Selectors found in reports are added to the domain settings automatically. Domain health, however, only checks selectors in DNS that provably belong to the domain. Forged mail with made-up selectors therefore no longer triggers the yellow “DKIM selector missing in DNS” warning. The **DKIM** tab shows which selector is missing right on its row.

| State              | Meaning                                                                                                                                                 |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Active**         | Provably belongs to the domain: its signature was valid (`pass`) at least once in the health window, or the selector was added by hand. Checked in DNS. |
| **Unverified**     | Only seen in mail with an invalid signature, so it may be made up. Not checked and does not affect domain health. Add it by hand to check it anyway.    |
| **Missing in DNS** | Belongs to the domain, but DNS has no key for it. Mail using this selector fails DKIM; domain health turns yellow.                                      |
| **Disabled**       | Unticked, e.g. an old key after a rotation. Never checked.                                                                                              |

A retired key drops out of the check on its own once it no longer appears with a valid signature in the health window. The same selection applies to the DNS check, policy rollout, PDF report, and the daily background check.

![Domain settings, DKIM tab, with selector states and legend](docs/screenshots/en/domain-dkim.png)

---

## Features

| Area                        | Details                                                                                                                                                                                                                          |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **IMAP fetch**              | Gmail, Outlook/Microsoft 365, or any IMAP server; incremental via UIDs                                                                                                                                                           |
| **Archive folder**          | Optional “move after fetch” folder (selectable from IMAP list; create missing folders); inbox stays monitored while reports land in e.g. `Archive/Aggregate`                                                                     |
| **Auth**                    | App password **or** OAuth (PKCE) for Gmail and Microsoft 365 IMAP                                                                                                                                                                |
| **Multiple accounts**       | Any number of IMAP accounts/profiles with separate caches plus a combined **All accounts** view (with target-account selection on file import); custom display name (default: email domain); switch via toolbar                 |
| **File import**             | DMARC: XML, GZ, ZIP, EML/MIME; TLS-RPT: JSON, JSON.GZ, or EML/MIME — dialog or drag & drop; imports go into the cache and are still there after a restart                                                                        |
| **Local cache & retention** | SQLite store for aggregate, forensic, and TLS-RPT reports with optional automatic retention cleanup after N days; legacy JSON caches are migrated once                                                                          |
| **Configuration backup**    | Export and import accounts (preserving local encrypted secrets), global settings, sending services, and domain DKIM selectors as JSON                                                                                           |
| **Forensic / RUF**          | ARF failure reports (sanitized headers); separate table in the UI                                                                                                                                                                |
| **TLS-RPT reports**         | Import JSON/JSON.GZ or EML/MIME, or fetch via IMAP; filter by domain, inspect session counts and failure reasons, and open policy rows for MTA/MX, IP, and reason-code details. Unknown JSON fields are not retained                 |
| **Aggregate report schema** | Ingests both the legacy (RFC 7489) and the RFC 9990 DMARC 2.0 aggregate report XML schema (new namespace/extensions), covered by regression fixtures                                                                             |
| **Dashboard**               | Interactive KPIs (reports, messages, pass/fail, pass rate with previous-period delta, date range) that jump to the matching section, plus a sticky section jump bar with live count badges                                        |
| **Charts**                  | Doughnuts for DMARC/SPF/DKIM alignment and disposition (none/quarantine/reject); volume & pass rate over time                                                                                                                    |
| **Tables**                  | Organizations, source IPs, From domains, individual reports + record details; click a row to filter; fast indexed text search (`Ctrl+F` / `/`), sortable columns, keyboard navigation, and virtualized long tables               |
| **IP enrichment**           | Reverse DNS, identified sending service (ESP, mailbox provider, SaaS, gateway, hosting), cloud IP ranges (AWS/Google/Cloudflare), GeoIP (GeoLite2 offline + optional online fallback), DNSBL/DNSWL for report IPs and MX servers, on-demand RDAP/WHOIS         |
| **New source IPs**          | First-observed IPs grouped by network and From domain; PTR is IP metadata, not a sender. Mark individual IPs as seen or save confirmed providers as sending services                                                              |
| **Failure categories**      | Problem sources name delivered DMARC failures per source IP and From domain, with recipient domains from the report: forwarding, recipient relay, third party, configuration, own sender, or no auth                              |
| **Diagnosis & source assessment** | Per problem source, a plain-language verdict, detected sender, raw SPF/DKIM results with alignment, and a concrete recommendation; new-source details also summarize DMARC, disposition, and auth outcomes by message count — derived from report data, no AI |
| **Policy rollout**          | Recommends the next step (`none` → `quarantine;t=y` → `quarantine` → `reject;t=y` → `reject`, RFC 9989) with thresholds, open items, and a staging plan of ready-to-copy records                                                 |
| **What-if simulation**      | Dashboard-level simulation for one domain (`p=reject`, strict DKIM, `sp=reject`): KPIs, charts, tables, dispositions, and problem sources are recalculated from simulated local report data                                      |
| **Source map**              | OpenStreetMap with GeoIP positions of source IPs; marker click drills down by IP                                                                                                                                                 |
| **Domain health & settings** | Responsive multi-domain traffic-light with status filter pills, search, sorting, compact view, and inline quick-action buttons to open the matching wizard/rollout (pass rate + DMARC/SPF/DKIM DNS status, including RFC 7208 SPF `PermError` detection; DKIM checks only for selectors with a valid signature or a manual entry); click to filter/unfilter, or use the gear to edit DKIM selectors and domain-specific sending services |
| **Filters**                 | Persistent date range (7 / 30 / 90 days / all / custom), domain (aggregate, forensic, and TLS-RPT lists; prefilled across tools/wizards), applied disposition (Reject / Not reject), free-text search (`Ctrl+F` / `/`), plus drill-down by org, source IP, and From domain |
| **Mailbox noise filter**    | Optional filter for report-echo from Gmail, Outlook, Yahoo, iCloud (providers togglable in Settings → Noise) **and configurable recipient scanners** (default `cloud-sec-av.com`)                                                |
| **DNS check**               | Live lookup of DMARC (`p`, `rua`, `ruf`, `t`, `np`, `psd`) via the RFC 9989 tree walk, SPF (with RFC 7208 syntax and multiple-record `PermError` checks), MX + DNSBL, DKIM selectors (key type, bit length, weak/revoked key & `t=y` detection), BIMI (`l` SVG Tiny PS check & `a` VMC certificate check), and optional DNSSEC through a configurable DoH resolver; external `rua`/`ruf` destinations are checked for their `_report._dmarc` authorization (RFC 7489 §7.1) |
| **DNS history & drift**     | Permanent local versions of DMARC, SPF, DKIM, BIMI, TLS-RPT, and MTA-STS checks; checks domains found in stored reports daily, detects record drift, and correlates changes with later DMARC fail-rate increases; history is available from each domain’s info button |
| **Record wizards**          | Guided DMARC (incl. `t=`/`np=`/`psd=`, legacy `pct=` with a deprecation warning), SPF (with RFC 7208 DNS lookup tree & optimizer for syntax errors, duplicate includes, and redundant CIDRs), TLS-RPT, MTA-STS, and BIMI records; live DNS as a template, copy-ready output (MTA-STS includes the policy file) |
| **Transport security**      | TLS-RPT record, MTA-STS TXT + policy file (mode, `max_age`, MX coverage), and DANE/TLSA per MX host (with TCP fallback and DNSSEC `AD`-bit check) with an overall verdict; plus an on-demand MX live test (STARTTLS, TLS version, certificate with expiry date, comparison with TLSA and MTA-STS)                                                     |
| **Email inspection**        | Open an `.eml` / `.msg` or paste headers: Received path, SPF/DKIM/DMARC/alignment, live cryptographic DKIM verification, TLS vs local hops, ARC, overall verdict, PDF export. Local only                                          |
| **Export**                  | Currently filtered data as CSV or JSON; single aggregate reports as ZIP (XML)                                                                                                                                                    |
| **PDF management report**   | Print-ready A4 report (key figures, assessment, alignment, trend, domain status, problem sources) — on demand for the current view, or automatically once a month **one PDF per domain**, built in the background from the cache |
| **Auto-fetch**              | Optional interval across all accounts + desktop notification when failures increase                                                                                                                                              |
| **Alerts**                  | Pass-rate threshold (7 days) and "new source detected" with an ignore list for known IPs                                                                                                                                         |
| **System tray**             | Optionally keep running in the background; fetching and notifications continue with the window closed                                                                                                                            |
| **Autostart**               | Optional launch at system login; with tray enabled the app can start hidden in the background                                                                                                                                    |
| **Language**                | Switchable German and English UI (Settings → Appearance)                                                                                                                                                                         |
| **Appearance**              | Light, dark, or follow the operating system                                                                                                                                                                                      |
| **Auto-update**             | Checks GitHub Releases (NSIS, AppImage, macOS ZIP)                                                                                                                                                                               |

---

## Download & installation

Ready-made builds are available under [GitHub Releases](https://github.com/codemacherUG/dmarc-lighthouse/releases/latest):

| Platform    | Packages                     |
| ----------- | ---------------------------- |
| **Windows** | NSIS installer, portable EXE |
| **Linux**   | AppImage, `.deb`             |
| **macOS**   | DMG and ZIP (x64 / arm64)    |

Auto-update works in packaged builds (not in dev mode). Portable EXE and `.deb` are not updated automatically — NSIS setup, AppImage, and macOS ZIP are.

> **macOS note (Gatekeeper):** Releases are currently ad-hoc signed and not notarized with an Apple Developer ID certificate. After copying `dmarc-lighthouse.app` to `/Applications`, macOS Gatekeeper may report that the app “is damaged” or cannot be verified because of the browser download quarantine flag. Remove the quarantine attribute once in Terminal before first launch:
>
> ```bash
> xattr -cr /Applications/dmarc-lighthouse.app
> ```

---

## Requirements

- For building from source: **Node.js 22+** (uses built-in `node:sqlite`)
- For Gmail / Outlook: an **app password**, or **OAuth** with your own client IDs

### App passwords & IMAP

| Provider                    | Host                    | Port        | Notes                                                        |
| --------------------------- | ----------------------- | ----------- | ------------------------------------------------------------ |
| **Gmail**                   | `imap.gmail.com`        | `993` (TLS) | App password, or OAuth with scope `https://mail.google.com/` |
| **Outlook / Microsoft 365** | `outlook.office365.com` | `993` (TLS) | App password, or OAuth with `IMAP.AccessAsUser.All`          |
| **Custom**                  | any                     | e.g. `993`  | Username/password; with **TLS / SSL** off (e.g. port `143`) the server must offer STARTTLS |

### OAuth setup (optional)

1. Create a **desktop / native** OAuth client (PKCE):
   - Google Cloud Console → OAuth client type “Desktop” (copy both the client ID and the generated client secret)
   - Microsoft Entra ID → App registration → public client, redirect URI `http://127.0.0.1:17893/oauth/callback`
2. Under **Settings → Accounts**, choose **OAuth** and paste the client ID (plus the Google client secret for Gmail) there, or set `DMARC_GOOGLE_CLIENT_ID`, `DMARC_GOOGLE_CLIENT_SECRET` / `DMARC_MS_CLIENT_ID`. The same steps are under **Create a client ID**.
3. Save the account, then **Sign in with provider**.

---

## Usage

1. Open **Settings** → **Accounts**, set provider/host and either an app password or OAuth, then save. Add further accounts if needed.
2. Optionally set a short **display name** (empty = email domain, e.g. `codemacher.de`). **Test connection** if needed. Under **Fetch & notifications**, configure auto-fetch, alerts, system tray, and autostart. Under **Enrichment**, configure GeoLite2 license key / download, optional online Geo-IP fallback, DNSBL, cloud ranges, and RDAP.
3. In the main window, **Fetch reports** — or load XML/GZ/ZIP/EML via **Files** / drag & drop. With multiple accounts, switch via the account filter.
4. Narrow with date range (including custom From/To), domain, **disposition** (Reject / Not reject), domain-health tiles, or by clicking a row in the org / IP / From tables (or a map marker); optionally enable **Hide mailbox noise** to drop Gmail, Outlook, Yahoo and iCloud report-echo hops. The domain filter also applies to forensic and TLS-RPT lists; click a TLS-RPT row to inspect its policy and failure details. Review charts, tables, and the source map; export if needed. Open IP details (ℹ) for Geo/ASN/DNSBL and on-demand RDAP; download individual aggregate reports as ZIP.
5. Cross-check domains in the **DNS check** (policy `p`, reporting URI `rua`, SPF, DKIM selectors from reports or manual input; when the field is empty, enabled per-domain selectors that are verified or were added by hand are used, falling back to report selectors if no domain preferences exist; BIMI and optional DNSSEC). DNSSEC can be disabled or switched to a custom RFC 8484 DoH URL in **Settings → Fetch & notifications**. Each real check is versioned locally; the result panel shows recent DNS drift and any matching report correlation, e.g. a later fail-rate jump after an SPF change.
6. Open **Tools → Inspect email** to load an `.eml` or `.msg` (drag onto the dialog) or paste headers. Review the path, TLS vs local hops, and SPF/DKIM/DMARC/ARC. Local delivery with `Authentication-Results: none` is “unknown”, not a spoof.
7. Plan the next step towards `p=reject` under **Tools → Policy rollout**: recommendation, open items, senders to fix, and a staging plan of ready-to-copy records.
8. For management reporting, pick **PDF report** in the **Export** dialog — or enable the **monthly report** in the settings: each domain in the finished month gets its own PDF.

> Tip: Broaden the subject filter (or leave it empty) if you want both RUA and RUF messages from the same mailbox.
>
> Tip: Set the fetch folder to `INBOX` and optionally **Move after fetch to** an archive folder (e.g. `Archive/Aggregate`). The IMAP folder list appears when you focus the folder fields; missing folders can be created there via **Create new folder**. New reports are read from the inbox, imported, then moved; the archive folder is also scanned for existing reports.

### Alerts & background mode

- **New failures** — desktop notification when the failing message count rises after a fetch.
- **Pass-rate alert** — notify when the 7-day pass rate falls below a configured threshold (0 = off).
- **New source** — notify when a previously unseen source IP appears; list known IPs (or prefixes like `66.249.*`) under ignored sources to suppress noise.
- **System tray** — optionally keep the app running when the window is closed so auto-fetch and notifications continue. Tray menu: show window, fetch now, quit.
- **Autostart** — optionally launch at system login; combined with the tray the app can start hidden in the background.

### Typical flow

```text
IMAP mailbox(es) / local files
        │
        ▼
  Parse (XML / GZ / ZIP / EML)
        │
        ▼
  Local cache per account (userData)
        │
        ▼
  Analysis → KPIs, charts, tables
        │
        ├── Filters (date range, domain, disposition, org / IP / From drill-down)
        ├── DNS check + history (DMARC / SPF / DKIM / BIMI, drift correlation)
        ├── Record wizards (DMARC / SPF / TLS-RPT / MTA-STS / BIMI)
        ├── Email inspection (.eml / .msg / paste: path, TLS, SPF/DKIM/DMARC/ARC)
        ├── Policy rollout (next step + staging plan)
        ├── Alerts (failures / pass rate / new sources)
        └── Export (CSV / JSON / PDF management report, monthly on schedule)
```

---

## Development

```bash
npm install
npm run dev
```

Run unit tests (filter / aggregation logic):

```bash
npm test
```

Production build locally:

```bash
npm run build
npm start
```

Platform packages:

```bash
npm run build:linux   # AppImage + deb
npm run build:win     # NSIS + portable
npm run build:mac     # DMG/ZIP (macOS only)
```

Refresh README screenshots (demo data, German + English, no real credentials):

```bash
npm run screenshots
```

GitHub release (all platforms via Actions): push a tag like `v1.0.7` or start the **Release** workflow manually.

### Auto-update trust

Binaries are fetched from GitHub Releases; before install the app also requires an **Ed25519-signed manifest** from `https://apps.codemacher.de/dmarc-lighthouse/updates/{version}.json` (+ `.sig`). A compromised GitHub release alone is not enough.

Release CI signs with secret `UPDATE_SIGNING_PRIVATE_KEY` (PKCS#8 PEM). Manifests are **not** attached to the GitHub Release — only published to the trust host (and briefly as the Actions artifact `update-manifests` for local deploy).

Full release (one step: tag → CI → manifest on apps.codemacher.de):

```bash
cp scripts/update-keys.sh.template scripts/update-keys.sh   # once, gitignored
# fill deploy env in update-keys.sh
npm run release
```

`update-keys.sh` only holds SSH/path credentials; `scripts/release.sh` does the rest. Optional CI deploy via `UPDATE_MANIFEST_DEPLOY_*` secrets. Keygen: `npm run update:keys` → public key in `src/main/update-trust.ts`.

### Stack

- **Electron** + **electron-vite** + **TypeScript**
- IMAP: [`imapflow`](https://github.com/postalsys/imapflow)
- Parsing: [`@koduhai/dmarc-parser`](https://www.npmjs.com/package/@koduhai/dmarc-parser)
- Charts: [Chart.js](https://www.chartjs.org/)
- GeoIP: [`maxmind`](https://www.npmjs.com/package/maxmind) (GeoLite2) + optional online fallback
- Updates: [`electron-updater`](https://www.electron.build/auto-update) via GitHub Releases + signed manifests on apps.codemacher.de
- Tests: [Vitest](https://vitest.dev/)

---

## Notes & limitations

- Forensic/RUF rows show sanitized headers only — message bodies are never stored or displayed. The same applies to **Inspect email**: only headers are parsed.
- Outlook `.msg` files without Internet transport headers (typical for drafts) show identity only, not a Received path.
- Messages without a valid DMARC attachment are skipped and counted.
- Settings and report caches live under the Electron `userData` path (not in the repo); each IMAP account has its own cache.
- DNS history is stored separately from report caches and is kept when an account cache is cleared.
- Clear cache: Settings → Accounts → **Clear this account’s cache** (the next fetch will retrieve everything again for that account; DNS history is not deleted).
- Optionally, fetched messages can be marked as read (`\Seen`) and/or moved to an archive folder after import.
- With system tray enabled, closing the window hides the app instead of quitting — use **Quit** from the tray menu to exit fully. The tray icon shows a marker when new reports arrived while the window was hidden; opening the window clears it.
- Existing single-account settings from older versions are migrated automatically to the multi-account format.

---

## License & attributions

DMARC Lighthouse is released under the [MIT License](LICENSE). Bundled dependency license texts are listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) (also via **About → View open-source licenses**). Electron/Chromium notices ship with the packaged app.

Optional offline GeoIP uses MaxMind GeoLite2 (downloaded by the user with a MaxMind license key):

> This product includes GeoLite2 Data created by MaxMind, available from https://www.maxmind.com

Regenerate the notices file after dependency changes: `npm run licenses:generate`.

---

## Author

**codemacher UG (haftungsbeschränkt)** · [codemacher.de](https://codemacher.de/)

Issues and pull requests welcome on [GitHub](https://github.com/codemacherUG/dmarc-lighthouse).
