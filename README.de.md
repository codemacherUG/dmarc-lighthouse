<p align="center">
  <img src="docs/screenshots/icon.png" alt="DMARC Lighthouse" width="96" height="96" />
</p>

<h1 align="center">DMARC Lighthouse</h1>

<p align="center">
  <a href="./README.md">English</a> ·
  <a href="./README.de.md">Deutsch</a>
</p>

<p align="center">
  Desktop-App zum Abrufen, Einlesen und Auswerten von DMARC-Aggregate-, Forensik- und TLS-RPT-Reports.<br />
  IMAP-Postfach oder lokale Dateien → KPIs, Alignment-Charts und Detailtabellen — plus Prüfung von Weg und Authentifizierung einer einzelnen E-Mail.
</p>

<p align="center">
  <a href="https://github.com/codemacherUG/dmarc-lighthouse/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/codemacherUG/dmarc-lighthouse?label=release" /></a>
  <a href="https://github.com/codemacherUG/dmarc-lighthouse/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/codemacherUG/dmarc-lighthouse/total" /></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-1f6f8b" />
  <img alt="Electron" src="https://img.shields.io/badge/Electron-43-47848F?logo=electron&logoColor=white" />
</p>

<p align="center">
  <a href="#funktionen">Funktionen</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="./CHANGELOG.md">Änderungsprotokoll</a> ·
  <a href="#download--installation">Download</a> ·
  <a href="#nutzung">Nutzung</a> ·
  <a href="#entwicklung">Entwicklung</a>
</p>

---

## Was macht die App?

DMARC-Aggregate-Reports (RUA) und Failure-Reports (RUF) landen oft in einem eigenen Postfach und sind schwer lesbar. **DMARC Lighthouse** holt diese Mails per IMAP (oder per Datei-Import), parst sie lokal und zeigt auf einen Blick:

- wie viele Nachrichten **Pass** bzw. **Fail** hatten und welche **Dispositions** (`none` / `quarantine` / `reject`) angewendet wurden
- ob **DMARC-, SPF- und DKIM-Alignment** stimmen
- welche **Quellen (IPs)**, **From-Domains** und **Reporting-Organisationen** auffällig sind
- wie sich Volumen und Pass-Rate **über die Zeit** entwickeln
- welche DNS-Einträge sich über die Zeit geändert haben — inkl. **DMARC-/SPF-/DKIM-/BIMI-/MTA-STS-/TLS-RPT-Drift** und Korrelation mit späteren Report-Failures
- optionale **Alerts** bei steigenden Failures, niedriger Pass-Rate oder neu gesehenen Quell-IPs
- **Forensik / RUF** als bereinigte Tabelle (nur Header — keine Nachrichteninhalte)
- eine gespeicherte **.eml** oder Outlook-**.msg** (oder eingefügte Header): Transportweg, SPF/DKIM/DMARC/TLS/ARC und Gesamturteil

Alles läuft lokal auf dem Rechner: Zugangsdaten und OAuth-Tokens bleiben im Electron-`userData`-Ordner, verschlüsselt mit `safeStorage`. Report-Caches und die dauerhafte DNS-Historie nutzen **SQLite**. Es gibt keinen Cloud-Account und keine Telemetrie. Die Oberfläche ist auf **Deutsch** und **Englisch** verfügbar.

---

## Screenshots

### Dashboard

Kennzahlen, Alignment-Charts (inkl. Disposition), Zeitreihe, Filter (inkl. Reject / Nicht reject und optionalem Mailbox-Rauschen) sowie Domain-Ampel:

![Dashboard mit KPIs, Alignment-Charts und DNS-Check](docs/screenshots/de/dashboard.png)

Dasselbe Dashboard im Dark Mode (Einstellungen → Erscheinungsbild; bei „System“ folgt es dem Betriebssystem):

![Dashboard im Dark Mode](docs/screenshots/de/dashboard-dark.png)

Für die Rollout-Planung eine Domain wählen und **Simulation** auf `p=reject`, strict DKIM-Alignment oder `sp=reject` stellen. Der Dashboard-Hintergrund wird orange und alle Kennzahlen, Charts, Tabellen, Dispositions und Problemquellen werden aus simulierten lokalen Reportdaten neu berechnet:

![Dashboard im Simulationsmodus für p=reject](docs/screenshots/de/simulation.png)

### Aggregation & Details

Reporting-Organisationen, Quell-IPs (inkl. Reverse-DNS), From-Domains, einzelne Reports und Record-Details — Klick auf eine Tabellenzeile filtert weiter; Report als ZIP herunterladen:

![Tabellen mit Organisationen, IPs, Domains und Report-Details](docs/screenshots/de/tables.png)

### TLS-RPT-Berichte

TLS-RPT-Berichte lassen sich als JSON, JSON.GZ oder EML/MIME importieren oder aus dem IMAP-Postfach abrufen. Die Liste zeigt eine Zeile pro Policy. Der Domainfilter gilt auch für TLS-RPT; seine Optionen umfassen Domains aus Aggregate-, Forensik- und TLS-RPT-Berichten. Die Summen berücksichtigen nur die zur Auswahl passende Policy.

Eine Zeile öffnet per Klick oder Tastatur den Detaildialog mit Berichts-ID und Zeitraum, Policy-Strings, MX-Hosts, Erfolgs-/Fehlerzahlen sowie den erkannten Fehlerdetails (Ergebnistyp, Fehlercode, Sitzungszahl, MTA-/MX-Hosts und IPs, Zusatzinformation). Es werden nur die vom Parser unterstützten Felder gespeichert, nicht das vollständige Original-JSON oder unbekannte Erweiterungsfelder. Ein [Beispielbericht](docs/examples/tlsrpt-sample.json) steht zum Import bereit.

![TLS-RPT-Berichte mit Domainfilter](docs/screenshots/de/tlsrpt.png)

![TLS-RPT-Detaildialog mit Policy- und Fehlerdaten](docs/screenshots/de/tlsrpt-details.png)

### Neue Quell-IPs & Versandwege

Eine neu beobachtete Quell-IP ist nicht automatisch ein neuer Versanddienst. Reverse-DNS (PTR) beschreibt nur den Hostnamen der IP; die **From-Domain** ist die für DMARC relevante Absenderidentität. Infrastruktur-IP-Adressen von Microsoft 365, Infomaniak oder Hostern können wechseln. Daher einzelne, unauffällige IPs als gesehen markieren und nur einen bestätigten Anbieter gezielt als Versandweg für eine From-Domain speichern.

Sende-Dienste werden direkt in den Einstellungen der betroffenen Domain verwaltet. Über das Zahnrad in der Domain-Ampel lassen sich DKIM-Selectoren und Sende-Dienste bearbeiten. Die Bearbeitung eines Dienstes klappt direkt in seinem Eintrag auf; das Formular zum Hinzufügen bleibt sichtbar.

### Diagnose — „Warum ist das fehlgeschlagen?“

Klick auf das **?** neben dem Ursache-Badge einer Problemquelle liefert eine Diagnose in Klartext: ein Urteil (wahrscheinlich legitim, möglicherweise legitim, weitergeleitet oder verdächtig), den erkannten Versanddienst, rohe SPF-/DKIM-Authentifizierungsergebnisse inkl. Alignment und eine konkrete Handlungsempfehlung (z. B. „DKIM-Signing für `example.com` einrichten“). Details neuer Quellen fassen außerdem DMARC-Pass/Fail, Disposition und Auth-Ergebnisse nach Nachrichtenanzahl zusammen. Alles basiert auf vorhandenen Report-Daten — ganz ohne KI.

Problemquellen sind zugestellte DMARC-Fails und werden pro Quell-IP und From-Domain getrennt ausgewertet. Bereits wirksam abgewiesene oder quarantänisierte Nachrichten zählen nicht. Bei einer Empfänger-Ausnahme zählt nur eine bestätigte Weiterleitung (`trusted_forwarder` oder `local_policy` mit `ARC pass`) nicht als Problem; `ARC fail` bleibt sichtbar.

Meldet der Empfänger die Empfängerdomain (`envelope_to`, z. B. Microsoft), steht sie bei der Problemquelle und in der Diagnose. Daraus erkennt Lighthouse ein **Empfänger-Relay**: Dieselbe Empfängerdomain hat die Mail laut Report direkt und mit DMARC-Pass erhalten, und der Fehlschlag kommt danach von einer IP des Mailbox-Anbieters, mit unverändertem Envelope-Absender und ohne fremde DKIM-Signatur — typisch für einen Sicherheitsfilter, der die Mail beim Empfänger ein zweites Mal einliefert. Das ist per DNS nicht behebbar; die Diagnose nennt die Empfänger, mit denen sich das vor einer strengeren Policy klären lässt. Mit „Mail-Rauschen ausblenden“ zählen solche Einträge als Rauschen. Reports aus dem Cache von vor dieser Version enthalten die Empfängerdomain erst, wenn sie neu eingelesen werden: Nach dem Update bietet Lighthouse einmalig an, die Report-Mails neu aus dem Postfach einzulesen; der Cache bleibt dabei erhalten. Importierte Dateien müssen erneut importiert werden.

![Diagnose-Dialog erklärt, warum eine Quelle fehlgeschlagen ist](docs/screenshots/de/diagnosis.png)

### Quellenkarte

Quell-IPs auf OpenStreetMap (GeoIP-Koordinaten); Klick auf einen Marker filtert nach IP:

![Quell-IPs auf OpenStreetMap](docs/screenshots/de/map.png)

### DNS-Check & Transport-Sicherheit

DMARC, SPF, DKIM-Selektoren und BIMI direkt beim autoritativen Nameserver — dazu eine optional abschaltbare DNSSEC-Validierung über einen konfigurierbaren DNS-over-HTTPS-Resolver, TLS-RPT, MTA-STS (inkl. Policy-Datei und MX-Abdeckung) und DANE/TLSA der MX-Hosts. Fehlende Einträge lassen sich unter **Tools** geführt erzeugen (DMARC, SPF, TLS-RPT, MTA-STS, BIMI):

Die DMARC-Policy-Discovery folgt dem RFC-9989-DNS-Tree-Walk (klettert bis zur Organisations-Domain hoch, wenn eine Subdomain keinen eigenen `_dmarc`-Record hat) und liest neben `p=`, `rua=` und `ruf=` auch `t=`, `np=` und `psd=`.

Jeder echte DNS- und Transport-Check wird dauerhaft lokal versioniert, getrennt vom Cache. Domains aus gespeicherten DMARC-Reports werden automatisch täglich geprüft. Die App erkennt Drift wie „DMARC geändert“, „SPF include entfernt“, „neuer DKIM-Key“, „TLS-RPT geändert“ und „MTA-STS Policy geändert“ und korreliert Änderungen mit lokal gespeicherten DMARC-Reports, wenn danach eine höhere Fail-Rate sichtbar wird. Die DNS-History lässt sich über den Info-Button an der jeweiligen Domain in der Domain-Ampel öffnen.

Zeigt `rua=` oder `ruf=` auf eine Adresse in einer fremden Domain, prüft der DNS-Check zusätzlich, ob dieses Ziel die Reports autorisiert (`<domain>._report._dmarc.<ziel>` mit `v=DMARC1`, RFC 7489 §7.1). Empfänger, die das prüfen, senden ohne diesen Record keine Reports dorthin; andere liefern trotzdem, die Reports kommen dann nur teilweise an. Wer Reports für mehrere Domains sammelt, veröffentlicht in der Ziel-Domain einmalig `*._report._dmarc.<ziel>` mit `v=DMARC1`.

**MX-Server testen** im Block Transport-Sicherheit verbindet sich mit jedem MX-Host auf Port 25, führt `EHLO` und `STARTTLS` aus und beendet die Sitzung wieder — es wird keine Mail gesendet. Gezeigt werden TLS-Version, Zertifikat, Ablaufdatum sowie der Abgleich mit TLSA-Records und MTA-STS-Modus. Der Test läuft nur per Klick und wird nicht in der DNS-Historie gespeichert. Viele Internetanschlüsse und Firmennetze sperren ausgehenden Port 25; dann ist kein MX erreichbar und das Ergebnis sagt nichts über die Server aus.

![DNS-Check mit Transport-Sicherheit](docs/screenshots/de/dns.png)

### Policy-Rollout

Bewertet die letzten 30 Tage einer Domain, empfiehlt den nächsten Schritt auf dem Weg zu `p=reject`, simuliert Policy-Varianten und liefert den Staging-Plan mit fertigen Records zum Kopieren:

Der Staging-Plan folgt RFC 9989: `none` → `quarantine;t=y` → `quarantine` → `reject;t=y` → `reject`. Der What-if-Simulator schätzt „Was passiert bei `p=reject`?“, strict DKIM-Alignment und `sp=reject`, inklusive betroffener legitimer Quellen und Rest-Risiko nach dem Beheben der wichtigsten Sender. Empfänger-Relays zählen nicht zum Risiko-Anteil und halten keinen Schritt auf; der Assistent weist ihren Anteil getrennt aus und nennt die Empfänger, mit denen sich vor dem Schritt klären lässt, ob Mails dort weiter ankommen. Das historische `pct=` wird aus bestehenden Records weiterhin gelesen, der DMARC-Record-Wizard warnt aber, wenn es beim Erzeugen eines neuen Records verwendet wird — für einen Testbetrieb stattdessen `t=y` nutzen.

![Policy-Rollout-Assistent mit Empfehlung und Staging-Plan](docs/screenshots/de/rollout.png)

### E-Mail prüfen

Unter **Tools → E-Mail prüfen** eine gespeicherte `.eml` oder Outlook-`.msg` öffnen (oder Header einfügen, z. B. Gmail „Original anzeigen“). Gezeigt werden Transportweg, SPF/DKIM/DMARC, kryptografische Live-Prüfung der DKIM-Signatur gegen das DNS, TLS je Station, ARC und Gesamturteil. Das Ergebnis lässt sich als **PDF** speichern. Nachrichten-Bodies werden weder angezeigt noch gespeichert (bei `.eml` wird der Body ausschließlich lokal im Speicher gehasht, um das DKIM-`bh=`-Tag zu verifizieren). Interne Stationen (LMTP, Docker-/Privat-IPs) sind als **lokal** markiert, nicht als fehlendes TLS. Bei `.msg` ohne Transport-Header (z. B. ungesendete Entwürfe) fehlen Weg und Auth-Ergebnisse.

![E-Mail-Prüfung mit Weg und Authentifizierungsurteil](docs/screenshots/de/email.png)

### Einstellungen

Mehrere IMAP-Konten, Abruf-/Archiv-Ordner, Auto-Abruf, Alerts, Anreicherung (GeoIP / DNSBL / RDAP), Report-Aufbewahrung, Konfigurations-Backup, System-Tray, Sprache und Erscheinungsbild (Hell / Dunkel / System). Domainbezogene DKIM- und Sende-Dienst-Einstellungen werden direkt in der Domain-Ampel verwaltet:

![Einstellungen-Dialog mit Konto-Verwaltung](docs/screenshots/de/settings.png)

![Domain-Einstellungen mit DKIM-Selectoren und aufgeklappter Sende-Dienst-Bearbeitung](docs/screenshots/de/domain-settings.png)

#### DKIM-Selectoren einer Domain

Selectoren aus Reports werden automatisch in die Domain-Einstellungen übernommen. Die Domain-Ampel prüft aber nur Selectoren im DNS, die nachweislich zur Domain gehören. So lösen gefälschte Mails mit erfundenen Selectoren keine Gelb-Warnung („DKIM-Selektor fehlt im DNS“) mehr aus. Welcher Selector fehlt, zeigt der Tab **DKIM** direkt am Eintrag.

| Zustand          | Bedeutung                                                                                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Aktiv**        | Gehört nachweislich zur Domain: Die Signatur war im Ampel-Zeitraum mindestens einmal gültig (`pass`), oder der Selector wurde von Hand eingetragen. Wird im DNS geprüft.  |
| **Unbestätigt**  | Kam nur in Mails mit ungültiger Signatur vor, kann also erfunden sein. Wird nicht geprüft und beeinflusst die Ampel nicht. Von Hand eintragen, um ihn trotzdem zu prüfen. |
| **Fehlt im DNS** | Gehört zur Domain, aber im DNS gibt es keinen Schlüssel dazu. Mails mit diesem Selector fallen bei DKIM durch; die Ampel wird gelb.                                       |
| **Deaktiviert**  | Abgewählt, z. B. ein alter Schlüssel nach einem Wechsel. Wird nie geprüft.                                                                                                |

Ein abgelöster Schlüssel fällt von selbst aus der Prüfung, sobald er im Ampel-Zeitraum nicht mehr mit gültiger Signatur auftaucht. Dieselbe Auswahl gilt für DNS-Check, Policy-Rollout, PDF-Report und den täglichen Hintergrund-Check.

![Domain-Einstellungen, Tab DKIM, mit Selector-Zuständen und Legende](docs/screenshots/de/domain-dkim.png)

---

## Funktionen

| Bereich                     | Details                                                                                                                                                                                                                       |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **IMAP-Abruf**              | Gmail, Outlook/Microsoft 365 oder beliebiger IMAP-Server; inkrementell über UIDs                                                                                                                                              |
| **Archiv-Ordner**           | Optional „nach Abruf verschieben“ (aus IMAP-Liste wählbar; fehlende Ordner anlegbar); Inbox bleibt überwacht, Reports landen z. B. in `Archive/Aggregate`                                                                     |
| **Anmeldung**               | App-Passwort **oder** OAuth (PKCE) für Gmail und Microsoft 365 IMAP                                                                                                                                                           |
| **Mehrere Konten**          | Beliebig viele IMAP-Konten/Profile mit eigenem Cache sowie kombinierter **Alle Konten**-Gesamtansicht (inkl. Zielkonto-Auswahl beim Datei-Import); eigene Bezeichnung (Standard: E-Mail-Domain); Umschalten in der Toolbar       |
| **Datei-Import**            | DMARC: XML, GZ, ZIP, EML/MIME; TLS-RPT: JSON, JSON.GZ oder EML/MIME — Dialog oder Drag & Drop; Importe landen im Cache und stehen nach dem Neustart wieder bereit                                                               |
| **Lokaler Cache & Aufbewahrung** | SQLite für Aggregate-, Forensik- und TLS-RPT-Reports mit optionaler automatischer Bereinigung nach X Tagen; alte JSON-Caches werden einmalig migriert                                                                      |
| **Konfigurations-Backup**   | Export und Import von Konten (lokale verschlüsselte Zugangsdaten bleiben erhalten), globalen Einstellungen, Sende-Diensten und Domain-DKIM-Selektoren als JSON                                                                  |
| **Forensik / RUF**          | ARF-Failure-Reports (bereinigte Header); eigene Tabelle in der UI                                                                                                                                                             |
| **TLS-RPT-Berichte**        | JSON/JSON.GZ oder EML/MIME importieren oder IMAP-Abruf; Domainfilter, Sitzungszahlen und Fehlerursachen; klickbare Policy-Zeilen mit Details zu MTA/MX, IPs und Fehlercodes. Unbekannte JSON-Felder werden nicht gespeichert      |
| **Aggregate-Report-Schema** | Verarbeitet sowohl das klassische (RFC 7489) als auch das neue RFC-9990-DMARC-2.0-Schema (neuer Namespace/Extensions), abgesichert durch Regressions-Fixtures                                                                 |
| **Dashboard**               | Klickbare KPI-Kacheln (Reports, Nachrichten, Pass/Fail, Pass-Rate inkl. Vorzeitraum-Delta, Zeitraum) mit Direkt-Sprung in die jeweilige Sektion sowie Schnellnavigation (Jump-Bar) mit Live-Zählern                              |
| **Charts**                  | Doughnut für DMARC-/SPF-/DKIM-Alignment und Disposition (none/quarantine/reject); Volumen & Pass-Rate über Zeit                                                                                                               |
| **Tabellen**                | Organisationen, Quell-IPs, From-Domains, einzelne Reports + Record-Details; Klick auf Zeile filtert; schnelle indizierte Textsuche (`Ctrl+F` / `/`), sortierbare Spalten, Tastaturnavigation und Virtualisierung langer Tabellen |
| **IP-Anreicherung**         | Reverse-DNS, erkannter Versanddienst (ESP, Mailbox-Anbieter, SaaS, Gateway, Hosting), Cloud-IP-Ranges (AWS/Google/Cloudflare), GeoIP (GeoLite2 offline + optionaler Online-Fallback), DNSBL/DNSWL für Report-IP-Adressen und MX-Server, RDAP/WHOIS on-demand       |
| **Neue Quell-IPs**          | Erstmals beobachtete IPs nach Netz und From-Domain gruppiert; PTR ist IP-Metadatum, kein Absender. Einzelne IPs als gesehen markieren oder bestätigte Anbieter als Versandweg speichern                                      |
| **Fail-Kategorien**         | Problemquellen zeigen zugestellte DMARC-Fails pro Quell-IP und From-Domain, mit Empfängerdomains aus dem Report: Weiterleitung, Empfänger-Relay, Fremddienst, Konfiguration, eigener Sender oder ohne Auth                 |
| **Diagnose & Quellbewertung** | Pro Problemquelle ein Urteil in Klartext, erkannter Sender, rohe SPF-/DKIM-Ergebnisse inkl. Alignment und konkrete Empfehlung; Details neuer Quellen fassen zusätzlich DMARC-, Disposition- und Auth-Ergebnisse nach Nachrichtenanzahl zusammen — aus Reports abgeleitet, ohne KI |
| **Policy-Rollout**          | Empfehlung für den nächsten Schritt (`none` → `quarantine;t=y` → `quarantine` → `reject;t=y` → `reject`, RFC 9989) mit Grenzwerten, offenen Punkten und Staging-Plan inkl. kopierbarer Records                                |
| **What-if-Simulation**      | Dashboard-Simulation für eine Domain (`p=reject`, strict DKIM, `sp=reject`): Kennzahlen, Charts, Tabellen, Dispositions und Problemquellen werden aus simulierten lokalen Reportdaten neu berechnet                           |
| **Quellenkarte**            | OpenStreetMap mit GeoIP-Positionen der Quell-IPs; Marker-Klick filtert nach IP                                                                                                                                                |
| **Domain-Ampel & Einstellungen** | Responsive Multi-Domain-Ampel mit Status-Filter-Pills, Suche, Sortierung, Kompaktansicht und Quick-Action-Buttons zum direkten Öffnen des passenden Wizards/Rollouts (Pass-Rate + DMARC/SPF/DKIM-DNS inkl. RFC-7208-SPF-`PermError`-Prüfung; DKIM-Prüfung nur für Selectoren mit gültiger Signatur oder manuellem Eintrag); Klick filtert (und hebt bei erneutem Klick wieder auf), das Zahnrad öffnet DKIM-Selectoren und domainbezogene Sende-Dienste |
| **Filter**                  | Dauerhaft gespeicherter Zeitraum (7 / 30 / 90 Tage / Gesamt / benutzerdefiniert), Domain (Aggregate-, Forensik- und TLS-RPT-Listen; wird in Tools/Wizards vorausgewählt), angewandte Disposition (Reject / Nicht reject), Volltextsuche (`Ctrl+F` / `/`) sowie Drill-Down nach Org, Quell-IP und From-Domain |
| **Mailbox-Rauschen**        | Optionaler Filter für Report-Echo von Gmail, Outlook, Yahoo, iCloud (Anbieter in Einstellungen → Rauschen abwählbar) **und konfigurierbare Empfänger-Scanner** (Vorgabe `cloud-sec-av.com`)                                   |
| **DNS-Check**               | Live-Abfrage von DMARC (`p`, `rua`, `ruf`, `t`, `np`, `psd`) über den RFC-9989-Tree-Walk, SPF (inkl. RFC-7208-Syntax- und Mehrfach-Record-`PermError`-Prüfung), MX + DNSBL, DKIM-Selektoren (Schlüsseltyp, Bitlänge, Widerruf `p=` & `t=y`), BIMI (`l` SVG-Tiny-PS-Prüfung & `a` VMC-Zertifikatscheck) und optional DNSSEC über einen konfigurierbaren DoH-Resolver; externe `rua`-/`ruf`-Ziele werden auf ihre `_report._dmarc`-Autorisierung geprüft (RFC 7489 §7.1) |
| **DNS-Historie & Drift**    | Dauerhafte lokale Versionen von DMARC-, SPF-, DKIM-, BIMI-, TLS-RPT- und MTA-STS-Checks; erkennt Record-Drift und korreliert Änderungen mit späteren DMARC-Fail-Rate-Anstiegen aus gespeicherten Reports                      |
| **Record-Wizards**          | DMARC (inkl. `t=`/`np=`/`psd=`, Legacy-`pct=` mit Warnhinweis), SPF (inkl. RFC-7208-Lookup-Baum & Optimierer für Syntaxfehler, doppelte Includes und redundante CIDRs), TLS-RPT, MTA-STS und BIMI geführt erzeugen; Live-DNS als Vorlage, kopierbare Records (MTA-STS inkl. Policy-Datei) |
| **Transport-Sicherheit**    | TLS-RPT-Record, MTA-STS-TXT + Policy-Datei (Modus, `max_age`, MX-Abdeckung) und DANE/TLSA pro MX-Host (inkl. TCP-Fallback und DNSSEC-`AD`-Prüfung) mit Gesamturteil; dazu ein MX-Live-Test per Klick (STARTTLS, TLS-Version, Zertifikat mit Ablaufdatum, Abgleich mit TLSA und MTA-STS)                                                         |
| **E-Mail prüfen**           | `.eml` / `.msg` öffnen oder Header einfügen: Received-Pfad, SPF/DKIM/DMARC/Alignment, kryptografische DKIM-Live-Prüfung, TLS vs. lokale Stationen, ARC, Gesamturteil, PDF-Export. Nur lokal                                    |
| **Export**                  | Aktuell gefilterte Daten als CSV oder JSON; einzelne Aggregate-Reports als ZIP (XML)                                                                                                                                          |
| **PDF-Managementbericht**   | Druckfertiger A4-Bericht (Kennzahlen, Bewertung, Alignment, Verlauf, Domain-Status, Problemquellen) — manuell für die aktuelle Ansicht oder automatisch einmal pro Monat **ein PDF pro Domain**, im Hintergrund aus dem Cache |
| **Auto-Abruf**              | Optionales Intervall über alle Konten + Desktop-Benachrichtigung bei steigenden Failures                                                                                                                                      |
| **Alerts**                  | Pass-Rate-Schwelle (7 Tage) und „neue Quelle erkannt“ mit Ignorieren-Liste für bekannte IPs                                                                                                                                   |
| **System-Tray**             | Optional im Hintergrund weiterlaufen; Abruf und Benachrichtigungen auch bei geschlossenem Fenster                                                                                                                             |
| **Autostart**               | Optionaler Start beim System-Login; mit Tray kann die App versteckt im Hintergrund starten                                                                                                                                    |
| **Sprache**                 | Deutsch und Englisch umschaltbar (Einstellungen → Erscheinungsbild)                                                                                                                                                           |
| **Erscheinungsbild**        | Hell, Dunkel oder System (folgt dem Betriebssystem)                                                                                                                                                                           |
| **Auto-Update**             | Prüfung auf GitHub Releases (NSIS, AppImage, macOS-ZIP)                                                                                                                                                                       |

---

## Download & Installation

Fertige Builds liegen unter den [GitHub Releases](https://github.com/codemacherUG/dmarc-lighthouse/releases/latest):

| Plattform   | Pakete                       |
| ----------- | ---------------------------- |
| **Windows** | NSIS-Installer, portable EXE |
| **Linux**   | AppImage, `.deb`             |
| **macOS**   | DMG und ZIP (x64 / arm64)    |

Auto-Update greift in gepackten Builds (nicht im Dev-Modus). Portable-EXE und `.deb` werden nicht automatisch aktualisiert — NSIS-Setup, AppImage und macOS-ZIP schon.

> **macOS-Hinweis (Gatekeeper):** Die macOS-Builds sind aktuell ad-hoc-signiert und nicht über eine Apple Developer ID notarisiert. Nach dem Kopieren von `dmarc-lighthouse.app` nach `/Applications` meldet Gatekeeper wegen des Quarantäne-Flags aus dem Browser-Download ggf., die App sei „beschädigt“ oder könne nicht überprüft werden. Vor dem ersten Start einmalig im Terminal das Quarantäne-Attribut entfernen:
>
> ```bash
> xattr -cr /Applications/dmarc-lighthouse.app
> ```

---

## Voraussetzungen

- Für den Quellcode-Build: **Node.js 22+** (nutzt eingebautes `node:sqlite`)
- Für Gmail / Outlook: **App-Passwort** oder **OAuth** mit eigenen Client-IDs

### App-Passwörter & IMAP

| Anbieter                    | Host                    | Port        | Hinweis                                                      |
| --------------------------- | ----------------------- | ----------- | ------------------------------------------------------------ |
| **Gmail**                   | `imap.gmail.com`        | `993` (TLS) | App-Passwort oder OAuth mit Scope `https://mail.google.com/` |
| **Outlook / Microsoft 365** | `outlook.office365.com` | `993` (TLS) | App-Passwort oder OAuth mit `IMAP.AccessAsUser.All`          |
| **Custom**                  | beliebig                | z. B. `993` | Benutzer/Passwort; ohne **TLS / SSL** (z. B. Port `143`) muss der Server STARTTLS anbieten |

### OAuth einrichten (optional)

1. Desktop-/Native-OAuth-App anlegen (PKCE):
   - Google Cloud Console → OAuth-Client-Typ „Desktop“ (Client-ID und generierten Clientschlüssel kopieren)
   - Microsoft Entra ID → App-Registrierung → öffentlicher Client, Redirect-URI `http://127.0.0.1:17893/oauth/callback`
2. Unter **Einstellungen → Konto-Verwaltung** Anmeldung **OAuth** wählen und die Client-ID (bei Gmail zusätzlich das Google Client-Secret) dort eintragen (oder `DMARC_GOOGLE_CLIENT_ID`, `DMARC_GOOGLE_CLIENT_SECRET` / `DMARC_MS_CLIENT_ID` setzen). Die Schritte stehen auch unter **Client-ID erstellen**.
3. Konto speichern, dann **Mit Anbieter anmelden**.

---

## Nutzung

1. **Einstellungen** → **Konto-Verwaltung** öffnen, Anbieter/Host sowie App-Passwort oder OAuth setzen und speichern. Bei Bedarf weitere Konten anlegen.
2. Optional eine kurze **Bezeichnung** setzen (leer = Domain der E-Mail-Adresse, z. B. `codemacher.de`). Bei Bedarf **Verbindung testen**. Unter **Abruf & Benachrichtigungen** Auto-Abruf, Alerts, System-Tray und Autostart konfigurieren. Unter **Anreicherung** GeoLite2-Key/Download, optionalen Online-Geo-Fallback, DNSBL, Cloud-Ranges und RDAP einstellen.
3. Im Hauptfenster **Reports abrufen** — oder XML/GZ/ZIP/EML per **Dateien** / Drag & Drop laden. Bei mehreren Konten über den Konto-Filter umschalten.
4. Mit Zeitraum (inkl. benutzerdefiniert Von/Bis), Domain, **Disposition** (Reject / Nicht reject), Domain-Ampel oder per Klick auf Org-/IP-/From-Zeilen (oder Kartenmarker) eingrenzen; optional **Mailbox-Rauschen ausblenden**, um Report-Echo-Hops von Gmail, Outlook, Yahoo und iCloud zu entfernen. Der Domainfilter gilt auch für Forensik- und TLS-RPT-Listen; TLS-RPT-Zeilen öffnen per Klick die Policy- und Fehlerdetails. Charts, Tabellen und Quellenkarte prüfen; bei Bedarf exportieren. Über ℹ an einer IP Geo/ASN/DNSBL und RDAP on-demand öffnen; einzelne Aggregate-Reports als ZIP laden.
5. Domains im **DNS-Check** gegenprüfen (Policy `p`, Reporting-URI `rua`, SPF, DKIM-Selektoren aus Reports oder manueller Eingabe; ist das Feld leer, gelten die aktivierten, bestätigten oder von Hand eingetragenen Selector-Einstellungen der Domain. Ohne Domaineinstellungen werden die Selector-Einträge der Reports verwendet. Dazu BIMI und optional DNSSEC). DNSSEC lässt sich unter **Einstellungen → Abruf & Benachrichtigungen** abschalten oder auf eine eigene RFC-8484-DoH-URL umstellen. Jeder echte Check wird lokal versioniert; das Ergebnis zeigt aktuelle DNS-Drifts und passende Report-Korrelationen, z. B. einen späteren Fail-Rate-Sprung nach einer SPF-Änderung.
6. Unter **Tools → E-Mail prüfen** eine `.eml` oder `.msg` laden (auf den Dialog ziehen) oder Header einfügen. Weg, TLS vs. lokale Stationen sowie SPF/DKIM/DMARC/ARC prüfen. Lokaler Versand mit `Authentication-Results: none` ist „unbekannt“, kein Spoofing.
7. Unter **Tools → Policy-Rollout** den nächsten Schritt zu `p=reject` planen: Empfehlung, offene Punkte, zu klärende Absender und Staging-Plan mit kopierbaren Records.
8. Für Berichte an die Leitung im **Export**-Dialog **PDF-Bericht** wählen — oder in den Einstellungen den **Monatsbericht** aktivieren: für jede Domain im abgelaufenen Monat entsteht ein eigenes PDF.

> Tipp: Betreff-Filter erweitern oder leer lassen, wenn RUA und RUF aus demselben Postfach kommen sollen.
>
> Tipp: Abruf-Ordner auf `INBOX` setzen und optional unter **Nach Abruf verschieben nach** einen Archiv-Ordner wählen (z. B. `Archive/Aggregate`). Die IMAP-Ordnerliste erscheint beim Fokus auf die Ordnerfelder; fehlende Ordner lassen sich dort mit **Neuen Ordner anlegen** erstellen. Neue Reports kommen aus der Inbox, werden importiert und verschoben; der Archiv-Ordner wird zusätzlich nach vorhandenen Reports durchsucht.

### Alerts & Hintergrundbetrieb

- **Neue Failures** — Desktop-Benachrichtigung, wenn die Anzahl fehlgeschlagener Nachrichten nach einem Abruf steigt.
- **Pass-Rate-Alarm** — Benachrichtigung, wenn die 7-Tage-Pass-Rate unter die konfigurierte Schwelle fällt (0 = aus).
- **Neue Quelle** — Benachrichtigung bei zuvor ungesehener Quell-IP; bekannte IPs (oder Präfixe wie `66.249.*`) in der Ignorieren-Liste eintragen, um Rauschen zu vermeiden.
- **System-Tray** — App optional bei geschlossenem Fenster weiterlaufen lassen, damit Auto-Abruf und Benachrichtigungen aktiv bleiben. Tray-Menü: anzeigen, jetzt abrufen, beenden.
- **Autostart** — optionaler Start beim System-Login; zusammen mit dem Tray kann die App versteckt im Hintergrund starten.

### Typischer Ablauf

```text
IMAP-Postfach/-Postfächer / lokale Dateien
        │
        ▼
  Parsen (XML / GZ / ZIP / EML)
        │
        ▼
  Lokaler Cache pro Konto (userData)
        │
        ▼
  Analyse → KPIs, Charts, Tabellen
        │
        ├── Filter (Zeitraum, Domain, Disposition, Drill-Down Org / IP / From)
        ├── DNS-Check + Historie (DMARC / SPF / DKIM / BIMI, Drift-Korrelation)
        ├── Record-Wizards (DMARC / SPF / TLS-RPT / MTA-STS / BIMI)
        ├── E-Mail prüfen (.eml / .msg / Einfügen: Weg, TLS, SPF/DKIM/DMARC/ARC)
        ├── Policy-Rollout (nächster Schritt + Staging-Plan)
        ├── Alerts (Failures / Pass-Rate / neue Quellen)
        └── Export (CSV / JSON / PDF-Managementbericht, monatlich automatisch)
```

---

## Entwicklung

```bash
npm install
npm run dev
```

Unit-Tests (Filter-/Aggregationslogik):

```bash
npm test
```

Produktion lokal:

```bash
npm run build
npm start
```

Plattform-Pakete:

```bash
npm run build:linux   # AppImage + deb
npm run build:win     # NSIS + portable
npm run build:mac     # DMG/ZIP (nur auf macOS)
```

README-Screenshots neu erzeugen (Demo-Daten, Deutsch und Englisch, ohne echte Zugangsdaten):

```bash
npm run screenshots
```

GitHub Release (alle Plattformen via Actions): Tag wie `v1.0.7` pushen oder Workflow **Release** manuell starten.

### Auto-Update-Vertrauen

Binaries kommen von GitHub Releases; vor der Installation verlangt die App zusätzlich ein **Ed25519-signiertes Manifest** unter `https://apps.codemacher.de/dmarc-lighthouse/updates/{version}.json` (+ `.sig`). Ein kompromittiertes GitHub-Release allein reicht nicht.

Das Release-CI signiert mit Secret `UPDATE_SIGNING_PRIVATE_KEY` (PKCS#8-PEM). Die Manifeste liegen **nicht** im GitHub-Release, sondern nur auf dem Trust-Host (bzw. kurz als Actions-Artifact `update-manifests` für den lokalen Deploy).

Komplett-Release (ein Schritt: Tag → CI → Manifest auf apps.codemacher.de):

```bash
cp scripts/update-keys.sh.template scripts/update-keys.sh   # einmalig, gitignored
# Deploy-Env in update-keys.sh eintragen
npm run release
```

`update-keys.sh` liefert nur die SSH-/Pfad-Daten; alles andere macht `scripts/release.sh`. Optional: CI-Deploy über Secrets `UPDATE_MANIFEST_DEPLOY_*`. Schlüssel: `npm run update:keys` → Public Key in `src/main/update-trust.ts`.

### Technik

- **Electron** + **electron-vite** + **TypeScript**
- IMAP: [`imapflow`](https://github.com/postalsys/imapflow)
- Parsing: [`@koduhai/dmarc-parser`](https://www.npmjs.com/package/@koduhai/dmarc-parser)
- Charts: [Chart.js](https://www.chartjs.org/)
- GeoIP: [`maxmind`](https://www.npmjs.com/package/maxmind) (GeoLite2) + optionaler Online-Fallback
- Updates: [`electron-updater`](https://www.electron.build/auto-update) über GitHub Releases + signierte Manifeste auf apps.codemacher.de
- Tests: [Vitest](https://vitest.dev/)

---

## Hinweise & Grenzen

- Forensik-/RUF-Zeilen zeigen nur bereinigte Header — Nachrichteninhalte werden weder gespeichert noch angezeigt. Dasselbe gilt für **E-Mail prüfen**: es werden nur Header gelesen.
- Outlook-`.msg` ohne Internet-Transport-Header (typisch bei Entwürfen) liefert nur Absender/Betreff, keinen Received-Pfad.
- Nachrichten ohne gültigen DMARC-Anhang werden übersprungen und gezählt.
- Einstellungen und Report-Caches liegen unter dem Electron-`userData`-Pfad (nicht im Repo); jedes IMAP-Konto hat einen eigenen Cache.
- Die DNS-Historie wird getrennt von Report-Caches gespeichert und bleibt erhalten, wenn ein Konto-Cache geleert wird.
- Cache leeren: Einstellungen → Konto-Verwaltung → **Cache dieses Kontos leeren** (nächster Abruf holt für dieses Konto wieder alles; DNS-Historie wird nicht gelöscht).
- Optional können abgerufene Nachrichten als gelesen markiert (`\Seen`) und/oder nach dem Import in einen Archiv-Ordner verschoben werden.
- Mit aktivem System-Tray blendet das Schließen des Fensters die App nur aus — vollständig beenden über **Beenden** im Tray-Menü. Das Tray-Icon zeigt eine Markierung, wenn neue Reports eingegangen sind, während das Fenster verborgen war; beim Öffnen verschwindet sie wieder.
- Bestehende Einzelkonto-Einstellungen älterer Versionen werden automatisch ins Multi-Konto-Format migriert.

---

## Lizenz & Attributionen

DMARC Lighthouse steht unter der [MIT-Lizenz](LICENSE). Lizenztexte gebündelter Abhängigkeiten stehen in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) (auch unter **Über → Open-Source-Lizenzen anzeigen**). Electron-/Chromium-Hinweise liegen der Paketierung bei.

Optionales Offline-GeoIP nutzt MaxMind GeoLite2 (Download durch den Nutzer mit MaxMind-License-Key):

> This product includes GeoLite2 Data created by MaxMind, available from https://www.maxmind.com

Notices nach Dependency-Änderungen neu erzeugen: `npm run licenses:generate`.

---

## Autor

**codemacher UG (haftungsbeschränkt)** · [codemacher.de](https://codemacher.de/)

Issues und Pull Requests gerne über [GitHub](https://github.com/codemacherUG/dmarc-lighthouse).
