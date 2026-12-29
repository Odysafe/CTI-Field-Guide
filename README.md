<div align="center">

# CTI Field Guide 2027
### From indicators of compromise to intelligence that actually matters

![Scope](https://img.shields.io/badge/scope-defensive%20CTI-2563eb?style=flat-square) ![Edition](https://img.shields.io/badge/edition-2027-0d9488?style=flat-square) ![Method](https://img.shields.io/badge/method-evidence%20before%20volume-475569?style=flat-square)

**A practical, vendor-neutral guide to choosing, scoring and operating threat intelligence feeds.**

Research baseline: **29 December 2026** · Planning horizon: **early 2027**

</div>

> [!IMPORTANT]
> A feed is not a detection engine. An indicator is not an incident. A large catalogue is not proof of good coverage. The objective is to find meaningful evidence of malicious activity with the telemetry you actually possess.

## Contents

[01 - The essentials](#01---the-essentials) · [02 - Indicator quality](#02---indicator-quality) · [03 - Scoring](#03---scoring) · [04 - Aging](#04---aging) · [05 - Source atlas](#05---source-atlas) · [06 - Coverage](#06---coverage) · [07 - Operations](#07---operations) · [08 - Validation](#08---validation) · [09 - References](#09---references)

## 01 - The essentials

An **observable** is something you can record: an IP address, a URL, a file digest or a process. An **indicator of compromise (IOC)** is an observable or pattern backed by evidence connecting it to malicious activity. A **sighting** is a match or observation; whether it represents a compromise depends on context.

| Question | What to use | Example |
|---|---|---|
| Is this exact file known to be malicious? | File hash | A PHP webshell digest matches a vetted malware record. |
| Did an endpoint contact a known malicious service? | Domain, URL or IP + port | An outbound connection matches a documented C2 service. |
| Is this behavior suspicious even without a known indicator? | Behavioral detection | A web worker launches a shell unexpectedly. |
| Are we exposed to a known exploited flaw? | Vulnerability intelligence | An installed component falls in an affected version range. |
| Is a reported campaign relevant to us? | Campaign intelligence | A public intrusion report describes our sector and software stack. |

### The operating model

```mermaid
flowchart LR
    A[Sources] --> B[Normalize and retain provenance]
    B --> C[Validate and score]
    C --> D{Current and observable?}
    D -->|Yes| E[Active matching]
    D -->|No| F[Hunting or archive]
    E --> G[Contextualize sighting]
    G --> H[Analyst decision]
    H --> I[Feedback and revocation]
    I --> C
    classDef stage fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e
    classDef outcome fill:#dcfce7,stroke:#15803d,color:#14532d
    class A,B,C,D stage
    class E,F,G,H,I outcome
```

## 02 - Indicator quality

### The type of indicator changes what a match means

The matrix below is a **design heuristic**, not a measured detection rate. Scores use five equally weighted dimensions (0–5): **P** precision of a validated match; **L** longevity; **R** resilience across related activity; **O** observability in a typical enterprise with endpoint and network logs; **N** low noise. Total = four times the sum. A different environment should change O and may change N. All rows assume a correctly attributed indicator; an unverified value never inherits this quality automatically.

| Indicator | P | L | R | O | N | /100 | Why it matters / principal limitation |
|---|---:|---:|---:|---:|---:|---:|---|
| SHA-256 file hash | 5 | 5 | 1 | 5 | 5 | **84** | Exact identification of a known file; misses changed variants. |
| SHA-512 file hash | 5 | 5 | 1 | 2 | 5 | **72** | Same exact-match advantage; less common telemetry. |
| SHA-1 / MD5 | 4 | 5 | 1 | 4 | 4 | **72** | Useful for legacy matching; weaker cryptographic identity, prefer SHA-256. |
| Package + ecosystem + version | 5 | 5 | 2 | 3 | 5 | **80** | Identifies affected artifacts; package name alone is ambiguous. |
| Dedicated malicious FQDN | 4 | 3 | 4 | 4 | 4 | **76** | Can connect related sessions across changing IPs; ownership may change. |
| Full malicious URL | 5 | 2 | 2 | 3 | 5 | **68** | Distinguishes malicious paths on legitimate sites; often hidden by TLS. |
| Destination IP + port + protocol | 4 | 2 | 3 | 4 | 4 | **68** | More specific than an IP alone; services and ownership can change. |
| TLS certificate fingerprint | 4 | 3 | 3 | 2 | 4 | **64** | Links sessions to a certificate; shared certificates and rotation matter. |
| TLS public-key fingerprint (SPKI) | 4 | 3 | 4 | 2 | 3 | **64** | Can connect certificates sharing a key; requires suitable telemetry. |
| Similarity hash (TLSH / ssdeep) | 3 | 4 | 4 | 2 | 3 | **64** | Finds related artifacts; similarity is not proof of maliciousness. |
| Imphash | 3 | 4 | 3 | 2 | 3 | **60** | Groups PE files by imports; common imports can produce noise. |
| Destination IP alone | 3 | 2 | 3 | 5 | 2 | **60** | Easy to match; shared hosting and address reassignment reduce confidence. |
| JA3 / JA4 fingerprint | 2 | 3 | 4 | 2 | 2 | **52** | Links client/server behavior; legitimate software may share fingerprints. |
| Source IP (scan or brute force) | 2 | 1 | 2 | 5 | 2 | **48** | Good for triage of inbound traffic; not proof of a successful intrusion. |
| Registry key / persistence path | 2 | 3 | 3 | 3 | 2 | **52** | Useful with actor-specific context and process evidence. |
| Email address / sender domain | 2 | 2 | 2 | 3 | 2 | **44** | Useful in mail investigations; spoofing and legitimate reuse are common. |
| Filename / mutex / user-agent | 1 | 2 | 2 | 4 | 1 | **40** | Supporting evidence only unless unusually specific and validated. |
| Port number alone | 1 | 2 | 1 | 5 | 1 | **40** | Describes a service, not maliciousness. Never a standalone IOC. |

> [!TIP]
> Precision and coverage are different. A confirmed hash may be excellent evidence about one file yet have poor coverage of an evolving malware family. Pair exact matches with tested behavior rules.

### Four short investigations

**Compromised legitimate website.** A vendor reports a malicious JavaScript URL on a popular site. Matching the entire domain would implicate innocent visitors. An exact path match plus browser or proxy context is much more useful. A server-side file change provides different evidence again.

**Reassigned cloud IP.** An IP hosted a C2 service last month. Today it serves a new tenant. A current connection to it is not automatically suspicious. Check last malicious observation, service identity and independent evidence before escalation.

**Known webshell, unknown variant.** An exact digest match to a verified webshell deserves immediate investigation. A modified copy may not match any hash. File creation in an unexpected directory and anomalous web-worker behavior can supply complementary evidence.

**Internet reconnaissance.** A source IP from a scanner feed requests a login page. That is evidence of contact, not account takeover. Repeated failed authentication and subsequent unexpected successful access are materially stronger findings.

## 03 - Scoring

### Keep four concepts separate

| Metric | Question | Scope |
|---|---|---|
| Feed quality (FQS) | Is this supplier useful and dependable? | Provider / dataset |
| IOC quality (IQI) | How trustworthy and current is this individual value? | Indicator |
| Local applicability | Can we see it and does it matter here? | Environment |
| Incident severity | What happened and what could the impact be? | Sighting / incident |

A high-confidence inbound scanner sighting may be low severity; a suspicious local process may be high severity even without a known IOC.

### Feed quality score (FQS)

Rate each dimension from 0 to 5 using actual evidence. Multiply the rating by the weight divided by five. Do not assign a number to missing evidence; mark it unknown and report evidence coverage. Use comparable observation windows.

| Dimension | Weight | Evidence to collect |
|---|---:|---|
| Correctness and precision | 25 | Reviewed positives, known-benign controls, correction process |
| Publication latency | 15 | Median and 95th percentile of first observation to publication |
| Freshness and expiration | 15 | Last-seen availability, expired-entry policy, stale fraction |
| Provenance and context | 15 | Original report, collection method, campaign, confidence |
| Unique relevant coverage | 15 | Additional confirmed detections beyond existing feeds |
| Integration and reliability | 10 | Stable schema, uptime, quotas, legal access, versioning |
| Maintenance and independent evidence | 5 | Recent updates, documented fixes, independent evaluations |

```math
FQS = \sum_i w_i \frac{r_i}{5}
```

For incomplete evidence, report a range: known subtotal to known subtotal plus missing weights. Example: a feed earns 63 points on 75 assessed points; its possible score is **63–88**, with 75% evidence coverage. Do not normalize the 63 into a misleading full score.

### Individual indicator quality (IQI)

| Dimension | Weight | How to award points |
|---|---:|---|
| Evidence of maliciousness | 30 | Primary incident, validated sample or reproducible observation outranks assertion. |
| Source credibility | 15 | Traceable original provider and correction history. |
| Specificity / low ambiguity | 15 | Exact artifact or dedicated service outranks shared IP. |
| Independent corroboration | 10 | Different underlying evidence, not two copies of one feed. |
| Context and metadata | 10 | Role, direction, family/campaign, timestamps, references. |
| Temporal validity | 20 | Last confirmed malicious observation and current status. |

Use the same weighted rubric for the first five criteria. Their subtotal is B (0–80). Let H be a type-specific freshness half-life and t days since the last confirmed malicious observation.

```math
IQI(t) = B + 20 \times 2^{-t/H}
```

The age term is deliberately separate from historical correctness. An expired or revoked network indicator must not stay active just because B is high. A confirmed false positive is removed; an expired indicator is historical; missing last-seen means freshness is unknown rather than today's date. A re-download does not renew evidence.

| IQI | Treatment (only if current, observable and relevant) |
|---|---|
| 85–100 | Candidate for prioritized matching |
| 70–84 | Active matching with corroborating context |
| 50–69 | Enrichment or hunting; avoid standalone high-severity alerts |
| Below 50 | Review, archive or exclude from active detection |

**Worked example.** A documented C2 IP:port earns B = 72. At age 3 days with H = 15 days, the freshness contribution is about 17.4 and IQI = 89.4. At 30 days it falls to 77.0. If the provider confirms reassignment, retire it immediately regardless of score. These are illustrative values, not empirical probabilities.

## 04 - Aging

```mermaid
xychart-beta
    title "Freshness contribution remaining (%) - illustrative"
    x-axis "Days" [0, 7, 15, 30, 60, 90]
    y-axis "Percent" 0 --> 100
    line [100, 9, 1, 0, 0, 0]
    line [100, 50, 23, 5, 0, 0]
    line [100, 72, 50, 25, 6, 2]
    line [100, 90, 79, 63, 40, 25]
    line [100, 100, 99, 99, 98, 97]
```

Lines in order: scanner IP (H=2d), malicious URL (7d), C2 service (15d), dedicated domain (45d), confirmed file hash (1,825d). The chart depicts the freshness component, not the probability of compromise.

| Indicator | Starting H | Review | Example active-window policy |
|---|---:|---|---|
| Scanner IP | 2 days | Daily | 7 days unless revalidated |
| Phishing URL | 3 days | Daily | 7 days or provider removal |
| Malware URL | 7 days | Daily | 30 days or confirmed cleanup |
| C2 service | 15 days | Daily | 30 days unless revalidated |
| Dedicated malicious domain | 45 days | Weekly | 90 days unless revalidated |
| Certificate | 90 days | Weekly | Check validity and ownership |
| Verified malware hash | 1,825 days | Quarterly | Long-term archive and matching where useful |

These are **starting policies**, not universal lifetimes. Confirmed file identity does not decay simply because time passes. Reassess the operational value of matching old samples instead. Research on IOC aging supports type-specific retention and the trade-off between missed sightings and monitoring cost [1–3].

## 05 - Source atlas

The catalogue contains **94 entries** (some providers appear in different roles). It is deliberately a shortlist for investigation, not a claim that every service is currently available or that every provider was benchmarked. Links point to public documentation or discovery pages, not to malicious infrastructure.

| Label | Meaning |
|---|---|
| 🟩 Core | Start here for this category; still validate before production. |
| 🟦 Trial | Candidate for a measured trial or targeted use. |
| 🟨 Context | Enrichment, strategic intelligence, or supporting evidence. |
| ⬜ Watch | Emerging, niche, or maintenance/access not sufficiently checked. |
| D | Documentation or project catalogue inspected for this edition (not independent proof of accuracy). |
| I | Recent independent integration issue inspected. |
| C | Candidate retained from earlier research or known public service; not freshly verified in this edition. |

Access labels are indicative; check current terms, quotas, authentication and redistribution rights. A public repository is not necessarily a freely redistributable dataset. Source priority is category-specific and is not a numerical FQS. There is no comparable ground-truth benchmark for the complete catalogue, so assigning exact provider scores would be misleading.

### Malware & C2

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [ThreatFox](https://threatfox.abuse.ch/api/) | 🟩 Core · D | Key / export | Malware family, references and network indicators; observe expiry and distinguish dedicated from compromised infrastructure. |
| [URLhaus](https://urlhaus.abuse.ch/api/) | 🟩 Core · D | Key / export | Malware delivery URLs and payload associations; active status matters; not a phishing feed. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/) | 🟩 Core · D | Key / export | Known malicious file hashes and family metadata; match digests rather than download samples. |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | 🟦 Trial · C | Public / export | Botnet-focused C2 observations; narrow coverage and activity varies by family. |
| [Spamhaus BCL](https://www.spamhaus.com/) | 🟦 Trial · C | Commercial / terms | Dedicated botnet controllers; validate licensed scope and current activity. |
| [SSLBL](https://sslbl.abuse.ch/) | 🟦 Trial · C | Public / export | TLS-related indicators; inspect collection date and certificate context. |
| [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | 🟦 Trial · D | GitHub / feeds | Scan-derived C2 classification; confirmed and unverified datasets differ; legitimate testing is possible. |
| [ThreatView](https://threatview.io/feeds/) | 🟦 Trial · C | Public feeds | Specialist lists and C2 hunting; verify original evidence and timestamps. |
| [offensive.agency](https://www.offensive.agency/api) | 🟨 Context · D | Public API | Exposed offensive-agent infrastructure; exposure is not evidence of an attack. Use only for defensive enrichment. |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) | 🟨 Context · C | Web / access varies | Malware taxonomy and family research; contextual knowledge rather than an active IOC list. |
| [ANY.RUN](https://any.run/) | 🟨 Context · C | Web / API varies | Sandbox-derived observables; separate malicious behavior from incidental network traffic. |
| [LOLDrivers](https://www.loldrivers.io/) | 🟦 Trial · C | Public JSON | Known vulnerable or malicious drivers; a vulnerable driver is not inherently an incident. |

### Phishing & DNS

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [CERT Polska](https://hole.cert.pl/) | 🟩 Core · C | Public export | Institutional phishing domain list; assess shared services and removal policy. |
| [PhishTank](https://phishtank.org/) | 🟩 Core · C | Export / key varies | Community-verified phishing URLs; URL status and update latency matter. |
| [OpenPhish](https://openphish.com/) | 🟩 Core · C | Public / paid tiers | Phishing-specific URLs; compare community and commercial freshness separately. |
| [Phishunt](https://github.com/0xDanielLopez/phishunt-feed) | 🟦 Trial · D | Public GitHub / API | Hourly pipeline and contextual phishing detections; upstream overlap prevents independent corroboration. |
| [Validin phish feed](https://github.com/MikhailKasimov/validin-phish-feed) | 🟦 Trial · D | Public GitHub | Reference-backed domains; independently verify age and false-positive handling. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | 🟦 Trial · D | Public GitHub | Broad phishing lists with status checks; reachability is not proof of maliciousness. |
| [Phishing Army](https://phishing.army/) | 🟦 Trial · C | Public export | Aggregates phishing sources; deduplicate upstream dependencies. |
| [Infoblox](https://github.com/infobloxopen/threat-intelligence) | 🟩 Core · D | Public GitHub | Research-based DNS infrastructure indicators; distinguish suspicious and malicious labels. |
| [Infostealers.com](https://www.infostealers.com/) | ⬜ Watch · C | Web / terms vary | Specialist reporting on credential theft; verify feed availability and provenance. |
| [PhishStats](https://phishstats.info/) | ⬜ Watch · C | API / terms vary | Potential complementary phishing observations; test freshness before use. |

### Campaigns & APT

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [ESET Malware IOC](https://github.com/eset/malware-ioc) | 🟩 Core · D | Public GitHub | Report-linked artifacts; excellent retrospective context, variable publication cadence. |
| [Volexity](https://github.com/volexity/threat-intel) | 🟩 Core · D | Public GitHub | Artifacts from targeted intrusion research; preserve report dates. |
| [Unit 42](https://github.com/PaloAltoNetworks/Unit42-Threat-Intelligence-Article-Information) | 🟩 Core · D | Public GitHub | Research-linked indicators and supporting evidence; use per-campaign relevance. |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs) | 🟦 Trial · D | Public GitHub | Public research artifacts, not the full commercial Talos dataset. |
| [HvS Consulting](https://github.com/hvs-consulting/ioc_signatures) | 🟦 Trial · D | Public GitHub | Incident-response context and signatures; distinguish file artifacts from rules. |
| [Citizen Lab](https://github.com/citizenlab/malware-indicators) | 🟦 Trial · D | Public GitHub | Targeted surveillance research; specialised audience and historical use. |
| [TargetedThreats](https://github.com/botherder/targetedthreats) | 🟦 Trial · D | Public GitHub | Civil society targeting; preserve original attribution and sensitivity. |
| [DomainTools Malware and Scams](https://github.com/DomainTools-Investigations/Malware-and-Scams) | 🟦 Trial · D | Public GitHub | Infrastructure research; distinguish current malicious endpoints from related domains. |
| [DomainTools Nation State Threats](https://github.com/DomainTools-Investigations/Nation-State-Threats) | 🟦 Trial · D | Public GitHub | Nation-state infrastructure research; campaign dates matter. |
| [APTTrail](https://github.com/trilwu/apttrail) | ⬜ Watch · D | Public GitHub | Actor and report relationships; validate attribution and recency. |
| [APTNotes](https://github.com/aptnotes/data) | 🟨 Context · D | Public GitHub | Historical research index, not an active matching feed. |
| [Google Threat Intelligence](https://cloud.google.com/security/products/threat-intelligence) | 🟦 Trial · C | Commercial | Research and enrichment; assess contract scope and measurable incremental value. |
| [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/security-insider) | 🟨 Context · C | Reports / commercial | Campaign and actor reporting; distinguish public reports from licensed products. |

### IP reputation & enrichment

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [GreyNoise](https://www.greynoise.io/) | 🟩 Core · C | API / tiers | Classifies Internet scanning and noise; enrichment rather than proof of compromise. |
| [CrowdSec CTI](https://www.crowdsec.net/ip-reputation) | 🟦 Trial · C | API / tiers | Observed attack behaviors; account for dynamic addresses and sensor bias. |
| [Spamhaus DROP](https://www.spamhaus.org/) | 🟦 Trial · C | Public / terms | High-risk network ranges; broad CIDRs need contextual handling. |
| [SANS ISC / DShield](https://isc.sans.edu/data/threatfeed.html) | 🟦 Trial · C | Public / API | Sensor-derived attack observations; network scope and recency matter. |
| [Shadowserver](https://www.shadowserver.org/) | 🟨 Context · C | Reports / eligibility | Exposure and infection reporting; not a universal malicious-IP download. |
| [AbuseIPDB](https://www.abuseipdb.com/) | 🟨 Context · C | Key / tiers | Community IP reputation; confidence is not a calibrated probability. |
| [blocklist.de](https://www.blocklist.de/) | 🟦 Trial · C | Public export | Observed inbound abuse; short-lived triage signals. |
| [IPsum](https://github.com/stamparm/ipsum) | 🟦 Trial · C | Public GitHub | Counts list appearances; duplicates are not independent confirmations. |
| [FireHOL](https://github.com/firehol/blocklist-ipsets) | 🟨 Context · C | Public GitHub | Catalogue of lists; validate each upstream rather than import indiscriminately. |
| [CINS Army](https://cinsscore.com/) | ⬜ Watch · C | Public / terms vary | Reputation list; measure current signal quality locally. |
| [OpenDBL](https://opendbl.net/) | ⬜ Watch · C | Public / terms vary | Aggregation candidate; inspect upstream provenance and duplication. |
| [Emerging Threats](https://rules.emergingthreats.net/) | 🟦 Trial · C | Public / commercial | Network indicators and signatures; IP lists differ from IDS rules. |
| [RIPEstat](https://stat.ripe.net/) | 🟨 Context · C | Public API | ASN and allocation context; ownership alone does not establish maliciousness. |
| [urlscan.io](https://urlscan.io/) | 🟨 Context · D | Search API / tiers | Page and redirect investigation; search existing scans without submitting private URLs. |

### Ransomware & strategic

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [Ransomware.live](https://ransomware.live/) | 🟨 Context · I | API / key | Group activity and claimed victims; legacy API rate limits documented in OpenCTI issue #6911. |
| [RansomLook](https://www.ransomlook.io/) | 🟨 Context · C | API / web | Actor profiles, claims and ransom-note context; never treat a victim as malicious. |
| [RansomFeed](https://ransomfeed.it/) | ⬜ Watch · C | Web / feeds | Additional ransomware claim monitoring; verify source and duplicates. |
| [FalconFeeds](https://falconfeeds.io/) | ⬜ Watch · C | Web / paid tiers | Cybercrime monitoring; evaluate reliability and access terms. |
| [ThreatCluster dark web](https://threatcluster.io/feeds) | 🟨 Context · D | Public / key varies | Claim monitoring with contextual feeds; claims are not verified breaches. |

### Aggregation

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [CIRCL OSINT](https://www.circl.lu/doc/misp/feed-osint/) | 🟩 Core · D | MISP feed | Public reports packaged with context; distinguish primary evidence from copies. |
| [Botvrij](https://www.botvrij.eu/data/feed-osint/) | 🟦 Trial · C | MISP feed | Additional report-based coverage; measure unique yield. |
| [Wazuh CTI](https://cti.wazuh.com/) | 🟦 Trial · C | Open / professional | Aggregated CTI and detection content; check export rights and platform-independent use. |
| [ThreatCluster](https://threatcluster.io/formats) | 🟦 Trial · D | Public / key tiers | Rolling report-derived IOC feed with confidence and sources; vendor validation needs local testing. |
| [TweetFeed](https://tweetfeed.live/) | 🟦 Trial · C | Public / API | Community researcher posts; rapid discovery, variable verification. |
| [AlienVault OTX](https://otx.alienvault.com/) | 🟦 Trial · C | Account / API | Large community of pulses; assess contributors individually. |
| [Pulsedive](https://pulsedive.com/) | 🟨 Context · C | API / tiers | Indicator enrichment; distinguish source facts and inferred risk. |
| [CyberBriefing IOC API](https://github.com/sroberts/awesome-iocs) | ⬜ Watch · D | API key | Unified interface to existing public sources; catalogue link, verify original service and incremental value. |
| [CriticalPathSecurity](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | ⬜ Watch · C | Public GitHub | Normalized feeds; verify maintenance and upstream rights. |
| [DigitalSide](https://osint.digitalside.it/) | ⬜ Watch · C | Public / terms vary | OSINT malware artifacts; verify current feed activity. |
| [MISP Default Feeds](https://www.misp-project.org/feeds/) | 🟨 Context · C | Catalogue | Source discovery, not a quality endorsement of every entry. |

### Supply chain & exposure

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) | 🟩 Core · C | Public GitHub | Malicious package records; match ecosystem and version, not names alone. |
| [Extuno](https://extuno.com/) | ⬜ Watch · D | Web / JSON per catalogue | Cross-ecosystem malicious package aggregation; verify provenance and WordPress coverage. |
| [OSV](https://osv.dev/) | 🟩 Core · C | Public API | Version-aware vulnerability intelligence, not proof of compromise. |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | 🟩 Core · C | Public GitHub / API | Software advisories and affected versions; deduplicate OSV overlap. |
| [Patchstack](https://patchstack.com/) | 🟩 Core · C | API / tiers | WordPress plugin and theme vulnerability intelligence; requires component inventory. |
| [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) | 🟩 Core · C | Web / API | WordPress-specific vulnerability records and research; exposure differs from exploitation. |
| [WPScan](https://wpscan.com/) | 🟦 Trial · C | API / tiers | WordPress vulnerability inventory enrichment; confirm licensing. |
| [Socket](https://socket.dev/) | 🟦 Trial · C | API / tiers | Package risk and dependency analysis; risk label alone is not malware proof. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 🟩 Core · C | Public export | Known exploited vulnerabilities; prioritizes remediation, not local compromise evidence. |
| [FIRST EPSS](https://www.first.org/epss/) | 🟩 Core · C | Public API / CSV | Estimated exploitation probability, not IOC confidence or asset severity. |
| [VulnCheck](https://vulncheck.com/) | 🟦 Trial · C | API / tiers | Exploit intelligence; validate dataset scope and dates. |
| [CERT-FR](https://www.cert.ssi.gouv.fr/) | 🟨 Context · C | Public advisories | Institutional alerts relevant to French organizations; reports require contextual reading. |
| [NVD / CVE](https://nvd.nist.gov/) | 🟨 Context · C | Public API | Vulnerability identifiers and metadata; not attack sightings. |

### Detection content

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | 🟩 Core · C | GitHub | Portable detection logic; field mapping and backend compatibility require testing. |
| [Neo23x0 Signature Base](https://github.com/Neo23x0/signature-base) | 🟩 Core · D | GitHub | IOCs and YARA rules; distinguish exact matches from signatures and respect licenses. |
| [Elastic Protections Artifacts](https://github.com/elastic/protections-artifacts) | 🟦 Trial · D | GitHub | Endpoint behavior and YARA content; requires compatible runtime and telemetry. |
| [ReversingLabs YARA](https://github.com/reversinglabs/reversinglabs-yara-rules) | 🟦 Trial · D | GitHub | Malware detection rules; test against representative benign files. |
| [Trellix ATR](https://github.com/advanced-threat-research/Yara-Rules) | ⬜ Watch · D | GitHub | Research-associated signatures; check rule age and maintenance. |
| [InQuest YARA](https://github.com/InQuest/yara-rules) | 🟦 Trial · D | GitHub | Hunting signatures; do not assume production false-positive guarantees. |
| [Intezer YARA](https://github.com/intezer/yara-rules) | ⬜ Watch · D | GitHub | Malware research signatures; verify current maintenance. |
| [YARA Rules community](https://github.com/Yara-Rules/rules) | ⬜ Watch · D | GitHub | Broad community collection; review individual rule quality. |
| [x64dbg yarasigs](https://github.com/x64dbg/yarasigs) | 🟨 Context · D | GitHub | Packer/compiler fingerprints for analysis, not standalone proof of malware. |
| [Snort](https://www.snort.org/downloads) | 🟦 Trial · C | Public / paid tiers | Network detection rules; require packet visibility and a compatible IDS. |
| [ThreatDefence agentic detections](https://github.com/ThreatDefence/agentic-attack-detections) | ⬜ Watch · C | Candidate GitHub | Emerging detection-content lead; independently verify availability and rules before adopting. |

### False-positive control

| Source | Priority / evidence | Access | Why it is interesting - and what to verify |
|---|---|---|---|
| [MISP Warninglists](https://github.com/MISP/misp-warninglists) | 🟩 Core · C | Public GitHub | Known shared and benign infrastructure; enrich rather than automatically suppress. |
| [Tranco](https://tranco-list.eu/) | 🟨 Context · C | Public export | Domain popularity context; popular websites can be compromised. |
| [Tor exit list](https://check.torproject.org/torbulkexitlist) | 🟨 Context · C | Public export | Network classification, not a malicious-IP list. |
| [LOTS Project](https://lots-project.com/) | 🟨 Context · C | Public catalogue | Legitimate services abused by attackers; useful for contextual detection. |
| [ONYPHE](https://www.onyphe.io/) | 🟨 Context · C | API / tiers | Internet exposure context; exposure does not establish an incident. |

### Discovery spotlight - December 2026

| Project | Evidence available | Why it stands out | Remaining question |
|---|---|---|---|
| [Phishunt](https://github.com/0xDanielLopez/phishunt-feed) | Public repository and [2026 IntelOwl integration proposal](https://github.com/intelowlproject/IntelOwl/issues/4045) | Enriched phishing domains with source relationships; hourly pipeline reported by maintainer. | Independent precision and unique yield. The integration proposal is self-reported. |
| [ThreatCluster](https://threatcluster.io/formats) | Documentation dated 1 Dec 2026; [API reference](https://threatcluster.io/about/api-reference) dated 12 Dec | Confidence, evidence sources and timestamps in structured exports. | Original-source dependence and commercial reuse terms. |
| [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | Repository describes Modat data support since May 2026 | Separates suspected and confirmed infrastructure. | Whether the classification is actionable in your environment. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Recently indexed project activity in Dec 2026 | Explicit false-positive reporting and status validation. | Live status does not establish maliciousness. |
| [Ransomware.live](https://ransomware.live/) | [OpenCTI connector issue #6911](https://github.com/OpenCTI-Platform/connectors/issues/6911), 2026 | Practical integration evidence: legacy API limits caused failures. | Verify authenticated API access and quotas before deployment. |
| [Validin phish feed](https://github.com/MikhailKasimov/validin-phish-feed) | Repository describes reference-backed contributions and shared-host exclusions | Promising provenance controls for a small specialist feed. | No independent measured false-positive rate available here. |

Recent documentation and repository activity are maintenance signals, not user satisfaction. No recent independently verified Reddit consensus was established for this edition; no testimonial is presented as proof of performance.

## 06 - Coverage

### Which telemetry makes each indicator useful?

Legend: **●** direct match if the field is available · **◐** conditional / enrichment · **-** generally not applicable.

| Indicator | File inventory | DNS logs | Proxy / HTTP logs | Network flows | TLS telemetry | Email logs | Package inventory |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| SHA-256 | ● | - | ◐ | - | - | ◐ | ◐ |
| FQDN | - | ● | ● | ◐ | ◐ | ◐ | - |
| Full URL | ◐ | - | ● | - | - | ◐ | - |
| IP + port | - | ◐ | ◐ | ● | ◐ | - | - |
| TLS certificate | - | - | ◐ | - | ● | - | - |
| Source IP reputation | - | - | ● | ● | ◐ | ◐ | - |
| Email indicator | - | - | - | - | - | ● | - |
| Package and version | ◐ | - | - | - | - | - | ● |

A DNS resolver log is not a complete record of outbound traffic. A server access log does not show a visitor's browser activity after leaving the site. TLS usually hides full URLs from passive network monitoring. A sensor must actually collect the corresponding fields before a feed can add coverage.

### Early-2027 portfolio

| Environment | First layer | Complement | Common blind spot |
|---|---|---|---|
| Public web servers | Hashes, HTTP indicators, file changes | URLhaus, ThreatFox, research reports | Outbound DNS/flow gaps, database-only injection |
| Workstations | Hashes, process behavior | MalwareBazaar, Sigma, research artifacts | Fileless or novel variants |
| Network monitoring | Domains, IP:port, certificates | ThreatFox, C2IntelFeeds verified subset, GreyNoise | Encrypted content, shared IPs |
| Email security | Exact phishing URLs, sender evidence | PhishTank, OpenPhish, Phishunt | Spoofed identities and compromised legitimate accounts |
| Software supply chain | Package identity and affected version | OpenSSF, OSV, vendor advisories | Missing component inventory |
| Strategic intelligence | Actor, campaign, victim claims | Ransomware.live, RansomLook, institutional reporting | Unverified claims and duplicate reporting |

## 07 - Operations

### Minimum useful record

```json
{
  "type": "domain",
  "value": "example.invalid",
  "role": "suspected_c2",
  "source": "illustrative-provider",
  "original_reference": null,
  "first_seen": null,
  "last_malicious_seen": null,
  "published_at": null,
  "ingested_at": null,
  "confidence": null,
  "status": "unverified",
  "expires_at": null,
  "license": null
}
```

This is fictional. Null means unknown; never substitute the import timestamp for the last malicious sighting. Keep source records separate even when normalizing values. Preserve URL paths and query semantics; normalize domain case; distinguish source from destination IP; keep hash algorithms and package ecosystems explicit. Use STIX 2.1 or MISP when interoperable exchange is required.

**Collect safely.** Download metadata from provider-operated endpoints, not the malicious URLs in the dataset. Protect keys, enforce TLS, honor quotas, use conditional requests, bound archive sizes, validate schemas, and retain the last known good snapshot. Never publish internal logs, private URLs or customer indicators to public enrichment services without authorization.

**Manage lifecycle.** Ingest additions and corrections. Deduplicate by normalized type and value without destroying provenance. Retain revocation records. Keep active matching separate from historical hunting and campaign intelligence. Never interpret two mirrors of the same upstream record as independent evidence.

```mermaid
stateDiagram-v2
    [*] --> Quarantine
    Quarantine --> Active: validated and observable
    Quarantine --> Context: insufficient proof
    Active --> Historical: expired
    Active --> Revoked: disproven
    Historical --> Active: new malicious evidence
    Context --> Active: validated
    Revoked --> [*]
```

## 08 - Validation

Run a 30–90 day trial in observation mode. Freeze a dated baseline and introduce candidate sources one at a time. Review a stratified sample of matches and non-matches; include known benign controls. Compare all feeds on the same telemetry and window.

| KPI | Definition / caution |
|---|---|
| Precision | TP / (TP + FP), using reviewed alerts; report unknowns separately. |
| False-positive rate | FP / (FP + TN) on a labeled benign/negative test population. Not 1 − precision. |
| Recall | TP / (TP + FN), only with a credible ground-truth positive set. |
| Publication latency | Publication time minus observation time; report median and p95. |
| Stale fraction | Expired or no-longer-valid indicators divided by assessed indicators; report missing dates. |
| Incremental yield | Confirmed detections uniquely added beyond the baseline. |
| Correction latency | Time from validation of a correction to removal from active matching. |
| Metadata coverage | Fraction with provenance, role, dates, status and license fields. |
| Operational cost | Storage, ingestion, analyst time and cost per confirmed finding. |

**Example:** Feed A adds 80,000 indicators and 120 alerts; 6 are confirmed and 4 are unique. Feed B adds 2,000 indicators and 12 alerts; 8 are confirmed and 6 are unique. B is a stronger incremental candidate in this fictional trial, even though its catalogue is smaller. Actual precision requires all relevant alerts to be labeled or a documented sampling method.

### Adoption checklist

- [ ] Define threats and telemetry before selecting sources.
- [ ] Confirm legal access and redistribution terms.
- [ ] Record first seen, last malicious seen, published and ingested timestamps separately.
- [ ] Keep source, confidence and independent evidence traceable.
- [ ] Test stale indicators, shared infrastructure and false-positive controls.
- [ ] Measure incremental yield and resource cost.
- [ ] Review expiry and correction behavior; never silently renew old indicators.
- [ ] Keep behavior rules and vulnerability intelligence distinct from IOC matching.

## 09 - References

### Research foundations

1. Iklody et al. (2018), [Decaying Indicators of Compromise](https://arxiv.org/abs/1803.11052). MISP base scores, source confidence, sightings and type-specific decay.
2. Tostes et al. (2023), [Learning When to Say Goodbye](https://arxiv.org/abs/2307.16852). Trace-driven retention trade-offs. The study reports 5,789 indicators with sightings and approximately 14 million total indicators over a 724-day trace; this is one enterprise dataset, not a universal hit rate.
3. Kodituwakku et al. (2024), [Investigating the Temporal Dynamics of Cyber Threat Intelligence](https://arxiv.org/abs/2412.19086). Publication timing varies across threats and over their lifecycles.
4. Kumar et al. (2023), [Leveraging Semantic Relationships to Prioritise Indicators of Compromise](https://arxiv.org/abs/2305.04102). Contextual relationships and domain-specific prioritization; study focused on additive manufacturing.
5. [Quality Evaluation of Cyber Threat Intelligence Feeds](https://research.tudelft.nl/en/publications/quality-evaluation-of-cyber-threat-intelligence-feeds/), ACNS 2020. Evaluation of 24 open-source feeds over different windows; highlights latency and collateral impact. Historical findings do not establish today's provider rankings.

### Current documentation and discovery

- [ThreatFox API](https://threatfox.abuse.ch/api/) · [expiration and exports](https://threatfox.abuse.ch/export)
- [URLhaus API](https://urlhaus.abuse.ch/api/) · [abuse.ch unified API reference](https://abusech-docs.spamhaus.com/api-reference)
- [Awesome IOCs](https://github.com/sroberts/awesome-iocs) · [MISP feed catalogue](https://www.misp-project.org/feeds/) · [Awesome Threat Intelligence](https://github.com/hslatman/awesome-threat-intelligence)
- [Phishunt project](https://github.com/0xDanielLopez/phishunt-feed) · [IntelOwl integration proposal](https://github.com/intelowlproject/IntelOwl/issues/4045)
- [ThreatCluster feed formats](https://threatcluster.io/formats) · [Infoblox repository](https://github.com/infobloxopen/threat-intelligence)
- [offensive.agency API](https://www.offensive.agency/api) · [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds)
- [OpenCTI ransomware.live integration issue](https://github.com/OpenCTI-Platform/connectors/issues/6911)
- [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html) · [MISP standards](https://www.misp-standard.org/)

---

**Editorial note:** This is a defensive planning guide, not a live benchmark. Scores, half-lives, thresholds, examples and priority tiers are proposed policy choices. No bulk feeds were downloaded or replayed against production telemetry for this edition. The catalogue includes leads that need fresh verification, explicitly marked C or Watch. Early 2027 is the planning horizon rather than a claim about events that have not occurred.

Companion: [`source-catalog.csv`](source-catalog.csv) - spreadsheet-ready source inventory.

<div align="center">

**Collect less noise. Preserve more evidence. Detect what matters.**

</div>
