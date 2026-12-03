# ADR-0016: Report paths found by --dirs in --pdf and --compliance

## Status

Accepted

## Date

2026-12-03

## Context

`--dirs URL` ([ADR-0012](0012-discover-web-directories-with-a-rate-limited-opt-in-scanner-built-on-requests.md)) finds paths such as `/.git/HEAD`, `/backup.zip` or `/phpmyadmin/` and prints them as JSON. ADR-0012 left them out of `--pdf` and `--compliance` in the first version. A pentest deliverable is the PDF, and an exposed `.env` or `.git/` is often the most serious finding on a web host, so leaving it out of the report undersells the scan.

How things work today:

- **`--dirs` is its own mode.** `main.py` runs DNS, the web dashboard, S3, `--dirs` or a network scan, one per run. `--pdf` and `--compliance` are only read by the network scan, so `--dirs URL --pdf` silently ignores `--pdf`.
- **The PDF and the compliance mapper take network findings.** `PDFReporter(metadata, findings)` and `ComplianceMapper(findings)` take a list of `Finding` (host, port, service, CVEs). The mapper raises a control when evidence matches a rule: an open port, an unencrypted service, a critical or high CVE. Each framework is a dict from rule key to control text, and each control is raised once, with the first matching evidence.
- **A found path isn't necessarily exposed.** ADR-0012 reports any status other than 404 that differs from the server's answer for a missing page: commonly a `200`, a `401` or `403` (the server protects the path), or a `301`/`302` (not followed), but also `405`, `5xx` and others. A `PathFinding` holds the full URL, status, body length and `Location`.
- **The soft-404 check can be missing.** It compares each answer with two requests for random paths. If both fail, there's nothing to compare with, and every non-404 answer is reported as found.
- **Errors don't stop the report.** `DirectoryReport.errors` collects single connection failures, paths skipped after repeated throttling, and the scan stopping after three connection errors in a row. Any error makes `--dirs` exit 1.

## Decision Drivers

- A user who asks for `--pdf` or `--compliance` with `--dirs` gets them, rather than having the flag ignored.
- A compliance control is raised only by evidence that supports it: something was served that shouldn't be.
- No extra traffic to the target beyond what `--dirs` already sends.
- The rule that decides which paths matter is pure, exact enough to test, and works for `--wordlist` entries, not only the built-in list.
- Values that come from the target server can't forge or garble the report.

## Options Considered

### Option 1: `--pdf` and `--compliance` work in the `--dirs` mode

`--dirs URL --pdf` writes a PDF about that URL, and `--dirs URL --compliance` maps its paths to controls. A network scan and a path scan stay separate runs, each with its own report.

- **Good:**
  - Smallest change: the existing flags start working in one more mode.
  - Each report has one target, an IP range or a URL, so its title and file name stay meaningful.
  - No new orchestration, and no traffic beyond the `--dirs` run itself.
- **Bad:** A host's network scan and its path scan produce two PDFs.

### Option 2: One run for a network scan and a path scan

Allow `--target 10.0.0.5 --dirs http://10.0.0.5/ --pdf` and write one combined report.

- **Good:** One PDF per engagement.
- **Bad:**
  - The modes stop being exclusive, so every flag combination needs a rule: which of `--ai`, `--cve` and `--exploit` apply to which part, and which target names the report.
  - Nothing ties the URL to the scanned range. A report could combine a range with an unrelated host.

### Option 3: Run path discovery against every web service a network scan finds

`--target 10.0.0.0/24 --dirs` would scan each HTTP port found.

- **Bad:**
  - It multiplies the traffic ADR-0012 limits: a wordlist pass for every web port on every host.
  - It sends requests to hosts the user didn't name as URLs, against ADR-0012's "requests stay on the host the user named".

## Decision

We will use **Option 1**: `--pdf` and `--compliance` work with `--dirs`, on that run's paths. Option 2 makes the modes interact only to save the user a second report file. Option 3 breaks ADR-0012's traffic and scope rules.

**Which paths count for compliance.** A path raises a control only if all of these hold:

- it answered **2xx**, so the server returned it to an anonymous request. A `401` or `403` means the protection works, and a `3xx` points somewhere Anansi didn't follow;
- its body wasn't empty. A server that runs a script such as `config.php` usually returns an empty page, which exposes nothing;
- the soft-404 baseline was fetched. Without it, Anansi can't tell a real page from the server's answer for any path. The PDF and the compliance output say why no path controls were raised.

Every found path is still listed in the PDF with its status.

**The classifier.** A pure function takes the scanned URL and a found path's URL, and returns `exposed_data`, `exposed_function` or nothing. It works on the part of the path below the scanned URL, after removing any `?query` or `#fragment` and a trailing `/`, and compares case-insensitively. The lists are exhaustive: a name not listed matches nothing.

| Rule key | Matches when | Names |
|---|---|---|
| `exposed_data` | any segment is a version-control directory | `.git`, `.svn`, `.hg`, `.bzr` |
| `exposed_data` | the last segment is a secrets or configuration file | `.env`, `.htpasswd`, `web.config`, `config.json`, `config.yml`, `config.yaml`, `settings.py`, `config.php` |
| `exposed_data` | the last segment ends with a backup or dump suffix | `.sql`, `.bak`, `.old`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.7z`, `.rar` |
| `exposed_function` | the last segment is a debug or status page | `phpinfo.php`, `info.php`, `server-status`, `server-info`, `debug`, `actuator` |
| `exposed_function` | the last segment is an admin interface | `admin`, `administrator`, `phpmyadmin`, `adminer.php`, `manager`, `console`, `wp-admin`, `cpanel`, `jenkins` |

Names match whole segments, so `wp-admin` doesn't match `admin`. Suffixes match the end of the last segment, so `.env.bak` and `db.tar.gz` match. Login pages (`login`, `signin`) aren't listed, because they are meant to be public. Each list is a constant, so adding a name is a one-line change with a test.

**Controls.** Each framework gains the two rule keys, next to the existing ones:

| Rule key | PCI DSS v4.0.1 | HIPAA | NIST SP 800-53 Rev. 5 |
|---|---|---|---|
| `exposed_function` | 2.2.4: only necessary services, protocols, daemons and functions are enabled, and all unnecessary functionality is removed or disabled | § 164.312(a)(1): access control | CM-7: least functionality |
| `exposed_data` | 7.3.3: the access control system is set to "deny all" by default | § 164.312(a)(1): access control | AC-3: access enforcement |

The review of this ADR checked each reference against the standard's published text.

**Evidence.** For the two new keys, the evidence lists every matching path, up to five, then "and N more", for example `https://shop.example/.env (200, 1,204 bytes); https://shop.example/db.sql (200, 52,880 bytes)`. The existing rule keys keep their first-match evidence.

**Values from the server.** URLs and `Location` headers come from the target or from the user's wordlist. In the PDF and in compliance evidence they are plain text, never links. Control characters and Unicode bidirectional formatting characters are replaced with a visible escape such as `\x0a` or `\u202e`, so they can't start a new line or reorder text. Each value is cut to 200 characters with an ellipsis.

**The PDF.** For a `--dirs` run, the report's target is the URL and the file is named with `report_filename(url)`. A "Web paths" section takes the place of the network findings section, and lists each found path with its status, length and, for redirects, its `Location`. The compliance section follows, as for a network scan.

**Errors.** If the scan reported errors, the PDF and the compliance output list them, and the run exits 1 after writing them, as `--s3` does.

**Contracts.** The shared classes change by addition only, so existing calls keep working:

| Piece | Change |
|---|---|
| `domain/` | A new pure classifier, as above. |
| `modules/dir_scan.py` | `DirectoryReport` gains `baseline: bool`, true when at least one baseline request was answered. |
| `modules/compliance.py` | `ComplianceMapper` gains a keyword-only `paths: Sequence[PathFinding] = ()` and the scanned URL. It evaluates the two new keys from those paths. The caller passes no paths when the baseline is missing. |
| `modules/reporting_pdf.py` | `PDFReporter` gains a keyword-only `paths: Sequence[PathFinding] = ()` and a list of errors to show. With paths and no network findings, it writes "Web paths" instead of the network findings section. |
| `main.py` | `_discover_paths` runs `--compliance` and `--pdf` on the report, as `_scan_network` does. |

```mermaid
flowchart TD
    DIRS["--dirs URL"] --> SCAN["DirectoryScanner<br/>(ADR-0012)"]
    SCAN --> REPORT["Found paths, errors,<br/>baseline fetched?"]
    REPORT --> JSON["Print JSON<br/>(as today)"]
    REPORT --> CLASS["2xx, non-empty, with a baseline:<br/>classify by name (pure)"]
    CLASS --> MAP["--compliance:<br/>exposed_data,<br/>exposed_function"]
    REPORT --> PDF["--pdf: Web paths section"]
    MAP --> PDF
```

## Consequences

### Positive

- An exposed `.env`, `.git/` or backup appears in the PDF and as a compliance finding, where a reader of the deliverable sees it.
- `--pdf` and `--compliance` no longer do nothing when used with `--dirs`.
- No extra requests: reports are built from what the scan already found.

### Negative / Trade-offs

- A network scan and a path scan of the same host still give two PDFs.
- The classifier only knows names. A `200` for `/admin/` that is really a login page still raises `exposed_function`. The evidence shows the status and length so a reader can judge.
- A sensitive file under a name not on the lists raises no control, though it's still listed in the PDF.
- With no soft-404 baseline, a `--dirs` run raises no path controls at all, even for real exposures.

### Risks

- The control mapping is a judgement, and a reviewer or assessor may map these findings differently.
- A soft-404 page that differs from the baseline by more than the margin still appears as a 2xx and can raise a control. The evidence's length lets a reader spot a page the size of the server's error page.

## Links

- [ADR-0012](0012-discover-web-directories-with-a-rate-limited-opt-in-scanner-built-on-requests.md): `--dirs`, and leaving reports out of its first version
- [ADR-0003](0003-model-scan-results-as-typed-finding-records.md): typed finding records
- `ROADMAP.md`, Recommended Next Step 2: directory discovery follow-ups
- [PCI DSS v4.0.1](https://www.pcisecuritystandards.org/document_library/), [HIPAA Security Rule, 45 CFR 164.312](https://www.law.cornell.edu/cfr/text/45/164.312), [NIST SP 800-53 Rev. 5 CM-7](https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/) and [AC-3](https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-3/)
