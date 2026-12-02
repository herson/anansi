# ADR-0015: List scanned targets on the dashboard, each linking to its latest scan

## Status

Accepted

## Date

2026-12-01

## Context

The dashboard's "Status over time" charts ([ADR-0014](0014-show-status-over-time-as-server-rendered-svg-line-charts.md)) follow one target: the one the latest completed scan belongs to. Someone who schedules nightly scans of `10.0.0.0/24` and `192.168.1.0/24` sees only whichever ran last. ADR-0014 lists this as a trade-off, and the next step of `ROADMAP.md` item 3 is choosing another target's series.

Part of this already exists. Each scan has a page at `/scans/{id}` that shows its findings, the changes since the comparable scan before it, and the charts up to it. A target's latest scan page shows that target's status over time whenever ADR-0014's rules allow a chart: the scan has recorded options and at least one earlier comparable scan. Otherwise the page says why there's nothing to compare. What's missing is a way to find that page: the history table shows only the last 10 scans, so a target scanned less often drops out of it.

Constraints:

- **Strict CSP and little JavaScript** ([ADR-0002](0002-serve-dashboard-styles-and-scripts-from-the-app-with-a-strict-csp.md)). The page is server-rendered, and `app.js` only runs the scan form.
- **No hand-rolled interactive widgets.** Any control must be a native element.
- **"Same target" is a network, not a string.** ADR-0013's `same_network` treats `10.0.0.0/24` and `10.0.0.7/24` as one target. Grouping by the stored text would split them.
- **A series is the latest scan plus the earlier scans comparable with it** (same network, nmap arguments and CVE lookup setting). A target whose scans ran in different ways has more than one series. The latest one is what the target looks like now.
- **Every stored target is an IP or CIDR.** Scans are only created by the web app (`run_scan_background`), after `validate_target` accepts the target, from both `POST /scan` and schedules. The CLI doesn't write to the database.

## Decision Drivers

- Any scanned target's latest scan, and the charts it has, are at most two clicks from the dashboard.
- No new JavaScript, and no new interactive control if a link will do.
- Reuse the scan page, so a target's view is not built twice.
- The grouping of scans by target is pure and unit-tested.

## Options Considered

### Option 1: A "Targets" list whose rows link to each target's latest scan page

A new card on the dashboard lists every scanned target, one row per network, with a link to its latest completed scan's page. That page shows the target's findings, changes and, where ADR-0014 allows, its charts.

- **Good:**
  - Nothing new to render: the scan page is the per-target view, so the charts, changes and findings stay consistent.
  - Plain links in a table, so there's no control and no JavaScript.
  - The dashboard stays about the latest scan, so its findings, changes and charts always describe the same scan.
- **Bad:**
  - Seeing another target's charts means leaving the dashboard for a scan page.
  - Only each target's latest series is linked. Older series, from scans that ran a different way, are reached through those scans' pages.

### Option 2: A target picker on the dashboard

A native `<form method="get">` with a `<select name="target">` and a submit button. `/?target=10.0.0.0/24` draws that target's changes and charts on the dashboard.

- **Good:** The charts change in place, and the URL can be bookmarked.
- **Bad:**
  - The dashboard's "Latest scan results" would describe one scan while its changes and charts describe another target, unless the results follow the picker too, which makes the dashboard a second scan page.
  - A free-text query parameter becomes input to validate and match against stored targets.
  - A `<select>` needs a submit button to work without JavaScript. Submitting on change would mean new script and a focus-moving control that keyboard users don't expect.

### Option 3: Charts for every target on the dashboard at once

Draw one pair of charts per target.

- **Bad:** The page grows with every target, and loading it parses up to 30 stored scans per target. It doesn't scale past a handful of targets.

## Decision

We will use **Option 1**: a "Targets" card on the dashboard, with each row linking to the target's latest completed scan. Option 2 would build a second per-target view and add a query parameter to validate, only to keep the charts on the dashboard.

**Grouping.** A new pure `network_key(target)` returns the normalised `ip_network(target, strict=False)`, or the raw text if it doesn't parse. `same_network` is rewritten to compare keys, so the two can't disagree. Completed scans are grouped in a dict by key, in one pass.

**Latest.** A target's latest scan is its completed scan with the highest id, as on the dashboard and in ADR-0014. Failed and running scans are left out. A target with no completed scan isn't listed, because it has nothing to show.

**Rows.** Ordered by latest scan id, newest first. Columns:

- **Target:** the target as its latest scan wrote it, as a link to that scan's page, for example `<a href="/scans/42">10.0.0.0/24</a>`. The link text names the target, so a list of the page's links reads meaningfully.
- **Completed scans:** every completed scan of that network, whatever its options. This isn't the number of points on the chart, which counts only scans comparable with the latest.
- **Last scanned:** the latest scan's `completed_at`, in a `<time datetime>` element.

**Markup.** A `<section aria-labelledby>` with an `<h2>`, and a table with `<th scope="col">` headers, like the history card. No new CSS.

**Where it shows.** Between the status charts and the scan history.

**Code, by layer.**

| Layer | Piece |
|---|---|
| `domain/changes.py` | `network_key`, and `same_network` rewritten to use it. |
| `domain/` | A pure function takes typed completed-scan records (id, target, completed_at) and returns one summary per target: latest scan id, target text, scan count, last completed. |
| `modules/database.py` | A query returning `id`, `target` and `completed_at` for every completed scan, without the results blob. |
| `modules/scan_changes.py` | A function that reads that query and calls the domain function. The module's docstring widens from comparable scans to the dashboard's views of stored scans. |
| Template | The Targets card. |

```mermaid
flowchart TD
    DB["scans table:<br/>completed scans<br/>(id, target, completed_at)"] --> GROUP["Group by network_key<br/>(pure, one pass)"]
    GROUP --> ROWS["One row per target:<br/>latest scan, count,<br/>last scanned"]
    ROWS --> CARD["Dashboard 'Targets' card"]
    CARD -->|link| PAGE["/scans/{latest id}:<br/>findings, changes,<br/>status over time"]
```

## Consequences

### Positive

- Every target's latest scan is two clicks away, however rarely it's scanned, and so are its charts when it has them.
- No new control, JavaScript or CSS, and the per-target view stays in one place.
- The grouping is unit-tested without a database, and `same_network` and the grouping share one definition of a network.

### Negative / Trade-offs

- Another target's charts open on a separate page, not on the dashboard.
- Only each target's latest series is linked. If the latest scan has no chart, because it ran differently from the scans before it or was saved before scans recorded their options, its page explains why. Older series are reached from older scans' pages.
- The "Completed scans" count can be larger than the chart's number of points, because it counts every series.
- Each dashboard load reads one small row per completed scan to build the list.

### Risks

- The list grows with every target ever scanned. If that gets long, it can be capped to the most recently scanned targets.
- Overlapping networks, such as `10.0.0.0/24` and `10.0.0.0/16`, are different targets and get separate rows, as in ADR-0013.

## Links

- [ADR-0014](0014-show-status-over-time-as-server-rendered-svg-line-charts.md): status-over-time charts and the "only one series" trade-off
- [ADR-0013](0013-report-changes-between-a-scan-and-the-previous-comparable-scan-of-the-same-target.md): comparable scans and `same_network`
- [ADR-0002](0002-serve-dashboard-styles-and-scripts-from-the-app-with-a-strict-csp.md): the dashboard's CSP
- `ROADMAP.md` item 3: "Changes between scans" and its next steps
