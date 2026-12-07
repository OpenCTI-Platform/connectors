# API maturity levels

This document explains the API maturity levels recorded in the
`data-providers/external-import/<connector-name>/api-maturity.yml` files,
written by the `api-maturity-analyst` agent. It is meant for readers new to
the subject. The agent's own instructions are in
`.claude/agents/api-maturity-analyst.md`.

## The question behind the levels

An external-import connector regularly brings data from a source (a vendor
API, a feed, a bucket) into OpenCTI. On every run it must answer:

> **What changed at the source since my last run?**

The easier the source makes that question, the simpler, cheaper and more
reliable the connector is. The maturity level measures how well the source
can answer:

> **Give me every element that changed after date D.**

"Every" matters: new elements **and** elements updated after they were first
published (a report revised, an indicator revoked, a CVSS score changed).

The most mature sources go one step further:

> **Give me only the ids of the elements that changed after date D, so I can
> retrieve them separately.**

This is the highest level of maturity because it gives a better separation
of concerns and better retries: I know exactly what I can download, and I
can handle errors and retry at the element level.

## The levels at a glance

| level | name | one-line description (as written in the files) |
|---|---|---|
| 0 | bulk data | Bulk data: the source only gives the whole dataset, with no way to fetch one element by its id or to list what changed after a date |
| 1 | retrieve single elements | Retrieve single elements: one element can be fetched by its id, but what changed after a date cannot be listed |
| 2 | retrieve full elements updated after a given date | Retrieve full elements updated after a given date: no update is missed, lookup by id not required |
| 3 | retrieve only ids of elements updated after a given date and retrieve elements by ids | Retrieve only ids of elements updated after a given date and retrieve elements by ids: no update is missed |

The level is the **highest** one whose conditions are met. Level 2 does not
require level 1: a listing that returns full elements already gives the data.

## Level 0: bulk data

**Meaning.** The source only offers the whole dataset (or a window of it),
with no way to ask for one element or for what changed.

**What it forces the connector to do.** Download everything on every run
and work out on its own side what is new, by comparing with what it saw
before, or by re-importing everything and letting OpenCTI deduplicate.
Updates and removals are hard or impossible to detect.

**How to recognize it.**
- `GET https://example.org/list.txt` returns the full list every time.
- A daily file `.../2026-12-06.txt`, without any id per entry.
- A queue that hands out the next batch and forgets it once acknowledged.

Files published one per period (a daily list, an hourly package) are level
0 too, even though the connector can fetch "the files after D": what it gets
depends on **when** it asks. A file published late, rewritten or removed after
a while is missed by a run made at another time, so it is not a reliable
"changed after D".

**Typical sources.** Public IOC lists (vxvault), rule archives (YARA
master files), daily domain lists (red-flag-domains), destructive queues
(cybersixgill darkfeed).

## Level 1: retrieve single elements

**Meaning.** Each element has an id given by the source, and the source can
return one element from its id. It cannot say which elements changed after a
date.

**What it allows.** Refetching a known element to get its latest version,
fetching the details of an element seen elsewhere. Finding *new* elements
still requires a full scan or a workaround.

**How to recognize it.** `GET /reports/{id}` exists, but the listing has no
"since" filter (or only one that misses updates, see "Complete filter").

**Typical sources.** Object stores without a date filter (S3: `GetObject` by
key, `ListObjectsV2` has no date filter).

## Level 2: retrieve full elements updated after a given date

**Meaning.** The source lists the **full** elements changed after a date,
usually page by page, and that date filter does not miss updates.

**What it allows.** Each run asks "everything changed since my last run" and
gets the data directly. The connector only has to remember the date of its
last run (the cursor).

**How to recognize it.**
`GET /cves?lastModStartDate=2026-12-01T00:00:00Z` returning full records.

**Typical sources.** NVD CVE/CPE APIs (`lastModStartDate`), AlienVault OTX
pulses (`modified_since`), CrowdStrike actors and reports
(`last_modified_date`).

## Level 3: retrieve only ids of elements updated after a given date and retrieve elements by ids

**Meaning.** The source lists only the **ids** of the elements changed after
a date (without missing updates), **and** returns each element from its id.
Both are needed: a source that lists ids but cannot return an element by its
id is de facto level 2 at most, since the data can then only come with the
listing itself.

**What it allows.** Separating two concerns: a cheap listing of what
changed, then one fetch per element, which can be retried, parallelized or
replayed one element at a time. The data providers design described in
`README.md` follows from this level: it splits "which ids changed" from
"fetch this id" because the most mature sources already work that way.

**How to recognize it.**
`GET /queries/vulnerabilities?filter=updated_timestamp:>'2026-12-01'` returns
ids, then `GET /entities/vulnerabilities?ids=a,b,c` returns the elements.

**Typical sources.** CrowdStrike vulnerabilities (`QueryVulnerabilities` +
`GetVulnerabilities`).

## The complete filter

A listing "after date D" counts for levels 2 and 3 only when it cannot miss
an update. That depends on **which date** it filters on and on whether the
elements **change after publication**:

```
                          elements never change     elements change
  filter on creation date  complete                  NOT complete
  filter on update date    complete                  complete
```

Why a creation-date filter misses updates on elements that change:

```
  Jan 1   report R published
  Jan 2   poll "created after Jan 1" --> R imported         cursor = Jan 2
  Jan 5   R revised (10 new indicators)
  Jan 6   poll "created after Jan 2" --> R not returned (created Jan 1)
          OpenCTI keeps the Jan 1 version of R for good.
```

The filter does not have to be a date. A position marker or an opaque cursor
works the same way when it moves each time an element is updated (CrowdStrike
indicators use such a `_marker`).

A listing on the update date that also asks for "created after X" stays
complete when X is a setting the user can move back freely: it only narrows
the scope. When X is fixed in the code, updates of older elements are missed.

When nothing tells whether elements change (no "modified" or "version"
field, no documentation), the agent assumes they do: a creation-date filter
then does not count, and an open question is raised. A falsely high level
would hide data loss.

## What earns no credit

Some sources keep track of what the connector has read: a queue with
acknowledgements, a "commit" call, files deleted after reading. It avoids
duplicates, but it is a workaround for a source that cannot answer "changed
after D": the read position lives at the source, a lost run cannot be
replayed, and two consumers cannot share the source. It never raises the
level and is flagged with `stateful_workaround: true`.

## Used and available

Each stream is graded twice:

- **used**: what the connector does today, from its code.
- **available**: what the source offers, from its API documentation.

When `available` is higher than `used`, the `gap` field says what to change
in the connector to reach it (often a different filter or an extra call, with
no change needed from the vendor).

## Streams

A connector often imports several kinds of elements, each with its own
listing (for example actors, reports and indicators). Each is a **stream**,
graded separately, because each has its own way of finding what changed and
its own position to remember between runs. The
endpoints that only add details to an element already fetched (its PDF, its
related techniques) are listed as enrich endpoints and do not change the
level.

## Qualifiers

Facts recorded next to the level, which do not change it:

| qualifier | what it tells |
|---|---|
| `stateful_workaround` | the source keeps the read position (see "What earns no credit") |
| `cursor_kind` | what the connector remembers between runs: a date, an offset, an opaque token... |
| `natural_id` | whether elements carry an id from the source, or one must be made from their content |
| `batch_lookup` | several elements can be fetched by id in one call |
| `change_detection` | for downloaded files: how to tell the file changed without downloading it again, as offered by the source (`available`) and as used by the connector (`used`). See "Change detection" below |
| `result_cap` | a maximum number of results per query |
| `max_lookback` | how far back the date filter can go (e.g. 120 days) |

### Change detection

A level 0 source hands out a whole file. It can still say whether the file
changed since the last download, with standard HTTP headers:

```
  Run 1:  GET /rules.zip
          <-- 200 OK, ETag: "abc123"           the connector keeps "abc123"
  Run 2:  GET /rules.zip
          If-None-Match: "abc123"              "only if it changed"
          <-- 304 Not Modified, no body        nothing to download or import
```

`ETag` is a fingerprint of the file version; `Last-Modified` /
`If-Modified-Since` do the same with a date. This does not raise the level
(the file still has no ids and no "changed after D"), but it avoids
downloading and re-importing an unchanged file. The source decides what it
offers; the connector must send the header and keep the value between runs
to use it, so both are recorded.

## Reading an api-maturity.yml file

```yaml
streams:
  - name: report                 # the stream
    main_artefact: report        # what it imports (STIX type)
    record_mutability: mutable   # do elements change after publication?
    used:
      level: 2
      level_description: "Retrieve full elements updated after a given date: no update is missed, lookup by id not required"
    available:
      level: 3
      level_description: "Retrieve only ids of elements updated after a given date and retrieve elements by ids: ..."
    gap: |                       # how to go from used to available
      ...
summary:
  min_used_level: 0              # weakest stream
  max_used_level: 3              # strongest stream
  streams_with_gap: [report]
```
