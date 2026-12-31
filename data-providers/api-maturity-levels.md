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

The most mature sources also answer:

> **Give me this one element, from its id.**

With both, the connector can find the ids of what changed after D, then
fetch each element on its own: a better separation of concerns and better
retries, at the element level. This is the highest level, and the one a
`StixDataProvider` needs. Whether the listing returns the ids only or the
full elements does not change the level, only the cost: listing full
elements to read their ids downloads each element twice.

## The levels at a glance

| level | name | one-line description (as written in the files) |
|---|---|---|
| 0 | bulk data | Bulk data: the source only gives the whole dataset, with no way to fetch one element by its id or to list what changed after a date |
| 1 | retrieve single elements | Retrieve single elements: one element can be fetched by its id, but what changed after a date cannot be listed |
| 2 | retrieve full elements updated after a given date | Retrieve full elements updated after a given date: no update is missed, lookup by id not required |
| 3 | retrieve elements by id and find the ids of elements updated after a given date | Retrieve elements by id and find the ids of elements updated after a given date: no update is missed, a StixDataProvider can be implemented |

The level is the **highest** one whose conditions are met. Level 2 does not
require level 1: a listing that returns full elements already gives the data.

**Older analyses.** Level 3 used to require a listing of ids only. An
`api-maturity.yml` written before that rule changed may grade level 2 a
stream that lists full elements and has a lookup by id, which is level 3
now. Such files have no `lookup_id_field` and no
`need_to_poll_full_payload_to_get_ids`; re-grade the stream before relying on
its level.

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
usually page by page, and that date filter does not miss updates, but one
element cannot be fetched again by an id found in the listing (otherwise the
stream is level 3).

**What it allows.** Each run asks "everything changed since my last run" and
gets the data directly. The connector only has to remember the date of its
last run (the cursor).

**How to recognize it.**
`GET /cves?lastModStartDate=2026-12-01T00:00:00Z` returning full records.

**Typical sources.** Sources whose listing is the only way to read an
element: a changes feed filtered on the update date with no per-element
endpoint. Many sources that also offer a lookup by id (NVD, AlienVault OTX,
CrowdStrike actors and reports) are level 3, see below.

## Level 3: retrieve elements by id and find the ids of elements updated after a given date

**Meaning.** Two questions, both answered yes:

1. **Can one element be fetched by an id?** Whatever that id is: the record
   id, a slug, a name, a hash. Only the source decides which value its lookup
   takes.
2. **Can the elements changed after a date be listed, without missing
   updates, and does each listed result carry that id?** The listing may
   return the ids only, a trimmed payload or the full elements: what matters
   is that the id the lookup takes can be read from every result.

A source that lists ids but cannot return an element by its id is level 2 at
most, since the data can then only come with the listing itself. A source with
both a listing and a lookup, whose listed results do not carry the value the
lookup takes, is level 2 at most too.

**What it allows.** A `StixDataProvider` can be implemented: `poll_new_ids`
reads the ids from the listing, `extract` fetches one element by its id. The
two concerns are separated, so each element can be retried, parallelized or
replayed on its own. The data providers design described in `README.md`
follows from this level.

**How to recognize it.**
- Ids only: `GET /queries/vulnerabilities?filter=updated_timestamp:>'2026-12-01'`
  returns ids, then `GET /entities/vulnerabilities?ids=a,b,c` returns the
  elements.
- Full elements: `GET /collections?filter=collection_type:report
  last_modification_date:2026-12-01+` returns full reports, each with its
  `id`, then `GET /collections/{id}` returns one report.

**What it costs.** When the listing returns full elements, the poll downloads
each element only to read its id, and `extract` downloads it again: twice the
data, and one more call per element when the lookup takes one id at a time.
The qualifier `need_to_poll_full_payload_to_get_ids` records this cost (see
"Qualifiers"). Listing ids only is cheaper, but it does not change the level.

**Typical sources.** CrowdStrike vulnerabilities (`QueryVulnerabilities` +
`GetVulnerabilities`, ids only), Google Threat Intelligence collections
(`GET /collections` + `GET /collections/{id}`, full elements).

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
| `need_to_poll_full_payload_to_get_ids` | level 3 only: `true` when the ids changed after D can only be found by listing full elements, so each element is downloaded twice (once in the poll, once in `extract`); `false` when the listing returns ids only, or a documented parameter trims it to a few fields; `unknown` when such a parameter is not confirmed (seen only in an example); `null` below level 3 |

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
      level_description: "Retrieve elements by id and find the ids of elements updated after a given date: ..."
      lookup_id_field:           # level 3 only: field of a listed result holding the value the lookup takes
        field: id
        ref: "https://docs.example.com/api#list-reports"
    gap: |                       # how to go from used to available
      ...
summary:
  min_used_level: 0              # weakest stream
  max_used_level: 3              # strongest stream
  streams_with_gap: [report]
```
