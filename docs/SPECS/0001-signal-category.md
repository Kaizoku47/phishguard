# Spec: Signal categories for the Detection Findings card

Status: implemented 2026-12-10 (see architecture record §20 and roadmap R-39).
Author: session of 2026-12-09.
Scope: backend `app/services/analysis/signals.py`, `app/api/v1/analysis.py`,
frontend `src/api/types.ts`, `src/components/report/ReportSections.tsx`, and the
footer note of the Detection Findings card.

## Problem

The footer note of the Detection Findings card says:

> "Category, source rule identifier and timestamp are not returned per signal by
> the report endpoint."

The card cannot group or filter its findings, and the analyst cannot tell an
authentication problem from a link problem without reading every reason string.

## What already exists (verified in code)

- `Signal` is a dataclass with exactly `id, severity, contribution, reason,
  evaluated` (`signals.py` ~302). Its `as_dict()` emits those five keys.
- Signals are stored as JSONB in `analysis_results.signals`
  (`analysis_result.py` ~88). There is no relational signals table, so adding
  keys needs **no migration**.
- The report endpoint maps each stored dict with `SignalSchema(**item)`
  (`analysis.py` ~163). `SignalSchema` has no `extra="forbid"`, so old rows
  without the new key deserialize cleanly as `None`.
- The signal id is already stored and already rendered (the mono `finding-id`
  line in the table), so the "source rule identifier" half of the note is
  actually solved — only **category** and **timestamp** remain.
- There are 28 `Signal(...)` construction sites in `signals.py`. Editing each
  one to pass a category is the wrong shape: it scatters one fact across 28
  places.

## Design

### 1. One category table, zero construction-site edits

Add to `signals.py`, next to `SIGNAL_WEIGHTS`:

```python
SIGNAL_CATEGORY: dict[str, str] = {
    "reply_to_mismatch": "sender",
    "lookalike_sender_domain": "sender",
    "free_mail_sender": "sender",
    "display_name_brand_mismatch": "sender",
    "auth_results_unverifiable": "authentication",
    "dmarc_fail": "authentication",
    "spf_fail": "authentication",
    "dkim_fail": "authentication",
    "auth_results_verified": "authentication",
    "link_host_count": "url",
    "url_credential_scheme": "url",
    "url_credential_path": "url",
    "url_ip_literal": "url",
    "url_shortener": "url",
    "url_reputation_hit": "url",
    "punycode_host": "url",
    "suspicious_tld": "url",
    "deceptive_domain_keyword": "url",
    "anchor_text_brand_mismatch": "url",
    "attachment_type_mismatch": "attachment",
    "archive_attachment": "attachment",
    "attachment_risky_extension": "attachment",
    "html_form_count": "content",
    "missing_date": "content",
    "newly_registered_domain": "domain",
    "recently_registered_domain": "domain",
    "benign_list_unsubscribe": "benign",
    "benign_domain_whitelisted": "benign",
}

DEFAULT_CATEGORY = "other"
```

Category values: `sender`, `authentication`, `url`, `attachment`, `content`,
`domain`, `benign`, `other`. Seven buckets is the ceiling; more and the filter
row becomes noise.

`Signal.category` becomes a computed property:

```python
@property
def category(self) -> str:
    return SIGNAL_CATEGORY.get(self.id, DEFAULT_CATEGORY)
```

`as_dict()` gains `"category": self.category`. Any future signal id that is
missing from the table falls back to `other` instead of raising, so a new rule
can ship before its category is filed.

Why a table and not a constructor argument: the id already uniquely identifies
the rule, so category is a function of the id. A second argument that must be
kept in sync with the first is a future bug; a lookup table is one place to
review.

### 2. Timestamp: resolved at report level, not per signal

Every signal in a report is computed in one evaluation pass, so per-signal
timestamps would be 28 copies of the same instant. Storing them would also break
a property the schema documents: the score is reproducible from the same bytes
and the same `engine_version`. A timestamp inside `signals` makes the stored
JSONB different on every re-run of identical input.

So: **do not add per-signal timestamps.** The report response already returns
`created_at` for the analysis row. The footer note changes to say that all
signals were recorded at that time:

> "All findings in this report were recorded at the analysis time shown above.
> Category and rule identifier come from the deterministic engine; severity and
> point values are exactly what the backend recorded."

This is a deliberate rejection, not a deferral: if signals ever gain per-rule
evaluation times (for example, a rule that polls later), that is a schema
change with its own spec.

### 3. Response schema

`SignalSchema` gains one optional field:

```python
category: str | None = None
```

Optional-with-None keeps old rows (which lack the key) deserializing. New rows
always carry it. No migration, no backfill script: rows re-acquire categories
the next time the message is analyzed, which is acceptable because analysis is
re-runnable and the card treats a missing category as "no filter".

### 4. Frontend

`src/api/types.ts` `Signal` gains `category?: string | null`.

`DetectionFindingsSection` gets a filter row above the table: one chip per
category present in the current signal set, `other` last, plus "All". Default
selection "All", so the default view is unchanged. Clicking a chip filters the
rows; the counts come from the rendered set, not a second request.

The finding cell gains the category next to the rule id:

```
Authentication cannot be verified
auth_results_unverifiable · authentication
```

Both on the existing `finding-id` line, muted, so the row keeps its two-line
shape.

## Tests

Backend (`tests/`):

1. Every id in `SIGNAL_WEIGHTS` has an entry in `SIGNAL_CATEGORY`. This is the
   invariant that keeps the table from rotting; it fails when someone adds a
   signal without filing a category.
2. `as_dict()` includes `category` and it matches the lookup for a sample of
   ids, including one that hits `DEFAULT_CATEGORY`.
3. `GET /report` returns `category` for new rows and `null` for a row whose
   stored JSONB predates the field (write a row with the five old keys by hand
   and assert the endpoint still returns 200).

Frontend (`ReportSections.test.tsx`):

4. Renders one chip per distinct category, "All" first and active by default.
5. Clicking a chip shows only that category's rows and the row count updates.
6. A signal without `category` (old report payload) still renders and lands in
   no chip; the table shows it under "All".

## Rejection notes

- **Migration / backfill**: rejected. JSONB needs none, and a backfill would
  rewrite stored evidence. Categories are a property of the rule, derivable at
  read time.
- **Category as constructor argument**: rejected for the 28-site scatter
  described above.
- **Per-signal timestamps**: rejected for determinism and redundancy (section 2).
- **Sub-second filter UI (dropdown)**: rejected; chips are readable at a glance
  and there are at most seven.

## Effort

Backend: one table + one property + one schema field + 3 tests. Frontend:
filter row + one test file. Estimate: half a day including tests.

## After it ships

Update the Detection Findings footer note (the sentence this spec exists to
remove), and add a dated record to `docs/ARCHITECTURE.md` because the stored
signal shape changes.
