# The code atlas

The atlas is a read-once layer between Phase 1 inventory and the Phase 3 chapter walk. The
inventory units record *where* things are; the atlas records *what is there*, verbatim, once, at
haiku rates, so that the units which would each have opened the same file cite it instead.

It is an optimisation. Nothing in the review's standard of evidence depends on it, and every rule
below is written so that a missing, stale or truncated atlas costs money rather than correctness.

## Why it exists

The first real run cost roughly 4M tokens on a 42k-line codebase, and a substantial part of that
bought the same bytes more than once, because the units could not see each other. Six of them
independently read the session-cookie file, five the upload handler, four the contact form, and
three each for three more artefacts. Every one of those reads happened at sonnet or opus rates, and
every one produced identical text.

Reading is transcription. `orchestration.md` already makes the argument for the scout tier: a match
is either at that line or it is not, and transcription does not improve with a larger model. The
same is true of a function body. The atlas applies the tiering rule to the reading itself.

**The atlas is not the artefact-ownership map, and it does not replace it.** They remove two
different kinds of duplication:

| Mechanism | Removes | Leaves |
|---|---|---|
| Artefact ownership | Duplicate *derivation* — six accounts of one cookie | Everyone still needs to see the code |
| The atlas | Duplicate *reading* — six pulls of the same 200 lines | Everyone still forms their own chapter judgement |

A unit that cites V07's account of the session cookie may still legitimately need to look at the
cookie's construction for its own chapter question — V03 wants `SameSite`, V09 wants what is inside
the signed payload. Ownership does not spare it the read; the atlas does.

## What the atlas may not contain

**No judgements.** The atlas is built by scout-tier units, and `orchestration.md` is explicit that a
scout may not produce a finding. The one-line note is a locator — what this function is and who
calls it — never an assessment. A note reading "no auth check here" is a finding, and it is worse
than the same claim in a scout's own file, because it arrives pre-loaded in the context of every
unit that cites the entry rather than being read as a claim someone made.

| Note | Verdict |
|---|---|
| `Admin gate: validates the bearer token, then checks user_roles.` | Locator. Fine. |
| `Called by all 14 *.functions.ts modules; see INV-routes.md.` | Locator. Fine. |
| `No ownership check — every caller can read any row.` | A finding. Not the atlas's to make. |
| `Looks safe.` | A judgement, and an unevidenced one. |

**No analysis, no summaries, no paraphrase of code.** An entry is source or it is not an entry. The
inventory files remain the place where per-unit facts live; the atlas holds only what a reader would
have seen by opening the file.

## File layout

```
<run_dir>/01-inventory/atlas/
    INDEX.md              # every entry, one row each; the only file a consumer must open first
    atlas-entrypoints.md  # route, handler, webhook, consumer, job and CLI bodies
    atlas-guards.md       # authentication and authorisation helpers, and their call-site functions
    atlas-sinks.md        # the enclosing function of every recorded dangerous sink
    atlas-config.md       # configuration wiring, secret loading, middleware registration
```

Category files, one per producing unit, plus a single index. The exact category set follows the
atlas briefs in `scripts/plan_run.py` and varies with the feature flags — a repository with no
upload path has no file for it. That variation is safe because of the addressing rule below.

**Consumers address entries through `INDEX.md`, never by guessing a filename.** The index is the
authority on what exists; the category files are storage. A consumer looking for
`src/lib/admin.server.ts` greps the index for that path and follows the pointer it finds. Nothing
downstream breaks when the category split changes between runs or between repositories.

### Why category files rather than one file per source file

Sharding by source file is the obvious alternative — `atlas/src__lib__admin.server.ts.md` — and it
loses on four counts.

1. **The producers are already cut by category.** `INV-routes`, `INV-sinks`, `INV-config` and
   `INV-secrets` each know their own locations and nobody else's. A per-source-file layout needs
   either one unit doing the entire atlas — a serial bottleneck at the widest, most mechanical point
   of the run — or several units writing into the same filename when a file contains both a route
   and a sink. `plan_run.py` rejects two units sharing an `output_file` precisely to stop that.
2. **Consumers ask by category, not by path.** "Every outbound fetch", "the upload path", "the
   shared gate and its call sites". Those are one section each here and N file-opens there.
3. **Path-shaped filenames need a flattening scheme** that must round-trip, and that collides on a
   case-insensitive filesystem. `toolchain.md` documents that the expected setup is WSL against a
   checkout on `/mnt/c`; a layout whose correctness depends on case-sensitivity is a poor fit.
4. **Lookup by path is the one thing the per-file layout gives for free, and the index gives it
   too.** One grep of `INDEX.md` costs less than a directory listing.

**One entry, one home.** A span that two categories both want is recorded once, in the file of the
unit that harvested it, and its index row names both — `atlas-sinks.md (also: entrypoints)` — so a
consumer browsing either category still finds it. Two copies drift the moment a correction lands on
one of them, and `orchestration.md` requires a correction to be written into the file that states the
fact; with two copies, "the file that states it" has no answer.

## Entry format

Every entry carries **five fields, all of them required**:

1. **The file path**, repository-relative.
2. **The full enclosing function span** — its start line and its end line.
3. **The file's total line count.**
4. **The verbatim source of that span.**
5. **A one-line note.**

The heading is `<path>:<start>-<end>`, which is greppable, unique, and already the citation form a
finding uses.

The span **begins at the first decorator, attribute, annotation or attached doc-comment** and ends at
the function's last line — not at the `def`, `function` or `fn` keyword. A guard expressed as
`@requires_admin` sits above the signature, and a span that starts at the signature is a span
constructed to hide it.

Line numbers are prefixed by the builder. Everything after the prefix is byte-for-byte the file: no
elision markers, no reflowing, no stripped comments, no normalised whitespace. The numbering earns
its place twice — a consumer citing a line does not have to count, and a truncated entry is
self-announcing, because the last number must equal the declared end of the span.

### A worked entry

Illustrative, in the shape a builder writes it:

````markdown
### src/lib/admin.server.ts:96-110

file total lines: 214 | category: guards

Admin gate: validates the bearer token, then checks user_roles; imported by every *.functions.ts.

```ts
 96 export async function requireAdmin(): Promise<string> {
 97   const request = getRequest();
 98   const token = request.headers.get("authorization")?.replace(/^Bearer /, "");
 99   if (!token) {
100     throw new Error("Not authenticated");
101   }
102   const userId = await getUserIdFromBearer(token);
103   if (!userId) {
104     throw new Error("Not authenticated");
105   }
106   if (!(await isAdmin(userId))) {
107     throw new Error("Forbidden");
108   }
109   return userId;
110 }
```
````

The corresponding index row:

| path | span | file lines | in | note |
|---|---|---|---|---|
| `src/lib/admin.server.ts` | 96-110 | 214 | `atlas-guards.md` | Admin gate: validates the bearer token, then checks user_roles; imported by every *.functions.ts. |

**The index adds no facts.** Every column is copied from the entry, plus the file the entry lives in.
It is a lookup table, not a second source of truth, so it can never disagree with an entry about
anything except whether the entry exists.

`INDEX.md` opens with a header block carrying the commit the atlas was built at, whether the working
tree was dirty at that moment, the read-scope exclusions in force, the harvest predicate, and the
entry count. Then one row per entry, sorted by path.

### What gets harvested

**The enclosing function of every location any inventory unit recorded.** That predicate is
mechanical, which keeps the work at scout tier, and it makes the atlas's coverage exactly the
inventory's coverage — a property a consumer can reason about, unlike "the important files".

Two consequences worth stating plainly:

- **Absence from the index means the span was not selected. It never means the code does not
  exist.** The atlas is a subset by construction.
- **An oversized function is omitted, never abridged.** Where an enclosing function is too large to
  quote whole — 400 lines is the working threshold, and the number is arbitrary in a way the rule is
  not — the entry is dropped and the index records the path and span with `oversize: read the file`.
  A half-quoted function is the one thing the atlas must never contain, for the reason in the next
  section.

## Full spans, never snippets

This is the safety-critical rule and the reason the atlas is specified rather than improvised.

In the first run a finding reported a prompt fence as missing at two call sites. The fence is invoked
two lines above each of them. The evidence range had been drawn tightly around the sink: precise,
correctly quoted, and excluding the very code that refuted the finding. `asvs-l2-guide.md` carries
that as the second evidence rule — a claim that something is absent is a claim about a region, and it
is only as strong as the region you looked at.

An atlas of snippets makes that failure systematic instead of occasional. One unit drawing a tight
range produces one wrong finding. An atlas drawing tight ranges hands the same narrowed window to
every unit that cites it, and hands it over silently: the consumer cannot see what was cut, because
the cut is what it did not receive. Worse, the units then agree with each other, and agreement
between units is the strongest corroborating signal this process produces.

So: **the whole enclosing function, every time, or no entry at all.**

### The total line count is half the entry

The fourth field says what is there. The third says how much is not.

The worked example above covers 15 lines of a 214-line file — seven per cent of it. A consumer
holding that entry knows precisely what it has: the body of `requireAdmin`, and no information
whatsoever about the other 199 lines. That is the difference between a bounded artefact and a
misleading one, and it costs one integer.

Concretely, the atlas answers "what does this function do". It never answers "what else is in this
file", which means it cannot support:

- a claim that a control appears **nowhere** in a file;
- a count — "the only writer", "five of six call sites", "no other caller" — because counting the
  atlas counts the atlas;
- any `negative_claim_scope` whose scope is the file. Per `finding-schema.md` that field must state
  the paths actually searched, and for an atlas-derived claim the honest scope is
  `path:start-end`, one function.

## When a consumer must go back to source

Read the file directly, and say so, whenever any of these holds:

1. **The claim is that a control is absent from a region wider than one function** — module-level
   middleware, a router-level guard, an `__init__`, a global exception handler.
2. **The index does not list what you need.** Absence from the atlas is not a fact about the code.
3. **You cannot tell whether the guard sits in a decorator, a middleware, a base class or the route
   registration.** Decorators attached to the function are inside the span by the rule above;
   everything else on that list lives outside it by construction, so the entry cannot settle the
   question. This is the same situation `asvs-l2-guide.md` answers with "Undetermined" — going to
   source is how you avoid having to.
4. **You need a count or an exhaustive enumeration** across a file or the tree.
5. **The note and the source disagree.** Trust the source, always, and file the correction.
6. **The entry looks stale or truncated** — see the two sections below.

**Going back to source is always permitted, is never a failure, and must be recorded.** End the
unit's output with a short list, one line each: the path, and why the atlas did not answer it.

```
Source reads beyond the atlas:
- src/lib/entities.server.ts — absence claim spans the module, not one function
- src/routes/api.upload.ts — not in the atlas index
```

Two uses, neither of them policing. The orchestrator learns the atlas's hit rate, and a path that every
unit re-reads is a missing atlas entry to fix in the next run's briefs. Nobody is asked to justify a
read.

**A unit that silently accepts an incomplete atlas is worse than one that re-reads.** The first
produces a confident answer from a window somebody else chose; the second produces a slower correct
one. Where the two conflict, cost loses.

## Staleness

The atlas is built at one commit. Its consumers run later — sometimes hours later, sometimes in a
different session after `--resume`. If the working tree moved in between, the atlas and the source
disagree, and the disagreement is invisible unless someone looks for it.

**What the header records.** `INDEX.md` states the commit SHA the atlas was built at and whether
`git status --porcelain` was empty at that moment. `run-metadata.json` already stamps the run's SHA;
the atlas restates it because the atlas is the artefact that goes stale.

**How a consumer detects it.** Cheapest first:

- **On resume, before dispatching anything**, the orchestrator compares `git rev-parse HEAD` and the
  dirty flag against the atlas header. If either differs, the atlas is from a tree that no longer
  exists: delete `01-inventory/atlas/` and let `--resume` rebuild it — those are scout units and
  rebuilding is cheap — or mark the atlas lead-only in `resolved-questions.md` and tell every unit
  to cite source.
- **Any time a unit does open a file**, compare the file's current line count against the entry's
  third field. Different totals mean every span in that file has shifted, because an insertion
  anywhere above a function moves it.
- **Per entry**, the first and last lines of the quoted block must be at the declared numbers. Read
  those two lines and compare.

**The check refutes; it does not confirm.** Equal line counts prove nothing — an edit that replaces a
line changes no count. A passing check means "no evidence of staleness", which is the same shape as a
clean scanner run and deserves the same scepticism.

**What the consumer does about it.** Stop citing the entry. Read the file, cite the file, and write a
`CORRECTION:` line naming the atlas entry, per the write-back rule in `orchestration.md` — the
orchestrator applies it to the entry so the next unit does not repeat the discovery.

**What the orchestrator does about it.** Audit a clean tree at a known SHA. Where a run must proceed
against a dirty one, record that in `06-coverage-and-limitations.md`: every finding cites
`path:line`, `findings_to_outputs.py` re-opens those lines to validate them, and the run-over-run
delta matches fingerprints built from line-anchored evidence. A tree that moves mid-run makes all
three unreproducible, and the atlas is only the first place it shows.

## Graceful degradation

**The atlas must never be a single point of failure.** A unit dispatched with a missing or defective
atlas does the work by reading source. It does not stop, and it does not return early asking for the
atlas — a missing dependency file is not a reason to return without doing the work.

| Symptom | Read as | Do |
|---|---|---|
| No `atlas/` directory, or an empty `INDEX.md` | No atlas was built | Read source throughout; record "atlas absent" |
| Index row with no matching entry | That entry is missing | Treat as not in the atlas; read the file |
| Quoted block's last number is not the declared end line | Truncated entry | Do not cite it; read the file |
| Fewer quoted lines than `end - start + 1` | Truncated entry | As above |
| Entry with a note and no source | Not an entry | As above |
| A category file that stops mid-entry | The builder was killed mid-write | Trailing entry only; the rest of the file stands |

Each unit states in its output which of these it hit. `06-coverage-and-limitations.md` aggregates it
in one line — atlas present, absent or partial; entries cited; source reads beyond it — for the same
reason absent tooling is listed there. Thin coverage has to be visible; an optimisation that
silently did not happen is the kind of thing a report should never be quiet about.

**With no atlas at all, the review is exactly as thorough as the first run — just slower and more
expensive.** That is the test the design has to pass, and it is the same test `toolchain.md` sets for
the scanners. An atlas is to reading what a scanner is to analysis: it changes what a run costs,
never what counts as evidence.
