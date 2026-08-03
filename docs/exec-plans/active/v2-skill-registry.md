# Codex Plan: V2.2 Skill Registry

Status: completed

Change origin: `codex-bootstrap`

Plan review status: `accepted`

Implementation authorized: `v2.2-only`

Implementation present: `true`

Implementation review status: `accepted`

Accepted implementation commit: `79c832388e0cc13bf71db0828d980eaf8a529993`

Merge status: `merged`

Implementation scope: `v2.2-only`

Experiment eligible: `false`

Deployed: `false`

Tests executed: `232`

Planning branch: `task/v2-skill-registry-plan`

Review branch: `task/v2-skill-registry` (retained by server no-delete policy)

Required implementation base: `985b3e0f51d679f3de00734f15037f8f14a6cb5b`

Required planning base: `939c689cd71e072ff6e11e7a39582c1d511b4c51`

Accepted substantive candidate: `0f751bbdd972a9921f2d41485be7e0ce3325eba1`

Accepted V2.1 implementation: `3684f5176fa48fed7bc3a4b91db6f1e6cd120887`

Reviewed implementation candidate: `7ad012f71e926307ab694f504fd28e3a74185fa2`

Reviewed candidate decision: `changes_required` (P0: none; P1: two)

Accepted review-fix candidate: `79c832388e0cc13bf71db0828d980eaf8a529993`

Accepted candidate decision: `accepted` (P0: none; P1: none)

## Purpose and authorization boundary

Define and freeze the implementation design for the deterministic V2.2 Skill
Registry on top of the accepted and closed-out V2.1 baseline. This document was
the authority for the documentation-only planning branch; the user
subsequently authorized V2.2-only implementation on
`task/v2-skill-registry`.

ChatGPT Web accepted the substantive plan at
`0f751bbdd972a9921f2d41485be7e0ce3325eba1`. The separate V2.2-only user
authorization permitted only the runtime code, `0003_skill_snapshots.sql`,
deterministic tests, and factual documentation frozen here. ChatGPT Web then
accepted exact implementation `79c832388e0cc13bf71db0828d980eaf8a529993`.
The user separately authorized this documentation closeout and fast-forward of
only `main`, `stable`, and `bootstrap/codex`. Deployment, an experiment
reference, and V2.3 remain unauthorized.

The accepted plan preserves the exact accepted schema-1 and schema-2 context
APIs. In particular, the accepted V2.1 factory is
`ContextPacket.create_memory_context(...)`; no `create_with_memory(...)` API
exists or is proposed.

## Required reading

Before editing this plan or implementing a later accepted candidate, read:

1. `AGENTS.md`
2. `README.md`
3. `research/PROJECT_STATE.md`
4. `research/DEVLOG.md`
5. `docs/architecture/ARCHITECTURE.md`
6. `docs/architecture/V1_CORE.md`
7. `docs/architecture/V2_CONTEXT.md`
8. `docs/decisions/ADR-0001-frozen-architecture.md`
9. `docs/decisions/ADR-0002-narrow-waist.md`
10. `docs/exec-plans/active/v2-capability-layer.md`
11. `docs/exec-plans/active/v2-memory-service.md`
12. the accepted V2.1 contracts, context, memory, storage, migrations, and
    deterministic tests at the required base

## Frozen constraints

1. ChatGPT Web / Mobile remains the sole primary reasoning and decision Agent.
2. Harness Gateway remains deterministic and model-free.
3. Coding Tools MCP remains the sole coding execution backend.
4. Harness Gateway does not reimplement read, edit, shell, Git, PTY,
   sandboxing, or workspace-security tools.
5. Pi and Hermes Agent loops remain outside the runtime path.
6. There is no second Agent/model loop, Skill Agent, or automatic planner.
7. Delegation remains disabled until V4.
8. V2.2 adds no MCP transport, Coding Tools MCP client, or Tool Broker.
9. V2.2 uses only Python 3.11 standard-library facilities and SQLite exposed
   by `sqlite3`; no package dependency is authorized.
10. Every root, path, read, lookup, result, and write is explicit, bounded,
    scope-checked, auditable, and fail closed.
11. V1 task/event guarantees and schema-1/schema-2 context bytes remain
    compatible and authoritative.
12. Skill permission declarations are metadata only and grant nothing.
13. Loading means validated bounded reading and immutable snapshotting only.
    It never means installing, importing, executing, or following instructions.
14. Planning acceptance alone did not authorize implementation. The separate
    V2.2-only authorization still does not authorize deployment.

## V2.2 scope

V2.2 implements only:

- operator-configured repository and administrator skill roots;
- bounded deterministic discovery of exact `SKILL.md` filenames;
- a restricted front-matter state machine and validated Markdown body;
- strict SemVer parsing and deterministic total ordering;
- finite declarative permission identifiers;
- secure, fail-closed filesystem traversal and source reads;
- immutable content-addressed skill snapshots;
- immutable root/source observations and exact registry builds;
- deterministic list, exact build/version lookup, and exact snapshot lookup;
- additive schema-3 persistence through a planned
  `0003_skill_snapshots.sql`;
- one bounded `skill.registry_built` audit event for a newly persisted build;
- persistence and exact lookup after close/reopen; and
- a separately named, explicit schema-3 skill-aware context operation.

It does not plan skill execution, prompt injection, automatic selection,
automatic refresh, automatic installation, network discovery/download,
package-manager integration, Python/plugin import, source-root mutation,
permission enforcement/grant, background watching, retention/deletion,
transport, tools, models, delegation, deployment, or V2.3 recovery.

## Module boundaries

| Module | Planned responsibility | Prohibited responsibility |
| --- | --- | --- |
| `core/contracts.py` | Immutable Skill values, requests/results, exact references, finite failures, limits, and explicit schema-3 contracts | Filesystem handles, SQLite rows, model messages, transport shapes, or speculative V2.3 APIs |
| `skills/config.py` | Trusted construction-only root configuration, canonical configuration digest, and bounded administrator paths | Public request/result exposure, environment expansion, discovery, or source mutation |
| `skills/loader.py` | Securely discover, read, normalize, parse, and validate bounded configured-root `SKILL.md` files into prepared immutable values | SQLite access, installation, import, execution, network, or fallback discovery |
| `skills/registry.py` | Own configured-root policy, deterministic conflict/order rules, exact registry operations, audit preparation, and repository calls | Raw SQLite, arbitrary filesystem tools, automatic selection, or permission grant |
| `core/context.py` | Preserve schema 1/2 and add one explicit schema-3 build from a raw immutable task/event/memory/skill snapshot | Filesystem refresh, hidden latest lookup, model selection, prompt construction, or execution |
| `storage/sqlite.py` | Own planned `0003` transactions, immutable snapshots/observations/builds, exact queries, integrity checks, and one-transaction schema-3 reads | Public connections/rows, filesystem traversal, or cross-module business policy |
| `storage/migrations/0003_skill_snapshots.sql` | Add only immutable snapshots, permissions, source observations, registry builds/entries, indexes, checks, FKs, and mutation guards | Modification of `0001_core.sql`, `0002_memory.sql`, FTS semantics, or unrelated schema |

Business modules communicate only through public contracts and repository
interfaces. The trusted bootstrap passes one construction-only configuration
from `skills/config.py` into the Registry; it is not a public service request or
result. Filesystem handles, SQLite connections/cursors/rows, absolute
administrator paths, and private table knowledge do not cross the public
narrow waist.

## Public contracts

All public contracts are `dataclass(frozen=True, slots=True)` values or string
enums. Collections are tuples. Direct construction and storage rehydration run
the same validation. Every identifier, path, digest, version, timestamp, text,
and collection is bounded before being retained by a public error or contract.

### `SkillScope`

The complete finite set and priority are:

```text
repository
administrator
```

Repository scope is visible only within the operation task's exact canonical
persisted project-root bytes defined below. Administrator scope is an
operator-configured read-only input and may be visible across projects. Neither
scope implies permission,
execution, installation, HOME/global discovery, or inheritance.

### `SkillPermission`

The complete V2.2 declaration allowlist, in canonical order, is:

```text
workspace.read
workspace.write
command.execute
git.read
git.write
network.access
```

These values describe a skill document's declared requirements only. The
Registry does not check whether a declaration is granted, map it to a Coding
Tools MCP call, or invoke anything. Unknown identifiers, duplicates, empty
identifiers, noncanonical order, and values outside the allowlist fail.

### `SkillOperationContext`

Every refresh, list, exact lookup, and schema-3 context build carries:

| Field | Type | Rule |
| --- | --- | --- |
| `operation_task_id` | `str` | existing canonical lowercase task UUID |
| `project_root` | `str` | exact canonical platform path defined below, at most 4,096 UTF-8 bytes, byte-for-byte equal to the operation task's stored workspace root |
| `actor` | `str` | nonempty, NUL-free, at most 256 UTF-8 bytes |
| `trace_id` | `str` | nonempty, NUL-free, at most 256 UTF-8 bytes |

The operation task and exact project root are validated before any repository
skill row is read and before any registry write begins. Read/list/context
operations do not append events; a newly persisted registry build uses actor
and trace through the accepted Harness Event Log.

### Trusted construction-only configured roots

`SkillRootConfiguration` is a frozen internal value in `skills/config.py`, not
a `core/contracts.py` request/result. It contains:

| Field | Type | Rule |
| --- | --- | --- |
| `root_id` | `str` | 1..128 ASCII bytes matching `^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$` |
| `scope` | `SkillScope` | repository or administrator |
| `configured_path` | `str` | repository-relative POSIX path or exact canonical administrator absolute path defined below, at most 4,096 UTF-8 bytes |

`SkillRegistryConfiguration` contains one through 32 roots as an immutable
tuple. Root IDs are globally unique. Repository roots precede administrator
roots, and roots within a scope are in unsigned UTF-8 `root_id` order. Any
other tuple order fails canonical construction. Configuration order never
shadows conflicts or selects a preferred skill.

Repository paths reject empty text, `.`, absolute paths, drive/UNC forms,
backslashes, empty components, `.`/`..`, repeated separators, NUL, non-UTF-8,
and noncanonical POSIX text. They are resolved beneath the exact operation
workspace through the secure traversal capability, not `cwd`, string prefix,
or `Path.resolve()`.

Administrator paths are supplied only through trusted service construction;
ordinary registry requests cannot add or replace them. They must already use
the one canonical platform representation below, with no environment, tilde,
PATH, registry, package-manager, or HOME expansion. The Registry reads them
only through the same secure capability and never writes them.

After pure platform-parameterized lexical validation, `skills/config.py`
computes an internal candidate `configured_root_sha256`: lowercase SHA-256 of
canonical UTF-8 JSON over exactly schema version 1, root ID, scope, and the
candidate canonical configured-path bytes. It also computes the candidate
complete configuration digest from those root fingerprints. Callers do not
supply either value. Exact platform path evidence and handle-relative
enumeration at/below the accepted root later promote the same candidate bytes /
digests into `PreparedSkillRegistry` and persistence without recomputing or
rewriting them; an evidence mismatch discards the candidate and creates no
root-ID reservation. The exact per-root preimage shape is:

```json
{"configured_path":"/opt/harness/skills","configured_root_id":"admin-skills","schema_version":1,"scope":"administrator"}
```

Serialization uses `ensure_ascii=False`, `allow_nan=False`, sorted keys,
separators `,` and `:`, and exact UTF-8. A Windows backslash is JSON-escaped in
the preimage but is not changed in the runtime path. No candidate digest is
computed for a lexical-profile failure. A digest for a path-evidence-mismatched
candidate is never admitted into a prepared source identity, public result,
persistent row, or root-ID reservation.

The future digest tests freeze these exact SHA-256 goldens:

- repository root ID `repo-skills`, path `skills`, scope `repository`:
  `c42b5ef2f2c1d9aecafe1ef4a6822c6ef36389333bf63fe5761772c92a12b33b`;
- administrator root ID `admin-skills`, Linux path `/opt/harness/skills`:
  `058053bc0e1eb91b2edac2a8da12fb6f09377e655b1d5b729cc0bc07abccf2b4`;
- administrator root ID `admin-skills`, Windows runtime path
  `C:\ProgramData\Harness\skills` (canonical JSON contains
  `"C:\\ProgramData\\Harness\\skills"`):
  `46247c65a1d01fe20e4440d067aad8f811be7cdb1f0cc496280054b3e0892f03`.

The complete configuration digest is then lowercase SHA-256 of canonical
UTF-8 JSON over the ordered, non-plaintext root manifest:

```json
{"roots":[{"configured_root_id":"repo-skills","configured_root_sha256":"...","scope":"repository"}],"schema_version":1}
```

The ordered manifest preserves the configuration order above and allows a
persisted build to recompute its configuration digest without storing an
administrator absolute path. Per-root fingerprints are persisted only so
storage can reject reuse of one stable root ID for another scope/path. They are
absent from public requests/results, events, context packets, and errors.

Absolute configured paths remain inside the trusted Registry/loader
construction boundary and are not included in `SkillDescriptor`, public
requests/results, context packets, audit payloads, or public errors. Those
surfaces use only bounded root IDs and configuration digests.

### `SkillDescriptor`

The exact immutable content identity fields are:

| Field | Type | Rule |
| --- | --- | --- |
| `snapshot_id` | `str` | 64 lowercase hexadecimal SHA-256 characters matching the canonical snapshot identity |
| `metadata_schema_version` | `int` | exactly `1` |
| `name` | `str` | 1..128 ASCII bytes matching `^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$` |
| `version` | `str` | canonical strict SemVer text, 1..64 ASCII bytes |
| `description` | `str` | one NFC line, nonempty, 1..2,048 UTF-8 bytes |
| `scope` | `SkillScope` | exact configured-root scope |
| `source_relative_path` | `str` | normalized NFC source-relative POSIX text, 1..4,096 UTF-8 bytes |
| `permissions` | `tuple[SkillPermission, ...]` | zero through six unique V2.2 allowlist values in frozen order; the grammar retains a structural ceiling of 32 declarations |
| `source_content_sha256` | `str` | lowercase SHA-256 of the exact newline-normalized complete source text |
| `markdown_content` | `str` | exact validated body after newline normalization, nonblank and NUL/BOM-free |

Configured-root identity, project root, OS file identity, timestamps, actor,
trace, and observation identity are intentionally not descriptor fields and do
not enter snapshot identity. They are separate provenance/build records. Public
equality covers every field above. Direct construction recomputes source and
snapshot digests and rejects any contradiction.

### Root provenance and exact build contracts

`SkillSourceObservation` contains a deterministic observation ID, snapshot ID,
configuration digest, configured root ID, scope, repository project root or
`None` for administrator scope, normalized relative path, persisted
first-observed task ID, and persisted first-observed timestamp. It contains no
absolute administrator path, file handle/identity, raw metadata, body, actor,
or trace. First-observed attribution is excluded from deterministic
observation identity; an idempotent refresh returns the original persisted
values.

`SkillRegistryEntry` contains one `SkillDescriptor`, configured root ID, and
source observation ID. `SkillRegistryBuild` contains build ID, configuration
digest, project root, first creation timestamp, first origin task ID, first
origin event ID, and an ordered tuple of zero through 256 entries. The build ID
excludes timestamp and operation/event attribution; idempotent reads return the
first persisted values.

One build requires unique observation IDs, unique snapshot IDs, and unique
accepted six-field descriptor ordering keys. Duplicate discovery under another
root therefore fails rather than emitting two entries with the same context
source identity.

`SkillSnapshotReference` contains exact `source_observation_id`,
`configured_root_id`, `snapshot_id`, and expected `source_content_sha256`. A
digest mismatch is corruption. It never means use a newer snapshot,
rediscover a path, or substitute a matching name/version. Observation/root
fields are provenance and lookup attribution; they do not enter snapshot
identity.

### Public Registry operations

The exact V2.2 Registry surface is:

```text
SkillRegistry.refresh_registry(SkillRegistryRefreshRequest)
    -> SkillRegistryBuild
SkillRegistry.list_skills(SkillListRequest)
    -> SkillListResult
SkillRegistry.get_skill_snapshot(SkillSnapshotLookupRequest)
    -> SkillDescriptor
SkillRegistry.get_skill_version(SkillVersionLookupRequest)
    -> SkillDescriptor
```

Request fields are:

| Contract | Fields |
| --- | --- |
| `SkillRegistryRefreshRequest` | `operation` |
| `SkillListRequest` | `operation`, exact `build_id`, `enabled_scopes` as a tuple of one or two unique `SkillScope` values in canonical `repository`, then `administrator` order, `result_limit` |
| `SkillSnapshotLookupRequest` | `operation`, exact `source_observation_id`, exact `configured_root_id`, exact `snapshot_id`, expected `source_content_sha256` |
| `SkillVersionLookupRequest` | `operation`, exact `build_id`, exact `scope`, exact `configured_root_id`, exact `source_relative_path`, `name`, `version` |

An empty, duplicate, reversed, list, set, or otherwise noncanonical
`enabled_scopes` value fails request construction. `SkillListResult` contains
build ID, enabled scopes, exact filtered candidate
count, and the deterministic prefix of entries requested by `result_limit`.
The result limit is 1 through 256 and is an explicit request bound, not an
omission or hidden page. No offset, fuzzy search, compatible range, latest
version, fallback build, or implicit current pointer exists.

Exact version lookup is exact over scope, configured-root identity,
source-relative path, name, and version within one immutable build. Same-name
or same-version skills in another configured root or path remain distinct and
never shadow one another.

Exact snapshot lookup remains available after a source disappears, but
repository access still requires an immutable observation for the operation's
exact project root. Administrator snapshots are cross-project readable. Exact
version lookup is scoped to the named immutable build and requires exact
scope/root/path/name/version text.

## Frozen limits

| Value | Maximum |
| --- | ---: |
| configured roots | 32 |
| roots in one scope | 32 |
| directories visited per build | 1,024 |
| directory entries considered per build | 4,096 |
| exact `SKILL.md` files considered per build | 256 |
| recursive depth below one configured root | 8 |
| one raw and newline-normalized `SKILL.md` | 65,536 UTF-8 bytes |
| front matter | 8,192 UTF-8 bytes |
| root ID | 128 ASCII bytes |
| skill name | 128 ASCII bytes |
| semantic version | 64 ASCII bytes |
| description | 2,048 UTF-8 bytes |
| permission declarations | 32 |
| one permission identifier | 128 ASCII bytes |
| normalized source-relative path | 4,096 UTF-8 bytes |
| exact context skill selections | 256 |
| canonical complete skill context item | 65,536 UTF-8 bytes |
| one skill audit payload | 2,048 UTF-8 bytes |

Counts are global across one registry build, not reset for each root. Limits
are enforced before unbounded allocation, sorting, parsing, persistence, or
error construction. Individually valid fields may still fail a derived
canonical item/build/payload limit. Nothing is truncated.

## Restricted `SKILL.md` grammar

The parser is a dedicated finite state machine, not a YAML parser. It accepts
only this line-oriented shape after strict UTF-8 decode and CRLF/CR to LF
normalization:

```text
---
schema-version: 1
name: example-skill
version: 1.2.3
description: One bounded NFC description line
permissions: []
---
# Markdown body
```

For one or more permissions, the fifth metadata field is instead:

```text
permissions:
  - workspace.read
  - command.execute
```

The opening delimiter must be the first line and the closing delimiter must
follow the permissions field/list. All five keys are required in exactly the
documented order and appear exactly once. Scalar key lines contain the exact
key, colon, one ASCII space, then a nonempty value. `permissions: []` is the
only empty-list spelling. Nonempty list items contain exactly two ASCII spaces,
hyphen, one ASCII space, then one allowlisted identifier in canonical order.
The closing delimiter line is followed by one LF and then the body; a missing
body, whitespace-only body, or delimiter at end-of-file fails. Any additional
LF after the separator is body content, so Markdown blank lines are preserved.
The 8,192-byte front-matter ceiling includes the opening delimiter through the
closing delimiter's terminating LF and excludes the body.

Within front matter, blank lines, tabs, indentation elsewhere, standalone
comments, quoting/escape productions, inline nonempty lists,
duplicate/unknown/reordered keys, extra delimiters, anchors, aliases, tags,
merge keys, nested values, multiline scalars, arbitrary coercion, and trailing
metadata fields are rejected. There is no YAML comment or quote processing:
permitted description punctuation is literal text, never syntax. The Markdown
body may contain blank lines, delimiters, quotes, comments, and otherwise
retains its exact validated text. `1`, `true`, `null`, and similar metadata
text has no implicit type meaning except the exact `schema-version: 1`
production.

The input must contain no UTF-8 BOM, U+FEFF, NUL, or undecodable bytes. Newline
normalization is the only whole-document text normalization. Name, version,
permission, and key syntax is ASCII. Description must already be Unicode NFC,
contain no control/newline/tab, and have no leading or trailing whitespace.
Name must exactly match
`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`; no case folding occurs.
Markdown body bytes are not case-folded, stripped, NFC/NFKC normalized,
rewrapped, parsed as instructions, or otherwise rewritten. The normalized body
must be nonblank and valid UTF-8. A final LF is preserved if present and is not
inserted when absent.

The normalized complete source is the exact normalized opening delimiter,
metadata/list, closing delimiter, separating LF, and body. Its UTF-8 SHA-256 is
`source_content_sha256`. Canonical metadata is a separate canonical JSON value:

```json
{"description":"...","name":"...","permissions":["workspace.read"],"schema_version":1,"version":"1.2.3"}
```

## Strict SemVer decisions

Version text implements the ASCII SemVer 2.0 shape:

```text
MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
```

Core numeric components are decimal integers with no leading zero unless the
component is exactly `0`. Prerelease and build sections are dot-separated
nonempty ASCII alphanumeric/hyphen identifiers. Numeric prerelease identifiers
have no leading zero. Empty identifiers, Unicode, whitespace, `v` prefixes,
missing core components, signs, underscores, and text over 64 bytes fail.

The accepted text is already canonical; no case conversion, zero removal, or
build-metadata rewrite occurs. Exact version identity includes build metadata
and is case-sensitive. SemVer precedence ignores build metadata, compares core
numbers numerically, treats a release as greater than a prerelease, and applies
the SemVer numeric/alphanumeric prerelease rules. Deterministic total ordering
uses SemVer precedence first and exact unsigned ASCII version bytes second.

This total order is for lists/builds only. V2.2 performs no dependency
resolution, range matching, compatible selection, or implicit latest choice.

## Snapshot and build identity

Snapshot identity preserves the already accepted V2 formula. It is lowercase
SHA-256 of canonical UTF-8 JSON over exactly:

```json
{
  "markdown_content": "exact newline-normalized body",
  "metadata": {
    "description": "...",
    "name": "...",
    "permissions": [],
    "schema_version": 1,
    "version": "1.2.3"
  },
  "scope": "repository",
  "source_relative_path": "path/to/SKILL.md"
}
```

Serialization uses the accepted canonical JSON profile: `ensure_ascii=False`,
`allow_nan=False`, keys sorted, separators `,` and `:`, then exact UTF-8.
Configured-root identity, configuration digest, project root, absolute path,
file identity, timestamp, actor, trace, source digest, and observation identity
are excluded. The source digest remains separately validated.

Source-binding ID is SHA-256 of canonical JSON over schema version `1`, scope,
stable configured-root ID, repository project root or `null`, source-relative
path, name, and exact version; it excludes configuration and snapshot IDs.
Observation ID is SHA-256 of canonical JSON over schema version `1`,
configuration digest, and source-binding ID. Build ID is SHA-256 of canonical
JSON over schema version `1`, configuration digest, exact project root, and the
ordered observation IDs. Snapshot content is transitively fixed by immutable
source binding. Build timestamp, first task/event attribution, actor, and trace
are excluded.

Repeated validated source/configuration bytes therefore produce the same
snapshot, observation, and build IDs. Root attribution stays auditable without
silently changing the accepted snapshot formula.

## Configured-root resolution and filesystem capability gate

The registry accepts roots only through an explicit immutable
`SkillRegistryConfiguration`. It never derives a root from HOME, PATH, the
current process directory, a package manager, a parent directory, a network
location, or a failed configuration lookup.

For every path grammar in this plan, a path-control code point means exactly
U+0000 through U+001F or U+007F through U+009F. Implementations do not derive
this set from locale, Unicode general categories, or `str.isprintable()`; NUL
may retain its more specific diagnostic but is inside the same fixed set.

Repository root configuration is unsigned NFC POSIX text relative to the
operation task's exact project root. It must be nonempty; must not begin with a
separator, drive, device, or UNC prefix; and must contain only nonempty path
components other than `.` or `..`. Backslash, repeated separators, trailing
separator, NUL, a path-control code point, and text that changes under NFC
fail.
Resolution begins from an already opened project-root directory handle, never
from string concatenation followed by a lexical containment test.

Administrator root configuration is an explicit canonical absolute operator
path. It is not exposed through public results or domain errors. The operator
configuration supplies its stable `configured_root_id`; deriving an ID from an
absolute path is prohibited. The registry opens administrator roots read-only
and never creates, changes, removes, renames, installs, or repairs content.

Canonical path handling is validation, not repair. Accepted text must already
equal the unique representation below. The Registry does not call `realpath`,
`Path.resolve`, `normpath`, `normcase`, Unicode normalization, separator
replacement, percent decoding, or case folding to make an input acceptable.
A configured-path text that would become lexically valid after one of those
transformations fails with `INVALID_ROOT_CONFIGURATION`; its UTF-8 bytes never
enter a digest or root-ID reservation. U+FEFF and unpaired surrogate code
points are also rejected. The pure lexical validator takes an explicit `linux`
or `windows` platform-family value, so both grammar/byte profiles are testable
on every host; only the subsequent exact path-evidence/handle conformance
adapter is host-gated. Trusted bootstrap/runtime selection supplies that value;
no public request or skill metadata can choose it. A component-case,
alternate-byte, or 8.3 spelling that passes the shape grammar but differs from
the platform proof fails `PATH_ALIAS_COLLISION` before its candidate digest is
admitted into prepared or persistent identity.

For a Linux administrator `configured_path`, the unique representation is
either `/` or `/` followed by one or more `/`-separated components. `/` is the
only accepted trailing-separator case. A non-root path has no trailing `/`.
Backslash, `//`, an empty component, `.` or `..`, NUL, a path-control code
point, invalid UTF-8, or text that changes under NFC fails. Each component
preserves its case and code points; an absolute component's exact NFC UTF-8
bytes must equal the kernel-reported O_PATH dentry spelling, and components
below the accepted root must equal handle-relative enumeration. No case-
insensitive or alternate byte spelling is accepted. The canonical configured-
path bytes are exactly `configured_path.encode("utf-8")` after those
validations, with no rewriting.

For a Windows administrator `configured_path`, the unique representation is
either an uppercase ASCII drive volume root such as `C:\` or that root followed
by one or more `\`-separated components, such as `C:\ProgramData\Harness`.
Backslash is the only separator; the drive letter is uppercase; a volume root
retains exactly one final backslash; and every non-root path has no trailing
backslash. Forward slash, a lowercase drive letter, drive-relative `C:name`, a
rooted path without a drive, repeated separators, an empty component, `.` or
`..`, UNC, `\\.\` device, `\\?\` extended, `\??\` NT, volume-GUID, and
alternate-data-stream forms all fail. After the drive colon, any colon fails.
Components must be nonempty NFC text and reject NUL, the fixed path-control set,
`< > : " / \ | ? *`, a final space or dot, and case-insensitive DOS device
basenames `CON`, `PRN`, `AUX`, `NUL`, `COM1` through `COM9`, and `LPT1` through
`LPT9`, including those basenames followed by an extension. Component case is
preserved: every component must compare ordinally and case-sensitively equal to
the `FileName` returned by parent-handle-relative enumeration. A different-case
or 8.3 alias that reaches the same object is noncanonical and fails before a
digest is retained. The canonical configured-path bytes are the exact UTF-8
encoding of that accepted native-backslash string; JSON escaping does not
change them.

Linux opens `/` and every absolute ancestor component with retained
`O_PATH|O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY` FDs, checks pre/post stable identity,
and compares the exact kernel-reported `/proc/self/fd` dentry spelling with the
validated component bytes. It upgrades only the final project/configured root
to a readable directory FD; exact enumeration starts at that allowed root and
continues below it. This avoids requiring Landlock `READ_DIR` on unrelated
ancestors while preserving component-wise no-follow and exact-spelling proof.
Windows opens the uppercase drive volume root explicitly and every child from
its parent volume/directory handle, retaining exact enumeration. Neither
platform performs one absolute child open after lexical validation. The
complete lexical form and platform proof are established before the candidate
`configured_root_sha256` and `configuration_sha256` are admitted into prepared
source identity or persistence.

The Windows adapter must additionally prove from the opened volume and DOS
device mapping that the uppercase drive denotes a local volume, not a mapped
UNC/remote provider, `SUBST` target, or another object-manager alias. A drive
letter's lexical shape alone is insufficient. Missing volume-query primitives
or an ambiguous mapping fails with `UNSUPPORTED_FILESYSTEM_SECURITY`; a proven
mapped UNC/remote provider fails `MOUNT_BOUNDARY_REJECTED`, while a proven
`SUBST` or object-manager alias fails `PATH_ALIAS_COLLISION`.

`SkillOperationContext.project_root` is a compatibility assertion, not a new
normalizer. It must be byte-for-byte equal to the operation task's persisted
`TaskRecord.workspace_root`, and both values must already satisfy the Linux or
Windows absolute grammar above. On Windows this means the persisted value uses
an uppercase drive, native backslashes, the exact volume-root/trailing rules,
and preserves the component case present in its exact stored bytes. Equivalent
request spellings such as `c:/work`, `C:\WORK`, or `C:\work\.` do not match
stored `C:\Work`. An operation mismatch or a noncanonical contract returns
`INVALID_CONTRACT`. During refresh, missing security primitives/probes return
`UNSUPPORTED_FILESYSTEM_SECURITY`; a proven
adapter maps an actual missing, unreadable, reparse/link, mount/volume crossing,
case/alias mismatch, or replacement to the existing finite `ROOT_MISSING`,
`ROOT_UNREADABLE`, `LINK_OR_REPARSE_REJECTED`,
`MOUNT_BOUNDARY_REJECTED`, `PATH_ALIAS_COLLISION`, or `ROOT_CHANGED` code as
applicable. The Skill layer never rewrites the operation or persisted task. A
historical task whose stored root does not meet this stricter lexical grammar
is ineligible for Skill Registry operations and fails closed; existing task
rows, schema-1/schema-2 context bytes, and accepted
`normalize_workspace_root(...)` / `normalize_memory_project_root(...)`
behavior remain unchanged. The new Skill contract rejects rather than
normalizes an alias input.

Only `refresh_registry` opens or re-enumerates the operation project root and
configured roots or requires/runs the filesystem capability probe. List, exact
snapshot/version lookup, and schema-3 context build perform the canonical
string, task equality, build membership, and persisted digest checks only;
they never touch the live filesystem. Therefore an accepted historical
snapshot/build remains readable after its source or project directory
disappears. No read operation silently refreshes or turns a later path
disappearance into lookup failure.

Refresh alone additionally proves every project/configured-root component is
ordinally identical to its platform evidence: Linux path-only FD dentry
spelling or Windows parent-handle enumeration. It then exact-enumerates each
accepted root and proves the complete volume/mount and identity rules. A later
missing, renamed, or differently cased live path affects a future refresh only;
it does not invalidate a previously persisted storage-only lookup.

The exact stored Linux project root is likewise a security input, not a
pretrusted string. After grammar/equality checks, each absolute component is
opened from the retained parent O_PATH FD with no-follow/directory flags,
pre/post identity equality, and exact kernel-reported dentry spelling. Links,
non-directories, aliases, or namespace replacement fail. Only the proven final
root is reopened read-only relative to its O_PATH FD and compared with that
same identity. The Windows project root uses the corresponding volume-root /
parent-handle protocol and must be a non-reparse directory. The resulting
project-root handle, file identity, and mount/volume identity are captured
before any repository root is resolved, retained for the pass, and
independently reopened from the platform root and compared during the second
manifest pass. Its final mount/volume may be the repository boundary;
descendants still may not cross the configured-root boundary. No one-shot
absolute child `open()`, `realpath`, or lexical containment fallback is
allowed.

Each configured root is opened with no-follow semantics and captured as a
`RootIdentity` containing the platform family, stable volume/mount identity,
stable file identity, and file type. Root identities are compared before scan,
after scan, during the in-transaction manifest pass, and immediately before
persistence. A replaced root fails the whole refresh.

Secure traversal is subject to an explicit platform capability gate:

In this table, the startup probe means refresh-path capability initialization;
constructing the Registry or performing a storage-only read never runs or
requires it.

| Platform | Required primitive | V2.2 behavior |
| --- | --- | --- |
| Linux | `os.open(..., dir_fd=...)` with `O_PATH|O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY` for absolute ancestors, a read-only final-root upgrade, exact `/proc/self/fd` spelling, `fstat`, directory-FD enumeration below the allowed root, and `statx(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)` mount ID through bounded `ctypes` | startup proves path-FD flags, root path identity, stable identity, and `STATX_MNT_ID`; the actual allowed final root proves read-only upgrade/enumeration during refresh, without reading `/` |
| Windows | `NtCreateFile` with parent `RootDirectory`, `FILE_OPEN_REPARSE_POINT`, synchronous read-only/share flags, and directory/non-directory options; `GetFileInformationByHandleEx`/`NtQueryDirectoryFile` for reparse tag, `FileIdInfo`, link count, timestamps, and handle-relative enumeration; DOS-device and volume queries proving a local non-aliased drive | enabled only when the startup probe proves every symbol/flag/identity, rejects mapped-UNC/remote/SUBST/object-manager aliases, and keeps all child opens parent-handle-relative |
| other or incomplete runtime | no proven equivalent for every required invariant | `UNSUPPORTED_FILESYSTEM_SECURITY` before discovery |

There is no path-string, `resolve()`, `realpath`, `commonpath`, `os.walk`, or
post-open containment fallback. Those functions may format diagnostics but do
not establish the security boundary. There is no weakened Windows mode, no
"best effort" mount handling, absolute-path `CreateFileW` child-open fallback,
and no retry that follows a link.

The configured root handle establishes the allowed mount/volume boundary. A
Linux configured root may itself be a mount point; descendants may not cross
its captured mount ID. On Windows, a proven local non-aliased explicit
drive-volume root is allowed, but a mounted-folder root is a reparse point and
is rejected together with any other reparse configured-root component/final
directory. Below an accepted root, all symbolic links, junctions, bind/submount
or volume crossings, reparse
points, special files, and filesystem aliases are rejected. A regular source file with link
count other than one is rejected, so hard links cannot smuggle one physical
source into multiple logical locations. Repeated stable physical identity
anywhere in the build is an alias conflict. Every platform, regardless of
reported filesystem mode, maintains NFC Unicode case-fold keys for every
logical component and rejects two distinct entries that collide. Windows
configured path components must byte-match the exact enumerated entry name
before opening; Linux absolute components must byte-match exact kernel-reported
O_PATH dentry spelling, and relative/below-root components must byte-match
enumeration. A case-insensitive alias is not accepted. This universal
conservative rule requires no writable case-sensitivity probe. Exact NFC path
aliases are rejected on every filesystem.

## Deterministic discovery and read protocol

One refresh uses this bounded algorithm:

1. Validate the request, exact operation task/project-root bytes, complete
   lexical root configuration, candidate per-root/configuration digests,
   root-count limit, and platform capability before retaining source data.
2. Sort configured roots by scope priority (`repository`, then
   `administrator`) and unsigned UTF-8 `configured_root_id`.
3. Open and capture each configured root identity through the capability
   implementation. Missing, unreadable, wrong-type, link/reparse, or alias
   roots fail the complete refresh, except the explicit Linux mount or Windows
   drive-volume boundary above. The opened root's own mount/volume becomes the
   descendant boundary. Exact platform component spellings and final-root
   readable identities are validated for every root; only after all roots pass
   are the already computed candidate per-root fingerprints and complete
   configuration digest admitted into the prepared source identity.
4. Traverse breadth-first. Root depth is `0`; a child directory increments
   depth once. Sort each directory's raw entry names by normalized unsigned
   UTF-8 bytes before considering them. Names that are not strict UTF-8/NFC,
   contain a separator/NUL/path-control code point, or produce a relative path
   over 4,096 bytes fail; they are never lossily decoded. Count an entry before
   filtering it.
5. Hidden entries use no special rule: a leading dot is an ordinary name.
   Only an exact case-sensitive filename `SKILL.md` is a candidate; other
   regular files are counted and ignored. Every directory is traversed unless
   it is rejected or would exceed a bound. Special files fail rather than
   being silently ignored.
6. Open every directory and source relative to the retained parent handle with
   no-follow semantics. Capture pre-read root, parent, and file identities;
   reject file aliases/link counts; read at most 65,537 bytes; and fail when
   the raw source exceeds 65,536 bytes.
7. Decode strict UTF-8, normalize only CRLF/CR to LF, and apply the same
   65,536-byte ceiling to normalized UTF-8. Parse and validate metadata/body,
   compute complete-source digest and snapshot ID, and retain an exact bounded
   `DiscoveryManifest`. For every visited directory it records ordered entry
   names, normalized collision keys, opened types, stable identities,
   and mount/volume IDs; for every candidate it also records exact size and
   digest.
8. After all roots succeed, run conflict checks and construct one exact sorted
   internal `PreparedSkillRegistry`: deterministic snapshot and binding
   content, root manifest, observation/build identities, and entry membership
   and order. It is not a public observation/build contract and contains no
   first-observed/creation timestamps, first-attribution fields, or origin
   event ID. No database transaction has begun yet.
9. Start the SQLite `BEGIN IMMEDIATE` transaction and invoke one private,
   synchronous, non-reentrant, bounded source-revalidator callback. It performs
    a fresh component-wise reopen of the operation project root on Linux or
    Windows, compares it with the retained project-root identity, then reopens
    every configured root and compares it with the retained root identity. It
    performs a second complete handle-relative traversal under the same global
    bounds and compares the exact directory/file manifest, types, identities,
    mount IDs, sizes, and reread candidate digests. Any difference affecting
    the accepted manifest fails the whole refresh.
10. With the callback complete, persist or verify immutable rows and the event,
    reconstruct only the current bounded build (at most 32 roots, 256 entries,
    and 8,192 permission rows) and compare its exact relationships, digests,
    audit payload, membership, and order with the prepared build, then commit.
    Full repository integrity, FK, and historical reachability checks remain
    initialization/reopen readiness operations and never extend a refresh
    write lock. The callback does no discovery policy, parsing, or database
    access and returns no data.

The counters for roots, visited directories, considered directory entries,
candidate `SKILL.md` files, bytes, and retained contracts are global to the
whole build, not reset per root. Reaching the published maximum is valid;
attempting to consider one more unit returns the corresponding finite limit
failure. A directory at depth 8 may contain candidate files but any child
directory that would require depth 9 returns `DISCOVERY_DEPTH_EXCEEDED`.
The Linux absolute O_PATH ancestor walk is separately bounded by the validated
4,096-byte absolute path and performs no ancestor enumeration, so it does not
consume the below-root directory-entry counter. The final accepted root and all
discovery beneath it retain the existing global counters exactly.

Unreadable or disappearing entries, concurrent directory mutation, invalid
metadata, security ambiguity, and any bound violation abort the build. No
partial list, partial snapshot set, partial build, partial event, or implicit
previous build is returned. The caller may explicitly retry the complete
operation; retries never weaken validation.

Filesystem reads and SQLite writes are not claimed to be one cross-system
transaction or a mathematically simultaneous filesystem snapshot. The
consistency acceptance boundary is completion of the second exact manifest
comparison inside `BEGIN IMMEDIATE`. A difference between the two bounded
passes aborts; a mutation after the second accepted pass belongs to a future
explicit refresh. An ABA mutation that restores the exact same names, types,
stable identities, sizes, and bytes is not distinguishable, but it also does
not change the accepted manifest/snapshot. The committed snapshot is the
auditable recovery copy of the exact bytes/manifests accepted by that protocol,
not proof that the external source remains unchanged afterward.

## Duplicate, conflict, and ordering rules

Conflict detection occurs after all inputs validate and before public sorting
or persistence:

| Condition | Result |
| --- | --- |
| exact repeated refresh of the same configuration and source bytes | same snapshot/observation/build IDs; verify existing immutable rows; no new build event |
| same scope/project/path/name/exact version and same digest/snapshot appears twice in one build, including through another root | `DUPLICATE_IDENTITY`; the refresh fails rather than duplicating or shadowing one context source ID |
| same scope/project/path/name/version but different source digest or snapshot ID, including across configured roots | `SAME_VERSION_DIFFERENT_CONTENT` and no new rows |
| same name/version in different configured roots with different source-relative paths | coexist as distinct exact entries; no shadowing |
| same name/version in repository and administrator scopes | coexist; repository sorts first but is not an implicit lookup fallback |
| multiple exact versions of one skill | coexist; no range or latest selection |
| one physical source through multiple logical paths | `DUPLICATE_PHYSICAL_SOURCE` |
| existing snapshot ID with different canonical bytes/digest | `SNAPSHOT_CORRUPTION` |
| existing observation/build ID with different canonical membership | storage corruption |

Changing content without changing the exact version is therefore a conflict
within the same exact root/path identity, not replacement. The operator must
change the version or source path for a new compatible observation. Historical
snapshots and builds are never updated or deleted by refresh, including after
the external source disappears.

The single accepted total order used by refresh results, persisted build
entries, list results, exact context candidates, and storage queries is:

1. `SkillScope` priority: repository, administrator;
2. unsigned UTF-8 normalized `source_relative_path`;
3. unsigned UTF-8 canonical skill name;
4. SemVer precedence;
5. unsigned ASCII exact version text;
6. unsigned ASCII snapshot ID.

This exactly preserves the accepted V2 capability-plan order. Two entries with
all six keys equal are a duplicate identity and fail before sorting/persistence;
configured-root and observation provenance never extend public/build/context
ordering. Persisted entries use authoritative ordinals produced by this Python
byte/SemVer key. Every SQL build query uses explicit `ORDER BY ordinal`;
SQLite string collation never implements SemVer. Filesystem order, locale,
undefined row order, process hash order, and discovery timing are never
observable.

## Explicit schema-3 skill context

V2.2 plans one additive, separately named context path:

```text
SKILL_CONTEXT_PACKET_SCHEMA_VERSION = 3
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2, 3)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 3

ContextPacket.create_skill_context(...)
ContextService.build_context_with_skills(SkillContextBuildRequest)
```

The existing constants and calls remain exact:

```text
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
ContextPacket.create(...)
ContextPacket.create_memory_context(...)
ContextService.build_context(task_id)
ContextService.build_context_with_memory(...)
```

No existing operation redirects to latest. `ContextPacket.from_json(...)`
routes versions with explicit `1`, `2`, and `3` branches and rejects every
other version. Schema-1 and schema-2 canonical JSON, digests, field validation,
omissions, and golden bytes remain unchanged. In particular, serializer and
parser conditionals that currently treat all non-schema-1 values as schema 2
must become explicit; `first_omitted_position` applies to both schema 2 and 3.

`SkillContextBuildRequest` is an exact frozen contract with these fields:

| Field | Type | Rule |
| --- | --- | --- |
| `operation` | `SkillOperationContext` | exact task/project/actor/trace attribution |
| `memory_selection` | `MemorySelection | None` | reuses accepted `ExactMemorySelection` or `LexicalMemorySelection`; `None` explicitly requests no memories |
| `build_id` | `str` | exact 64-character immutable registry build ID |
| `enabled_skill_scopes` | `tuple[SkillScope, ...]` | zero through two unique values in repository/administrator order |
| `skill_references` | `tuple[SkillSnapshotReference, ...]` | zero through 256 exact references |

If the accepted lexical memory selection enables task scope, its
`task_scope_id` must equal `operation.operation_task_id`, exactly as in V2.1.
Every skill reference must be unique, be a member of the exact build, have a
scope in `enabled_skill_scopes`, and appear in build-entry order. An empty
enabled-scope tuple requires empty references; empty references are otherwise
an explicit no-skill selection, never implicit automatic selection.

The repository returns a frozen `SkillContextSnapshot` containing the exact
request fields, accepted `ContextSnapshot`, selected memory revisions and
lexical candidate count, exact validated `SkillRegistryBuild`, and selected
`SkillRegistryEntry` tuple. Its constructor verifies task/project identity,
build project, scope/reference membership and order, digests, all candidate
bounds, and parity with the request. The service never selects a latest
version, searches skills by prose, asks a model, refreshes the filesystem, or
silently fills an empty selection.

One storage read transaction returns the accepted task/event snapshot, exact
memory revisions, exact registry build membership, source observations, and
skill snapshots. It verifies project/scoping, expected source digests,
canonical membership order, immutable-row digests, and watermarks before the
transaction ends. The raw storage snapshot is bounded and is converted to
public contracts only after all rows validate. A missing or changed member
fails; there is no live-filesystem fallback.

Schema-3 item order and priority are:

1. mandatory task item;
2. the accepted ascending event prefix;
3. exact task memories, then project memories, in the accepted schema-2 order;
4. selected repository skills, then administrator skills, in registry-build
   order.

One skill `ContextItem` has `source_kind = "skill"`, `source_id =
source_observation_id`, `source_version = metadata_schema_version`,
`source_locator = source_relative_path`, and a content digest over the complete
canonical skill context JSON. Observation identity is used because the JSON
contains configured-root provenance; the same content snapshot observed under
another root/configuration must not reuse a provenance ID with different JSON.
The exact snapshot ID remains in the content and selection reference. That JSON
has exactly these keys:

```json
{
  "configured_root_id": "repo-skills",
  "description": "...",
  "markdown_content": "...",
  "metadata_schema_version": 1,
  "name": "example",
  "permissions": ["workspace.read"],
  "scope": "repository",
  "snapshot_id": "...",
  "source_content_sha256": "...",
  "source_observation_id": "...",
  "source_relative_path": "skills/example/SKILL.md",
  "version": "1.2.3"
}
```

It uses the accepted canonical JSON profile. Content is complete and never
truncated, summarized, interpreted, or executed. Registry-valid source text
may expand beyond `MAX_CONTEXT_ITEM_BYTES` when wrapped; selecting such a
snapshot returns `CONTEXT_ITEM_TOO_LARGE` before packet fitting. It does not
corrupt or delete the registry snapshot.

The accepted limits remain `MAX_CONTEXT_ITEMS = 256`, one item 65,536 UTF-8
bytes, one packet 262,144 UTF-8 bytes, and 1,000 examined event candidates.
Schema 3 adds no hidden candidate pool: memory and skill candidates are exactly
the bounded request selections. Included counts are the lexicographically
maximum `(event_count, memory_count, skill_count)` under item and packet-byte
limits, so task/events outrank memories and memories outrank skills. Each
included category is always a prefix of its canonical candidates.

Omission reasons are derived only from the final `(E, M, S)` and use
item-capacity precedence when item and byte constraints could both describe a
boundary:

- event capacity ignores lower-priority categories and is `255`. If examined
  events have a suffix, its reason is `item_limit` exactly when `E == 255`;
  otherwise it is `byte_limit`;
- memory capacity after the final event prefix is `255 - E`. If selected
  memories have a suffix, its reason is `item_limit` exactly when
  `M == 255 - E`; otherwise it is `byte_limit`;
- skill capacity after the final event/memory prefixes is `255 - E - M`. If
  selected skills have a suffix, its reason is `item_limit` exactly when
  `S == 255 - E - M`; otherwise it is `byte_limit`; and
- events beyond the 1,000-candidate window always use the separate
  `candidate_limit` record, regardless of another event suffix.

Equality above matters only when that category actually has an omitted suffix;
a fully included category has no omission. Lower-priority items never convert a
higher-priority byte omission into an item omission. If mandatory task plus
required omission metadata cannot fit, packet construction raises the accepted
packet-too-large error instead of changing a reason.

The candidate uses an exact canonical-size oracle with
pre-serialized item prefix sums and one pre-serialized omission value for every
possible included count and reason. Canonical array separators and
present/absent omission transitions are included through a finite 16-state
omission-presence/separator table. Item prefix costs are independent arrays for
events, memories, and skills; omission tables have exact item/byte variants,
and the lookup chooses the variant from the higher-priority capacities above.
It precomputes, for every available item-slot count and finite state, the
minimum memory/skill tail cost and the minimum skill cost.
It then (a) scans event counts descending to the first feasible value, (b)
scans memory counts descending with that event count to the first feasible
value, and (c) scans skill counts descending to the first packet within the
exact byte limit. This is bounded by the candidate-array lengths plus one
`memory_count * skill_count` precomputation, not the naive
`events * memories * skills` serialization product. The final chosen packet is
still created through `ContextPacket.create_skill_context(...)`; oracle and
final byte counts must match. Exhaustive small-matrix property tests compare
the optimized result with a brute-force lexicographic oracle, and maximum-bound
tests prove the stated operation bound independent of content distribution.
Every oracle candidate serializes/costs the exact final reason values above;
the final factory rederives them and rejects any alternate classification.

Schema 3 uses at most the existing four omission records, in this exact order:

1. examined-event suffix omitted by item/byte fitting;
2. event candidates beyond 1,000;
3. exact selected-memory suffix omitted by item/byte fitting;
4. exact selected-skill suffix omitted by item/byte fitting.

Every schema-3 omission includes `first_omitted_position`. Skill omission
uses the accepted `ContextOmission` shape: the first omitted source observation
ID, metadata schema version, omitted count, reason, and position. Snapshot/source
digests and locator are verified through exact selection/build membership but
are not serialized into an omission. A candidate-limit reason remains
event-only; memory and skill selections already fail request construction over
their bounds. Omission count/reason/position consistency is validated during
direct construction and parsing. Selected skill references and build entries
must have unique observation IDs and unique snapshot IDs, so one schema-3
packet cannot repeat a content snapshot under another provenance.

## Planned storage schema and migration

The authorized candidate adds exactly the contiguous
`0003_skill_snapshots.sql` migration and advances a fresh or schema-2 database
to schema version 3. It does not edit `0001_core.sql` or `0002_memory.sql`.
Migration discovery, normalized-LF SHA-256 checksum identity, transactional
application, foreign keys, busy timeout, WAL behavior, and error mapping use
the accepted storage machinery. "Previous migration identity" means the
existing normalized checksum contract; it does not invent a conflicting raw
CRLF/LF checksum rule.

The migration plans these eight tables (all byte ceilings use
`length(CAST(value AS BLOB))`, all enums/digests/timestamps have exact checks,
and every text field rejects NUL):

### `skill_snapshots`

| Column | Constraint |
| --- | --- |
| `snapshot_id TEXT PRIMARY KEY` | 64 lowercase hexadecimal characters; recomputed in Python on every read |
| `metadata_schema_version INTEGER NOT NULL` | exactly 1 |
| `name TEXT NOT NULL` | canonical lowercase ASCII grammar, 1..128 bytes |
| `version TEXT NOT NULL` | validated exact SemVer, 1..64 ASCII bytes |
| `description TEXT NOT NULL` | NFC, 1..2,048 UTF-8 bytes |
| `scope TEXT NOT NULL` | repository or administrator |
| `source_relative_path TEXT NOT NULL` | canonical POSIX/NFC, 1..4,096 bytes |
| `canonical_metadata_json TEXT NOT NULL` | exact canonical JSON, at most 8,192 bytes |
| `source_content_sha256 TEXT NOT NULL` | 64 lowercase hexadecimal characters |
| `markdown_content TEXT NOT NULL` | validated normalized body; complete source and body ceilings are rechecked in Python |
| `permission_count INTEGER NOT NULL` | 0..32 and equal to the contiguous child-row count on rehydration |
| `created_at TEXT NOT NULL` | accepted 27-byte UTC timestamp |

It has `UNIQUE(snapshot_id, scope, source_relative_path, name, version)` as a
composite FK target and indexes
`(scope, source_relative_path, name, version, snapshot_id)` and
`(name, version, snapshot_id)`. SQL checks structural bounds; Python
rehydration reconstructs exact canonical metadata/source/snapshot bytes and
rejects semantic or digest corruption.

### `skill_snapshot_permissions`

| Column | Constraint |
| --- | --- |
| `snapshot_id TEXT NOT NULL` | FK to `skill_snapshots`, update/delete restricted |
| `ordinal INTEGER NOT NULL` | 0..31 |
| `permission TEXT NOT NULL` | exact finite allowlist and at most 128 ASCII bytes |

Primary key is `(snapshot_id, ordinal)` and
`UNIQUE(snapshot_id, permission)` rejects duplicates. Application validation
requires contiguous ordinals and the frozen allowlist order.

### `skill_configured_roots`

This table is the global immutable reservation for a trusted logical root ID,
including roots that discover zero skills:

| Column | Constraint |
| --- | --- |
| `configured_root_id TEXT PRIMARY KEY` | canonical root ID |
| `configured_root_sha256 TEXT NOT NULL` | 64 lowercase hex internal scope/path fingerprint |
| `scope TEXT NOT NULL` | repository or administrator |

`UNIQUE(configured_root_id, scope, configured_root_sha256)` is the parent key
for source bindings and build-root manifests. Every refresh inserts or exactly
verifies all configured roots before it can commit, even when a root contributes
no snapshot. Reusing one root ID with another scope/path fingerprint returns
`ROOT_ID_REUSED`; there is no update, replace, or plaintext-path recovery.

### `skill_source_bindings`

This table persists the same-source/same-version invariant across later
refreshes rather than relying on one process scan:

| Column | Constraint |
| --- | --- |
| `source_binding_id TEXT PRIMARY KEY` | SHA-256 of the exact canonical binding identity |
| `configured_root_id TEXT NOT NULL` | canonical root ID |
| `configured_root_sha256 TEXT NOT NULL` | 64 lowercase hex internal per-root scope/path fingerprint; excluded from binding ID and public surfaces |
| `scope TEXT NOT NULL` | repository or administrator |
| `project_root TEXT` | nonnull only for repository; null only for administrator |
| `source_relative_path TEXT NOT NULL` | canonical source path |
| `name TEXT NOT NULL` | canonical name |
| `version TEXT NOT NULL` | exact SemVer identity including build metadata |
| `snapshot_id TEXT NOT NULL` | immutable composite FK to the one accepted snapshot/scope/path/name/version |

`(configured_root_id, scope, configured_root_sha256)` is a composite restricted
FK to `skill_configured_roots`, so a binding cannot invent or weaken a root
reservation.

The binding ID is SHA-256 of canonical UTF-8 JSON over exactly:

```json
{"configured_root_id":"repo-skills","name":"example","project_root":"/workspace","schema_version":1,"scope":"repository","source_relative_path":"skills/example/SKILL.md","version":"1.2.3"}
```

Administrator identity uses `"project_root":null`. Configuration digest and
snapshot ID are excluded. Separate repository and administrator partial unique
indexes cover the same fields despite SQLite NULL semantics. Therefore an
unrelated configuration change cannot bypass the same-source/same-version
rule. If an existing binding resolves to another snapshot/source digest,
refresh returns `SAME_VERSION_DIFFERENT_CONTENT`; `REPLACE`, update, or
rebinding is prohibited. A configured root ID is a stable logical root
identity; an operator changing a root's scope or physical configured path must
assign a new root ID.

Before any binding insert/reuse, storage verifies the immutable root row and
composite FK. Because every configured root is reserved independently of
discovered files, the same stable-root rule also covers empty roots and is
enforced without storing or returning an administrator absolute path.

A second pair of partial lookup indexes omits configured-root ID and keys the
accepted public version identity: repository
`(project_root, source_relative_path, name, version)` and administrator
`(source_relative_path, name, version)`. A `BEFORE INSERT` trigger and the
preinsert repository check reject any existing row under that identity whose
snapshot differs. The same snapshot may have multiple root-specific bindings,
preserving historical provenance across distinct builds without allowing
cross-root same-version content drift. Conflict validation prohibits two such
bindings from becoming duplicate descriptor entries in the same build.

### `skill_source_observations`

| Column | Constraint |
| --- | --- |
| `observation_id TEXT PRIMARY KEY` | exact deterministic observation digest |
| `source_binding_id TEXT NOT NULL` | FK to immutable source binding |
| `configuration_sha256 TEXT NOT NULL` | 64 lowercase hexadecimal characters |
| `first_observed_task_id TEXT NOT NULL` | FK to the first operation task that persisted it |
| `first_observed_at TEXT NOT NULL` | accepted UTC timestamp, excluded from observation ID |

`UNIQUE(configuration_sha256, source_binding_id)` makes one deterministic
observation per binding/configuration. Repository access, scope, root, path,
name, version, and snapshot are reconstructed through the bounded binding and
snapshot join. An insert trigger verifies a repository binding's project root
equals the first task workspace; administrator bindings still require the
operation task/project check. Index
`(source_binding_id, observation_id)` supports exact joins.

### `skill_registry_builds`

| Column | Constraint |
| --- | --- |
| `build_id TEXT PRIMARY KEY` | exact deterministic build digest |
| `configuration_sha256 TEXT NOT NULL` | exact configuration digest |
| `project_root TEXT NOT NULL` | operation project identity, 1..4,096 bytes |
| `root_count INTEGER NOT NULL` | 1..32 and equal to the contiguous build-root rows |
| `entry_count INTEGER NOT NULL` | 0..256 |
| `created_at TEXT NOT NULL` | first committed timestamp; excluded from build ID |
| `origin_task_id TEXT NOT NULL` | FK to task whose workspace root must equal project root |
| `origin_event_id TEXT NOT NULL` | with origin task, composite FK `(origin_event_id, origin_task_id)` to `harness_events(event_id, task_id)` |

Indexes support `(project_root, build_id)` and `(origin_task_id, build_id)`.
There is deliberately no mutable "current", "active", or "latest" build
pointer. The composite audit FK is valid against the accepted
`ux_harness_events_event_task` unique index added by `0002_memory.sql`; an
insert trigger also verifies event type `skill.registry_built`.

### `skill_registry_build_roots`

This table persists the complete ordered root manifest, including roots that
contribute no entry:

| Column | Constraint |
| --- | --- |
| `build_id TEXT NOT NULL` | FK to immutable build |
| `ordinal INTEGER NOT NULL` | 0..31 |
| `configured_root_id TEXT NOT NULL` | exact logical root ID |
| `configured_root_sha256 TEXT NOT NULL` | exact non-plaintext scope/path fingerprint |
| `scope TEXT NOT NULL` | repository or administrator |

Primary key is `(build_id, ordinal)` and `UNIQUE(build_id,
configured_root_id)` rejects repeated roots. The root identity triple is a
composite restricted FK to `skill_configured_roots`. An insert trigger requires
`ordinal < root_count`; Python requires contiguous ordinals, repository-before-
administrator/root-ID order, and recomputes the build's exact
`configuration_sha256` from all rows on every read.

### `skill_registry_build_entries`

| Column | Constraint |
| --- | --- |
| `build_id TEXT NOT NULL` | FK to immutable build |
| `ordinal INTEGER NOT NULL` | 0..255 |
| `observation_id TEXT NOT NULL` | FK to exact source observation |

Primary key is `(build_id, ordinal)`;
`UNIQUE(build_id, observation_id)` prevents repeated observations. An insert
trigger requires `ordinal < entry_count`, matching configuration digests, and
repository project/admin-null scope through the observation/binding join.
It also rejects an existing entry in that build whose joined snapshot ID or
accepted six-field descriptor key matches the proposed observation.
Python verifies contiguous ordinals, exact `entry_count`, joined identities,
canonical total order, and recomputed build ID on every build read. The primary
key ordinal is the ordering authority; exact lookups join at most 256 entries
and never ask SQLite to sort SemVer.

Every one of the eight new tables has `BEFORE UPDATE` and `BEFORE DELETE`
triggers that abort unconditionally. Insert-validation triggers enforce task /
workspace identity, root/configuration identity, observation/snapshot
correspondence, build-event identity, bounded ordinals, and immutable
membership. Snapshot and root rows are append-only; refresh never deletes
historical rows or rewrites an existing ID.

The migration freezes this named secondary-object inventory (PK/UNIQUE
autoindexes remain SQLite-owned):

```text
ux_skill_snapshots_reference
idx_skill_snapshots_order
idx_skill_snapshots_name_version
idx_skill_snapshot_permissions_permission
ux_skill_configured_roots_identity
ux_skill_source_bindings_repository_identity
ux_skill_source_bindings_administrator_identity
idx_skill_source_bindings_repository_public_version
idx_skill_source_bindings_administrator_public_version
idx_skill_source_bindings_snapshot_access
idx_skill_source_bindings_root_configuration
ux_skill_source_observations_configuration_binding
idx_skill_source_observations_binding
idx_skill_source_observations_first_task
idx_skill_registry_builds_project
idx_skill_registry_builds_origin_task
idx_skill_registry_build_roots_root
idx_skill_registry_entries_observation
```

For each table `<table>_prevent_update` and `<table>_prevent_delete` abort.
Additional insert triggers are
`skill_snapshot_permissions_validate_insert`,
`skill_configured_roots_validate_insert`,
`skill_source_bindings_validate_insert`,
`skill_source_observations_validate_insert`,
`skill_registry_builds_validate_insert`,
`skill_registry_build_roots_validate_insert`,
`skill_registry_build_entries_validate_insert`. Readiness freezes index
uniqueness, partial predicates, ordered columns, trigger table/timing/event/SQL,
all FK column orders and `ON UPDATE/DELETE RESTRICT`, and every owned table
column/default/nullability/check definition.

Readiness and exact reads require permission, root, and entry ordinals to be
complete and contiguous. Every configured-root reservation must be reachable
from at least one build-root row; every snapshot must be reachable through a
binding and observation from at least one build entry; every binding and
observation must also be reachable. A directly injected orphan is persisted
corruption and is never repaired or deleted automatically.

Migration/runtime readiness records the exact expected schema-3 tables,
indexes, and triggers extracted through the existing schema-definition
verification pattern. Opening schema 3 fails closed on a missing, extra,
renamed, or altered planned object, foreign-key failure, integrity failure,
noncontiguous migration, checksum mismatch, or rehydrated canonical digest
mismatch. Extra application objects are evaluated using the same accepted
object-allowlist convention rather than silently accepted.

Fresh initialization applies 0001, 0002, and 0003 in one ordered sequence.
Migration discovery requires the packaged versions to be exactly contiguous
`1..N` and V2.2 to contain exact name `0003_skill_snapshots.sql`; a gap,
duplicate, rename, or out-of-order addition fails before DDL. Schema-2 upgrade
applies only 0003. Repeated initialization verifies recorded
names/checksums/object SQL and changes no data. Any DDL, migration-record,
readiness, or injected failure rolls back the complete 0003 transaction and
leaves schema 2 usable. There is no down migration. Before a durable schema-2
database is opened by V2.2 binaries, the operator must create and verify an
out-of-band SQLite backup using the deployment procedure; V2.2 does not add an
automatic backup or deployment facility.

Skill metadata and Markdown are retained as bounded plaintext SQLite data;
V2.2 adds no deletion, retention, redaction, or application-layer encryption.
Database file permissions, backup protection, and encryption at rest remain
operator responsibilities. Administrator absolute paths, filesystem handles /
stable IDs, and skill bodies never enter audit payloads; administrator paths
are never persisted in plaintext (only the internal per-root SHA-256 above).

## Registry persistence transaction

After secure discovery, one private repository operation opens `BEGIN
IMMEDIATE`, invokes the exact manifest revalidator once, then:

1. revalidates the operation task and exact project root;
2. preflights every existing snapshot, configured-root reservation, binding,
   observation, and build ID against the deterministic identity/content/
   membership fields in `PreparedSkillRegistry`; any existing observation or
   build is also fully rehydrated and validated with its stored first-
   attribution fields, rejecting conflict or corruption before calling the
   clock/event factories;
3. if the build already exists, verifies its exact root manifest, entry
   membership, and all joined immutable rows, then returns it idempotently;
4. for a new build only, calls the clock/event factories, reuses every fully
   rehydrated existing observation, and materializes the missing public
   `SkillSourceObservation` values and final public `SkillRegistryBuild` with
   their first persisted timestamps/task/event attribution;
5. inserts missing snapshot rows and ordered permissions, or byte-for-byte
   verifies an existing snapshot ID;
6. appends one `skill.registry_built` Harness event with bounded canonical JSON
   containing build ID, configuration digest, total/repository/administrator
   entry counts, and no content or absolute paths;
7. inserts the build, then inserts or exactly verifies every configured-root
   reservation and inserts all build-root manifest rows, including empty roots;
8. inserts missing source bindings/observations without `REPLACE`, verifies
   every existing field, and inserts all build entries with exact ordinals; and
9. reconstructs the current build through FK-backed exact joins and performs
   bounded root/entry/permission counts, digest, membership, audit, and
   canonical-order checks before commit.

The event, build, root manifest/reservations, entries, bindings, observations,
and snapshots commit or roll back together. The event payload is at most 2,048
UTF-8 bytes. A repeated exact build verifies complete stored
identity/membership, returns its first persisted timestamps/attribution, does
not call the clock/event factories, and appends no event. `BEGIN IMMEDIATE`
serializes concurrent refreshes so identical builds produce at most one event.
All public list/lookups use a read transaction and rehydrate/verify all
requested rows before returning anything; a late row, missing permission/root,
digest mismatch, inconsistent count, or unknown enum is corruption, never a
partial result.

The exact audit payload keys are
`administrator_entry_count`, `build_id`, `configuration_sha256`,
`entry_count`, `repository_entry_count`, and `schema_version` (exactly `1`),
serialized with the accepted canonical event JSON profile. Counts must sum;
precommit verification joins the event type/task/payload back to the build.
The normal persistence path does not call `PRAGMA integrity_check`,
`PRAGMA foreign_key_check`, or scan unrelated task/event/Skill history. Those
repository-wide checks remain part of schema-3 initialization/reopen readiness.

The private storage protocol exposes only bounded contract operations:

```text
persist_skill_registry_build(request, prepared_registry, source_revalidator)
read_skill_registry_build(operation, build_id)
read_skill_snapshot(SkillSnapshotLookupRequest)
read_skill_version(SkillVersionLookupRequest)
read_skill_context_snapshot(SkillContextBuildRequest)
```

No SQLite connection, cursor, row, SQL fragment, filesystem handle, or private
storage type crosses that protocol. Exact build reads fetch at most one build,
32 ordered root rows, and 256 ordered entry rows, each query with one sentinel;
permission joins fetch at most `256 * 32 + 1` rows. List
filtering/count/prefix and version matching run over the already verified
maximum-256 build tuple. Snapshot lookup joins the exact observation/binding to
prove repository project access or administrator scope. Schema-3 context
performs the accepted task/event/memory reads and exact build/member reads in
one SQLite read transaction, verifies all watermarks and digests, and never
consults the live filesystem.

## Finite failure model

Public failures derive from `SkillRegistryError` and carry one finite
`SkillFailureCode`; callers never branch on SQLite text or operating-system
messages. Validation subclasses remain compatible with the accepted general
`ValidationError` boundary where appropriate. The frozen codes are:

| Group | Codes |
| --- | --- |
| request/contracts | `INVALID_CONTRACT`, `ROOT_NOT_CONFIGURED`, `INVALID_ROOT_CONFIGURATION`, `ROOT_ID_REUSED`, `INVALID_SCOPE`, `INVALID_EXACT_SELECTION` |
| discovery limits | `ROOT_LIMIT_EXCEEDED`, `DIRECTORY_LIMIT_EXCEEDED`, `ENTRY_LIMIT_EXCEEDED`, `FILE_LIMIT_EXCEEDED`, `DISCOVERY_DEPTH_EXCEEDED`, `SOURCE_TOO_LARGE` |
| source I/O/security | `ROOT_MISSING`, `ROOT_UNREADABLE`, `SOURCE_MISSING`, `SOURCE_UNREADABLE`, `INVALID_UTF8`, `PATH_ESCAPE`, `LINK_OR_REPARSE_REJECTED`, `MOUNT_BOUNDARY_REJECTED`, `DUPLICATE_PHYSICAL_SOURCE`, `PATH_ALIAS_COLLISION`, `ROOT_CHANGED`, `DIRECTORY_CHANGED_DURING_SCAN`, `SOURCE_CHANGED_DURING_READ`, `UNSUPPORTED_FILESYSTEM_SECURITY` |
| metadata | `INVALID_METADATA_DELIMITER`, `DUPLICATE_METADATA_KEY`, `UNKNOWN_METADATA_KEY`, `UNSUPPORTED_METADATA_STRUCTURE`, `INVALID_METADATA_VALUE`, `INVALID_NAME`, `INVALID_VERSION`, `INVALID_PERMISSION`, `DUPLICATE_PERMISSION` |
| identity/conflict | `DUPLICATE_IDENTITY`, `SAME_VERSION_DIFFERENT_CONTENT`, `SNAPSHOT_DIGEST_MISMATCH`, `BUILD_DIGEST_MISMATCH` |
| lookup | `BUILD_NOT_FOUND`, `SNAPSHOT_NOT_FOUND`, `EXACT_VERSION_NOT_FOUND`, `SCOPE_ACCESS_DENIED` |
| persisted integrity | `SNAPSHOT_CORRUPTION`, `OBSERVATION_CORRUPTION`, `BUILD_CORRUPTION`, `AUDIT_CORRUPTION` |
| storage/context | accepted `STORAGE_CLOSED`, migration/checksum/storage transaction errors, `CONTEXT_ITEM_TOO_LARGE`, `CONTEXT_PACKET_TOO_LARGE`, `CONTEXT_SNAPSHOT_INVALID` |

The metadata parser maps anchors, aliases, tags, mappings, nested/flow lists,
merge keys, arbitrary coercion, and any non-grammar construct to
`UNSUPPORTED_METADATA_STRUCTURE`; it does not expose or depend on YAML parser
terminology at runtime.

Messages are stable templates of at most 2,048 UTF-8 bytes. They may carry a
bounded root ID, source-observation/build/snapshot digest, numeric actual and
maximum values, and a source-relative locator truncated to a safe 512-byte
diagnostic prefix plus its SHA-256. They never contain full skill content,
absolute administrator paths, secrets, raw SQL/rows, traceback text, or an
unbounded OS exception string. Original exceptions remain chained for local
diagnostics. SQLite constraint text is translated at the repository boundary;
unknown database failures become the accepted stable storage error.

## Security and capability consequences

- A skill is inert data. Parsing Markdown does not treat prose, code fences,
  links, HTML, or front matter as instructions.
- The registry has no Coding Tools MCP client, model, tool invocation,
  `subprocess`, `eval`, `exec`, dynamic import, plugin loader, network call, Git
  call, or package-manager integration.
- Declared permissions are included in canonical metadata, complete-source
  digest, snapshot identity, persisted rows, and context content, but grant no
  authority and bypass no future Tool Broker/user authorization.
- All configured roots are read-only inputs. Tests instrument filesystem
  operations to prove no create/write/delete/rename/chmod/install call occurs.
- Administrator visibility is cross-project only through exact persisted
  observation/build rules. Absolute administrator paths never enter context,
  events, public contracts, or errors.
- Repository observations are readable only for an operation task whose exact
  stored workspace root equals the observation/build project root.
- There is no background watcher, automatic refresh, implicit current build,
  source fallback, recovery mutation, retention deletion, or deployment work.

## Deterministic implementation test matrix

The accepted implementation adds focused modules for contracts,
parser/SemVer, secure discovery,
registry/storage, schema-3 context, and migration, while preserving every
accepted test. At minimum it proves:

### Contracts, grammar, and identity

- frozen/slots immutability, tuple-only collections, direct-construction and
  storage-rehydration validation, equality, repr safety, and every byte limit;
- exact root/name/path/digest/timestamp grammars and root-configuration digest
  goldens, Linux and Windows canonical absolute-path UTF-8 byte goldens,
  per-root scope/path digest goldens stable across close/reopen and process
  restart, complete ordered build-root manifest reconstruction, and persisted
  root-ID reuse rejection (including an empty root) without plaintext
  administrator paths;
- LF, CRLF, and CR input normalize to the same accepted source identity while
  BOM, invalid UTF-8, NUL, non-NFC metadata, and over-limit raw or normalized
  bytes fail;
- exact front-matter delimiter/key/list/body state-machine goldens, canonical
  metadata JSON, duplicate/unknown/out-of-order/missing keys, whitespace,
  quoting, empty values, YAML anchors/aliases/tags/merge/nesting/flow syntax,
  and arbitrary scalar-looking values;
- full SemVer matrix: core numbers/leading zeros, prerelease numeric and ASCII
  identifiers, build metadata, exact identity, precedence, total tie-break,
  maximum 64 bytes, and no range/latest behavior;
- complete permission allowlist, valid unique counts zero through six,
  canonical order, duplicate/unknown/empty/non-ASCII cases, count-first failure
  for a syntactic 33-item list, and permission participation in
  metadata/source/snapshot digests;
- snapshot, binding, observation, and build digest goldens, plus one-field
  perturbation tests proving every inclusion and intentional exclusion.

### Filesystem discovery and security

- configured roots only; no HOME/PATH/cwd/parent/network/package fallback;
- root/scope order, breadth-first entry order, exact case-sensitive `SKILL.md`,
  hidden-entry neutrality, global counters, and repeated-run identical output
  under randomized enumeration;
- boundaries at 32/33 roots, 1,024/1,025 directories, 4,096/4,097 entries,
  256/257 candidates, depth 8/9, file 65,536/65,537 bytes, and path 4,096/4,097
  bytes, with the path-byte boundary exercised separately for repository,
  Linux administrator/project, and Windows administrator/project forms using
  both ASCII and multibyte NFC components;
- repository containment, absolute/drive/UNC/backslash/empty/`.`/`..`/NFC
  escapes, Linux project-root parent symlink/rename/reopen races, case-fold
  collisions, aliases, hard links, and duplicate physical identity;
- Linux administrator-path cases for `/`, trailing/repeated separators,
  empty/dot components, NFC, case, O_PATH dentry-spelling equality, and a
  Landlock-style denial of readable `/` with an allowed final root; Windows
  cases for uppercase/lowercase drives, `C:\` volume root, native/forward and
  trailing/repeated separators, empty/dot components, UNC/device/extended/NT/
  volume-GUID paths, ADS, DOS device basenames, NFC, component case, 8.3
  aliases, and exact enumerated-name equality;
- equivalent and noncanonical spellings reject before any digest is accepted
  into identity or reservation;
  pure lexical failures produce no candidate digest, enumeration aliases never
  admit their candidate digest into identity/reservation, and accepted path
  bytes plus per-root/configuration digests have cross-restart goldens, while
  same-root-ID exact reuse succeeds and changed-path/scope reuse returns
  `ROOT_ID_REUSED`;
- Windows operation roots prove byte equality with the persisted
  `task.workspace_root`, accept exact lexical persisted bytes for storage-only
  reads even after the directory disappears, require exact live enumeration
  only for refresh, reject physically equivalent caller spellings and
  noncanonical historical stored roots without rewriting, and preserve
  schema-1/schema-2 task/context bytes; Linux operation roots receive the
  corresponding exact-byte tests;
- real supported-platform symlink/no-follow behavior and capability-adapter
  tests for Linux bind/submount identity and Windows junction/reparse identity;
- injected Windows adapter tests map mapped drives/remote-volume providers to
  `MOUNT_BOUNDARY_REJECTED`, `SUBST`/object-manager aliases to
  `PATH_ALIAS_COLLISION`, and missing/ambiguous proof capability to
  `UNSUPPORTED_FILESYSTEM_SECURITY`; unavailable real fixtures are reported
  separately rather than treated as source coverage;
- capability absence and unsupported platforms fail before discovery with no
  unsafe fallback;
- unreadable/missing roots and files, special files, directory mutation, root
  replacement, insertion/deletion/rename of a previously unretained entry,
  file replacement before/during/after read, short read, digest change, exact
  second-manifest mismatch, ABA-to-identical-state behavior, and every
  revalidation injection point;
- all-or-nothing results and proof that source trees receive no write, create,
  rename, delete, chmod, installation, or repair operation.

Tests that cannot create a privileged mount/reparse fixture in the local
environment must exercise the exact identity/capability adapter with a fake and
report the real-platform path as untested, not silently pass it. Authoritative
Linux verification exercises the actual no-follow/mount-identity path without
changing system configuration or requiring root.

### Registry and persistence

- empty valid build, 256-entry build, all three valid nonempty enabled-scope
  tuples, empty/duplicate/reversed/non-tuple scope rejection, canonical list
  prefixes, exact count, exact snapshot/observation/version lookup, repository
  project isolation, cross-project administrator visibility, and missing exact
  references;
- coexistence across root/path/scope/version, no shadow/latest fallback,
  cross-root duplicate-descriptor rejection even for the same snapshot,
  cross-root same-version/different-content conflict, duplicate physical
  source, persistent binding conflict, and existing-ID/different-bytes
  corruption;
- idempotent refresh returns the first persisted timestamps, exact membership,
  and no second event or clock/event-factory call; public observation/build
  values are materialized only after in-transaction preflight; concurrent
  identical refreshes serialize to the same build; concurrent conflicting
  refreshes yield one commit and one structured conflict;
- injected failure at every insert/event/precommit point leaves no snapshot,
  root reservation, build-root row, binding, observation, event, build, or
  entry fragment;
- large unrelated task/event/build history does not invoke repository-wide
  verification from persistence; traced write SQL contains neither integrity /
  FK checks nor an unscoped historical table read;
- explicit `ORDER BY` parity with Python keys, contiguous
  permission/root/entry ordinals, count checks, every FK/index/trigger,
  UPDATE/DELETE rejection, and raw persisted corruption detection;
- source disappearance/change after commit does not affect historical exact
  lookup; close/reopen returns identical descriptors/builds/digests;
- fresh database, schema-2 upgrade, repeated initialization, normalized
  migration checksum, contiguous version, previous-checksum mismatch,
  missing/extra/altered object, DDL/record/readiness rollback, FK/integrity
  checks, and schema version 3;
- accepted task/event/memory behavior and schema-2 storage remain byte- and
  behavior-compatible.

### Schema-3 context and negative capability proof

- exact request selection/membership/scope/digest validation and one-read-
  transaction snapshot consistency;
- canonical skill item JSON/provenance/digest goldens and context item wrapper
  expansion over 65,536 bytes;
- task/event/memory/skill ordering, all four omission positions/reasons, every
  item/packet/candidate boundary, simultaneous item/byte reason precedence for
  each category, lower-priority noninterference, and lexicographic `(E,M,S)`
  fit;
- optimized size oracle versus brute force across exhaustive small matrices,
  maximum-bound work-count proof, final oracle/factory byte equality, and
  deterministic repeated packet digest;
- schema-1 and schema-2 canonical JSON/digest golden fixtures remain exactly
  identical, while parser routes 1/2/3 explicitly and rejects unknown versions;
- static import/call assertions plus injected sentinels prove no model, MCP,
  Tool Broker, subprocess/shell, Git, network, package manager, dynamic import,
  skill execution, automatic installation, source-root write, or new external
  dependency.

The implementation validation order is focused tests, complete deterministic
offline suite, compileall, diff review, and supported-platform conformance. A
source regression is never hidden as an environment limitation; unsupported
filesystem capability is reported separately and remains fail closed.

## Implementation checkpoints

Planning acceptance alone stopped before this section. After the separate
V2.2-only user authorization, Desktop Codex created the authorized
implementation branch from the exact accepted planning/base commit and used
these reviewable checkpoints:

1. **Contracts and pure parser** - finite values/failures/limits, strict
   metadata state machine, SemVer, canonical identity functions, and focused
   pure tests. No filesystem or SQLite work.
2. **Filesystem capability and loader** - platform capability gate,
   handle-relative no-follow traversal, bounded reader, retained-handle
   revalidator, deterministic discovery, mutation injections, and security
   tests. No persistence.
3. **Migration and repository** - add only `0003_skill_snapshots.sql`, schema
   readiness, immutable eight-table persistence, exact read/write transactions,
   events, corruption checks, migration/storage tests, and close/reopen.
4. **Registry service** - explicit refresh/list/exact operations, persistent
   conflicts, project isolation, idempotency/concurrency, and audit tests.
5. **Schema-3 context** - exact skill snapshot selection, one-transaction
   combined read, additive constants/factory/service/parser route, exact
   fitting oracle, schema 1/2 compatibility goldens, and context tests.
6. **Closeout candidate** - full offline verification, supported-platform
   report, documentation facts, complete diff/security review, one scoped
   implementation commit, and push of only the authorized task branch.

At each checkpoint, a failed invariant is fixed in the current authorized
scope; it never triggers a new dependency, weaker traversal, architecture
change, deployment, experiment ref, or V2.3 work.

## Planning-candidate validation and branch workflow

The planning branch history must descend from exact base
`939c689cd71e072ff6e11e7a39582c1d511b4c51` on the existing remote branch
`task/v2-skill-registry-plan`. The first candidate has that exact parent;
review-fix commits append linearly and never rewrite prior history. If the
branch is absent locally, first fetch the exact remote branch and create a
tracking checkout; do not create a divergent same-name branch before checking
the server. A separate worktree is optional for Desktop Codex and, if used,
must be an explicit valid local Windows path.
ChatGPT Web does not need to create a worktree, and neither surface modifies
production Coding Tools MCP sandbox policy for this task.

Only these tracked files may differ:

```text
docs/exec-plans/active/v2-skill-registry.md
research/DEVLOG.md
research/PROJECT_STATE.md
```

Required documentation checks are:

```text
git diff --check
git status --short --branch
git diff --name-status
git diff --stat
git diff --exit-code -- AGENTS.md README.md docs/architecture src tests pyproject.toml src/harness_gateway/storage/migrations
git diff --cached --name-status
```

Optional baseline verification uses the active Python 3.11+ interpreter for
the current OS, not a hard-coded `/usr/bin/python3` path. For example:

```text
python -m unittest discover -s tests -p "test_*.py"
python -m compileall -q src tests
git fsck --full
```

On POSIX the discovered command may be `python3`; the handoff records the exact
interpreter and command actually used. Environment-specific failures are
reported, not rewritten as source success.

## Planning handoff and review closeout

The initial documentation-only candidate commit message was:

```text
docs: plan v2.2 skill registry
```

The documentation-only plan-review closeout commit message is:

```text
docs: close v2.2 skill registry plan review
```

It is pushed only to `task/v2-skill-registry-plan`; no merge, fast-forward of a
permanent ref, implementation branch, experiment ref, or deployment follows.
ChatGPT Web accepted the corrected substantive candidate
`0f751bbdd972a9921f2d41485be7e0ce3325eba1` with no P0 or P1 findings. This
documentation-only closeout records that decision while retaining the exact
implementation and deployment boundaries. The handoff records exact parent/
candidate hashes, changed files, validation commands/results, untested paths,
design summary, and:

```text
change_origin: codex-bootstrap
required_base: 939c689cd71e072ff6e11e7a39582c1d511b4c51
branch: task/v2-skill-registry-plan
plan_scope: v2.2-skill-registry-only
review_status: accepted
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: false
implementation_present: false
implementation_review_status: pending-chatgpt-review
implementation_scope: planning-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
runtime_impact: none
storage_impact: planning-only
security_impact: planning-only
dependency_impact: none
migration_impact: none
production_impact: none
```

The block above is the historical planning closeout. ChatGPT accepted the plan,
and the user subsequently supplied the separate V2.2-only implementation
authorization.

## Implementation review and accepted closeout

The authorized implementation was developed on `task/v2-skill-registry` from
exact base `985b3e0f51d679f3de00734f15037f8f14a6cb5b`. It adds only the frozen V2.2
contracts, parser/configuration, secure filesystem loader, registry service,
eight-table `0003_skill_snapshots.sql`, storage repository, schema-3 context,
tests, and factual documentation.

ChatGPT Web reviewed initial implementation candidate
`7ad012f71e926307ab694f504fd28e3a74185fa2` and returned `changes_required`
with no P0 and two P1 findings: trusted-mode Linux could not read/enumerate `/`,
and refresh precommit ran repository-wide integrity/history verification. The
linear review-fix implementation at
`79c832388e0cc13bf71db0828d980eaf8a529993` addresses only those findings and
associated cross-host fixtures. ChatGPT Web accepted it with no remaining P0,
P1, or required-change findings.

The focused Skill suite runs 82 tests: 81 pass and one native Windows directory-
link fixture skips with `os_error=1314`; the ten pre-existing modules pass
150/150. The complete Windows suite executes 232 tests on CPython 3.11.15 and
3.14.6: 231 pass and the same fixture skips. Native traversal and hard-link
rejection pass. Authoritative trusted-mode Linux used Python 3.12.3 and Landlock
ABI 4, passed 232/232 with zero skips, and exercised all three real native
loader/link cases. Targeted security/write checks passed 5/5. Compileall,
dependency/migration identity, negative-capability scans, diff checks, and
`git fsck --full` pass; fsck reports only four pre-existing dangling blobs.

After exact documentation closeout acceptance, `main`, `stable`, and
`bootstrap/codex` were atomically fast-forwarded to this accepted history. The
review branch remains because the central repository prohibits branch deletion.
No experiment reference or deployment was created.

```text
change_origin: codex-bootstrap
required_base: 985b3e0f51d679f3de00734f15037f8f14a6cb5b
branch: task/v2-skill-registry
plan_review_status: accepted
accepted_plan_candidate: 0f751bbdd972a9921f2d41485be7e0ce3325eba1
implementation_authorized: v2.2-only
implementation_present: true
implementation_review_status: accepted
accepted_implementation_commit: 79c832388e0cc13bf71db0828d980eaf8a529993
merge_status: merged
implementation_scope: v2.2-only
experiment_eligible: false
deployed: false
v2_3_authorized: false
runtime_impact: accepted-v2.2-skill-registry
storage_impact: additive-schema-3-accepted
security_impact: capability-gated-read-only-skill-sources
dependency_impact: none
migration_impact: additive-0003-only
production_impact: none
```

No deployment, experiment, or V2.3 work follows from this closeout.
