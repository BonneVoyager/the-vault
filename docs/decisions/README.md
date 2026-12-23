# Decisions log

The specs in `specs/` say what holds now, in the present tense, with no dates. This folder holds what was taken out of them on 2026-12-23: when each rule came to be, who or what asked for it (an owner decision, a security review finding, a bug hunt finding, an alignment of the spec to the code), and what it replaced.

One file per spec, with the spec's own section numbers as headings:

| Spec | Log |
|---|---|
| `specs/00-overview.md` | `00-overview.md` |
| `specs/01-vault-format.md` | `01-vault-format.md` |
| `specs/02-core-api.md` | `02-core-api.md` |
| `specs/03-sync.md` | `03-sync.md` |
| `specs/04-macos.md` | `04-macos.md` |
| `specs/05-ui.md` | `05-ui.md` |

## Entry format

```
- **2026-11-28** · owner decision; security review 2026-11-26 L-29 · What was decided, in one or two sentences. What it replaced, if anything.
```

- The date is the day of the decision or of the change to the spec. An entry whose date the spec never recorded starts with **undated**.
- The source names the finding ids as the review wrote them (L-29, I-12, N-3, "finding 35"). Code comments cite these ids; the reports are in `docs/qa/`.
- Entries are in date order within a section, oldest first.

## Rule for changing a spec

Write the new rule into the spec as if it had always been so, and add one entry here saying what changed and why. Do not put dates, "since", "previously", "aligned to code" or review ids that only explain history into the spec. A review id stays in the spec only where it names something (for example a test or a limit known by that id).
