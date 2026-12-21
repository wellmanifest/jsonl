# Diagit NO_LICENSE qualification

- **Repository:** `wellmanifest/jsonl`
- **Finding:** `DIAGIT-META-002` / category `repository-metadata` / code `NO_LICENSE`
- **Severity:** `SEVERITY_INFO`
- **Fingerprint:** `2568e5c6773b6e1a7a27fd2baf39b22edc74d48f481f1a9a42f785203ecb045f`
- **Audit observation:** 2026-10-21 fleet experience window 04:15-12:15 UTC (observed HEAD `133b5e9ea9ba5bcddc2038ba0d72984fc4582d53`)
- **Verification HEAD:** `434739a6fa3d96061a29f242728ea5cf4d9df29f` (frozen `main` base)
- **Verified at:** 2026-12-21
- **Ticket:** `project/ticket-011`

## Finding under test

Diagit reported that the repository has no root license file:

> Repository has no root license file.

The finding is an informational repository-metadata observation. It is not a
claim that the repository violates a specific license obligation.

## Verification

Read-only checks were performed against the frozen base:

```text
$ git rev-parse HEAD
434739a6fa3d96061a29f242728ea5cf4d9df29f

$ ls -la
# root listing: no LICENSE, LICENSE.md, LICENSE.txt or COPYING file

$ git ls-tree -r --name-only HEAD | grep -i -E 'licen|copying'
# no output
```

No root license file exists at the audited HEAD or at the frozen verification
HEAD. The finding is therefore **factually accurate (true positive)** as a
statement about repository metadata.

The finding was also checked against repository history:

```text
$ git log --all --oneline --decorate -- LICENSE LICENSE.md LICENSE.txt COPYING
# no output
```

No license file has been added or removed in the available history.

## Owner-profile alignment

`wellmanifest/license` defines the software owner as
**Tomasz Sapletta Prototypowanie.pl** (NIP `5881918662`, REGON `220665410`) and
two official profiles:

| Profile | SPDX identifier | Applies to |
| --- | --- | --- |
| `opensource-python` | `Apache-2.0` | Public Python SDKs, open-source PyPI packages, public CLI tooling |
| `proprietary-anti-mining` | `LicenseRef-Wellmanifest-Proprietary-Anti-Mining` | Web projects, SaaS/backends, private or commercial engines |

The decision matrix applies, in order: an explicit user/ticket selection, then
the public open-source Python package default (`Apache-2.0`), then the
proprietary default.

For this repository:

- No explicit license selection exists in the ticket or repository metadata.
- `pyproject.toml` contains only `tool.wellmanifest` and `tool.pytest`
  configuration. It declares no build backend, distribution metadata, package
  name or runtime dependencies, so this repository is not currently a published
  PyPI/Python package.
- The repository is public `HOME` pack tooling, which is profile-compatible
  with `opensource-python` if and when public distribution is intended.
- Several sibling `wellmanifest` standards repositories also have no root
  license file, so the absence is consistent with an ecosystem-wide owner
  decision rather than a jsonl-specific regression.

**No license file was created or modified.** Selecting and applying a license
requires an explicit owner decision under `wellmanifest/license`; it is not a
safe automatic integration change.

## Semantic version and dependency comparison

| Fact | Audited HEAD `133b5e9` | Verification HEAD `434739a` | Qualification |
| --- | --- | --- | --- |
| `VERSION` | `0.1.0-dev` | `0.1.0-dev` | Unchanged; no release-version regression |
| `tool.wellmanifest.standard` | `0.20.32` | `0.20.168` | Same major/minor; patch-level governance adoption advance |
| Runtime dependencies | none declared | none declared | Unchanged |
| Git/dependency manifests | no license-relevant dependency change | no license-relevant dependency change | No dependency edit required |
| PyPI distribution target | none | none | Git dependencies must not be changed for this finding |

Because the repository does not target PyPI distribution, the ticket's
conditional dependency rule (change git dependencies only for PyPI distribution)
is not triggered. No dependency manifest was changed.

## Local CI and protected OneDev

Local CI is present, so the finding is not caused by missing CI:

- `.github/workflows/ci.yml` provides the required `test` check, running
  `standard/jsonl_check.py self-test` and candidate-profile validation.
- `.github/workflows/new-project-governance.yml` provides the observational
  `governance / remote lifecycle` and `governance / enforce` checks.
- `.governance/required-checks.json` declares `requiredCheckNames: ["test"]`
  bound to `.github/workflows/ci.yml`.
- The local protected OneDev endpoint was reachable on loopback
  (`http://127.0.0.1:6610/`, HTTP 200) during this verification.

Historical protected-validator receipts for this repository were observed
read-only:

| PR | Head | Receipt status | Required `test` |
| --- | --- | --- | --- |
| #8 | `c3de8822160d` | approved | PASS |
| #10 | `f681e1cc809f` | approved | PASS |
| #11 | `ea81f1491fc2` | approved | PASS |
| #13 | `49bf9a1e1ff8` (integrated as `434739a`) | blocked | PASS |

The PR #13 receipt also recorded observational `governance / enforce` as FAIL
with `SEMANTIC_REVIEW_UNAVAILABLE`. That is review/CI history for the base
merge and does not change the license qualification; it grants no authority and
is not re-interpreted here.

## Qualification outcome

**Outcome: no-change.**

`NO_LICENSE` is an accurate repository-metadata observation, but it does not
require an automatic change from this workstream:

1. The repository intentionally has no license file and no explicit owner
   selection.
2. Applying a license is an owner decision under `wellmanifest/license`; the
   integration workstream must not create a root license or edit dependency
   metadata unilaterally.
3. No pre-existing native license ticket was found in `project/TICKETS.md` or
   `project/ticket-*/intent.json` to link this finding to.
4. If public PyPI/Python distribution is intended, the owner-consistent
   follow-up is a separate integration ticket selecting the
   `opensource-python` profile (`Apache-2.0`). That action is outside this
   ticket's scope.

No source, dependency, CI or license file was changed by this qualification.
