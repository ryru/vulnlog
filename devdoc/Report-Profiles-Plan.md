# Plan: report profiles

The steps that deliver [Report-Profiles-Design.md](Report-Profiles-Design.md), in order, each a reviewed commit. The
design says what and why, this plan says how and in which order.

Status on 2026-12-04: steps 1 to 4 exist in the working tree of branch `impact-report-packages`, uncommitted and
mixed in one change. All checks pass with them. Steps 5 to 9 are open. Several of them wait for answers to open
questions of the design, named per step.

## How to work

- One step, one commit, after review. A commit message says what the step gives a user or a developer, briefly.
- Every commit passes the checks on its own:
  `./gradlew --continue :lib-domain:check :lib:check :cli-app:check :gradle-plugin:check`.
- Every commit leaves the output without a profile unchanged. The goldens of the impact report only change in the
  HTML template, never in the report data, until a step adds goldens for a profile.
- A touched file gets its tests reviewed too: arrange, act, assert, no redundant cases, names that say the behaviour.
- New DTOs go into `reflect-config.json` for the native image, `ReflectConfigTest` checks it.
- Docs and KDocs follow `devdoc/User-Documentation.md`.

## Overview

| Step | What | State | Waits for |
|---|---|---|---|
| 1 | Packages as their own type in the report entries | in the working tree | |
| 2 | Field catalogue, profiles, resolution, projection | in the working tree | |
| 3 | Projection in every format, the canary test | in the working tree | |
| 4 | `--profile` and `--fields` on the CLI, reference docs | in the working tree, docs open | Q16, Q19 |
| 5 | Profile files and `--profile-file` | open | Q17, Q18 |
| 6 | Profiles in the Gradle plugin | open | Q2, Q9 |
| 7 | Goldens for `external`, ADR-8 amendment, how-to guide | open | Q6, Q10, Q14 |
| 8 | Leaks the design found: repeated fields and scanner primary IDs | open | Q20, Q21 |
| 9 | Follow-ups with designs of their own | open | Q8, Q11, Q12, Q13, Q15 |

## Splitting the working tree into steps 1 to 4

The change in the working tree is one piece. These lists split it into the first four commits. Where a file belongs
to two steps, the step that needs it to compile takes the named lines, staged by hunk.

Step 1:

- `lib-domain/.../model/reporting/AffectedPackage.kt` (new)
- `lib-domain/.../model/reporting/ImpactEntry.kt`
- `lib-domain/.../core/reporting/Reporting.kt`
- `lib-domain/src/testFixtures/.../DomainFixtures.kt`
- `lib-domain/.../core/reporting/ReportingTest.kt`
- `lib/.../codec/report/ReportFields.kt`
- `lib/.../codec/impact/EntryText.kt`
- `lib/.../codec/impact/ImpactReportMapper.kt`
- `lib/.../codec/impact/dto/PackageDto.kt`
- `lib/.../codec/report/ReportFieldsTest.kt`, `ImpactReportEncoderTest.kt`, `ImpactReportGoldenTest.kt`

Step 2:

- `lib-domain/.../core/profile/` (new): `ImpactField.kt`, `Profile.kt`, `BuiltInProfiles.kt`, `ResolveProfile.kt`
- `lib-domain/.../core/reporting/ProjectImpactReport.kt` (new)
- `lib-domain/.../core/reporting/ImpactReport.kt`
- `lib/.../codec/impact/dto/ImpactReportDto.kt` and, in `ImpactReportTableView.kt`, the `Vulnlog` line, because
  `vulnlogVersion` becomes nullable
- `lib-domain/.../core/profile/ResolveProfileTest.kt`, `lib-domain/.../core/reporting/ProjectImpactReportTest.kt`
  (both new)

Step 3:

- `lib/.../codec/impact/HiddenFields.kt` (new), `ImpactReportEncoder.kt`, `FactColumns.kt`, the rest of
  `ImpactReportTableView.kt`
- `lib/src/main/resources/report/vulnlog-report-simple.html` and its golden
- `lib/.../app/report/ImpactReportRequest.kt`, `ImpactReportOutcome.kt`, `ImpactReportUseCase.kt`,
  `ImpactReportProfileRejected.kt` (new)
- `lib/.../render/ProfileMessages.kt` (new), `ImpactReportMessages.kt`, `ImpactReportMessagesTest.kt`
- `cli-app/.../Exits.kt` and `gradle-plugin/.../internal/Outcomes.kt`, because their `when` over the failed outcomes
  must name the new one
- `lib/.../codec/impact/ImpactReportProfileTest.kt` (new)

Step 4:

- `cli-app/.../ProfileOptions.kt` (new), `ImpactReportCommand.kt`, `ImpactReportCommandTest.kt`
- the docs listed in step 4

## Step 1: packages as their own type

Goal: a report entry holds its packages as `AffectedPackage`, the purl split into ecosystem, namespace, name, version
and the canonical purl. A later step can then erase the purl or the version and keep the rest. No output changes.

Changes:

- `AffectedPackage(ecosystem, namespace, name, version, purl: String?)` in `model.reporting`.
- `toAffectedPackage(purl)` in `core.reporting`, used by `collectImpactEntries`.
- `labelPackageName` and `sortPackages` take an `AffectedPackage`. Packages sort by ecosystem, by the name a reader
  sees, by version, then by purl. The purl can't be the first key anymore, because a profile can hide it. As a side
  effect `musl` sorts before `musl-utils`.
- `PackageDto.purl` becomes nullable.

Tests: the collection test checks the split parts, a qualifier included. The fixture `affectedPackage(value)` builds a
package from a purl string for the codec tests.

Commit message: `refactor: Carry the packages of a report entry with their purl split into parts`

## Step 2: field catalogue, profiles, projection

Goal: the core can resolve a profile and erase from an impact report everything the profile hides. Nothing calls it
yet.

Changes:

- `ImpactField`: the catalogue of the fields a profile can show or hide, with `path`, `parent` and `reportLevel`.
  `coreFieldPaths` lists the fields every report shows. Core fields are not enum values, so no code path can hide
  them.
- `Profile(name, fields, aliasPrefixes)`. `fields` is expanded: a parent brings its children unless the profile lists
  children, a child brings its parent.
- `FULL_PROFILE`, `EXTERNAL_PROFILE`, `builtInProfiles`.
- `ProfileRequest`: `None`, `BuiltIn(name)`, `Definition(name, extends, fields, aliases)`. The CLI field list builds
  a `Definition` now, the profile file and Gradle build one later.
- `resolveProfile(request)` gives `ProfileOutcome.Resolved` or `Rejected` with every `ProfileProblem` at once:
  `UnknownProfile`, `UnknownFields`, `BlankAliasPrefix`.
- `projectImpactReport(report, profile)`:
  - erases each hidden entry value to `null` or an empty set, and the hidden children of packages, reports and
    resolutions
  - applies the alias rule
  - always erases `vulnIds` and `suppress` of the reports and `ref` of the resolutions
  - erases `vulnlog_version`, `inputs`, and the whole filter when `filter` is hidden. Otherwise it erases the filter
    dimensions of hidden fields and keeps only the requested IDs that the report shows.
  - merges again
  - sets `ImpactReport.shown`
- `ImpactReport.vulnlogVersion` becomes nullable, `ImpactReport.shown` defaults to every field.

Tests: resolution of built-ins, field lists, expansion, `extends`, problems together. Projection with `full` and
`external`, the state kept, the merge after projection, the filter values.

Commit message: `feat: Resolve report profiles and erase the fields they hide from the impact report`

## Step 3: projection in every format

Goal: the impact report use case takes a profile, and every format shows only its fields.

Changes:

- `ImpactReportRequest.profile`, last parameter with default `None`, so callers that pass arguments by position keep
  working.
- `generateImpactReport` resolves the profile first and fails with `ImpactReportProfileRejected`. It projects after
  the merge. `ImpactReportOutcome.Generated` carries the applied filter and the profile, so `-v` shows what the run
  did, not what the reader sees.
- JSON: `removeHiddenFields` removes the keys of hidden fields from the tree, including inside the `packages`,
  `reports` and `resolutions` arrays. The HTML embeds the same tree.
- Table: no Filter line when `filter` is hidden, no Vulnlog line without a version, no Disposition column when
  `disposition` is hidden (`selectFactColumns`).
- HTML template: the Filter row only when the key exists, aliases and the purl tooltip only when present.
- Messages: `renderProfileResolution` at verbose level, `renderProfileProblems` for failures. The CLI maps the
  failure to exit code 5. The Gradle plugin turns it into a `GradleException`.

Tests:

- `ImpactReportProfileTest`:
  - the canaries, with a first test that finds every marker under `full`
  - no scanner ID or ticket reference under any profile
  - no Snyk alias under `external`
  - every catalogue name is a JSON key
  - missing key against `null`
  - the table without the Disposition column and the Filter line
- The message tests name the profile and its problems.

Commit message: `feat: Leave the fields a profile hides out of every impact report format`

## Step 4: profiles on the command line

Goal: `vulnlog report impact` takes `--profile <name>` or `--fields <list>`.

Changes:

- `profileOptions()`: clikt's `mutuallyExclusiveOptions` over `--profile` and `--fields`, giving a `ProfileRequest`.
  The help of `--profile` lists the built-in profiles.
- `ImpactReportCommand` passes the request on and gets an example in its epilog.

Docs, still to write:

- `docs/modules/ROOT/pages/reference/cli-report-impact.adoc`:
  - the two options
  - the field catalogue, with the core fields and the parent and child rule
  - the built-in profiles
  - the JSON note that keys can be missing under a profile
- `docs/modules/ROOT/pages/reference/exit-codes-and-messages.adoc`: the two new failures under exit code 5.

Tests: a profile hides fields in the JSON, a field list shows only its fields, an unknown profile and an unknown field
exit with 5 and their hints, the two options together are a usage error.

Waits for: Q16, whether `--fields` is the right form of the string argument, and Q19, whether it may be combined with
`--profile`. Both only change the option parsing.

Commit message: `feat: Choose the fields of the impact report with --profile or --fields`

## Step 5: profile files

Goal: `--profile-file <path>` reads one profile from a YAML file.

Changes:

- `document.profile`: `ProfileFileDto(schemaVersion, name, extends, fields, aliases, filter)`. The `filter` key is
  reserved: present, it is a validation problem saying that default filters don't exist yet.
- Reading goes through the existing input reading, so a missing or unreadable file fails like a missing Vulnlog file.
  Unknown keys are errors, as in the Vulnlog file.
- The mapper builds a `ProfileRequest.Definition` and leaves every check of the names to `resolveProfile`.
- `profileOptions()` gets `--profile-file` as a third exclusive option. The command reads the file before it builds
  the request.
- `schema/profile/v1/profile.json`, published next to the Vulnlog schema. `devdoc/JSON-Schema.md` gets a line.
- `reflect-config.json` lists `ProfileFileDto`.

Tests:

- mapping of a full file and of a minimal file
- unknown key, unknown field, unknown `extends`, the reserved `filter`, a missing file
- a CLI test that writes a temporary profile file and checks the JSON

Docs:

- `cli-report-impact.adoc`: `--profile-file`.
- A new reference page `profile-file.adoc` for the file format, linked from `file-format.adoc` and `nav.adoc`.

Waits for: Q17 (exit code of an invalid profile file) and Q18 (`extends` of another file).

Commit message: `feat: Read a report profile from a file with --profile-file`

## Step 6: profiles in the Gradle plugin

Goal: a build declares profiles as objects and an impact report task references one.

Changes:

- `VulnlogProfile`, a `Named` type:
  - `extends: Property<String>`
  - `fields: SetProperty<String>`
  - `aliases: SetProperty<String>`
  - `file: RegularFileProperty`
  - each `@Input` or `@InputFile` and `@Optional`
- `VulnlogExtension.profiles: NamedDomainObjectContainer<VulnlogProfile>`, with `full` and `external` registered by
  the plugin as profiles that only set `extends`.
- `VulnlogImpactReportExtension.profile: Property<VulnlogProfile>`, wired to `VulnlogImpactReportTask.profile`, a
  `@Nested @Optional` input, so a changed profile reruns the task and the build cache keys include it.
- The task builds the `ProfileRequest` from the object, or reads its file through the step 5 code. A profile with
  both `file` and `fields` fails the task with a clear message.

Tests, with Gradle TestKit as in `VulnlogImpactReportTaskTest`:

- a built-in and a custom profile reach the report
- a changed profile reruns the task
- a profile file as input
- `file` and `fields` together fail the task
- the configuration cache stays green

Docs: `gradle-plugin.adoc` gets the `profiles` block and `profile`. The guide `generate-reports.adoc` shows two
reports, one per audience.

Waits for: Q2 (a configured default profile) and Q9 (how several profiles give several reports).

Commit message: `feat: Declare report profiles in the Gradle plugin and reference one per impact report`

## Step 7: goldens, ADR and guide

Goal: the feature is documented as a decision and as a task, and the `external` output is pinned.

Changes:

- Goldens of the impact report under `external` in all three formats, from the golden fixture with a Snyk alias,
  tags, a disposition and a purl with a qualifier, so each golden shows something left out.
- `devdoc/adr/0008-...adoc`: amended. The profile is a projection option, like the filters it applies to every
  format, and the HTML embeds the same JSON as the JSON report made with the same options.
- A how-to guide, `guides/share-a-report-with-customers.adoc`:
  - choosing a profile
  - what a key filter can't clean, which is free text
  - that `accepted` stays visible
  - checking the result with `-v`
  - linked from `nav.adoc` and `generate-reports.adoc`
- `glossary.adoc`: profile, core field.
- The changelog entry, at release time.

Waits for: Q6 (the alias rule of `external`), Q10 (whether the report names its profile) and Q14 (a hint in the HTML
that the report is reduced). Each of them changes the goldens, so they come first.

Commit message: `docs: Explain report profiles and pin the external report`

## Step 8: leaks the design found

Goal: close the two leak classes from the canary test and the run against `vulnlog.yaml`.

- Repeated fields (Q20). Depending on the answer, either
  - `expandFields` hides `packages.version` and `fixed_in` only together with their twin, or
  - `resolveProfile` rejects the combination with a new `ProfileProblem`, or
  - the reference docs name the pairs.
  The canary test then drops its `alsoHidden` exception for the version.
- Scanner primary IDs (Q21). Depending on the answer, either
  - leave them and document it, or
  - drop entries without a public ID under an alias rule, which is selection and belongs with Q8, or
  - show a public alias as the primary ID. That needs a change to the merge key and to the sort order.

Commit messages follow the answers.

## Step 9: follow-ups with designs of their own

Each needs its own design note and review before code:

- Default filters in a profile, together with the `--no-` filters (Q7, Q8). The profile file key `filter` is reserved
  for it in step 5.
- A hideable `project.author` (Q11), through a project type of the report's own.
- Hideable `severity` and `justification` (Q15), which changes `Impact`.
- Profiles for the changelog report (Q12), which also settles its `ref`.
- Audience-specific text in the data (A5, Q13), for example a `statement` written for customers.
- Whether OpenVEX follows a profile, and a note in the suppression docs that profiles don't apply to scanner files.
