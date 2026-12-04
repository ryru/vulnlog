# Design: report profiles

Status: third draft. The first review answered Q1, Q3 and Q5 and asked for an explanation of Q8. An implementation
suggestion of the first steps then tested the design against the code and Vulnlog's own `vulnlog.yaml`. This draft
holds what that taught. The open questions at the end decide the next iteration.

The order of the work, what exists and what is left, is in [Report-Profiles-Plan.md](Report-Profiles-Plan.md).

## Context

Vulnlog writes reports for two kinds of readers:

- Internal readers: the developers who triage findings, the security team, product owners. They want every detail,
  such as which scanner found an entry, the remediation intent, the tags and the dates.
- External readers: customers, auditors, partners. They want to know whether they are affected and what to do. Some
  details are of no use to them, and some must not reach them, because they reveal internal tooling, processes,
  infrastructure or priorities.

Today the impact report has one level of detail. The filters (`--state`, `--tag`, `--ecosystem` and the others) select
which entries a report contains. Nothing selects which fields of an entry it contains. A user who sends an HTML report
to a customer sends everything, and the customer can read all of it in the page source, because the HTML embeds the
full JSON document.

This document proposes report profiles: named sets of fields per audience that a report command applies.

## Goal

- A user can produce, from the same Vulnlog files, a detailed report for internal readers and a reduced report for
  external readers.
- The reduced report holds no trace of a removed field: not in the visible page, not in the embedded data, not in a
  count or a filter button derived from it.
- A user defines an audience once and reuses it, from the CLI and from the Gradle plugin.
- The default behaviour stays as it is today. Without a profile every format writes the same bytes as before.

## Decisions so far

- Q1, the JSON report follows the profile, like the HTML and the table. ADR-8 stays true in spirit: the filters and
  the profile select the content of every format, and the HTML embeds the same JSON as the JSON report made with the
  same options.
- Q3, profiles live outside the Vulnlog file: in a profile file, or given as a string argument on the command line.
  In Gradle a profile is an object that a report references. The Vulnlog file stays free of audience decisions, and a
  report of several Vulnlog files needs no rule for conflicting profile definitions.
- Q5, `accepted` shows as it is, also when the disposition is hidden. A reader of a report that hides the disposition
  can still tell that the team accepted a risk. That is deliberate. No profile maps states.

## Terms

- Selection: which entries a report contains. The existing filters do this. ADR-8 decides that filters apply to
  every format.
- Projection: which fields of the report and of each entry a report contains. This document is about projection.
- Field: a key of the report as the JSON report names it, for example `disposition` or `reports.source`.
- Core field: a field every report shows, because a report means nothing without it, for example `primary_id`.
- Profile: a projection for one audience, optionally with default selection later.

## Requirements

Functional:

1. A profile names the fields a report shows. Fields can be nested, for example `packages.purl` or `reports.source`.
2. A report command takes a profile: a built-in one by name, a profile file, or a field list as a string argument.
3. The Gradle plugin declares profiles as objects, and a report task references one.
4. The JSON, HTML and table report show only the fields of their profile. The HTML embeds only those fields.
5. Everything derived from a removed field is removed too: summary counts, filter buttons, the description of the
   applied filter, links, table columns and sort orders.
6. Whoever runs the command still sees, at `-v`, every filter the run applied and which fields the profile hides.

Non-functional:

1. Safe by default for external profiles. A field that a future Vulnlog version adds must not appear in an external
   report until someone adds it to that profile.
2. A typo in a profile must not leak a field. An unknown field name is an error.
3. One projection for all formats, so the formats can't disagree on what they hide.
4. Testable: a test proves for every field that hiding it removes all its values from every format.

## What leaks besides the fields themselves

Removing a key from the JSON is the easy part. The hard part is everything that repeats or implies the value of a
removed field. The table lists what the impact report shows today. The last four rows were found by the canary test
and by a run against Vulnlog's own `vulnlog.yaml`.

| Field | Where else it shows | What hiding it needs |
|---|---|---|
| `reports` | the `Reporter` count line, the HTML reporter counts, `filter.reporter` | drop the counts and the filter value |
| `reports.reporter` | aliases such as `SNYK-JAVA-...` name the scanner, and the HTML links them to Snyk | the alias rule, see below |
| `reports.source` | free text, for example a customer or ticket name | drop alone or with its parent |
| `disposition` | the state `accepted`, the `Accepted severity` count, the violet row stripe, `filter.dispositions`, the Disposition column of the table | the state stays (Q5), drop the filter value and the column |
| `tags` | the HTML tag buttons, `filter.tags` | drop the buttons and the filter value |
| `packages` | the `Ecosystem` count line, the HTML ecosystem buttons, `filter.ecosystems` | drop the counts, buttons and filter value |
| `packages.purl` | qualifiers such as `repository_url=nexus.internal.example` name internal infrastructure | keep `name` and `version`, drop `purl` |
| `aliases` | scanner-specific IDs reveal the scanner, `filter.vuln_ids` can name them too | the alias rule, and keep only requested IDs the report shows |
| `analysis` | free text, can name internal systems | key filter can't clean it, see below |
| `analyzed_at`, `reports.at`, `resolutions.at` | together they show how fast the team reacts | drop per field |
| `resolutions.note` | free text | drop per field |
| `filter` (report level) | names the filters the report was made with, for example `tags internal-only` | drop as a whole, or per value with its field |
| `inputs` (report level) | file names can name internal repositories | drop |
| `vulnlog_version` (report level) | the tool version, also in the HTML footer | drop |
| merged rows | entries that differ only in a hidden field, such as `analysis`, stay separate rows | merge again after projection |
| `packages.version` | the purl holds the version | hide `packages.purl` with it, see Q20 |
| `fixed_in` | in real data it repeats the release of each resolution | hide `resolutions` with it, see Q20 |
| `primary_id` | an entry without a CVE has a scanner ID as its primary ID, for example `SNYK-JAVA-...` | the primary ID is a core field, see Q21 |
| scanner data of a report | `vulnIds` and `suppress` of each report name the scanner, `ref` of a resolution can point at a ticket system | no format shows them, the projection erases them for every profile |

### Aliases reveal the scanner

An alias `SNYK-JAVA-ORGJETBRAINSKOTLIN-2393744` tells the reader that Snyk is in use, even with `reports` hidden.
A profile therefore has an alias rule, for example "keep CVE and GHSA aliases only". The ID links follow the aliases
that remain. Of the IDs the filter names, only those the report shows anyway stay, as a primary ID or a kept alias.

The rule can't reach the primary ID. Vulnlog's own `vulnlog.yaml` has eleven entries whose only ID is a Snyk ID, and
they show it under `external` too. Q21 asks what to do about it.

### Free text can't be filtered by key

`analysis`, `description`, `reports.source` and `resolutions.note` are free text. A key filter can only show or hide
them as a whole. For external readers the useful choice is often "show the analysis, but a version written for
customers". That needs data, not a filter. See alternative A5.

## Proposed solution

### Overview

1. A field catalogue: every field of the impact report, with a stable name.
2. Profiles: allowlists of fields, with an alias rule.
3. Two built-in profiles, `full` and `external`, so most users need no profile of their own.
4. Three ways to give a profile: a built-in name, a profile file, a field list as a string argument. Gradle profiles
   are objects that build the same thing.
5. A projection step in the core that erases hidden values before any format encodes the report.

### Field catalogue

The names are the JSON keys of the report, with a dot for nesting. Entry fields have no prefix, report-level fields
are named as they are in the report. No name is used twice, so the short form is unambiguous. The catalogue is part
of the documented contract, like the JSON format.

Core fields, always shown. Naming them in a profile is allowed and has no effect:

```text
format_version  project.organization  project.name  project.author  generated_at
primary_id  state  verdict  severity  justification
packages.name  packages.ecosystem  reports.reporter  resolutions.release
```

The last four are the anchors of their parent: a package is its name, a report is its reporter, a resolution is its
release. Hiding the anchor means hiding the parent, so the profile names the parent instead.

`project.author` is a core field because the Vulnlog file requires it and the model has no way to leave it out. Making
it hideable needs a project type of the report's own, see Q11.

Fields a profile can show or hide:

```text
vulnlog_version  inputs  filter
aliases  name  description  disposition  tags  analysis  analyzed_at  releases  fixed_in
packages  packages.purl  packages.version
reports  reports.at  reports.source
resolutions  resolutions.at  resolutions.note
```

A parent field includes all its children unless the profile lists children explicitly. `packages.version` alone
shows the packages with their name, ecosystem and version, without the purl. Field names are case sensitive, like
JSON keys.

### Built-in profiles

- `full`: every field. This is today's behaviour and the default when no profile is given.
- `external`: a conservative allowlist maintained by Vulnlog. It shows `aliases` with the alias rule CVE and GHSA,
  `name`, `description`, `analysis`, `releases`, `fixed_in`, `packages.version` and `resolutions`. It hides
  `vulnlog_version`, `inputs`, `filter`, `disposition`, `tags`, `analyzed_at`, `packages.purl` and `reports`.

A built-in profile can't be redefined. A profile file can extend one. When a later Vulnlog version adds a field,
`full` shows it and `external` doesn't, unless the release notes say otherwise.

### Profile file

One file holds one profile. The file is the reference, so it needs no ID.

```yaml
# customer-profile.yaml
schema_version: "1"
name: customer            # optional, for the -v messages and, if Q10 says so, the report
extends: external         # optional, a built-in profile only
fields:                   # added to the fields of extends
  - tags
aliases: [CVE, GHSA]      # optional, replaces the alias rule of extends
# filter:                 # reserved for default filters, see Q8
```

Rules:

- `extends` takes a built-in profile only. A file that extends a file needs path resolution and cycle detection for
  little gain, see Q18.
- Without `extends`, `fields` is the complete allowlist.
- `aliases` absent: the rule of `extends` applies, or every alias when there is no `extends`. `aliases: []` hides all
  aliases, like leaving `aliases` out of `fields`.
- Unknown keys, unknown field names and an unknown built-in in `extends` are errors.
- A JSON schema at `schema/profile/v1/profile.json` gives editors completion, like the Vulnlog file schema.

### Command line

```console
$ vulnlog report impact vulnlog.yaml --profile external -o customer.html
$ vulnlog report impact vulnlog.yaml --profile-file customer-profile.yaml --format json
$ vulnlog report impact vulnlog.yaml --fields name,description,packages.version,analysis --format table
```

- `--profile <name>` takes a built-in profile, compared without case.
- `--profile-file <path>` reads a profile file.
- `--fields <list>` takes a comma-separated allowlist, the same names as in a profile file, no alias rule. It is the
  string argument from Q3 and handy for a one-off report or a script.
- The three are mutually exclusive. Giving two is a usage error.
- An unknown built-in name or field name stops the command with exit code 5, like an unknown tag. The hint lists the
  known names. An unreadable profile file exits like an unreadable Vulnlog file. See Q17.
- `vulnlog -v` names the profile, the fields it hides and the aliases it keeps, and still names every filter the run
  applied, even when the report hides them from its readers.

### Gradle

A `profiles` container holds the profiles as objects. The built-ins `full` and `external` are registered in it, so a
task references a built-in and a custom profile the same way.

```kotlin
vulnlog {
    profiles {
        register("customer") {
            extends = "external"
            fields.add("tags")
        }
        register("auditor") {
            file = layout.projectDirectory.file("vulnlog/auditor-profile.yaml")
        }
    }
    report {
        impact {
            profile = profiles.named("customer")
        }
    }
}
```

A profile object either defines its fields in the DSL or points to a profile file, not both. A project that needs a
report per audience registers a second task of type `VulnlogImpactReportTask`. See Q9.

### Output formats

- JSON: hidden keys are left out, not set to `null`, because `null` already means "not set in the file". A tool that
  reads the report can tell "hidden" from "not set" by the presence of the key.
- HTML: embeds the projected JSON. The page shows nothing for a missing key: no Filter row in the About box, no
  version in the footer, no package tooltip without a purl. Count rows and filter buttons disappear because the values
  they count are gone.
- Table: leaves out the Filter and Vulnlog lines and the count lines of hidden fields. If `disposition` is hidden, the
  Disposition column goes and Fixed in takes its width.

### Architecture

```text
files -> resolve filter -> apply filter -> collect -> merge -> project (profile) -> merge -> encode
                                                                 ^
             resolve profile (built-in, file, field list) -------+
```

- The projection erases hidden values in the core model. Encoders then can't show a hidden value, because it is not
  there anymore. They read the set of shown fields only to decide on layout. If an encoder forgets that check, the
  worst case is an empty line, not a leak. That is the safety argument of the design, and the reason to prefer it
  over stripping keys at the end (A3).
- The JSON encoder then removes the keys of hidden fields from the JSON tree. That step only decides between a
  missing key and a `null`, the values are gone already. The HTML embeds the same tree.
- The projection merges again, so rows that only differed in a hidden value become one.
- The report entries carry packages as their own type with the purl split into parts, so the purl and the version
  can be erased without the rest.
- The profile is resolved like the filter, with problems instead of exceptions, and parsed once into a typed field
  set. Unknown names never get past the resolution.

### Testing

- A canary test: a report where every field holds a unique marker. For each field, every format is rendered with that
  field hidden, and the marker must appear nowhere, embedded HTML data included. A first test renders the full profile
  and finds every marker, so the canaries can fail at all.
- The scanner IDs and the ticket reference appear under no profile.
- The alias rule removes scanner aliases from every format.
- Every catalogue name is a key of the JSON report, so the catalogue and the JSON format can't drift apart.
- A hidden key is missing, an unset value is `null`.
- Unit tests for the resolution and the projection, including the merge after projection.
- Goldens without a profile stay unchanged. Goldens for the `external` profile follow.

## Q8 explained: default filters in a profile

A profile answers "which fields does this audience see". Q8 asks whether it should also answer "which entries does
this audience see".

An example. For customers a team wants to leave out every entry tagged `dev dependency`, because build tools never
ship, and every entry still `under investigation`, because there is nothing to say yet. Without default filters the
team writes these filters on every run, and two problems follow:

1. The filters live in a script or a Gradle file, the fields live in the profile. The audience is defined in two
   places, and a run that forgets the filters sends entries the customer should not get. A forgotten field filter
   leaks a field, a forgotten entry filter leaks whole entries. Both are the same kind of mistake.
2. The filters can only include. `--tag` selects entries that have a tag. "Everything except `dev dependency`" can't be
   written at all today. That is the deferred `--no-` topic, for example `--no-tag "dev dependency"`.

With default filters, the profile carries both:

```yaml
fields: [name, description, packages, analysis, releases, fixed_in]
filter:
  exclude_tags: [dev dependency]
  exclude_states: [under investigation]
```

Rules this needs:

- Command-line filters only narrow a profile's filters, never widen them. Otherwise `--state under-investigation`
  would undo what the profile promises.
- A profile filter needs no matching field. A profile can select by tag and still hide the tags.
- The description of the applied filter in the report (`filter`) must not name a profile filter that the reader is not
  meant to know about, for example the tag `internal-only`. See Q14.

The cost: exclusion filters must exist first, for the profile and for the command line, which is the `--no-` design.
Designing both together avoids two syntaxes for the same idea.

Recommendation: profiles start as pure projection. Default filters come in a later step, together with the `--no-`
filters. The profile file format reserves the `filter` key from the start, so adding it later breaks nothing.

## Alternatives

### A1: field options on the command line

`--include-fields name,severity,...` or `--exclude-fields reports,tags`. The include form is part of the proposal as
`--fields`, because it shares the catalogue and the checks. The exclude form is not, because it leaks every field
added later.

### A2: fixed audiences only

`--audience internal|external`, built into Vulnlog, not configurable. The smallest change. The built-in profiles
deliver this, so it remains a sound stopping point if profile files turn out unneeded.

### A3: strip keys from the JSON before rendering

Generate the full JSON, remove keys with a list or a `jq` program, then render the HTML from the result. Flexible,
but derived data stays: the table report isn't covered, and a forgotten count leaks. The proposal strips keys too, but
only after the core has erased the values.

### A4: a separate external report type

A new `vulnlog report customer` with its own fixed content. Clear and safe, and it can use its own wording. But it
duplicates the impact report, and every new field needs a decision in two places.

### A5: audience-specific text in the data

Add optional fields such as `public_analysis` or `statement` to an entry, written for external readers, and have
external profiles show those instead of the internal text. This solves the free text problem that no key filter
solves, and OpenVEX already has the concept with `impact_statement`. It complements profiles rather than replacing
them. Worth a separate design.

### A6: mark fields as internal in the data

Let a Vulnlog file mark single values as internal, for example `analysis: {text: ..., internal: true}`. Fine-grained,
but it spreads audience decisions across hundreds of entries and complicates the schema. Not recommended.

## What else needs a decision

- The OpenVEX output is external by nature. Should it follow a profile, or does it stay fixed by the specification?
- The suppression files are for scanners, so profiles don't apply. The docs should say so.

## Open questions

Answered questions keep their number, so the review notes stay traceable.

Q1. Decided: the JSON follows the profile.

Q2. What should the default be when no profile is given: `full`, as today, or a configured default? In Gradle a
default could be `report.impact.profile`. On the CLI there is no project configuration, so the default stays `full`.
Is that asymmetry acceptable, or should a forgotten flag be safe in both?

Q3. Decided: profile files, a string argument, and objects in Gradle.

Q4. Allowlist only, or also denylists for internal profiles ("everything except `reports.source`")? A denylist is
convenient, but it leaks every field added later. With `extends: full` and a `hide` list it would be easy to add.

Q5. Decided: `accepted` shows as it is.

Q6. Is "CVE and GHSA only" the right alias rule for `external`? The Snyk links go away with the Snyk aliases.

Q7. Should a profile be able to hide whole entries by state, for example never show `under investigation` to
customers, or is that the job of the default filters? With Q8 as recommended, it is the job of the default filters.

Q8. Explained above. Do you agree to start with pure projection, reserve the `filter` key in the profile file, and
design default filters together with the `--no-` filters later?

Q9. In Gradle, how should several profiles produce several reports: one task per profile registered by the plugin,
a list of profiles in one task, or a second task registered by the user as in this draft?

Q10. Should the report name its profile? Internally it helps traceability. Externally a profile called
`external-light` may itself say more than wanted. This draft leaves the name out of the report and shows it only in
the `-v` messages.

Q11. Is the list of report-level fields right? `project.organization`, `project.name`, `project.author` and
`generated_at` are core. A profile can hide `inputs`, `filter` and `vulnlog_version`. Should `project.author` be
hideable, at the cost of a project type of the report's own?

Q12. Should the changelog report get profiles in the same iteration, given that it shows `ref` today?

Q13. Is a reduced report enough for external readers, or do they need different wording too, which only
audience-specific text (A5) can give? Are there fields today whose text you would not want customers to read even
though the field itself is fine to show, such as `analysis`?

Q14. Should the HTML show a hint when a profile hides fields or, later, entries ("This report shows a selection"), so
an external reader knows the report is not complete?

Q15. Are the core fields right? Should a profile be able to hide `severity` or `justification`? Making them
hideable changes `Impact`, because both are part of its type today.

Q16. Is the string argument meant as a field list (`--fields name,analysis`), as in this draft, or as a complete
profile written inline, for example a small YAML or JSON string? A field list can't carry the alias rule.

Q17. Which exit code for a profile file with an unknown field: 5, like an unknown flag value, as in this draft, or 2,
like a Vulnlog file that fails validation?

Q18. Should a profile file be able to extend another profile file, or only a built-in profile, as in this draft?

Q19. Should `--fields` be combinable with a built-in, for example `--profile external --fields tags` to add tags, or
stay exclusive as in this draft?

Q20. Some fields repeat others: the purl holds the version, `fixed_in` holds the releases of `resolutions`. Should
hiding one hide the other too, should resolving a profile reject the combination, or is it enough to document it?

Q21. How should a profile with an alias rule treat an entry whose only ID is a scanner ID, such as `SNYK-JAVA-...`?
Options: show it as it is, leave such entries out, or show a public alias as the primary ID when there is one. The
last one changes the row a reader searches for, and the merge key of the report.
