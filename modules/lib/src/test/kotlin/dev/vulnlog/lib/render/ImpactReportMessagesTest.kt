// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.report.ImpactReportFilterRejected
import dev.vulnlog.lib.app.report.ImpactReportOutcome
import dev.vulnlog.lib.app.report.ImpactReportProfileRejected
import dev.vulnlog.lib.app.report.ImpactReportProjectsDiffer
import dev.vulnlog.lib.core.filter.FilterProblem
import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.profile.EXTERNAL_PROFILE
import dev.vulnlog.lib.core.profile.FULL_PROFILE
import dev.vulnlog.lib.core.profile.ProfileProblem
import dev.vulnlog.lib.core.reporting.ImpactReport
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import java.time.Instant

private val ACME = Project("Acme Corp", "Acme Web App", "Acme Corp Security Team")

private fun entry(release: String) =
    ImpactEntry(
        state = WorkState.OPEN,
        primaryId = VulnId.Cve("CVE-2026-0001"),
        aliases = emptySet(),
        name = null,
        shortDescription = null,
        packages = emptySet(),
        tags = emptySet(),
        reports = emptySet(),
        impact = Impact.Affected(Severity.HIGH),
        disposition = null,
        analysis = null,
        analyzedAt = null,
        reportFor = setOf(Release(release)),
        fixedIn = emptySet(),
        resolutions = emptySet(),
    )

private fun report() =
    ImpactReport(
        project = ACME,
        entries = listOf(entry("1.0.0")),
        generatedAt = Instant.EPOCH,
        vulnlogVersion = "1.2.3",
        inputs = listOf("app.vl.yaml"),
        filter = ResolvedFilter(),
        asOf = null,
    )

class ImpactReportMessagesTest :
    FunSpec({

        test("reports the filter and the profile verbosely and how many rows the merge kept at debug") {
            val collected = listOf(entry("1.0.0"), entry("2.0.0"))
            val filter = ResolvedFilter(tags = setOf(Tag("app")))
            val generated = ImpactReportOutcome.Generated(report(), filter, FULL_PROFILE, collected, "")

            val messages = renderImpactReportMessages(generated)

            messages shouldContainExactly
                listOf(
                    Message.Verbose("tag filter matched tags: app"),
                    Message.Verbose("profile full hides no field"),
                    Message.Debug("collected 2 report entries, merged to 1"),
                )
        }

        test("names the fields a profile hides and the aliases it keeps") {
            val generated = ImpactReportOutcome.Generated(report(), ResolvedFilter(), EXTERNAL_PROFILE, emptyList(), "")

            val messages = renderImpactReportMessages(generated)

            messages shouldContain
                Message.Verbose(
                    "profile external hides vulnlog_version, inputs, filter, disposition, tags, analyzed_at, " +
                        "packages.purl, reports, reports.at, reports.source, keeps the aliases CVE, GHSA",
                )
        }

        test("an unknown profile or field names what exists") {
            val rejected =
                ImpactReportProfileRejected(
                    listOf(
                        ProfileProblem.UnknownProfile("customer", listOf("full", "external")),
                        ProfileProblem.UnknownFields(listOf("reporter"), listOf("reports", "reports.source")),
                    ),
                )

            val failures = renderImpactReportFailure(rejected)

            failures shouldContainExactly
                listOf(
                    Failure("Profile not found: customer", "Built-in profiles: full, external"),
                    Failure("Field not found: reporter", "Known fields: reports, reports.source"),
                )
        }

        test("a failed run reports nothing besides its failure") {
            val failed =
                listOf(
                    ImpactReportProjectsDiffer(emptyList()),
                    ImpactReportFilterRejected(emptyList()),
                    ImpactReportProfileRejected(emptyList()),
                )

            val messages = failed.flatMap(::renderImpactReportMessages)

            messages.shouldBeEmpty()
        }

        test("differing projects name how many there are and what to do") {
            val other = Project("Other Corp", "Other App", "Other Security Team")

            val failures = renderImpactReportFailure(ImpactReportProjectsDiffer(listOf(ACME, other)))

            failures shouldContainExactly
                listOf(
                    Failure(
                        "all input files must share the same project metadata, found 2 different ones",
                        "give every input the same project block, or report each project on its own",
                    ),
                )
        }

        test("a rejected filter is worded like every filter problem") {
            val problems = listOf(FilterProblem.UnknownReporter("bogus"))

            val failures = renderImpactReportFailure(ImpactReportFilterRejected(problems))

            failures shouldBe renderFilterProblems(problems)
        }
    })
