// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.profile.EXTERNAL_PROFILE
import dev.vulnlog.lib.core.profile.FULL_PROFILE
import dev.vulnlog.lib.core.profile.ImpactField
import dev.vulnlog.lib.core.profile.Profile
import dev.vulnlog.lib.fixtures.affectedPackage
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Suppression
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import java.time.Instant
import java.time.LocalDate

private val cve = VulnId.Cve("CVE-2026-0001")
private val ghsa = VulnId.Ghsa("GHSA-abcd-efgh-ijkl")
private val snyk = VulnId.Snyk("SNYK-JAVA-ORGEXAMPLE-1234")
private val day = LocalDate.of(2026, 11, 14)

private fun entry(
    aliases: Set<VulnId> = setOf(ghsa, snyk),
    analysis: String? = "Reachable from the API",
) = ImpactEntry(
    state = WorkState.ACCEPTED,
    primaryId = cve,
    aliases = aliases,
    name = "Log4Shell",
    shortDescription = "RCE in example-lib",
    packages = setOf(affectedPackage("pkg:maven/org.example/lib@1.0.0?repository_url=nexus.internal")),
    tags = setOf(Tag("backend")),
    reports =
        setOf(
            ReportEntry(
                ReporterType.SNYK,
                at = day,
                source = "nightly scan",
                vulnIds = setOf(snyk),
                suppress = Suppression(),
            ),
        ),
    impact = Impact.Affected(Severity.LOW),
    disposition = Disposition.WONT_FIX,
    analysis = analysis,
    analyzedAt = day,
    reportFor = setOf(Release("1.0.0")),
    fixedIn = setOf(Release("1.1.0")),
    resolutions = setOf(Resolution(Release("1.1.0"), at = day, ref = "https://tickets.internal/1", note = "Updated")),
)

private fun report(
    entries: List<ImpactEntry> = listOf(entry()),
    filter: ResolvedFilter = ResolvedFilter(),
) = ImpactReport(
    project = Project("Acme Corp", "Acme Web App", "Acme Corp Security Team"),
    entries = entries,
    generatedAt = Instant.EPOCH,
    vulnlogVersion = "1.2.3",
    inputs = listOf("backend.vl.yaml"),
    filter = filter,
    asOf = Release("1.0.0"),
)

class ProjectImpactReportTest :
    FunSpec({

        context("the full profile") {

            test("keeps every value a report shows") {
                val projected = projectImpactReport(report(), FULL_PROFILE)

                val entry = projected.entries.single()
                entry.aliases shouldBe setOf(ghsa, snyk)
                entry.disposition shouldBe Disposition.WONT_FIX
                entry.packages shouldBe entry().packages
                entry.reports.single().source shouldBe "nightly scan"
                entry.resolutions.single().note shouldBe "Updated"
                projected.vulnlogVersion shouldBe "1.2.3"
                projected.inputs shouldContainExactly listOf("backend.vl.yaml")
                projected.shown shouldBe ImpactField.entries.toSet()
            }

            test("erases what no format shows: the scanner IDs, the suppression and the ticket reference") {
                val projected = projectImpactReport(report(), FULL_PROFILE)

                val entry = projected.entries.single()
                entry.reports
                    .single()
                    .vulnIds
                    .shouldBeEmpty()
                entry.reports
                    .single()
                    .suppress
                    .shouldBeNull()
                entry.resolutions
                    .single()
                    .ref
                    .shouldBeNull()
            }
        }

        context("the external profile") {

            test("erases the hidden entry values and keeps the shown ones") {
                val projected = projectImpactReport(report(), EXTERNAL_PROFILE)

                projected.entries.single() shouldBe
                    entry().copy(
                        aliases = setOf(ghsa),
                        packages = setOf(entry().packages.single().copy(purl = null)),
                        tags = emptySet(),
                        reports = emptySet(),
                        disposition = null,
                        analyzedAt = null,
                        resolutions = setOf(Resolution(Release("1.1.0"), at = day, note = "Updated")),
                    )
            }

            test("keeps the state, so an accepted risk stays visible") {
                val projected = projectImpactReport(report(), EXTERNAL_PROFILE)

                projected.entries.single().state shouldBe WorkState.ACCEPTED
            }

            test("erases the report values it hides and tells which fields it shows") {
                val projected = projectImpactReport(report(), EXTERNAL_PROFILE)

                projected.vulnlogVersion.shouldBeNull()
                projected.inputs.shouldBeEmpty()
                projected.filter shouldBe ResolvedFilter()
                projected.asOf.shouldBeNull()
                projected.shown shouldBe EXTERNAL_PROFILE.fields
            }
        }

        test("merges rows that only differed in a hidden value") {
            val rows = listOf(entry(analysis = "Reachable"), entry(analysis = "Not reachable"))
            val profile = FULL_PROFILE.copy(fields = FULL_PROFILE.fields - ImpactField.ANALYSIS)

            val projected = projectImpactReport(report(entries = rows), profile)

            projected.entries shouldHaveSize 1
        }

        context("the filter of a profile that shows it") {
            val profile = Profile("tagless", ImpactField.entries.toSet() - ImpactField.TAGS, setOf("CVE", "GHSA"))

            test("erases the values of hidden fields") {
                val filter = ResolvedFilter(tags = setOf(Tag("internal-only")), ecosystems = setOf(Ecosystem("maven")))

                val projected = projectImpactReport(report(filter = filter), profile)

                projected.filter shouldBe ResolvedFilter(ecosystems = setOf(Ecosystem("maven")))
            }

            test("keeps only the requested IDs the report shows") {
                val filter = ResolvedFilter(vulnIds = setOf(cve, snyk))

                val projected = projectImpactReport(report(filter = filter), profile)

                projected.filter.vulnIds shouldBe setOf(cve)
            }
        }
    })
