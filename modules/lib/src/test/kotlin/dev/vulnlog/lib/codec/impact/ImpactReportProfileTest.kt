// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.profile.EXTERNAL_PROFILE
import dev.vulnlog.lib.core.profile.FULL_PROFILE
import dev.vulnlog.lib.core.profile.ImpactField
import dev.vulnlog.lib.core.profile.Profile
import dev.vulnlog.lib.core.reporting.ImpactReport
import dev.vulnlog.lib.core.reporting.projectImpactReport
import dev.vulnlog.lib.fixtures.affectedPackage
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.Impact
import dev.vulnlog.lib.model.reporting.ImpactEntry
import dev.vulnlog.lib.model.reporting.WorkState
import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import java.time.LocalDate

/** A value only one field holds, so finding it anywhere means that field leaked. */
private data class Canary(
    val field: ImpactField,
    val marker: String,
    /** Fields that repeat the marker by nature and must be hidden with [field]. */
    val alsoHidden: Set<ImpactField> = emptySet(),
    /** The formats that show the field at all. */
    val formats: Set<String> = setOf("json", "html", "table"),
)

private val canaries =
    listOf(
        Canary(ImpactField.VULNLOG_VERSION, "9.9.9-cnryver"),
        Canary(ImpactField.INPUTS, "cnryinput.vl.yaml"),
        Canary(ImpactField.FILTER, "cnryfiltertag"),
        Canary(ImpactField.ALIASES, "GHSA-cnry-alia-s000"),
        Canary(ImpactField.NAME, "CnryName"),
        Canary(ImpactField.DESCRIPTION, "cnrydesc"),
        Canary(ImpactField.DISPOSITION, "wont fix"),
        Canary(ImpactField.TAGS, "cnrytag"),
        Canary(ImpactField.ANALYSIS, "cnryanalysis"),
        Canary(ImpactField.ANALYZED_AT, "2031-01-01"),
        Canary(ImpactField.RELEASES, "rel-cnry"),
        Canary(ImpactField.FIXED_IN, "fix-cnry"),
        Canary(ImpactField.PACKAGES, "cnrypkg"),
        Canary(ImpactField.PACKAGES_PURL, "cnryrepo", formats = setOf("json", "html")),
        // The purl holds the version too.
        Canary(ImpactField.PACKAGES_VERSION, "4.4.4-cnrypkgver", alsoHidden = setOf(ImpactField.PACKAGES_PURL)),
        Canary(ImpactField.REPORTS, "grype"),
        Canary(ImpactField.REPORTS_AT, "2032-02-02"),
        Canary(ImpactField.REPORTS_SOURCE, "cnrysource"),
        Canary(ImpactField.RESOLUTIONS, "res-cnry"),
        Canary(ImpactField.RESOLUTIONS_AT, "2033-03-03"),
        Canary(ImpactField.RESOLUTIONS_NOTE, "cnrynote"),
    )

private val scannerId = VulnId.Snyk("SNYK-JS-CNRYSCANNER-1")
private val snykAlias = VulnId.Snyk("SNYK-JS-CNRYALIAS-2")
private const val TICKET_REF = "cnryref"

private val canaryEntry =
    ImpactEntry(
        state = WorkState.ACCEPTED,
        primaryId = VulnId.Cve("CVE-2026-1234"),
        aliases = setOf(VulnId.Ghsa("GHSA-cnry-alia-s000"), snykAlias),
        name = "CnryName",
        shortDescription = "cnrydesc",
        packages = setOf(affectedPackage("pkg:npm/cnrypkg@4.4.4-cnrypkgver?repository_url=cnryrepo")),
        tags = setOf(Tag("cnrytag")),
        reports =
            setOf(
                ReportEntry(
                    ReporterType.GRYPE,
                    at = LocalDate.of(2032, 2, 2),
                    source = "cnrysource",
                    vulnIds = setOf(scannerId),
                ),
            ),
        impact = Impact.Affected(Severity.LOW),
        disposition = Disposition.WONT_FIX,
        analysis = "cnryanalysis",
        analyzedAt = LocalDate.of(2031, 1, 1),
        reportFor = setOf(Release("rel-cnry")),
        fixedIn = setOf(Release("fix-cnry")),
        resolutions =
            setOf(Resolution(Release("res-cnry"), at = LocalDate.of(2033, 3, 3), ref = TICKET_REF, note = "cnrynote")),
    )

private val canaryReport =
    ImpactReport(
        project = Project("Acme Corp", "Acme Web App", "Acme Corp Security Team"),
        entries = listOf(canaryEntry),
        generatedAt = Instant.EPOCH,
        vulnlogVersion = "9.9.9-cnryver",
        inputs = listOf("cnryinput.vl.yaml"),
        filter = ResolvedFilter(tags = setOf(Tag("cnryfiltertag"))),
        asOf = null,
    )

/** Every format by name. The HTML is reduced to its embedded data, because its template is the same for all. */
private fun renderAll(report: ImpactReport): Map<String, String> =
    mapOf(
        "json" to ImpactReportEncoder.encodeToJson(report),
        "html" to ImpactReportEncoder.encodeToHtml(report).substringAfter("var VULNLOG_DATA = ").substringBefore(";\n"),
        "table" to ImpactReportEncoder.encodeToTable(report, TextLayout(width = 120, colors = false)),
    )

private fun renderProjected(profile: Profile): Map<String, String> =
    renderAll(projectImpactReport(canaryReport, profile))

private fun hiding(fields: Set<ImpactField>): Profile = Profile("canary", ImpactField.entries.toSet() - fields, null)

private fun readJson(text: String): JsonNode = JsonMapper.shared().readTree(text)

class ImpactReportProfileTest :
    FunSpec({

        context("canaries") {

            test("the full profile shows every marker in every format, so the tests below can fail") {
                val outputs = renderProjected(FULL_PROFILE)

                outputs.forEach { (format, text) ->
                    canaries.filter { format in it.formats }.forEach { canary ->
                        withClue("$format, ${canary.field.path}") {
                            text shouldContain canary.marker
                        }
                    }
                }
            }

            canaries.forEach { canary ->
                test("hiding ${canary.field.path} removes its value from every format") {
                    val children = ImpactField.entries.filter { it.parent == canary.field }
                    val profile = hiding(setOf(canary.field) + canary.alsoHidden + children)

                    val outputs = renderProjected(profile)

                    outputs.forEach { (format, text) -> withClue(format) { text shouldNotContain canary.marker } }
                }
            }

            test("no profile shows the scanner IDs of a report or the reference of a resolution") {
                val outputs = renderProjected(FULL_PROFILE)

                outputs.forEach { (format, text) ->
                    withClue(format) {
                        text shouldNotContain scannerId.id
                        text shouldNotContain TICKET_REF
                    }
                }
            }

            test("the external profile drops scanner aliases") {
                val outputs = renderProjected(EXTERNAL_PROFILE)

                outputs.forEach { (format, text) -> withClue(format) { text shouldNotContain snykAlias.id } }
            }
        }

        context("json") {

            test("names every field of the catalogue as the report does") {
                val json = readJson(renderProjected(FULL_PROFILE).getValue("json"))

                ImpactField.entries.forEach { field ->
                    val parent = field.parent
                    val node =
                        when {
                            field.reportLevel -> json
                            parent == null -> json["entries"][0]
                            else -> json["entries"][0][parent.path][0]
                        }
                    withClue(field.path) { node.has(field.path.substringAfter('.')) shouldBe true }
                }
            }

            test("leaves out the key of a hidden field, where an unset field keeps its null") {
                val unset =
                    projectImpactReport(
                        canaryReport.copy(entries = listOf(canaryEntry.copy(name = null))),
                        FULL_PROFILE,
                    )
                val hidden = projectImpactReport(canaryReport, hiding(setOf(ImpactField.NAME)))

                val unsetEntry = readJson(ImpactReportEncoder.encodeToJson(unset))["entries"][0]
                val hiddenEntry = readJson(ImpactReportEncoder.encodeToJson(hidden))["entries"][0]

                unsetEntry.has("name") shouldBe true
                unsetEntry["name"].isNull shouldBe true
                hiddenEntry.has("name") shouldBe false
            }
        }

        context("table") {

            test("drops the Disposition column and the Filter line with their fields") {
                val table =
                    renderProjected(
                        hiding(setOf(ImpactField.DISPOSITION, ImpactField.FILTER)),
                    ).getValue("table")

                table shouldNotContain "Disposition"
                table shouldNotContain "Filter"
                table shouldContain "Fixed in"
            }
        }
    })
