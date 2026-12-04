// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.reporting

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.profile.ImpactField
import dev.vulnlog.lib.core.profile.ImpactField.ALIASES
import dev.vulnlog.lib.core.profile.ImpactField.ANALYSIS
import dev.vulnlog.lib.core.profile.ImpactField.ANALYZED_AT
import dev.vulnlog.lib.core.profile.ImpactField.DESCRIPTION
import dev.vulnlog.lib.core.profile.ImpactField.DISPOSITION
import dev.vulnlog.lib.core.profile.ImpactField.FILTER
import dev.vulnlog.lib.core.profile.ImpactField.FIXED_IN
import dev.vulnlog.lib.core.profile.ImpactField.INPUTS
import dev.vulnlog.lib.core.profile.ImpactField.NAME
import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES
import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES_PURL
import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES_VERSION
import dev.vulnlog.lib.core.profile.ImpactField.RELEASES
import dev.vulnlog.lib.core.profile.ImpactField.REPORTS
import dev.vulnlog.lib.core.profile.ImpactField.REPORTS_AT
import dev.vulnlog.lib.core.profile.ImpactField.REPORTS_SOURCE
import dev.vulnlog.lib.core.profile.ImpactField.RESOLUTIONS
import dev.vulnlog.lib.core.profile.ImpactField.RESOLUTIONS_AT
import dev.vulnlog.lib.core.profile.ImpactField.RESOLUTIONS_NOTE
import dev.vulnlog.lib.core.profile.ImpactField.TAGS
import dev.vulnlog.lib.core.profile.ImpactField.VULNLOG_VERSION
import dev.vulnlog.lib.core.profile.Profile
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.reporting.AffectedPackage
import dev.vulnlog.lib.model.reporting.ImpactEntry

/**
 * The [report] with every value erased that [profile] hides, so no format can show it by accident. Values no format
 * shows are erased whatever the profile: the scanner IDs and the suppression of a report, which name the scanner, and
 * the reference of a resolution, which can point at an internal ticket system. Rows that only differed in an erased
 * value merge, so the report doesn't hint at a difference it hides.
 */
fun projectImpactReport(
    report: ImpactReport,
    profile: Profile,
): ImpactReport {
    val projection = Projection(profile)
    val entries = mergeImpactEntries(report.entries.map(projection::projectEntry))
    return with(projection) {
        report.copy(
            vulnlogVersion = report.vulnlogVersion.orNullUnless(VULNLOG_VERSION),
            inputs = if (INPUTS in profile.fields) report.inputs else emptyList(),
            filter = if (FILTER in profile.fields) projectFilter(report.filter, entries) else ResolvedFilter(),
            asOf = report.asOf.orNullUnless(FILTER).orNullUnless(RELEASES),
            entries = entries,
            shown = profile.fields,
        )
    }
}

private class Projection(
    private val profile: Profile,
) {
    fun <T> T?.orNullUnless(field: ImpactField): T? = takeIf { field in profile.fields }

    fun <T> Set<T>.orEmptyUnless(field: ImpactField): Set<T> = if (field in profile.fields) this else emptySet()

    fun projectEntry(entry: ImpactEntry): ImpactEntry =
        entry.copy(
            aliases = entry.aliases.orEmptyUnless(ALIASES).filterTo(mutableSetOf(), ::keepsAlias),
            name = entry.name.orNullUnless(NAME),
            shortDescription = entry.shortDescription.orNullUnless(DESCRIPTION),
            packages = entry.packages.orEmptyUnless(PACKAGES).mapTo(mutableSetOf(), ::projectPackage),
            tags = entry.tags.orEmptyUnless(TAGS),
            reports = entry.reports.orEmptyUnless(REPORTS).mapTo(mutableSetOf(), ::projectReport),
            disposition = entry.disposition.orNullUnless(DISPOSITION),
            analysis = entry.analysis.orNullUnless(ANALYSIS),
            analyzedAt = entry.analyzedAt.orNullUnless(ANALYZED_AT),
            reportFor = entry.reportFor.orEmptyUnless(RELEASES),
            fixedIn = entry.fixedIn.orEmptyUnless(FIXED_IN),
            resolutions = entry.resolutions.orEmptyUnless(RESOLUTIONS).mapTo(mutableSetOf(), ::projectResolution),
        )

    /**
     * The filter without the values of hidden fields. A requested ID stays only when the report shows it anyway, as
     * the primary ID or a kept alias of an entry.
     */
    fun projectFilter(
        filter: ResolvedFilter,
        entries: List<ImpactEntry>,
    ): ResolvedFilter {
        val visibleIds = entries.flatMap { it.aliases + it.primaryId }.toSet()
        return filter.copy(
            releases = filter.releases.orEmptyUnless(RELEASES),
            tags = filter.tags.orEmptyUnless(TAGS),
            reporter = filter.reporter.orNullUnless(REPORTS),
            dispositions = filter.dispositions.orEmptyUnless(DISPOSITION),
            ecosystems = filter.ecosystems.orEmptyUnless(PACKAGES),
            vulnIds = filter.vulnIds.filterTo(mutableSetOf()) { it in visibleIds },
            fixedIn = filter.fixedIn.orNullUnless(FIXED_IN),
        )
    }

    private fun keepsAlias(id: VulnId): Boolean {
        val prefixes = profile.aliasPrefixes ?: return true
        return prefixes.any { id.id.startsWith("$it-", ignoreCase = true) }
    }

    private fun projectPackage(affected: AffectedPackage): AffectedPackage =
        affected.copy(
            version = affected.version.orNullUnless(PACKAGES_VERSION),
            purl = affected.purl.orNullUnless(PACKAGES_PURL),
        )

    private fun projectReport(report: ReportEntry): ReportEntry =
        ReportEntry(
            reporter = report.reporter,
            at = report.at.orNullUnless(REPORTS_AT),
            source = report.source.orNullUnless(REPORTS_SOURCE),
        )

    private fun projectResolution(resolution: Resolution): Resolution =
        Resolution(
            release = resolution.release,
            at = resolution.at.orNullUnless(RESOLUTIONS_AT),
            note = resolution.note.orNullUnless(RESOLUTIONS_NOTE),
        )
}
