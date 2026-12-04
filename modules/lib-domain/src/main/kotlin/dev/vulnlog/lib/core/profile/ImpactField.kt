// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.profile

/**
 * A field of the impact report that a profile can show or hide, named by [path] as the JSON report names it. Entry
 * fields have no prefix. Fields a report can't do without, such as the primary ID or the state, are not listed, so no
 * profile can hide them.
 */
enum class ImpactField(
    val path: String,
    val parent: ImpactField? = null,
    /** A field of the report itself rather than of each entry. */
    val reportLevel: Boolean = false,
) {
    VULNLOG_VERSION("vulnlog_version", reportLevel = true),
    INPUTS("inputs", reportLevel = true),
    FILTER("filter", reportLevel = true),
    ALIASES("aliases"),
    NAME("name"),
    DESCRIPTION("description"),
    DISPOSITION("disposition"),
    TAGS("tags"),
    ANALYSIS("analysis"),
    ANALYZED_AT("analyzed_at"),
    RELEASES("releases"),
    FIXED_IN("fixed_in"),
    PACKAGES("packages"),
    PACKAGES_PURL("packages.purl", PACKAGES),
    PACKAGES_VERSION("packages.version", PACKAGES),
    REPORTS("reports"),
    REPORTS_AT("reports.at", REPORTS),
    REPORTS_SOURCE("reports.source", REPORTS),
    RESOLUTIONS("resolutions"),
    RESOLUTIONS_AT("resolutions.at", RESOLUTIONS),
    RESOLUTIONS_NOTE("resolutions.note", RESOLUTIONS),
}

/**
 * The fields every report shows. A profile may name them, which has no effect. The last four are what their parent is
 * about, so hiding one of them means hiding the parent.
 */
val coreFieldPaths: List<String> =
    listOf(
        "format_version",
        "project.organization",
        "project.name",
        "project.author",
        "generated_at",
        "primary_id",
        "state",
        "verdict",
        "severity",
        "justification",
        "packages.name",
        "packages.ecosystem",
        "reports.reporter",
        "resolutions.release",
    )
