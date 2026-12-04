// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.profile

/** Every field. A report without a profile uses it. */
val FULL_PROFILE: Profile = Profile(name = "full", fields = ImpactField.entries.toSet(), aliasPrefixes = null)

/**
 * For readers outside the team. It leaves out what names internal tools, processes or infrastructure: the disposition,
 * the tags, the scanner reports, the analysis date, the purl with its qualifiers, the inputs, the filter and the
 * Vulnlog version. Of the aliases it keeps the public advisory IDs only.
 */
val EXTERNAL_PROFILE: Profile =
    Profile(
        name = "external",
        fields =
            expandFields(
                setOf(
                    ImpactField.ALIASES,
                    ImpactField.NAME,
                    ImpactField.DESCRIPTION,
                    ImpactField.ANALYSIS,
                    ImpactField.RELEASES,
                    ImpactField.FIXED_IN,
                    ImpactField.PACKAGES_VERSION,
                    ImpactField.RESOLUTIONS,
                ),
            ),
        aliasPrefixes = setOf("CVE", "GHSA"),
    )

val builtInProfiles: List<Profile> = listOf(FULL_PROFILE, EXTERNAL_PROFILE)

/**
 * The complete field set of [listed]: a parent without listed children brings all its children, a listed child
 * brings its parent and narrows it to the listed children.
 */
internal fun expandFields(listed: Set<ImpactField>): Set<ImpactField> {
    val narrowed = listed.mapNotNull { it.parent }.toSet()
    val children = ImpactField.entries.filter { it.parent in listed && it.parent !in narrowed }
    return listed + narrowed + children
}
