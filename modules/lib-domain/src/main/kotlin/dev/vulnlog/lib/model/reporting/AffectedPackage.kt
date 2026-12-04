// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model.reporting

import dev.vulnlog.lib.model.Ecosystem

/**
 * A package as a report shows it. The parts of the purl stand on their own, so a profile can hide [purl] or [version]
 * and keep the rest.
 */
data class AffectedPackage(
    val ecosystem: Ecosystem,
    val namespace: String?,
    val name: String,
    val version: String?,
    /** The canonical purl, qualifiers included, which can name an internal repository. */
    val purl: String?,
)
