// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact

import dev.vulnlog.lib.core.profile.ImpactField
import tools.jackson.databind.node.ObjectNode

/**
 * Leaves out the keys of the fields not in [shown]. The projection has erased their values already. A missing key
 * tells a reader that the profile hides the field, where `null` would claim the file doesn't set it.
 */
internal fun removeHiddenFields(
    report: ObjectNode,
    shown: Set<ImpactField>,
) {
    val entries = report.path("entries").filterIsInstance<ObjectNode>()
    (ImpactField.entries - shown).forEach { field ->
        val parent = field.parent
        when {
            field.reportLevel -> report.remove(field.path)
            parent == null -> entries.forEach { it.remove(field.path) }
            else ->
                entries
                    .flatMap { it.path(parent.path).filterIsInstance<ObjectNode>() }
                    .forEach { it.remove(field.path.removePrefix("${parent.path}.")) }
        }
    }
}
