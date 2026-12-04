// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.codec.impact.TextLayout
import dev.vulnlog.lib.core.filter.FilterRequest
import dev.vulnlog.lib.core.profile.ProfileRequest
import java.time.Instant

/** Configuration for the impact report as requested by the caller. */
data class ImpactReportRequest(
    val filter: FilterRequest,
    val generatedAt: Instant,
    val vulnlogVersion: String,
    val format: ImpactReportFormat,
    /** Only the table format reads it. The HTML and JSON views have no width. */
    val textLayout: TextLayout = TextLayout.PLAIN,
    /** Which fields the report shows. Without one it shows them all. */
    val profile: ProfileRequest = ProfileRequest.None,
)
