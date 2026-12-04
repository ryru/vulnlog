// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.core.profile.Profile
import dev.vulnlog.lib.core.reporting.ImpactReport
import dev.vulnlog.lib.model.reporting.ImpactEntry

sealed interface ImpactReportOutcome {
    sealed interface Failed : ImpactReportOutcome

    data class Generated(
        /** As its readers see it, with the values the profile hides erased. */
        val report: ImpactReport,
        /** The filter as applied. [report] holds only what the profile lets readers know of it. */
        val filter: ResolvedFilter,
        val profile: Profile,
        /** Before merging, so the messages can tell how many rows the merge saved. */
        val collected: List<ImpactEntry>,
        val content: String,
    ) : ImpactReportOutcome
}
