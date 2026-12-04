// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.core.profile.ProfileProblem

data class ImpactReportProfileRejected(
    val problems: List<ProfileProblem>,
) : ImpactReportOutcome.Failed
