// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.core.profile.ImpactField
import dev.vulnlog.lib.core.profile.Profile
import dev.vulnlog.lib.core.profile.ProfileProblem

fun renderProfileProblems(problems: List<ProfileProblem>): List<Failure> =
    problems.map { problem -> Failure(message(problem), hint(problem)) }

/** For whoever runs the command, so they can check what the readers of the report won't see. */
fun renderProfileResolution(profile: Profile): Message {
    val hidden = (ImpactField.entries - profile.fields).map { it.path }
    val hides = if (hidden.isEmpty()) "hides no field" else "hides ${hidden.joinToString(", ")}"
    val aliases = profile.aliasPrefixes?.let { "keeps the aliases ${it.sorted().joinToString(", ")}" }
    return Message.Verbose(listOfNotNull("profile ${profile.name} $hides", aliases).joinToString(", "))
}

private fun message(problem: ProfileProblem): String =
    when (problem) {
        is ProfileProblem.UnknownProfile -> "Profile not found: ${problem.requested}"
        is ProfileProblem.UnknownFields -> "Field not found: ${problem.requested.joinToString(", ")}"
        ProfileProblem.BlankAliasPrefix -> "Alias prefix must not be blank"
    }

private fun hint(problem: ProfileProblem): String =
    when (problem) {
        is ProfileProblem.UnknownProfile -> "Built-in profiles: ${problem.known.joinToString(", ")}"
        is ProfileProblem.UnknownFields -> "Known fields: ${problem.known.joinToString(", ")}"
        ProfileProblem.BlankAliasPrefix -> "Pass an ID prefix such as CVE or GHSA"
    }
