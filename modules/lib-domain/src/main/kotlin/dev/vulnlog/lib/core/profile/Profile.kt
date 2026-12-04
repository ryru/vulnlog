// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.profile

/**
 * Which fields a report shows, checked against the catalogue. [fields] is complete: a parent brings the children the
 * profile did not narrow, and a child brings its parent.
 */
data class Profile(
    val name: String,
    val fields: Set<ImpactField>,
    /** The ID prefixes of the aliases to keep, such as CVE. Null keeps every alias. */
    val aliasPrefixes: Set<String>?,
)

/** What the caller asked to show, before any check against the catalogue. */
sealed interface ProfileRequest {
    /** Every field, as a report without a profile has always shown. */
    data object None : ProfileRequest

    data class BuiltIn(
        val name: String,
    ) : ProfileRequest

    /** A profile of the caller's own, from a field list on the command line, and later from a file or Gradle. */
    data class Definition(
        val name: String?,
        /** A built-in profile whose fields and alias rule this one starts from. */
        val extends: String?,
        val fields: List<String>,
        /** Null takes the alias rule of [extends], or keeps every alias without it. */
        val aliases: List<String>?,
    ) : ProfileRequest
}

sealed interface ProfileOutcome {
    data class Resolved(
        val profile: Profile,
    ) : ProfileOutcome

    data class Rejected(
        val problems: List<ProfileProblem>,
    ) : ProfileOutcome
}

sealed interface ProfileProblem {
    data class UnknownProfile(
        val requested: String,
        val known: List<String>,
    ) : ProfileProblem

    data class UnknownFields(
        val requested: List<String>,
        val known: List<String>,
    ) : ProfileProblem

    data object BlankAliasPrefix : ProfileProblem
}
