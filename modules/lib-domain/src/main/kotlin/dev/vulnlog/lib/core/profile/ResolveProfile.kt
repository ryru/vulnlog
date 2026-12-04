// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.profile

private const val CUSTOM_PROFILE_NAME = "custom"

/** Checks [request] against the catalogue and the built-in profiles. A rejection names every problem at once. */
fun resolveProfile(request: ProfileRequest): ProfileOutcome =
    when (request) {
        ProfileRequest.None -> ProfileOutcome.Resolved(FULL_PROFILE)
        is ProfileRequest.BuiltIn ->
            findBuiltIn(request.name)?.let(ProfileOutcome::Resolved) ?: rejectUnknownProfile(request.name)
        is ProfileRequest.Definition -> resolveDefinition(request)
    }

private fun resolveDefinition(request: ProfileRequest.Definition): ProfileOutcome {
    val base = request.extends?.let { findBuiltIn(it) }
    val requested = request.fields.map { it.trim() }
    val byPath = ImpactField.entries.associateBy { it.path }
    val unknown = requested.filter { it !in byPath && it !in coreFieldPaths }.distinct()
    val problems =
        listOfNotNull(
            request.extends?.takeIf { base == null }?.let { ProfileProblem.UnknownProfile(it, builtInNames()) },
            unknown.takeIf { it.isNotEmpty() }?.let { ProfileProblem.UnknownFields(it, knownFieldPaths()) },
            ProfileProblem.BlankAliasPrefix.takeIf { request.aliases.orEmpty().any { it.isBlank() } },
        )
    if (problems.isNotEmpty()) return ProfileOutcome.Rejected(problems)

    val listed = requested.mapNotNull { byPath[it] }.toSet()
    return ProfileOutcome.Resolved(
        Profile(
            name = request.name ?: CUSTOM_PROFILE_NAME,
            fields = base?.fields.orEmpty() + expandFields(listed),
            aliasPrefixes = request.aliases?.map { it.trim() }?.toSet() ?: base?.aliasPrefixes,
        ),
    )
}

private fun findBuiltIn(name: String): Profile? = builtInProfiles.find { it.name == name.trim().lowercase() }

private fun rejectUnknownProfile(name: String): ProfileOutcome =
    ProfileOutcome.Rejected(listOf(ProfileProblem.UnknownProfile(name, builtInNames())))

private fun builtInNames(): List<String> = builtInProfiles.map { it.name }

/** The names a profile accepts, the fields it can hide first, then those every report shows. */
fun knownFieldPaths(): List<String> = ImpactField.entries.map { it.path } + coreFieldPaths
