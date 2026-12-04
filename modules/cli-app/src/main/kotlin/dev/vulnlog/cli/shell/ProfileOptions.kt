// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.core.ParameterHolder
import com.github.ajalt.clikt.parameters.groups.MutuallyExclusiveOptions
import com.github.ajalt.clikt.parameters.groups.mutuallyExclusiveOptions
import com.github.ajalt.clikt.parameters.groups.single
import com.github.ajalt.clikt.parameters.options.convert
import com.github.ajalt.clikt.parameters.options.option
import dev.vulnlog.lib.core.profile.ProfileRequest
import dev.vulnlog.lib.core.profile.builtInProfiles

/** A built-in profile or a field list, not both. Values are checked by resolveProfile. */
fun ParameterHolder.profileOptions(): MutuallyExclusiveOptions<ProfileRequest, ProfileRequest?> =
    mutuallyExclusiveOptions(
        option(
            "--profile",
            metavar = "<profile>",
            help =
                """
                Show only the fields of this profile, for example to send the report to customers.
                Built-in profiles: ${builtInProfiles.joinToString(", ") { it.name }}
                """.trimIndent(),
        ).convert { ProfileRequest.BuiltIn(it) },
        option(
            "--fields",
            metavar = "<field,...>",
            help =
                """
                Show only these fields, separated by commas, such as name,description,packages.version.
                The IDs, the state and the impact are always shown.
                """.trimIndent(),
        ).convert { list ->
            ProfileRequest.Definition(
                name = null,
                extends = null,
                fields = list.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                aliases = null,
            )
        },
    ).single()
