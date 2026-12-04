// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core.profile

import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES
import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES_PURL
import dev.vulnlog.lib.core.profile.ImpactField.PACKAGES_VERSION
import dev.vulnlog.lib.core.profile.ImpactField.REPORTS
import dev.vulnlog.lib.core.profile.ImpactField.REPORTS_SOURCE
import dev.vulnlog.lib.core.profile.ImpactField.TAGS
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private fun definition(
    fields: List<String>,
    extends: String? = null,
    aliases: List<String>? = null,
) = ProfileRequest.Definition(name = null, extends = extends, fields = fields, aliases = aliases)

private fun resolved(request: ProfileRequest): Profile =
    resolveProfile(request).shouldBeInstanceOf<ProfileOutcome.Resolved>().profile

private fun rejected(request: ProfileRequest): List<ProfileProblem> =
    resolveProfile(request).shouldBeInstanceOf<ProfileOutcome.Rejected>().problems

class ResolveProfileTest :
    FunSpec({

        context("built-in profiles") {

            test("shows every field and keeps every alias without a profile") {
                val profile = resolved(ProfileRequest.None)

                profile shouldBe FULL_PROFILE
                profile.fields shouldBe ImpactField.entries.toSet()
                profile.aliasPrefixes shouldBe null
            }

            test("finds a built-in profile by its name, compared without case") {
                val profile = resolved(ProfileRequest.BuiltIn("External"))

                profile shouldBe EXTERNAL_PROFILE
            }

            test("the external profile hides what names internal tools and keeps the public advisory IDs") {
                val hidden = ImpactField.entries - EXTERNAL_PROFILE.fields

                hidden.map { it.path } shouldContainExactly
                    listOf(
                        "vulnlog_version",
                        "inputs",
                        "filter",
                        "disposition",
                        "tags",
                        "analyzed_at",
                        "packages.purl",
                        "reports",
                        "reports.at",
                        "reports.source",
                    )
                EXTERNAL_PROFILE.aliasPrefixes shouldBe setOf("CVE", "GHSA")
            }

            test("rejects an unknown profile, naming the built-in ones") {
                val problems = rejected(ProfileRequest.BuiltIn("customer"))

                problems shouldContainExactly
                    listOf(ProfileProblem.UnknownProfile("customer", listOf("full", "external")))
            }
        }

        context("field lists") {

            test("a parent brings all its children") {
                val profile = resolved(definition(listOf("packages")))

                profile.fields shouldBe setOf(PACKAGES, PACKAGES_PURL, PACKAGES_VERSION)
            }

            test("a child brings its parent and leaves out the other children") {
                val profile = resolved(definition(listOf("packages.version", "reports", "reports.source")))

                profile.fields shouldBe setOf(PACKAGES, PACKAGES_VERSION, REPORTS, REPORTS_SOURCE)
            }

            test("accepts the fields every report shows, which changes nothing") {
                val profile = resolved(definition(listOf("primary_id", "state", "packages.name")))

                profile.fields shouldBe emptySet()
            }

            test("adds the fields to the profile it extends and takes its alias rule") {
                val profile = resolved(definition(listOf("tags"), extends = "external"))

                profile.fields shouldBe EXTERNAL_PROFILE.fields + TAGS
                profile.aliasPrefixes shouldBe setOf("CVE", "GHSA")
            }

            test("replaces the alias rule of the profile it extends") {
                val profile = resolved(definition(emptyList(), extends = "external", aliases = listOf("CVE")))

                profile.aliasPrefixes shouldBe setOf("CVE")
            }

            test("rejects unknown fields, an unknown base and a blank alias prefix at once") {
                val request =
                    definition(listOf("reporter", "tags", "Tags"), extends = "internal", aliases = listOf(" "))

                val problems = rejected(request)

                problems shouldContainExactly
                    listOf(
                        ProfileProblem.UnknownProfile("internal", listOf("full", "external")),
                        ProfileProblem.UnknownFields(listOf("reporter", "Tags"), knownFieldPaths()),
                        ProfileProblem.BlankAliasPrefix,
                    )
            }
        }
    })
