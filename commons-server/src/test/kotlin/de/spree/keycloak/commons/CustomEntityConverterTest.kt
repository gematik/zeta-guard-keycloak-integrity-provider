/*-
 * #%L
 * keycloak-integrity-provider
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */
package de.spree.keycloak.commons

import de.spree.keycloak.commons.EntityConverter.convertToJSON
import de.spree.keycloak.commons.EntityConverter.lookupEntityInfo
import de.spree.keycloak.commons.SpreeConfigurationTest.Companion.customConfiguration
import de.spree.keycloak.commons.custom.CustomChildEntity
import de.spree.keycloak.commons.custom.CustomParentEntity
import de.spree.keycloak.commons.custom.NoEntity
import de.spree.keycloak.commons.custom.UnconfiguredEntity
import io.kotest.assertions.arrow.core.shouldBeLeft
import io.kotest.assertions.arrow.core.shouldBeRight
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every

class CustomEntityConverterTest : AbstractMockTest() {
	init {
		// EntityConverter is a singleton: Use custom configuration for this spec only and restore the default afterward
		beforeSpec { EntityConverter.spreeConfiguration = customConfiguration }
		afterSpec { EntityConverter.spreeConfiguration = spreeConfiguration }

		context("Custom (non-Keycloak) entities") {
			val parent = CustomParentEntity().apply { id = "parent1"; name = "parent" }
			val childA = CustomChildEntity().apply { this.parent = parent; name = "a"; value = "valueA" }
			val childB = CustomChildEntity().apply { this.parent = parent; name = "b"; value = "valueB" }
			val childAKey = CustomChildEntity.Key(parent, "a")
			val childBKey = CustomChildEntity.Key(parent, "b")
			val childAKeyJSON = """{"name":"a","parent":{"id":"parent1"}}"""
			val childBKeyJSON = """{"name":"b","parent":{"id":"parent1"}}"""

			parent.children.addAll(listOf(childB, childA))

			beforeTest {
				every { persistenceUnitUtil.getIdentifier(parent) } returns parent.id
				every { persistenceUnitUtil.getIdentifier(childA) } returns childAKey
				every { persistenceUnitUtil.getIdentifier(childB) } returns childBKey
			}

			test("Returns EntityInfo for custom entity with string ID") {
				val result = entityManager.lookupEntityInfo(parent).shouldBeRight()

				result.entityId.id shouldBe parent.id
				result.entityId.idClass shouldBe String::class.java
				result.tableName shouldBe "CUSTOM_PARENT"
				result.entityName shouldBe CustomParentEntity::class.java.name
			}

			test("Returns EntityInfo for custom entity with composite ID") {
				val result = entityManager.lookupEntityInfo(childA).shouldBeRight()

				result.entityId.id shouldBe childAKeyJSON
				result.entityId.idClass shouldBe CustomChildEntity.Key::class.java
				result.tableName shouldBe "CUSTOM_CHILD"

				result.entityId.toIdObject() shouldBe childAKey
				result.entityId.idAsMap() shouldBe sortedMapOf("name" to "a", "parent" to "parent1")
			}

			test("Composite key of custom entity is serializable") {
				entityManager.convertToJSON(childAKey).shouldBeRight() shouldBe childAKeyJSON
			}

			test("JSON serialization of custom entity replaces nested entities by their IDs") {
				val result = entityManager.convertToJSON(parent).shouldBeRight()

				result shouldContain "\"id\":\"${parent.id}\""
				result shouldContain "\"name\":\"${parent.name}\""
				// Sorted by ID, independent of insertion order
				result shouldContain """"children":[{"id":${childAKeyJSON.toJSON()}},{"id":${childBKeyJSON.toJSON()}}]"""
				result shouldNotContain "valueA"
			}

			test("JSON serialization of custom entity with composite ID") {
				val result = entityManager.convertToJSON(childA).shouldBeRight()

				result shouldBe """{"name":"a","parent":{"id":"parent1"},"value":"valueA"}"""
			}
		}

		context("Unconfigured classes are rejected") {
			val unconfigured = UnconfiguredEntity().apply { first = "1"; second = "2" }
			val unconfiguredKey = UnconfiguredEntity.Key("1", "2")

			beforeTest { every { persistenceUnitUtil.getIdentifier(unconfigured) } returns unconfiguredKey }

			test("JPA entity that is not configured") {
				entityManager.convertToJSON(unconfigured).shouldBeLeft().shouldBeInstanceOf<IllegalArgumentException>()
			}

			test("Composite key class that is not configured") {
				entityManager.convertToJSON(unconfiguredKey).shouldBeLeft().shouldBeInstanceOf<IllegalArgumentException>()

				// Regression: an unconfigured key class must not silently be accepted
				entityManager.lookupEntityInfo(unconfigured).shouldBeLeft()
			}

			test("Arbitrary objects") {
				entityManager.convertToJSON(NoEntity()).shouldBeLeft()
				entityManager.convertToJSON(listOf("jens")).shouldBeLeft()
			}
		}
	}
}
