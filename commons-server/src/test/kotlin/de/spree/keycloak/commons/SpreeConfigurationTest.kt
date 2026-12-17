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

import de.spree.keycloak.commons.AbstractCDITest.Companion.spreeConfiguration
import de.spree.keycloak.commons.configuration.DmlAction
import de.spree.keycloak.commons.configuration.Entity
import de.spree.keycloak.commons.configuration.EntityConfiguration
import de.spree.keycloak.commons.configuration.PRIMARY_KEY_TYPE_STRING
import de.spree.keycloak.commons.configuration.PrimaryKey
import de.spree.keycloak.commons.configuration.PrimaryKeyProperty
import de.spree.keycloak.commons.configuration.STRING
import de.spree.keycloak.commons.configuration.SpreeEntityConfiguration
import de.spree.keycloak.commons.configuration.clazz
import de.spree.keycloak.commons.configuration.toJPAJoinClause
import de.spree.keycloak.commons.configuration.toJPAWhereNullClause
import de.spree.keycloak.commons.custom.CustomChildEntity
import de.spree.keycloak.commons.custom.CustomParentEntity
import de.spree.keycloak.commons.custom.NoEntity
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

@Suppress("CanConvertToMultiDollarString")
class SpreeConfigurationTest : StringSpec({
	"Check user entity configuration" {
		spreeConfiguration.entities.size shouldBeGreaterThan 10
		spreeConfiguration.entityNames.size shouldBe spreeConfiguration.entities.size

		val entityName = "org.keycloak.models.jpa.entities.UserEntity"
		val entity = spreeConfiguration.findEntity(entityName).shouldNotBeNull()
		entity.name shouldBe entityName
		entity.encryptedProperties.map { it.name } shouldBe listOf("email", "emailConstraint")
		entity.ignoredProperties.map { it.name } shouldBe listOf("federatedIdentities")

		val (className, properties) = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()
		className shouldBe STRING
		properties.shouldBe(listOf(PrimaryKeyProperty("id")))

		spreeConfiguration.findNamedQuery(entityName, "deleteUserByNameAndUser").shouldBeNull()
	}

	"Check user attribute configuration" {
		val entityName = "org.keycloak.models.jpa.entities.UserAttributeEntity"
		val entity = spreeConfiguration.findEntity(entityName).shouldNotBeNull()
		entity.isVolatile shouldBe true

		val query = spreeConfiguration.findNamedQuery(entityName, "deleteUserAttributesByNameAndUser").shouldNotBeNull()
		query.name shouldBe "deleteUserAttributesByNameAndUser"
		query.checkQuery shouldBe true
		query.queryType shouldBe DmlAction.DELETE

		val (className, properties) = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()
		className shouldBe STRING
		properties shouldBe listOf(PrimaryKeyProperty("id"))

		spreeConfiguration.findPrimaryKey(STRING) shouldBe PRIMARY_KEY_TYPE_STRING
	}

	"Check client scope configuration" {
		val entityName = "org.keycloak.models.jpa.entities.ClientScopeClientMappingEntity"
		val query = spreeConfiguration.findNamedQuery(entityName, "deleteClientScopeClientMappingByClient").shouldNotBeNull()
		query.name shouldBe "deleteClientScopeClientMappingByClient"
		query.checkQuery shouldBe true
		query.queryType shouldBe DmlAction.DELETE

		val (className, properties) = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()
		val keyClass = Class.forName(className)
		val keyClassName = "$entityName\$Key"
		keyClass.name shouldBe keyClassName

		val fields = keyClass.declaredFields.map { PrimaryKeyProperty(it.name) }.sortedBy { it.name }
		properties shouldBe fields

		spreeConfiguration.findPrimaryKey(keyClassName) shouldBe PrimaryKey(keyClassName, properties)
	}

	"Create JPA WHERE clause for ClientScopeClientMappingEntity" {
		val entityName = "org.keycloak.models.jpa.entities.ClientScopeClientMappingEntity"
		val primaryKey = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()

		primaryKey.toJPAWhereNullClause("e") shouldBe """(e.id.clientId IS NULL OR e.id.clientScopeId IS NULL)"""
	}

	"Create JPA JOIN clause for ClientScopeClientMappingEntity" {
		val entityName = "org.keycloak.models.jpa.entities.ClientScopeClientMappingEntity"
		val primaryKey = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()

		primaryKey.toJPAJoinClause("r", "e") shouldBe
			"""(r.compositeId1 = e.id.clientId AND r.compositeId2 = e.id.clientScopeId)"""
	}

	"Create JPA JOIN clause for UserRoleMappingEntity" {
		val entityName = "org.keycloak.models.jpa.entities.UserRoleMappingEntity"
		val primaryKey = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()

		primaryKey.toJPAJoinClause("r", "e") shouldBe
			"""(r.compositeId1 = e.id.roleId AND r.compositeId2 = e.id.user.id)"""
	}

	"Create JPA WHERE clause for UserRoleMappingEntity" {
		val entityName = "org.keycloak.models.jpa.entities.UserRoleMappingEntity"
		val primaryKey = spreeConfiguration.findPrimaryKeyInformation(entityName).shouldNotBeNull()

		primaryKey.toJPAWhereNullClause("e") shouldBe """(e.id.roleId IS NULL OR e.id.user.id IS NULL)"""
	}

	"Check ignored properties" {
		val entityName = "org.keycloak.models.jpa.entities.UserEntity"

		spreeConfiguration.isPropertyIgnored(entityName, "jens") shouldBe false
		spreeConfiguration.isPropertyIgnored(entityName, "username") shouldBe false
		spreeConfiguration.isPropertyIgnored(entityName, "federatedIdentities") shouldBe true
	}

	"Check custom entity configuration" {
		customConfiguration.findPrimaryKeyInformation(parentName) shouldBe PRIMARY_KEY_TYPE_STRING

		val primaryKey = customConfiguration.findPrimaryKeyInformation(childName).shouldNotBeNull()
		primaryKey.className shouldBe keyClassName
		primaryKey.properties() shouldBe primaryKey.clazz.declaredFields.map { PrimaryKeyProperty(it.name) }.sortedBy { it.name }

		customConfiguration.findPrimaryKey(keyClassName) shouldBe primaryKey
		shouldNotThrowAny { customConfiguration.check() }
	}

	"Consistency check rejects class that is no JPA entity" {
		val configuration = configurationOf(EntityConfiguration(NoEntity::class.java.name))

		shouldThrow<IllegalStateException> { configuration.check() }.message shouldContain NoEntity::class.java.simpleName
	}

	"Consistency check rejects unknown entity class" {
		val configuration = configurationOf(EntityConfiguration("de.spree.keycloak.commons.custom.DoesNotExist"))

		shouldThrow<ClassNotFoundException> { configuration.check() }
	}

	"Consistency check rejects composite key with more than 2 properties" {
		val keyClassName = CustomChildEntity.Key::class.java.name
		val primaryKey = PrimaryKey(keyClassName, listOf("parent", "name", "value").map { PrimaryKeyProperty(it) })
		val configuration = configurationOf(EntityConfiguration(CustomChildEntity::class.java.name, primaryKey = primaryKey))

		shouldThrow<IllegalStateException> { configuration.check() }.message shouldContain keyClassName
	}
}) {
	companion object {
		val parentName: String = CustomParentEntity::class.java.name
		val childName: String = CustomChildEntity::class.java.name
		val keyClassName: String = CustomChildEntity.Key::class.java.name

		val customConfiguration = configurationOf(
			EntityConfiguration(parentName),
			EntityConfiguration(
				childName, primaryKey = PrimaryKey(
					keyClassName,
					listOf(PrimaryKeyProperty("parent"), PrimaryKeyProperty("name"))
				)
			)
		)
	}
}

private fun configurationOf(vararg entities: EntityConfiguration) = SpreeEntityConfiguration(entities.map { Entity(it) })
