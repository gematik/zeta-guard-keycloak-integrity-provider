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
package de.spree.keycloak.commons.custom

import jakarta.persistence.Entity
import jakarta.persistence.Id
import jakarta.persistence.IdClass
import jakarta.persistence.ManyToOne
import jakarta.persistence.OneToMany
import jakarta.persistence.Table
import java.io.Serializable

/*
 * Custom (non-Keycloak) entities used to verify that integrity checks are not restricted to `org.keycloak.*` classes.
 */

/** Custom entity with a plain string ID. Configured in spree-configuration.yml. */
@Entity
@Table(name = "CUSTOM_PARENT")
class CustomParentEntity {
	@Id
	var id: String? = null

	var name: String? = null

	@OneToMany(mappedBy = "parent")
	var children: MutableSet<CustomChildEntity> = mutableSetOf()
}

/** Custom entity with a composite ID. Configured in spree-configuration.yml, including its primary key. */
@Entity
@Table(name = "CUSTOM_CHILD")
@IdClass(CustomChildEntity.Key::class)
class CustomChildEntity {
	@Id
	@ManyToOne
	var parent: CustomParentEntity? = null

	@Id
	var name: String? = null

	var value: String? = null

	class Key(var parent: CustomParentEntity? = null, var name: String? = null) : Serializable {
		override fun equals(other: Any?) = other is Key && other.parent?.id == parent?.id && other.name == name

		override fun hashCode() = 31 * (parent?.id?.hashCode() ?: 0) + (name?.hashCode() ?: 0)
	}
}

/** JPA entity that is intentionally *not* configured in spree-configuration.yml, neither is its key class. */
@Entity
@Table(name = "CUSTOM_UNCONFIGURED")
@IdClass(UnconfiguredEntity.Key::class)
class UnconfiguredEntity {
	@Id
	var first: String? = null

	@Id
	var second: String? = null

	class Key(var first: String? = null, var second: String? = null) : Serializable {
		override fun equals(other: Any?) = other is Key && other.first == first && other.second == second

		override fun hashCode() = 31 * (first?.hashCode() ?: 0) + (second?.hashCode() ?: 0)
	}
}

/** Not a JPA entity at all. */
class NoEntity
