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
package de.spree.keycloak.plugins.readiness

import de.spree.keycloak.commons.configuration.CONFIG_REALM_ENABLE_PROVIDER
import de.spree.keycloak.commons.configuration.SystemState
import de.spree.keycloak.commons.configuration.SystemStateService
import de.spree.keycloak.commons.configuration.realmName
import de.spree.keycloak.commons.integrityChecksEnabled
import de.spree.keycloak.commons.loadEncryptedRealm
import de.spree.keycloak.commons.logger
import jakarta.enterprise.context.ApplicationScoped
import jakarta.inject.Inject
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.RealmModel
import org.keycloak.models.utils.KeycloakModelUtils.runJobInTransactionWithResult
import org.keycloak.services.resources.KeycloakApplication

@ApplicationScoped
open class ReadinessService {
	@Inject //
	private lateinit var systemStateService: SystemStateService

	private lateinit var keycloakSessionFactory: KeycloakSessionFactory

	fun readyState(): Readiness = if (integrityChecksEnabled) {
		spreeReadiness()
	} else {
		Readiness.SPREE_READY // No VAU/TEE
	}

	fun spreeRuntimeReadiness(): Readiness = if (systemStateService.currentSystemState() == SystemState.OPERATIONAL) {
		Readiness.SPREE_READY
	} else {
		Readiness.SPREE_NOT_READY
	}

	private fun spreeReadiness(): Readiness = when (val sessionFactory = getKeycloakSessionFactory()) {
		null -> Readiness.KC_NOT_READY
		else -> {
			val realm = loadRealm(sessionFactory)
			val realmReady = realm?.getAttribute(CONFIG_REALM_ENABLE_PROVIDER).toBoolean()

			if (realmReady) {
				spreeRuntimeReadiness()
			} else {
				Readiness.CONFIGURATION_READY // Special case: Terraform must be able to run
			}
		}
	}

	protected open fun getKeycloakSessionFactory(): KeycloakSessionFactory? =
		if (this::keycloakSessionFactory.isInitialized) {
			keycloakSessionFactory
		} else {
			val keycloakSessionFactory = KeycloakApplication.getSessionFactory()

			if (keycloakSessionFactory.isBootstrapCompleted) {
				this.keycloakSessionFactory = keycloakSessionFactory
				keycloakSessionFactory
			} else {
				null
			}
		}


	protected open fun loadRealm(keycloakSessionFactory: KeycloakSessionFactory): RealmModel? =
		runJobInTransactionWithResult(keycloakSessionFactory) { session ->
			session.loadEncryptedRealm().onLeft {
				logger.warn("⚠️ Could not load realm »${realmName}«", it)
			}.getOrNull()
		}
}

enum class Readiness {
	SPREE_READY,
	CONFIGURATION_READY,
	KC_NOT_READY,
	SPREE_NOT_READY
}