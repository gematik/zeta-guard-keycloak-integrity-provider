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

import de.spree.keycloak.plugins.readiness.Readiness.CONFIGURATION_READY
import de.spree.keycloak.plugins.readiness.Readiness.KC_NOT_READY
import de.spree.keycloak.plugins.readiness.Readiness.SPREE_NOT_READY
import de.spree.keycloak.plugins.readiness.Readiness.SPREE_READY
import io.smallrye.health.api.AsyncHealthCheck
import io.smallrye.mutiny.Uni
import jakarta.enterprise.context.ApplicationScoped
import jakarta.inject.Inject
import org.eclipse.microprofile.health.HealthCheckResponse
import org.eclipse.microprofile.health.Readiness

/**
 * Readiness health check that reports DOWN while the server bootstrap is in progress and UP once initialization completes.
 */
@Readiness
@ApplicationScoped
class SpreeReadyHealthCheck : AsyncHealthCheck {
	@Inject //
	private lateinit var readinessService: ReadinessService

	override fun call(): Uni<HealthCheckResponse> {
		val response = when (readinessService.readyState()) {
			SPREE_READY, CONFIGURATION_READY, KC_NOT_READY -> UP
			SPREE_NOT_READY -> DOWN
		}

		return Uni.createFrom().item(response)
	}

	companion object {
		private val UP = builder().up().build()
		private val DOWN = builder().down().build()

		private fun builder() = HealthCheckResponse.named("🛡️ Spree integrity provider")
	}
}
