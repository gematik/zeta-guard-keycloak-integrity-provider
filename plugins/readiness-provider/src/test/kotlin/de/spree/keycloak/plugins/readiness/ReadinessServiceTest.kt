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

import de.spree.keycloak.commons.AbstractMockTest
import de.spree.keycloak.commons.configuration.CONFIG_REALM_ENABLE_PROVIDER
import de.spree.keycloak.commons.configuration.SystemState
import de.spree.keycloak.commons.integrityChecksEnabled
import de.spree.keycloak.commons.setValue
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockkStatic
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.RealmModel

class ReadinessServiceTest : AbstractMockTest() {
	private var realm: RealmModel? = realmModel
	private var factory: KeycloakSessionFactory? = keycloakSessionFactory
	private val objectUnderTest = object : ReadinessService() {
		override fun loadRealm(keycloakSessionFactory: KeycloakSessionFactory): RealmModel? = realm
		override fun getKeycloakSessionFactory(): KeycloakSessionFactory? = factory
	}.setValue("systemStateService", systemStateService, ReadinessService::class.java)

	init {
		beforeTest {
			mockkStatic(::integrityChecksEnabled)
			every { integrityChecksEnabled } returns true
			realm = realmModel
			factory = keycloakSessionFactory
		}

		test("No SIP") {
			every { integrityChecksEnabled } returns false

			objectUnderTest.readyState() shouldBe Readiness.SPREE_READY
		}

		test("KC not ready") {
			factory = null

			objectUnderTest.readyState() shouldBe Readiness.KC_NOT_READY
		}

		test("No Realm yet") {
			realm = null
			objectUnderTest.readyState() shouldBe Readiness.CONFIGURATION_READY
		}

		test("No Realm attribute yet") {
			objectUnderTest.readyState() shouldBe Readiness.CONFIGURATION_READY
		}

		test("Realm is ready") {
			every { realm!!.getAttribute(CONFIG_REALM_ENABLE_PROVIDER) } returns "true"
			objectUnderTest.readyState() shouldBe Readiness.SPREE_NOT_READY
		}

		test("Realm is ready and operational") {
			every { realm!!.getAttribute(CONFIG_REALM_ENABLE_PROVIDER) } returns "true"
			systemStateService.resetState(SystemState.OPERATIONAL)
			objectUnderTest.readyState() shouldBe Readiness.SPREE_READY
		}
	}
}