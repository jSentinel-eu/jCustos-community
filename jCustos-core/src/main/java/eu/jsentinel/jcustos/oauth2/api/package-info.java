/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
/**
 * V00.77 OAuth2 Relying-Party SPI contracts + value types (JOSE- and HTTP-free).
 * The {@code jCustos-oauth2} module provides the JDK-HttpClient implementations; the
 * application builds the {@link eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig} for them.
 * The {@code .oauth2(...)} bootstrap sub-builder records and validates a configuration but
 * produces no {@code OAuth2ClientConfig} (SB41).
 *
 * @since 00.77.00
 */
package eu.jsentinel.jcustos.oauth2.api;
