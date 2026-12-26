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
 * V00.78 Vaadin-side OIDC glue over the V00.77 Vaadin callback machinery: the
 * RP-initiated logout route ({@code AbstractOidcLogoutView}) and the session registry
 * clean-up ({@code VaadinSessionRegistryCleanup}). Since 00.86.00 also
 * {@code FederatedStepUpGuard}, which sends a federated session that misses an
 * {@code @OidcAuthenticated} requirement back to its identity provider; the requirement
 * itself is evaluated by {@code JCustosEnforcer} in {@code jCustos-core}. (SL195: until
 * 00.86.00 this text named a login-listener integration the module does not contain.)
 *
 * @since 00.78.00
 */
package eu.jsentinel.jcustos.identity.oidc.vaadin;
