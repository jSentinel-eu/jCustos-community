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
 * V00.78 Vaadin-side OIDC glue: the RP-initiated logout route and the OIDC
 * login-listener integration over the V00.77 Vaadin callback machinery. Since 00.86.00 also
 * {@code FederatedStepUpGuard}, which sends a federated session that misses an
 * {@code @OidcAuthenticated} requirement back to its identity provider.
 *
 * @since 00.78.00
 */
package eu.jsentinel.jcustos.identity.oidc.vaadin;
