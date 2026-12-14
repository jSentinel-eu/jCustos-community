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
 * Self-service of the account holder for the own security keys (Architecture 4.5, 5.1, 5.6,
 * 7.1 of 00.86.00, work package S4c): the
 * {@link eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService} - list,
 * rename, remove - and its implementation
 * {@link eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService}
 * over the key and account-state stores. The holder cannot remove the last key of a
 * requirement; a removal that leaves the account short of its rule starts the replacement
 * period.
 *
 * <p>The administration of other accounts' keys (work package S6, Architecture 4.5, 5.8) lives
 * here as well, because it applies the same removal rules:
 * {@link eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration} and
 * {@link eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAdministration} -
 * overview, removal of one key, reset of all keys with a one-time enrolment link, and a link on
 * its own; four-eyes rule, a fresh proof of the administrator and a mandatory reason.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.account;
