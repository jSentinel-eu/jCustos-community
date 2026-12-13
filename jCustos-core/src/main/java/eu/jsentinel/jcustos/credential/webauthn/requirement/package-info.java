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
 * The security-key requirement that a role brings with it (00.86.00, work package S5c;
 * Architecture-WebAuthn 2.2, 3.3, 3.5, 5.1, 5.5, 5.6, 6.9).
 *
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker}
 *       hears of role changes through
 *       {@link eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore}:
 *       when a role with a requirement is assigned to an account that does not meet it, it
 *       records the enrolment deadline in the account's
 *       {@link eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState} and audits
 *       {@link eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded}.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.requirement.RoleWithholdingService}
 *       decides, per session, which roles stay withheld because their requirement is not met -
 *       the enrolment period runs, it is over, too few keys are registered, or the session has
 *       not proved an accepted factor - stores them as the session's {@code withheldRoles} and
 *       audits {@link eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet}.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService}
 *       takes the withheld roles out of what an
 *       {@link eu.jsentinel.jcustos.authorization.api.AuthorizationService} answers. It decides
 *       anew at each lookup of a subject that holds a requiring role and adds the stored
 *       {@code withheldRoles} only as a further restriction, so a stored set that is missing,
 *       stale or not yet written never grants a role.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource}
 *       counts what an account holds; the store-backed
 *       {@link eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource}
 *       counts the active keys of the rule's key class and an active TOTP credential.</li>
 * </ul>
 *
 * <p>The roles are expanded through the
 * {@link eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy} before the rules are merged,
 * as the admission checks expand them: a requirement on a role the account reaches only through
 * another role applies, and the implying role is withheld together with the requiring one.</p>
 *
 * <p>Every part fails closed: a missing enrolment deadline reads as overdue, a missing or foreign
 * assurance as a session without proof, a failing store as an account without factors, an
 * unreadable role hierarchy as a conflict - the role is withheld in each case, never granted.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.requirement;
