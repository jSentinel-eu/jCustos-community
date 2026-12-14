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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.util.Objects;

/**
 * Who changes the security keys of another account and why (00.86.00, S6; the {@code AdminAction}
 * of Architecture-WebAuthn 4.5). Every administrative change carries one: the administrator is
 * the actor of the audit record, the reason is mandatory (Architecture 5.8 step 1), and the
 * administrator's session must hold a fresh proof.
 *
 * @param actorTenant  the administrator's tenant; non-null
 * @param actor        the administrator; non-null
 * @param reason       the justification, recorded in the audit trail; non-blank, at most
 *                     {@value #MAX_REASON_LENGTH} characters, no control characters
 * @param actorSession the administrator's session, which must hold the fresh proof; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyAdminAction(TenantId actorTenant, SubjectId actor, String reason,
                                     SessionId actorSession) {

  /** Upper bound on the length of the reason. */
  public static final int MAX_REASON_LENGTH = 500;

  /**
   * Validates the components and trims the reason.
   *
   * @throws IllegalArgumentException for a blank or overlong reason, or one with control
   *                                  characters
   */
  public SecurityKeyAdminAction {
    Objects.requireNonNull(actorTenant, "actorTenant must not be null");
    Objects.requireNonNull(actor, "actor must not be null");
    Objects.requireNonNull(reason, "reason must not be null");
    Objects.requireNonNull(actorSession, "actorSession must not be null");
    reason = reason.strip();
    if (reason.isEmpty()) {
      throw new IllegalArgumentException("an administrative change of security keys needs a "
          + "reason");
    }
    if (reason.length() > MAX_REASON_LENGTH) {
      throw new IllegalArgumentException("the reason has at most " + MAX_REASON_LENGTH
          + " characters");
    }
    if (reason.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("the reason must not contain control characters");
    }
  }

  /**
   * Whether the administrator acts on the own account - refused by the four-eyes rule
   * (Architecture 4.5). The subject ids are compared exactly and in the canonical form of
   * {@link SubjectKeyCanonicalizer#defaults()}, so that a different
   * spelling of the own name ({@code Admin} for {@code admin}) is refused as well; a false match
   * only refuses, it never admits.
   *
   * @param tenant  the tenant of the account concerned; non-null
   * @param subject the account concerned; non-null
   * @return {@code true} when the account is the administrator's own
   */
  public boolean concernsOwnAccount(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    if (!actorTenant.equals(tenant)) {
      return false;
    }
    if (actor.equals(subject)) {
      return true;
    }
    SubjectKeyCanonicalizer canonical = SubjectKeyCanonicalizer.defaults();
    return canonical.canonicalize(actor.value()).equals(canonical.canonicalize(subject.value()));
  }
}
