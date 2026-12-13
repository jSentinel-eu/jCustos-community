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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The assurance of one session (Architecture 3.5, 4.3 of 00.86.00): the proofs the session's
 * subject completed, one per {@link ProofMethod}, and the roles whose security-key requirement
 * the session has not met and that are therefore withheld ({@code withheldRoles}, open point 5).
 * Stored per {@link SessionId} in an {@link AuthenticationAssuranceStore}; it follows the
 * session id when the adapter rotates it ({@link AuthenticationAssuranceStore#rekey}).
 *
 * <p>Invariants: at least one proof; at most one proof per method (a newer proof of a method
 * replaces the older one, {@link #withProof}); federated proofs of one issuer only. The
 * {@link AuthenticationContext} for policies and tokens is derived with {@link #context}.</p>
 *
 * <p>{@code withheldRoles} is a restriction, so its absence must never widen access: a session
 * that has no stored assurance at all is read fail-closed, as one without any proof and with
 * every role that carries a security-key requirement withheld (see
 * {@link AuthenticationAssuranceStore}).</p>
 *
 * <p>{@link #toString()} shows the {@linkplain SessionRef reference} of the session id, never the
 * id itself (CWE-532).</p>
 *
 * @param sessionId     the session; non-null
 * @param tenant        the subject's tenant; non-null
 * @param subject       the subject the proofs are of; non-null
 * @param proofs        the proofs, one per method, in the order of their methods' first
 *                      appearance; non-empty
 * @param withheldRoles roles the session does not get until their requirement is met
 * @param updatedAt     when the assurance last changed; non-null
 * @param version       increased by every change; at least 0
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AuthenticationAssurance(SessionId sessionId,
                                      TenantId tenant,
                                      SubjectId subject,
                                      List<AuthenticationProof> proofs,
                                      Set<RoleName> withheldRoles,
                                      Instant updatedAt,
                                      long version) {

  /**
   * Validates the components and copies the collections.
   *
   * @throws IllegalArgumentException for no proof, two proofs of one method, federated proofs
   *                                  of different issuers or a negative version
   */
  public AuthenticationAssurance {
    Objects.requireNonNull(sessionId, "sessionId must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(proofs, "proofs must not be null");
    proofs = List.copyOf(proofs);
    if (proofs.isEmpty()) {
      throw new IllegalArgumentException("an assurance holds at least one proof");
    }
    Set<ProofMethod> methods = EnumSet.noneOf(ProofMethod.class);
    for (AuthenticationProof proof : proofs) {
      if (!methods.add(proof.method())) {
        throw new IllegalArgumentException("an assurance holds one proof per method, "
            + proof.method() + " twice");
      }
    }
    if (proofs.stream().flatMap(proof -> proof.upstream().stream())
        .map(UpstreamAuthentication::issuer).distinct().count() > 1) {
      throw new IllegalArgumentException("federated proofs of more than one issuer");
    }
    Objects.requireNonNull(withheldRoles, "withheldRoles must not be null");
    withheldRoles = Set.copyOf(withheldRoles);
    Objects.requireNonNull(updatedAt, "updatedAt must not be null");
    if (version < 0) {
      throw new IllegalArgumentException("version must be >= 0");
    }
  }

  /**
   * The first assurance of a session: one proof, no withheld role, version 0.
   *
   * @param sessionId the session; non-null
   * @param tenant    the tenant; non-null
   * @param subject   the subject; non-null
   * @param proof     the first proof; non-null
   * @param now       the time of the record; non-null
   * @return the assurance
   */
  public static AuthenticationAssurance first(SessionId sessionId, TenantId tenant,
                                              SubjectId subject, AuthenticationProof proof,
                                              Instant now) {
    return new AuthenticationAssurance(sessionId, tenant, subject,
        List.of(Objects.requireNonNull(proof, "proof must not be null")), Set.of(), now, 0L);
  }

  /**
   * The proof of a method.
   *
   * @param method the method; non-null
   * @return the proof, or empty when the session has none of that method
   */
  public Optional<AuthenticationProof> proof(ProofMethod method) {
    Objects.requireNonNull(method, "method must not be null");
    return proofs.stream().filter(proof -> proof.method() == method).findFirst();
  }

  /**
   * Whether a proof would change this assurance: there is no proof of its method yet, or the
   * stored one is older.
   *
   * @param proof the proof; non-null
   * @return {@code true} when {@link #withProof} would store it
   */
  public boolean acceptsAsNewer(AuthenticationProof proof) {
    Objects.requireNonNull(proof, "proof must not be null");
    return proof(proof.method()).map(stored -> stored.at().isBefore(proof.at())).orElse(true);
  }

  /**
   * Whether a federated proof comes from the issuer the session already trusts - always
   * {@code true} for every other method, and for a session without a federated proof.
   *
   * @param proof the proof; non-null
   * @return {@code false} when {@code proof} is federated by another issuer than the stored one
   */
  public boolean sameIssuerAs(AuthenticationProof proof) {
    Objects.requireNonNull(proof, "proof must not be null");
    Optional<String> incoming = proof.upstream().map(UpstreamAuthentication::issuer);
    Optional<String> stored = proofs.stream().flatMap(p -> p.upstream().stream())
        .map(UpstreamAuthentication::issuer).findFirst();
    return incoming.isEmpty() || stored.isEmpty() || incoming.equals(stored);
  }

  /**
   * The copy with {@code proof}: it replaces the proof of its method when that one is older and
   * is added when the method has none. A proof that is not newer leaves the assurance as it is.
   *
   * @param proof the proof; non-null
   * @param now   the time of the change; non-null
   * @return the copy with the version increased by one, or this assurance unchanged
   * @throws IllegalArgumentException for a federated proof of another issuer
   */
  public AuthenticationAssurance withProof(AuthenticationProof proof, Instant now) {
    Objects.requireNonNull(now, "now must not be null");
    if (!sameIssuerAs(proof)) {
      throw new IllegalArgumentException("a federated proof of another issuer");
    }
    if (!acceptsAsNewer(proof)) {
      return this;
    }
    List<AuthenticationProof> next = new ArrayList<>(proofs.size() + 1);
    boolean replaced = false;
    for (AuthenticationProof stored : proofs) {
      if (stored.method() == proof.method()) {
        next.add(proof);
        replaced = true;
      } else {
        next.add(stored);
      }
    }
    if (!replaced) {
      next.add(proof);
    }
    return new AuthenticationAssurance(sessionId, tenant, subject, next, withheldRoles, now,
        version + 1);
  }

  /**
   * The copy with a new set of withheld roles.
   *
   * @param roles the roles to withhold; non-null, possibly empty
   * @param now   the time of the change; non-null
   * @return the copy, version increased by one
   */
  public AuthenticationAssurance withWithheldRoles(Set<RoleName> roles, Instant now) {
    return new AuthenticationAssurance(sessionId, tenant, subject, proofs, roles, now,
        version + 1);
  }

  /**
   * The copy under a new session id, after the adapter rotated it.
   *
   * @param newSessionId the surviving session id; non-null
   * @return the copy, version increased by one
   */
  public AuthenticationAssurance withSessionId(SessionId newSessionId) {
    return new AuthenticationAssurance(newSessionId, tenant, subject, proofs, withheldRoles,
        updatedAt, version + 1);
  }

  /**
   * Whether this assurance belongs to {@code tenant} and {@code subject}.
   *
   * @param tenant  the tenant; non-null
   * @param subject the subject; non-null
   * @return {@code true} when both are equal
   */
  public boolean belongsTo(TenantId tenant, SubjectId subject) {
    return this.tenant.equals(tenant) && this.subject.equals(subject);
  }

  /**
   * The authentication context of the session, rated by {@code vocabulary}.
   *
   * @param vocabulary the vocabulary; non-null
   * @return the context, or why none can be derived
   */
  public Result<AuthenticationContext, String> context(AssuranceVocabulary vocabulary) {
    return AuthenticationContext.from(proofs, vocabulary);
  }

  @Override
  public String toString() {
    return "AuthenticationAssurance[session=" + SessionRef.of(sessionId.value()) + ", tenant="
        + tenant.value() + ", subject=" + subject.value() + ", methods="
        + proofs.stream().map(AuthenticationProof::method).toList() + ", withheldRoles="
        + withheldRoles.stream().map(RoleName::value).sorted().toList() + ", updatedAt="
        + updatedAt + ", version=" + version + "]";
  }
}
