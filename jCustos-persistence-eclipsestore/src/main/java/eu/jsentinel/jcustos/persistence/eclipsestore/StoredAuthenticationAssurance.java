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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * An {@link AuthenticationAssurance} as it is stored in {@code Tables.authenticationAssurances}
 * (00.86.00, S7). Plain components only, like {@link StoredWebAuthnCredential}: enums by their
 * constant name, absent values as {@code null}, collections as arrays.
 *
 * <p>The session id is not part of the stored value: the table is keyed by its SHA-256
 * ({@link EclipseStoreAuthenticationAssuranceStore}), and the record is rebuilt with the id the
 * caller looked it up by. A copy of the storage therefore holds no session id in this table.</p>
 *
 * <p>A stored type: its name, its components and those of {@link StoredProof} are part of the
 * stored format. The arrays are copied on the way in and out.</p>
 *
 * @param tenant        the tenant value
 * @param subject       the subject value
 * @param proofs        the proofs, one per method, in the order of the assurance
 * @param withheldRoles the withheld role names
 * @param updatedAt     when the assurance last changed
 * @param version       the version of the assurance
 */
record StoredAuthenticationAssurance(String tenant, String subject, StoredProof[] proofs,
                                     String[] withheldRoles, Instant updatedAt, long version) {

  /** Copies the arrays. */
  StoredAuthenticationAssurance {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    proofs = Objects.requireNonNull(proofs, "proofs").clone();
    withheldRoles = Objects.requireNonNull(withheldRoles, "withheldRoles").clone();
    Objects.requireNonNull(updatedAt, "updatedAt");
  }

  /**
   * The stored form of an assurance.
   *
   * @param assurance the assurance; non-null
   * @return the stored form
   */
  static StoredAuthenticationAssurance of(AuthenticationAssurance assurance) {
    return new StoredAuthenticationAssurance(assurance.tenant().value(),
        assurance.subject().value(),
        assurance.proofs().stream().map(StoredProof::of).toArray(StoredProof[]::new),
        assurance.withheldRoles().stream().map(RoleName::value).sorted().toArray(String[]::new),
        assurance.updatedAt(), assurance.version());
  }

  /**
   * The assurance of the store interface, validated again by the core constructors.
   *
   * @param sessionId the session the assurance was looked up by; non-null
   * @return the assurance
   */
  AuthenticationAssurance toAssurance(SessionId sessionId) {
    List<AuthenticationProof> restored = new ArrayList<>(proofs.length);
    for (StoredProof proof : proofs) {
      restored.add(proof.toProof());
    }
    Set<RoleName> roles = new LinkedHashSet<>();
    for (String role : withheldRoles) {
      roles.add(new RoleName(role));
    }
    return new AuthenticationAssurance(sessionId, new TenantId(tenant), new SubjectId(subject),
        restored, roles, updatedAt, version);
  }

  /**
   * Whether the assurance belongs to the subject, without rebuilding it.
   *
   * @param tenantValue  the tenant value
   * @param subjectValue the subject value
   * @return {@code true} when both are equal
   */
  boolean belongsTo(String tenantValue, String subjectValue) {
    return tenant.equals(tenantValue) && subject.equals(subjectValue);
  }

  @Override
  public StoredProof[] proofs() {
    return proofs.clone();
  }

  @Override
  public String[] withheldRoles() {
    return withheldRoles.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof StoredAuthenticationAssurance that
        && tenant.equals(that.tenant) && subject.equals(that.subject)
        && Arrays.equals(proofs, that.proofs) && Arrays.equals(withheldRoles, that.withheldRoles)
        && updatedAt.equals(that.updatedAt) && version == that.version;
  }

  @Override
  public int hashCode() {
    return Objects.hash(tenant, subject, Arrays.hashCode(proofs), Arrays.hashCode(withheldRoles),
        updatedAt, version);
  }

  @Override
  public String toString() {
    return "StoredAuthenticationAssurance[tenant=" + tenant + ", subject=" + subject
        + ", methods=" + Arrays.stream(proofs).map(StoredProof::method).toList()
        + ", withheldRoles=" + Arrays.toString(withheldRoles) + ", updatedAt=" + updatedAt
        + ", version=" + version + "]";
  }

  /**
   * An {@link AuthenticationProof} as it is stored. The upstream facts of a federated proof are
   * flattened into the proof: {@code issuer} is {@code null} for every other method.
   *
   * <p>A stored type: its name and its components are part of the stored format.</p>
   *
   * @param method       the name of the {@link ProofMethod} constant
   * @param at           when the proof was completed
   * @param userVerified the UV flag of a key proof
   * @param deviceBound  whether the key of a key proof is device-bound
   * @param issuer       the upstream issuer of a federated proof, or {@code null}
   * @param acr          the upstream {@code acr}, or {@code null}
   * @param amr          the upstream {@code amr} values in the provider's order; empty without
   *                     an upstream
   * @param level        the name of the upstream {@link AssuranceLevel} constant, or
   *                     {@code null}
   */
  record StoredProof(String method, Instant at, boolean userVerified, boolean deviceBound,
                     String issuer, String acr, String[] amr, String level) {

    /** Copies the {@code amr} values. */
    StoredProof {
      Objects.requireNonNull(method, "method");
      Objects.requireNonNull(at, "at");
      amr = Objects.requireNonNull(amr, "amr").clone();
    }

    static StoredProof of(AuthenticationProof proof) {
      Optional<UpstreamAuthentication> upstream = proof.upstream();
      return new StoredProof(proof.method().name(), proof.at(), proof.userVerified(),
          proof.deviceBound(), upstream.map(UpstreamAuthentication::issuer).orElse(null),
          upstream.flatMap(UpstreamAuthentication::acr).orElse(null),
          upstream.map(up -> up.amr().toArray(String[]::new)).orElse(new String[0]),
          upstream.map(up -> up.level().name()).orElse(null));
    }

    AuthenticationProof toProof() {
      Optional<UpstreamAuthentication> upstream = issuer == null
          ? Optional.empty()
          : Optional.of(new UpstreamAuthentication(issuer, Optional.ofNullable(acr),
              new LinkedHashSet<>(Arrays.asList(amr)),
              AssuranceLevel.valueOf(Objects.requireNonNull(level, "level"))));
      return new AuthenticationProof(ProofMethod.valueOf(method), at, userVerified, deviceBound,
          upstream);
    }

    @Override
    public String[] amr() {
      return amr.clone();
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof StoredProof that && toProof().equals(that.toProof());
    }

    @Override
    public int hashCode() {
      return toProof().hashCode();
    }

    @Override
    public String toString() {
      return "StoredProof[method=" + method + ", at=" + at + ", issuer=" + issuer + "]";
    }
  }
}
