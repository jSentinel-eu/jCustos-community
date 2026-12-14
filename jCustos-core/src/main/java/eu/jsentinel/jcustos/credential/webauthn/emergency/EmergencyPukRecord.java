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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Instant;
import java.util.Objects;

/**
 * The stored PUK of a tenant's emergency access: its KDF hash, never the PUK itself
 * (Architecture-WebAuthn 8.2 of 00.86.00).
 *
 * <p>The PUK is single-use: when it has been used, the host command replaces the record by the
 * one of a fresh PUK ({@link #next}) through {@link EmergencyAccessStore#replacePuk}, a
 * compare-and-set on the whole record, so that of two concurrent uses of the same PUK exactly
 * one succeeds. {@link #generation} counts the PUKs of the tenant, starting with 1.</p>
 *
 * <p>{@link #toString()} never shows the hash (CWE-532).</p>
 *
 * @param tenant     the tenant the PUK opens the emergency access of; non-null
 * @param pukHash    the encoded KDF envelope, labelled
 *                   {@link eu.jsentinel.jcustos.credential.CredentialType#EMERGENCY_PUK};
 *                   non-blank
 * @param issuedAt   when the PUK was generated; non-null
 * @param generation the number of the PUK; at least 1
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyPukRecord(TenantId tenant, String pukHash, Instant issuedAt,
                                 int generation) {

  /** Validates the components. */
  public EmergencyPukRecord {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(pukHash, "pukHash must not be null");
    if (pukHash.isBlank()) {
      throw new IllegalArgumentException("pukHash must not be blank");
    }
    Objects.requireNonNull(issuedAt, "issuedAt must not be null");
    if (generation < 1) {
      throw new IllegalArgumentException("generation must be at least 1, was " + generation);
    }
  }

  /**
   * The record of the first PUK of a tenant.
   *
   * @param tenant   the tenant; non-null
   * @param pukHash  the hash of the PUK; non-blank
   * @param issuedAt when it was generated; non-null
   * @return the record, generation 1
   */
  public static EmergencyPukRecord first(TenantId tenant, String pukHash, Instant issuedAt) {
    return new EmergencyPukRecord(tenant, pukHash, issuedAt, 1);
  }

  /**
   * The record of the PUK that replaces this one.
   *
   * @param newHash  the hash of the new PUK; non-blank
   * @param issuedAt when it was generated; non-null
   * @return the record, same tenant, next generation
   */
  public EmergencyPukRecord next(String newHash, Instant issuedAt) {
    return new EmergencyPukRecord(tenant, newHash, issuedAt, Math.addExact(generation, 1));
  }

  /**
   * Masks the hash (CWE-532).
   *
   * @return a description without the hash
   */
  @Override
  public String toString() {
    return "EmergencyPukRecord[tenant=" + tenant.value() + ", pukHash=<redacted>, issuedAt="
        + issuedAt + ", generation=" + generation + "]";
  }
}
