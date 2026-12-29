/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.emergency;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStore;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Operational helper for a pepper rotation (SC178, CWE-778): counts, over a list of user names,
 * the stored password envelopes that still carry a given pepper key id.
 *
 * <p>The decision to remove an old pepper key cannot be taken from the audit stream. No
 * credential audit event carries a key id ({@code CredentialVerificationSucceeded} records only
 * {@code pepperKeyIdPresent}), and even with one, "no further verifications under the old key"
 * measures who signs in, not what is stored: a dormant account never signs in and stays under the
 * old key. A count of {@code CredentialRehashed} events with the reason
 * {@code PEPPER_KEY_ROTATED} undercounts as well, because {@code RehashDecisionEngine} reports
 * that reason last, after every other reason that was due at the same time. The only sound
 * criterion is the stock: this scan reads each record and decodes the key id of its envelope.</p>
 *
 * <p>Like {@link MassCredentialStatusChange} the helper takes the user names from the caller,
 * because the {@link CredentialStore} contract exposes no iteration. Pass the same list as to the
 * mass change, so that {@link Report#accountsOnKey()} can go straight into
 * {@link MassCredentialStatusChange#forceAllToStatus forceAllToStatus(...)}.</p>
 *
 * <p>A record whose envelope cannot be decoded is counted in {@link Report#undecodable()} and
 * listed in {@link Report#accountsUndecodable()}; the run goes on with the next name. Such a
 * record cannot be proven to be off the old key: treat it as still under it (reset or
 * re-enrolment) before the key is removed. A failure of the store itself is not caught: an
 * incomplete scan must not look like a clean one.</p>
 *
 * <p>The scan reads only; it writes no record and publishes no audit event. The report holds
 * counts and user names, never a hash, a salt or key material, and the helper logs the counts
 * only, never the names.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class PepperKeyUsageScan implements HasLogger {

  private final CredentialStore store;
  private final PasswordHashCodec codec;

  /**
   * A scan over {@code store} with the default envelope codec.
   *
   * @param store the credential store; non-null
   */
  public PepperKeyUsageScan(CredentialStore store) {
    this(store, PasswordHashCodec.DEFAULT);
  }

  /**
   * A scan over {@code store} with an own envelope codec.
   *
   * @param store the credential store; non-null
   * @param codec the codec that decodes the stored envelopes; non-null
   */
  public PepperKeyUsageScan(CredentialStore store, PasswordHashCodec codec) {
    this.store = Objects.requireNonNull(store, "store");
    this.codec = Objects.requireNonNull(codec, "codec");
  }

  /**
   * Scans the records of {@code usernames} for envelopes peppered with {@code pepperKeyId}. A
   * name given more than once is scanned once; a {@code null} or blank name counts as not found.
   *
   * @param usernames   the accounts in scope; non-null
   * @param pepperKeyId the pepper key id to look for, for instance the key to be removed; non-null,
   *                    not blank
   * @return the counts and the accounts still under the key
   * @throws RuntimeException whatever the store throws; the scan is then incomplete
   */
  public Report scan(Iterable<String> usernames, String pepperKeyId) {
    Objects.requireNonNull(usernames, "usernames");
    Objects.requireNonNull(pepperKeyId, "pepperKeyId");
    if (pepperKeyId.isBlank()) {
      throw new IllegalArgumentException("pepperKeyId must not be blank");
    }
    Set<String> seen = new LinkedHashSet<>();
    List<String> onKey = new ArrayList<>();
    List<String> undecodable = new ArrayList<>();
    int onOtherKey = 0;
    int unpeppered = 0;
    int notFound = 0;
    for (String username : usernames) {
      if (username == null || username.isBlank()) {
        notFound++;
        continue;
      }
      if (!seen.add(username)) {
        continue;
      }
      Optional<CredentialRecord> record = store.findByUsername(username);
      if (record.isEmpty()) {
        notFound++;
        continue;
      }
      Optional<String> keyId;
      try {
        keyId = codec.decode(record.get().encodedHash()).envelope().pepperKeyId();
      } catch (PasswordHashFormatException e) {
        undecodable.add(username);
        continue;
      }
      if (keyId.isEmpty()) {
        unpeppered++;
      } else if (keyId.get().equals(pepperKeyId)) {
        onKey.add(username);
      } else {
        onOtherKey++;
      }
    }
    Report report = new Report(onKey.size(), onOtherKey, unpeppered, notFound,
        undecodable.size(), onKey, undecodable);
    logger().info("credential/pepper-key-usage-scan {}", report);
    return report;
  }

  /**
   * The outcome of one {@link #scan(Iterable, String)}.
   *
   * @param onKey               records whose envelope carries the scanned key id
   * @param onOtherKey          records peppered with another key id
   * @param unpeppered          records without a pepper key id
   * @param notFound            names without a record, and {@code null} or blank names
   * @param undecodable         records whose envelope could not be decoded
   * @param accountsOnKey       the names counted in {@code onKey}, in input order
   * @param accountsUndecodable the names counted in {@code undecodable}, in input order
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public record Report(int onKey, int onOtherKey, int unpeppered, int notFound, int undecodable,
                       List<String> accountsOnKey, List<String> accountsUndecodable) {

    /** Copies the name lists. */
    public Report {
      accountsOnKey = List.copyOf(accountsOnKey);
      accountsUndecodable = List.copyOf(accountsUndecodable);
    }

    /**
     * Whether the key can go: no record carries it and none is undecodable.
     *
     * @return {@code true} when {@code onKey} and {@code undecodable} are both zero
     */
    public boolean clean() {
      return onKey == 0 && undecodable == 0;
    }

    /** The counts only - no user names, no hashes. */
    @Override
    public String toString() {
      return "Report[onKey=" + onKey + ", onOtherKey=" + onOtherKey + ", unpeppered=" + unpeppered
          + ", notFound=" + notFound + ", undecodable=" + undecodable + "]";
    }
  }
}
