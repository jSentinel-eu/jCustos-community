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
package eu.jsentinel.jcustos.credential.store;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import eu.jsentinel.jcustos.util.SubjectNamePolicy;
import eu.jsentinel.jcustos.util.SubjectNameRejection;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory {@link CredentialStore} backed by
 * {@link ConcurrentHashMap}, suitable for tests, demos and small
 * single-node deployments.
 *
 * <p>The CAS is implemented through
 * {@link ConcurrentHashMap#replace(Object, Object, Object)} which uses
 * the record's identity comparison — record equality is value-based,
 * so two records with the same field values are considered equal.
 * That means concurrent updates pinning the same witness deterministically
 * resolve to a single winner (CWE-362).</p>
 *
 * <p>JS-SEC-123 (CWE-178): the map key is the user name after the
 * {@link SubjectKeyCanonicalizer} - by default NFKC, lower-case, trimmed -
 * so {@code alice} and {@code ALICE} are one account here, exactly as they
 * are one counter in the login throttle. Until 00.83.00 the store compared
 * exactly while the throttle folded case: two accounts shared one failure
 * counter, and the owner of one could reset the counter of the other. The
 * record keeps the spelling it was registered with. A deployment whose
 * names are case-sensitive passes {@link SubjectKeyCanonicalizer#exact()}
 * here <em>and</em> to its login policy.</p>
 *
 * <p>JS-SEC-161 (CWE-284, CWE-620): the store keeps the rotation proof of
 * {@link CredentialRecord} - statuses move through
 * {@link CredentialRecord#withStatus}, a new secret through
 * {@link CredentialRecord#withNewSecret}, a rehash through
 * {@link CredentialRecord#withHash}; {@link #updateStatusIfUnchanged} and
 * {@link #replaceSecretIfUnchanged} compare the whole record - and says so in
 * {@link #recordsSecretRotation()}.</p>
 *
 * <p>SC060 (CWE-1007, CWE-176): {@link #register} checks the name against a
 * {@link SubjectNamePolicy} - by default {@link SubjectNamePolicy#defaults()}, which refuses
 * invisible and control characters and names that mix scripts, such as {@code alice} with a
 * Cyrillic {@code a}. A name the canonicaliser would fold onto an existing one is refused as
 * before, as a duplicate. Lookups never apply the policy. Pass
 * {@link SubjectNamePolicy#permissive()} to {@link #InMemoryCredentialStore(SubjectKeyCanonicalizer,
 * SubjectNamePolicy)} to register every name.</p>
 */
public final class InMemoryCredentialStore implements CredentialStore {

  private final ConcurrentHashMap<String, CredentialRecord> records =
      new ConcurrentHashMap<>();
  private final SubjectKeyCanonicalizer canonicalizer;
  private final SubjectNamePolicy namePolicy;

  /** Uses {@link SubjectKeyCanonicalizer#defaults()} and {@link SubjectNamePolicy#defaults()}. */
  public InMemoryCredentialStore() {
    this(SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Uses {@link SubjectNamePolicy#defaults()} for new registrations (SC060, since 00.87.00).
   *
   * @param canonicalizer decides which spellings of a user name are the same
   *                      account; use the instance the login policy uses
   * @since 00.84.00
   */
  public InMemoryCredentialStore(SubjectKeyCanonicalizer canonicalizer) {
    this(canonicalizer, SubjectNamePolicy.defaults());
  }

  /**
   * @param canonicalizer decides which spellings of a user name are the same
   *                      account; use the instance the login policy uses
   * @param namePolicy    decides which names {@link #register} accepts;
   *                      {@link SubjectNamePolicy#permissive()} accepts every name
   * @since 00.87.00
   */
  public InMemoryCredentialStore(SubjectKeyCanonicalizer canonicalizer,
                                 SubjectNamePolicy namePolicy) {
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    this.namePolicy = Objects.requireNonNull(namePolicy, "namePolicy");
  }

  private String key(String username) {
    return canonicalizer.canonicalize(username);
  }

  /**
   * Inserts a new record. Throws when a record under the same username
   * already exists - including a name that differs only in a spelling the
   * canonicaliser folds (JS-SEC-123); the test fixtures expect callers to
   * be explicit.
   *
   * @throws IllegalArgumentException when the {@link SubjectNamePolicy} refuses the name
   *     (SC060); the message carries the {@link SubjectNameRejection#code() code}, not the name
   */
  public CredentialRecord register(CredentialRecord record) {
    Objects.requireNonNull(record, "record");
    Result<String, SubjectNameRejection> admitted = namePolicy.check(record.username());
    if (admitted.isFailure()) {
      throw new IllegalArgumentException("user name refused: "
          + admitted.fold(name -> "", SubjectNameRejection::code));
    }
    CredentialRecord prior = records.putIfAbsent(key(record.username()), record);
    if (prior != null) {
      throw new IllegalStateException(
          "credential already exists for username: " + record.username());
    }
    return record;
  }

  @Override
  public Optional<CredentialRecord> findByUsername(String username) {
    Objects.requireNonNull(username, "username");
    return Optional.ofNullable(records.get(key(username)));
  }

  @Override
  public CredentialUpdateResult updateHashIfCurrent(
      String username,
      String expectedEncodedHash,
      String newEncodedHash,
      Instant when) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(expectedEncodedHash, "expectedEncodedHash");
    Objects.requireNonNull(newEncodedHash, "newEncodedHash");
    Objects.requireNonNull(when, "when");

    String key = key(username);
    CredentialRecord current = records.get(key);
    if (current == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    if (!current.encodedHash().equals(expectedEncodedHash)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    CredentialRecord updated = current.withHash(newEncodedHash, when);
    if (!records.replace(key, current, updated)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    return new CredentialUpdateResult.Updated(updated);
  }

  @Override
  public CredentialUpdateResult updateStatusIfCurrent(
      String username,
      CredentialStatus expectedStatus,
      CredentialStatus newStatus,
      Instant when) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(expectedStatus, "expectedStatus");
    Objects.requireNonNull(newStatus, "newStatus");
    Objects.requireNonNull(when, "when");

    String key = key(username);
    CredentialRecord current = records.get(key);
    if (current == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    if (current.status() != expectedStatus) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    CredentialRecord updated = current.withStatus(newStatus, when);
    if (!records.replace(key, current, updated)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    return new CredentialUpdateResult.Updated(updated);
  }

  @Override
  public CredentialUpdateResult replaceSecretIfCurrent(
      String username,
      String expectedEncodedHash,
      String newEncodedHash,
      Instant when) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(expectedEncodedHash, "expectedEncodedHash");
    Objects.requireNonNull(newEncodedHash, "newEncodedHash");
    Objects.requireNonNull(when, "when");

    String key = key(username);
    CredentialRecord current = records.get(key);
    if (current == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    if (!current.encodedHash().equals(expectedEncodedHash)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    // JS-SEC-161: hash, change time and the cleared compromise marker in one CAS
    CredentialRecord updated = current.withNewSecret(newEncodedHash, when);
    if (!records.replace(key, current, updated)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    return new CredentialUpdateResult.Updated(updated);
  }

  @Override
  public CredentialUpdateResult replaceSecretIfUnchanged(
      CredentialRecord witness,
      String newEncodedHash,
      Instant when) {
    Objects.requireNonNull(witness, "witness");
    Objects.requireNonNull(newEncodedHash, "newEncodedHash");
    Objects.requireNonNull(when, "when");

    String key = key(witness.username());
    CredentialRecord current = records.get(key);
    if (current == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    // SL044: the whole record is the witness - a status change since the caller
    // judged the record (it leaves the hash alone) refuses the new secret, so
    // the compromise marker is not cleared behind the administrator's back.
    if (!current.equals(witness)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    CredentialRecord updated = current.withNewSecret(newEncodedHash, when);
    if (!records.replace(key, current, updated)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    return new CredentialUpdateResult.Updated(updated);
  }

  @Override
  public CredentialUpdateResult updateStatusIfUnchanged(
      CredentialRecord witness,
      CredentialStatus newStatus,
      Instant when) {
    Objects.requireNonNull(witness, "witness");
    Objects.requireNonNull(newStatus, "newStatus");
    Objects.requireNonNull(when, "when");

    String key = key(witness.username());
    CredentialRecord current = records.get(key);
    if (current == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    // JS-SEC-161: the whole record is the witness - the version included, so a
    // status that left and came back since the caller judged it does not match.
    if (!current.equals(witness)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    CredentialRecord updated = current.withStatus(newStatus, when);
    if (!records.replace(key, current, updated)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    return new CredentialUpdateResult.Updated(updated);
  }

  /**
   * @return {@code true}: the store keeps the rotation proof (JS-SEC-161)
   */
  @Override
  public boolean recordsSecretRotation() {
    return true;
  }

  /**
   * Test/demo helper: number of records currently held.
   */
  public int size() {
    return records.size();
  }
}
