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

import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC178 (CWE-778): the stock scan that decides when an old pepper key can go. Real pepper
 * services, a real PBKDF2 pipeline and a real {@link InMemoryCredentialStore}; synthetic
 * passwords only.
 */
@DisplayName("SC178 - PepperKeyUsageScan counts the stored envelopes under a pepper key")
class PepperKeyUsageScanTest {

  private static final String OLD = "pepper-old";
  private static final String NEW = "pepper-new";
  private static final String PASSWORD = "synthetic-Passw0rd-xyz";
  private static final Instant T0 = Instant.parse("2026-12-29T10:00:00Z");
  private static final List<String> ALL =
      List.of("alice", "bob", "carol", "dave", "eve", "nobody");

  private final SecureRandom random = new SecureRandom();
  private final InMemoryCredentialStore store = new InMemoryCredentialStore();
  private byte[] oldKey;
  private byte[] newKey;

  @BeforeEach
  void populate() {
    oldKey = key();
    newKey = key();
    PasswordHashingService beforeRotation =
        hashing(InMemoryPepperService.withActiveKey(OLD, oldKey));
    for (String name : List.of("alice", "bob", "carol")) {
      register(name, beforeRotation.hash(PASSWORD.toCharArray()).encodedHash());
    }
    register("dave", hashing(NoOpPepperService.INSTANCE).hash(PASSWORD.toCharArray()).encodedHash());
    register("eve", "not-an-envelope");
  }

  @Test
  @DisplayName("the scan counts per class and lists the accounts still under the key")
  void countsTheStock() {
    PepperKeyUsageScan.Report report = new PepperKeyUsageScan(store).scan(ALL, OLD);

    assertEquals(3, report.onKey());
    assertEquals(0, report.onOtherKey());
    assertEquals(1, report.unpeppered());
    assertEquals(1, report.notFound());
    assertEquals(1, report.undecodable());
    assertEquals(List.of("alice", "bob", "carol"), report.accountsOnKey());
    assertEquals(List.of("eve"), report.accountsUndecodable());
    assertFalse(report.clean());
  }

  @Test
  @DisplayName("a sign-in that re-encodes under the new key moves the account off the old key")
  void reEncodingMovesTheAccount() {
    PasswordHashingService afterRotation = hashing(InMemoryPepperService.builder()
        .addKey(NEW, newKey)
        .addKey(OLD, oldKey)
        .activeKeyId(NEW)
        .build());
    String stored = store.findByUsername("alice").orElseThrow().encodedHash();

    assertInstanceOf(CredentialVerificationResult.Verified.class,
        afterRotation.verify(PASSWORD.toCharArray(), stored));
    RehashDecision.Required required = assertInstanceOf(RehashDecision.Required.class,
        afterRotation.needsRehash(stored));
    assertEquals(RehashReason.PEPPER_KEY_ROTATED, required.reason());
    String fresh = afterRotation.hash(PASSWORD.toCharArray()).encodedHash();
    assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.updateHashIfCurrent("alice", stored, fresh, T0.plusSeconds(60)));

    PepperKeyUsageScan scan = new PepperKeyUsageScan(store);
    PepperKeyUsageScan.Report onOld = scan.scan(ALL, OLD);
    PepperKeyUsageScan.Report onNew = scan.scan(ALL, NEW);

    assertEquals(2, onOld.onKey());
    assertEquals(1, onOld.onOtherKey());
    assertEquals(List.of("bob", "carol"), onOld.accountsOnKey());
    assertEquals(List.of("alice"), onNew.accountsOnKey());
    assertEquals(2, onNew.onOtherKey());
  }

  @Test
  @DisplayName("the report is clean only when no record is on the key and none is undecodable")
  void cleanNeedsNoUndecodable() {
    PepperKeyUsageScan scan = new PepperKeyUsageScan(store);

    assertTrue(scan.scan(List.of("dave", "nobody"), OLD).clean());
    assertFalse(scan.scan(List.of("dave", "eve"), OLD).clean(),
        "an undecodable record cannot be proven to be off the key");
  }

  @Test
  @DisplayName("toString holds counts only: no names, no envelope, no hash")
  void toStringHoldsCountsOnly() {
    String text = new PepperKeyUsageScan(store).scan(ALL, OLD).toString();

    assertFalse(text.contains("$pwh"), text);
    assertFalse(text.contains(store.findByUsername("alice").orElseThrow().encodedHash()), text);
    for (String name : ALL) {
      assertFalse(text.contains(name), text);
    }
    assertTrue(text.contains("onKey=3"), text);
  }

  @Test
  @DisplayName("duplicate names are scanned once; null and blank names count as not found")
  void duplicatesAndBlanks() {
    List<String> names = new java.util.ArrayList<>(List.of("alice", "alice", " "));
    names.add(null);

    PepperKeyUsageScan.Report report = new PepperKeyUsageScan(store).scan(names, OLD);

    assertEquals(1, report.onKey());
    assertEquals(2, report.notFound());
  }

  @Test
  @DisplayName("a blank key id and null arguments are refused")
  void argumentsChecked() {
    PepperKeyUsageScan scan = new PepperKeyUsageScan(store);

    assertThrows(IllegalArgumentException.class, () -> scan.scan(ALL, " "));
    assertThrows(NullPointerException.class, () -> scan.scan(ALL, null));
    assertThrows(NullPointerException.class, () -> scan.scan(null, OLD));
    assertThrows(NullPointerException.class, () -> new PepperKeyUsageScan(null));
  }

  private void register(String name, String encodedHash) {
    store.register(new CredentialRecord(name, encodedHash, CredentialStatus.ACTIVE, 1L, T0, T0));
  }

  private byte[] key() {
    byte[] key = new byte[32];
    random.nextBytes(key);
    return key;
  }

  private static PasswordHashingService hashing(PepperService pepper) {
    return PasswordHashingServices.defaults(fastTestPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, pepper);
  }

  private static PasswordHashPolicy fastTestPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }
}
