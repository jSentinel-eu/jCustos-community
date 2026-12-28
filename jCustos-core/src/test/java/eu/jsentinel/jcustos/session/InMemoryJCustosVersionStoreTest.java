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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("InMemoryJCustosVersionStore + JCustosVersionKey")
class InMemoryJCustosVersionStoreTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final TenantId ACME = new TenantId("acme");

  private final InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();

  private static JCustosVersionKey key(SubjectId subject) {
    return new JCustosVersionKey(TenantId.DEFAULT, subject);
  }

  // ── Key invariants ──────────────────────────────────────────────

  @Test
  @DisplayName("JCustosVersionKey rejects null subjectId")
  void rejectsNullSubjectId() {
    assertThrows(NullPointerException.class,
        () -> new JCustosVersionKey(TenantId.DEFAULT, null));
  }

  @Test
  @DisplayName("SC057: JCustosVersionKey rejects a null tenant instead of using DEFAULT")
  void nullTenantIsRejected() {
    assertThrows(NullPointerException.class, () -> new JCustosVersionKey(null, ALICE));
  }

  // ── current ─────────────────────────────────────────────────────

  @Test
  @DisplayName("current on an unknown key returns INITIAL")
  void unknownKeyReturnsInitial() {
    assertEquals(JCustosVersion.INITIAL, store.current(key(ALICE)));
  }

  // ── increment ───────────────────────────────────────────────────

  @Test
  @DisplayName("first increment transitions INITIAL → 1")
  void firstIncrementFromInitial() {
    JCustosVersion v1 = store.increment(key(ALICE));
    assertEquals(new JCustosVersion(1), v1);
    assertEquals(v1, store.current(key(ALICE)));
  }

  @Test
  @DisplayName("further increments produce monotonic values")
  void incrementsAreMonotonic() {
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    JCustosVersion v3 = store.increment(key(ALICE));
    assertEquals(new JCustosVersion(3), v3);
    assertEquals(v3, store.current(key(ALICE)));
  }

  @Test
  @DisplayName("increment returns the post-increment value, not the pre-increment one")
  void incrementReturnsPostValue() {
    JCustosVersion first = store.increment(key(ALICE));
    JCustosVersion second = store.increment(key(ALICE));
    assertEquals(new JCustosVersion(1), first);
    assertEquals(new JCustosVersion(2), second);
  }

  // ── reset ───────────────────────────────────────────────────────

  @Test
  @DisplayName("SL054: reset raises the counter instead of dropping it")
  void resetRaisesTheCounter() {
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.reset(key(ALICE));
    assertEquals(new JCustosVersion(3), store.current(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: reset on an unknown key invalidates the INITIAL snapshot")
  void resetUnknownRaises() {
    store.reset(key(ALICE));
    assertEquals(new JCustosVersion(1), store.current(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: reset followed by increment continues upwards")
  void resetThenIncrement() {
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.reset(key(ALICE));
    assertEquals(new JCustosVersion(4), store.increment(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: the in-memory store declares itself process-scoped")
  void isProcessScoped() {
    assertTrue(store.isProcessScoped());
  }

  @Test
  @DisplayName("SL054: a snapshot of one instance is drifted against a fresh one after a bump")
  void snapshotOfEarlierProcessIsNotRevivedByReset() {
    JCustosVersion refused = store.current(key(ALICE));
    store.increment(key(ALICE));
    store.reset(key(ALICE));
    assertTrue(new JCustosVersionCheck(store).check(key(ALICE), refused).isDrifted());
  }

  // ── keying ──────────────────────────────────────────────────────

  @Test
  @DisplayName("versions are independent across subjects")
  void subjectsIndependent() {
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.increment(key(BOB));
    assertEquals(new JCustosVersion(2), store.current(key(ALICE)));
    assertEquals(new JCustosVersion(1), store.current(key(BOB)));
  }

  @Test
  @DisplayName("tenant is part of the key — same subject has independent versions per tenant")
  void tenantParticipatesInKey() {
    JCustosVersionKey defaultScope = new JCustosVersionKey(TenantId.DEFAULT, ALICE);
    JCustosVersionKey acmeScope = new JCustosVersionKey(ACME, ALICE);
    store.increment(defaultScope);
    store.increment(defaultScope);
    store.increment(acmeScope);
    assertEquals(new JCustosVersion(2), store.current(defaultScope));
    assertEquals(new JCustosVersion(1), store.current(acmeScope));
  }

  // ── null arguments ──────────────────────────────────────────────

  @Test
  @DisplayName("all methods reject null key")
  void rejectNulls() {
    assertThrows(NullPointerException.class, () -> store.current(null));
    assertThrows(NullPointerException.class, () -> store.increment(null));
    assertThrows(NullPointerException.class, () -> store.reset(null));
  }
}
