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
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL044 (CWE-367, CWE-362, CWE-620): a password change and a consumed reset
 * write the new secret over the whole record they judged, not over its hash
 * alone. An administrator's two-step response to a leak that lands while a
 * change computes its hashes - {@code ACTIVE -> COMPROMISED -> DISABLED} or
 * {@code -> MUST_CHANGE} - leaves the hash unchanged; with the hash as the only
 * witness the change wrote the attacker's password and cleared the compromise
 * marker. Real stores, the real hashing pipeline and the real services; the
 * interleaving is placed by a delegating decorator around the real store.
 */
@DisplayName("SL044 — a new secret is written over the record that was judged")
class SecretWriteWitnessRaceTest {

  private static final String LEAKED = "leaked password 1";
  private static final String ATTACKER = "the attackers password 2";
  private static final String OWNER = "the owners new password 3";

  /**
   * The real in-memory store; just before the first write of a new secret it
   * runs a one-shot hook - the administrator acting while the write is in flight.
   */
  private static final class InterleavingStore implements CredentialStore {
    private final CredentialStore real;
    private final AtomicReference<Runnable> beforeSecretWrite = new AtomicReference<>();

    InterleavingStore(CredentialStore real) {
      this.real = real;
    }

    private void interleave() {
      Runnable hook = beforeSecretWrite.getAndSet(null);
      if (hook != null) {
        hook.run();
      }
    }

    @Override
    public Optional<CredentialRecord> findByUsername(String username) {
      return real.findByUsername(username);
    }

    @Override
    public CredentialUpdateResult updateHashIfCurrent(
        String username, String expected, String next, Instant when) {
      return real.updateHashIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult updateStatusIfCurrent(
        String username, CredentialStatus expected, CredentialStatus next, Instant when) {
      return real.updateStatusIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult replaceSecretIfCurrent(
        String username, String expected, String next, Instant when) {
      interleave();
      return real.replaceSecretIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult replaceSecretIfUnchanged(
        CredentialRecord witness, String next, Instant when) {
      interleave();
      return real.replaceSecretIfUnchanged(witness, next, when);
    }

    @Override
    public CredentialUpdateResult updateStatusIfUnchanged(
        CredentialRecord witness, CredentialStatus next, Instant when) {
      return real.updateStatusIfUnchanged(witness, next, when);
    }

    @Override
    public boolean recordsSecretRotation() {
      return real.recordsSecretRotation();
    }
  }

  private static CredentialTestKit aliceWithLeakedPassword() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", LEAKED, CredentialStatus.ACTIVE);
    kit.clock.advance(Duration.ofMinutes(1));
    return kit;
  }

  /** The administrator's response on the inner store: COMPROMISED, then {@code then}. */
  private static Runnable respondToLeak(CredentialTestKit kit, CredentialStatus then) {
    return () -> {
      CredentialLifecycleService admin = kit.lifecycle();
      CredentialStatus current = kit.status("alice");
      admin.transition("alice", current, CredentialStatus.COMPROMISED, "breach");
      admin.transition("alice", CredentialStatus.COMPROMISED, then, "breach response");
    };
  }

  private static PasswordChangeService changeService(CredentialTestKit kit, CredentialStore store) {
    return new PasswordChangeService(store, kit.hashing, kit.validator, kit.inputPolicy,
        kit.lifecycle(store), kit.clock);
  }

  private static PasswordResetService resetService(CredentialTestKit kit, CredentialStore store) {
    return new PasswordResetService(store, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(store), kit.clock, kit.audit);
  }

  private static PasswordChangeCommand change(String current, String next) {
    return new PasswordChangeCommand("alice",
        SecretValue.ofString(current), SecretValue.ofString(next));
  }

  private static CredentialRecord alice(CredentialTestKit kit) {
    return kit.credentials.findByUsername("alice").orElseThrow();
  }

  @Test
  @DisplayName("COMPROMISED -> DISABLED during a change: Conflict, hash and marker kept, re-enabling refused")
  void disabledDuringChange() {
    CredentialTestKit kit = aliceWithLeakedPassword();
    String leakedHash = alice(kit).encodedHash();
    InterleavingStore store = new InterleavingStore(kit.credentials);
    store.beforeSecretWrite.set(respondToLeak(kit, CredentialStatus.DISABLED));

    assertSame(PasswordChangeResult.Conflict.INSTANCE,
        changeService(kit, store).change(change(LEAKED, ATTACKER)));

    CredentialRecord after = alice(kit);
    assertEquals(leakedHash, after.encodedHash(), "the attacker's password was not written");
    assertEquals(CredentialStatus.DISABLED, after.status());
    assertTrue(after.secretRotationRequired(), "the compromise marker stays set");
    assertFalse(kit.passwordIs("alice", ATTACKER));
    InvalidStatusTransitionException refused = assertThrows(InvalidStatusTransitionException.class,
        () -> kit.lifecycle().transition("alice", CredentialStatus.DISABLED,
            CredentialStatus.ACTIVE, "re-enable"));
    assertEquals(InvalidStatusTransitionException.Reason.SECRET_ROTATION_REQUIRED,
        refused.reason());
  }

  @Test
  @DisplayName("COMPROMISED -> MUST_CHANGE during a change: Conflict, and the leaked password then gets ResetRequired")
  void mustChangeDuringChange() {
    CredentialTestKit kit = aliceWithLeakedPassword();
    String leakedHash = alice(kit).encodedHash();
    InterleavingStore store = new InterleavingStore(kit.credentials);
    store.beforeSecretWrite.set(respondToLeak(kit, CredentialStatus.MUST_CHANGE));
    PasswordChangeService service = changeService(kit, store);

    assertSame(PasswordChangeResult.Conflict.INSTANCE, service.change(change(LEAKED, ATTACKER)));

    CredentialRecord after = alice(kit);
    assertEquals(leakedHash, after.encodedHash());
    assertEquals(CredentialStatus.MUST_CHANGE, after.status());
    assertTrue(after.secretRotationRequired());
    assertSame(PasswordChangeResult.ResetRequired.INSTANCE,
        service.change(change(LEAKED, ATTACKER)),
        "the forced change cannot be carried out with the leaked password");
    assertFalse(kit.passwordIs("alice", ATTACKER));
  }

  @Test
  @DisplayName("COMPROMISED -> DISABLED after the claim of a reset: UPDATE_CONFLICT, hash and marker kept, link spent")
  void disabledDuringReset() {
    CredentialTestKit kit = aliceWithLeakedPassword();
    String leakedHash = alice(kit).encodedHash();
    InterleavingStore store = new InterleavingStore(kit.credentials);
    PasswordResetService reset = resetService(kit, store);
    String link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", Duration.ofMinutes(15))).token().encode();
    String selector = kit.digests.parse(link).orElseThrow().selector();
    store.beforeSecretWrite.set(respondToLeak(kit, CredentialStatus.DISABLED));

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link, SecretValue.ofString(ATTACKER)));

    CredentialRecord after = alice(kit);
    assertEquals(leakedHash, after.encodedHash());
    assertEquals(CredentialStatus.DISABLED, after.status());
    assertTrue(after.secretRotationRequired());
    assertTrue(kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance)
        .map(PasswordResetRejected.class::cast)
        .anyMatch(event -> event.reason() == PasswordResetRejected.Reason.UPDATE_CONFLICT),
        "the consume failed on the write: " + kit.audit.events);
    assertEquals(ResetTokenStatus.CONSUMED,
        kit.resetTokens.findBySelector(selector).orElseThrow().status(),
        "a claimed link stays spent");
  }

  @Test
  @DisplayName("control: without an administrator in between, change and reset succeed and record the rotation")
  void withoutInterleavingBothSucceed() {
    CredentialTestKit kit = aliceWithLeakedPassword();
    kit.lifecycle().transition("alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
        "breach");
    kit.lifecycle().transition("alice", CredentialStatus.COMPROMISED,
        CredentialStatus.RESET_PENDING, "breach response");
    InterleavingStore store = new InterleavingStore(kit.credentials);
    PasswordResetService reset = resetService(kit, store);
    String link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", Duration.ofMinutes(15))).token().encode();

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link, SecretValue.ofString(OWNER)));
    assertFalse(alice(kit).secretRotationRequired(), "the reset recorded the rotation");
    assertEquals(CredentialStatus.ACTIVE, alice(kit).status());

    kit.clock.advance(Duration.ofMinutes(1));
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        changeService(kit, store).change(change(OWNER, ATTACKER)));
    assertTrue(kit.passwordIs("alice", ATTACKER));
    assertFalse(alice(kit).secretRotationRequired());
  }
}
