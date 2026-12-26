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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB20 (CWE-367, CWE-613, CWE-640): the lifecycle service writes a shutting
 * status first and retires the open reset links after it. A link that
 * {@link PasswordResetService#issue} stores in between - it read the status
 * before the change and saves after the retirement - escaped, and became
 * redeemable once the account was re-enabled within its lifetime. The issue
 * reads the status again after the save and retires such a link itself.
 *
 * <p>Real in-memory stores throughout. The credential store seen by the reset
 * service is a JDK dynamic proxy over the real one that runs a concurrent step
 * right after the first read of the request has returned, which is exactly the
 * window between that read and the save of the new link.</p>
 */
@DisplayName("SB20 — a reset link issued alongside a status change does not survive it")
class ResetIssueRacesStatusChangeTest {

  private static final Duration TTL = Duration.ofMinutes(15);

  /**
   * The real credential store of {@code kit}; once a hook is set in
   * {@code afterRead}, it runs once, after the {@code nthRead}-th
   * {@code findByUsername} from then on has read the record and before that
   * read returns.
   */
  private static CredentialStore interleaving(CredentialTestKit kit,
                                              AtomicReference<Runnable> afterRead,
                                              int nthRead) {
    AtomicInteger reads = new AtomicInteger();
    return (CredentialStore) Proxy.newProxyInstance(CredentialStore.class.getClassLoader(),
        new Class<?>[] {CredentialStore.class}, (proxy, method, args) -> {
          Object result;
          try {
            result = method.invoke(kit.credentials, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
          if (method.getName().equals("findByUsername") && afterRead.get() != null
              && reads.incrementAndGet() == nthRead) {
            reads.set(0);
            afterRead.getAndSet(null).run();
          }
          return result;
        });
  }

  private static CredentialStore interleaving(CredentialTestKit kit,
                                              AtomicReference<Runnable> afterRead) {
    return interleaving(kit, afterRead, 1);
  }

  private static PasswordResetService resetService(CredentialTestKit kit, CredentialStore store) {
    return new PasswordResetService(store, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(store), kit.clock, kit.audit);
  }

  /** The administrator's lifecycle service: real store, retires reset links (SB20). */
  private static CredentialLifecycleService admin(CredentialTestKit kit) {
    return kit.lifecycle().withResetTokenStore(kit.resetTokens);
  }

  private static boolean noOpenLink(CredentialTestKit kit, String username) {
    return kit.resetTokens.findByUsername(username).stream()
        .noneMatch(record -> record.status() == ResetTokenStatus.ISSUED);
  }

  @Test
  @DisplayName("DISABLED between the read and the save: the link is retired, the request refused, and re-enabling does not revive it")
  void disableDuringIssueRetiresTheNewLink() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    AtomicReference<Runnable> afterRead = new AtomicReference<>();
    PasswordResetService reset = resetService(kit, interleaving(kit, afterRead));
    CredentialLifecycleService admin = admin(kit);

    afterRead.set(() -> assertInstanceOf(CredentialUpdateResult.Updated.class,
        admin.transition("alice", CredentialStatus.ACTIVE, CredentialStatus.DISABLED,
            "off-boarding")));
    ResetTokenCreationResult issued = reset.issue("alice", TTL);

    assertTrue(noOpenLink(kit, "alice"),
        "the link stored after the retirement of the disable must be retired as well");
    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, issued,
        "a request that raced with the disable must not hand out a link");
    assertTrue(kit.audit.events.stream().noneMatch(PasswordResetRequested.class::isInstance));
    reset.flushRefusalAudit();
    assertTrue(kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance)
        .map(PasswordResetRejected.class::cast)
        .anyMatch(event -> event.reason() == PasswordResetRejected.Reason.ACCOUNT_DISABLED
            && event.subjectId().equals("alice")));

    assertInstanceOf(CredentialUpdateResult.Updated.class,
        admin.transition("alice", CredentialStatus.DISABLED, CredentialStatus.ACTIVE,
            "investigation closed"));
    assertTrue(noOpenLink(kit, "alice"), "re-enabling must not revive a link");
    assertTrue(kit.passwordIs("alice", "correct horse battery"));
    // the owner asks again and gets a working link
    String fresh = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", TTL)).token().encode();
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(fresh, SecretValue.ofString("a brand new password")));
  }

  @Test
  @DisplayName("COMPROMISED by an administrator between the read and the save: the link is retired and the credential stays COMPROMISED")
  void compromiseDuringIssueRetiresTheNewLink() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    AtomicReference<Runnable> afterRead = new AtomicReference<>();
    PasswordResetService reset = resetService(kit, interleaving(kit, afterRead));
    CredentialLifecycleService admin = admin(kit);

    afterRead.set(() -> assertInstanceOf(CredentialUpdateResult.Updated.class,
        admin.transition("alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
            "takeover suspected")));
    ResetTokenCreationResult issued = reset.issue("alice", TTL);

    assertTrue(noOpenLink(kit, "alice"),
        "a link requested before the compromise was recorded must not outlive it");
    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, issued);
    assertEquals(CredentialStatus.COMPROMISED, kit.status("alice"),
        "no RESET_PENDING without an open link");

    // A request after the compromise is the designed way out of it (JS-SEC-076).
    String fresh = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", TTL)).token().encode();
    assertEquals(CredentialStatus.RESET_PENDING, kit.status("alice"));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(fresh, SecretValue.ofString("a brand new password")));
    assertEquals(CredentialStatus.ACTIVE, kit.status("alice"));
  }

  /**
   * JS-SEC-121: the move back to {@code COMPROMISED} that the reset service makes
   * itself does not retire links, here as in the lifecycle service. The release
   * runs after the first read of the request (the request sees the origin
   * forgotten and the status already {@code COMPROMISED}) or after the second one
   * (the request saw {@code RESET_PENDING} with its origin, and the release
   * forgets the origin before the request checks again).
   */
  @ParameterizedTest(name = "release after read {0} of the request")
  @ValueSource(ints = {1, 2})
  @DisplayName("a lapsed reset released between the read and the save: the new link keeps the way out of COMPROMISED")
  void releaseDuringIssueKeepsTheNewLink(int nthRead) {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "leaked password 1", CredentialStatus.COMPROMISED);
    AtomicReference<Runnable> afterRead = new AtomicReference<>();
    PasswordResetService reset = resetService(kit, interleaving(kit, afterRead, nthRead));
    assertInstanceOf(ResetTokenCreationResult.Created.class, reset.issue("alice", TTL));
    assertEquals(CredentialStatus.RESET_PENDING, kit.status("alice"));
    kit.clock.advance(TTL);

    // The release runs completely - back to COMPROMISED, origin forgotten - while
    // the request that read RESET_PENDING has not stored its link yet.
    PasswordResetService housekeeping = resetService(kit, kit.credentials);
    afterRead.set(() -> assertEquals(Optional.of(CredentialStatus.COMPROMISED),
        housekeeping.releaseLapsedReset("alice")));
    String fresh = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", TTL)).token().encode();

    assertEquals(CredentialStatus.RESET_PENDING, kit.status("alice"),
        "the link issued during the release must find the credential in RESET_PENDING");
    kit.clock.advance(Duration.ofSeconds(1));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(fresh, SecretValue.ofString("a brand new password")));
    assertEquals(CredentialStatus.ACTIVE, kit.status("alice"));
  }
}
