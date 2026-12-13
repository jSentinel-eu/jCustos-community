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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStores;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.persistence.testkit.ResetTokenStoreContract;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Eclipse-Store {@link ResetTokenStore} of family A ({@code credential.reset}; ER07-B.3,
 * gap G16): {@link ResetTokenStoreContract} with its race cases, and what only a persistent
 * store can show - links, states and the status before a reset survive a restart, and a reset
 * link issued before a restart is redeemed after it by the real reset service, while its
 * displaced sibling is refused as retired.
 */
class EclipseStoreResetTokenStoreContractTest extends EclipseStoreContractTestBase
    implements ResetTokenStoreContract {

  private static final Duration TTL = Duration.ofMinutes(15);

  @Override
  public ResetTokenStore newStore(int maxEntries) {
    return boundedStorage(maxEntries).resetTokenStore();
  }

  private static ResetTokenRecord link(String selector, String username, ResetTokenStatus status) {
    Instant now = Instant.now();
    return new ResetTokenRecord(new TokenDigestRecord(selector, new byte[] {7, 8, 9}), username,
        now, now.plus(Duration.ofHours(1)), status, 1L);
  }

  private EclipseStoreJCustosStorage restart() {
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
    return storage;
  }

  @Test
  @DisplayName("the store is atomic for the reset service (no two-step default)")
  void storeIsAtomic() {
    assertTrue(ResetTokenStores.isAtomic(storage.resetTokenStore()));
  }

  @Test
  @DisplayName("links, their states, versions and digests and the status before a reset survive a"
      + " restart")
  void linksAndStatusSurviveARestart() {
    ResetTokenStore store = storage.resetTokenStore();
    store.save(link("a1", "alice", ResetTokenStatus.ISSUED));
    store.replaceOpenTokens(link("a2", "alice", ResetTokenStatus.ISSUED)).getOrThrow();
    store.save(link("r1", "rita", ResetTokenStatus.REVOKED));
    store.save(link("b1", "bob", ResetTokenStatus.ISSUED));
    store.consumeRetiringOpenTokens("b1").orElseThrow();
    store.rememberStatusBeforeReset("alice", CredentialStatus.COMPROMISED);

    ResetTokenStore reopened = restart().resetTokenStore();

    ResetTokenRecord displaced = reopened.findBySelector("a1").orElseThrow();
    assertEquals(ResetTokenStatus.EXPIRED, displaced.status());
    assertEquals(2L, displaced.version());
    ResetTokenRecord open = reopened.findBySelector("a2").orElseThrow();
    assertEquals(ResetTokenStatus.ISSUED, open.status());
    assertEquals("alice", open.username());
    assertArrayEquals(new byte[] {7, 8, 9}, open.digest().copyVerifierDigest(),
        "the digest is kept");
    assertEquals(ResetTokenStatus.REVOKED, reopened.findBySelector("r1").orElseThrow().status(),
        "a revoked link stays revoked, not merely expired");
    assertEquals(ResetTokenStatus.CONSUMED, reopened.findBySelector("b1").orElseThrow().status());
    assertEquals(List.of("a1", "a2"),
        reopened.findByUsername("alice").stream().map(ResetTokenRecord::selector).toList(),
        "the issue order is kept");
    assertEquals(CredentialStatus.COMPROMISED, reopened.statusBeforeReset("alice").orElseThrow());

    assertEquals(1, reopened.replaceOpenTokens(link("a3", "alice", ResetTokenStatus.ISSUED))
        .getOrThrow(), "the owner index is rebuilt: the open link is found and retired");
    reopened.forgetStatusBeforeReset("alice");
    assertTrue(restart().resetTokenStore().statusBeforeReset("alice").isEmpty());
  }

  @Test
  @DisplayName("the links live in the single-use table of the purpose password-reset; a view of"
      + " another record type is refused there")
  void linksLiveInThePurposeTable() {
    storage.resetTokenStore().save(link("a1", "alice", ResetTokenStatus.ISSUED));

    SingleUsePurposeTable table =
        storage.tables().singleUseTokens.get(TokenPurpose.PASSWORD_RESET.name());
    assertEquals(ResetLink.class.getName(), table.recordType());
    ResetLink stored = (ResetLink) table.get("a1");
    assertEquals(SingleUseState.OPEN, stored.state());
    assertEquals(TokenOwner.of("alice"), stored.owner());
    assertTrue(stored.toString().contains("<redacted>"), "the digest is not printed");

    SingleUseTokenStore<BasicSingleUseToken> foreign =
        storage.singleUseTokenStore(BasicSingleUseToken.class);
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> foreign.find(TokenPurpose.PASSWORD_RESET, "a1"));
    assertTrue(refused.getMessage().startsWith(
        EclipseStoreSingleUseTokenStore.RECORD_TYPE_MISMATCH_CODE), refused.getMessage());
  }

  @Test
  @DisplayName("G16: a reset link issued before a restart is redeemed after it; its displaced"
      + " sibling is refused as retired")
  void resetServiceWorksAcrossARestart() {
    InMemoryCredentialStore credentials = new InMemoryCredentialStore();
    PasswordHashingService hashing = PasswordHashingServices.defaults();
    RecordingAudit audit = new RecordingAudit();
    Instant now = Instant.now();
    credentials.register(new CredentialRecord("alice",
        hashing.hash("correct horse battery".toCharArray()).encodedHash(),
        CredentialStatus.ACTIVE, 1L, now, now));

    PasswordResetService before = service(credentials, hashing, audit, storage.resetTokenStore());
    SelectorVerifierToken first = issued(before.issue("alice", TTL));
    SelectorVerifierToken second = issued(before.issue("alice", TTL));

    PasswordResetService after = service(credentials, hashing, audit, restart().resetTokenStore());

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        after.consume(first.encode(), SecretValue.ofString("Another-Passphrase-0815")));
    assertEquals(PasswordResetRejected.Reason.RETIRED, audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance).map(PasswordResetRejected.class::cast)
        .toList().getLast().reason());
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        after.consume(second.encode(), SecretValue.ofString("Brand-New-Passphrase-4711")));
    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        after.consume(second.encode(), SecretValue.ofString("Brand-New-Passphrase-4712")),
        "a link is redeemed once");
    assertEquals(ResetTokenStatus.CONSUMED, restart().resetTokenStore()
        .findBySelector(second.selector()).orElseThrow().status(), "the redemption is stored");
  }

  private static PasswordResetService service(InMemoryCredentialStore credentials,
                                              PasswordHashingService hashing,
                                              RecordingAudit audit, ResetTokenStore store) {
    Clock clock = Clock.systemUTC();
    return new PasswordResetService(credentials, store, new TokenDigestService(), hashing,
        new PasswordInputValidator(), PasswordInputPolicy.defaults(),
        new CredentialLifecycleService(credentials, audit, clock), clock, audit);
  }

  private static SelectorVerifierToken issued(ResetTokenCreationResult result) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class, result).token();
  }

  /** Audit sink that keeps every event. */
  private static final class RecordingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }
}
