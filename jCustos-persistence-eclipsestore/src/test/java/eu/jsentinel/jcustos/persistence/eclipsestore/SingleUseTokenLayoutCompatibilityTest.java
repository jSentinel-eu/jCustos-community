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

import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationService;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotification;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetService;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesReader0850;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesWriter0850;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.3, decision ER07-B-2 a as refined after the review: a security store written by
 * 00.85.00 opens with this version and receives the empty containers of the single-use tokens;
 * its open, unexpired password-reset and e-mail verification tokens are moved - not copied -
 * into the single-use tables when a single-use store first works on their purpose, and stay
 * redeemable exactly once, through whichever wiring. Opening alone keeps the storage readable
 * for 00.85.00; the first use of the single-use store is the point of no return.
 *
 * <p>The storage is written in the test, by {@link TokenTablesWriter0850} in a child JVM that
 * runs on the released artefacts {@code jCustos-core} and
 * {@code jCustos-persistence-eclipsestore} {@value #RELEASE} (copied to
 * {@code target/released-00.85.00} by the build) instead of the classes under test: the stored
 * type dictionary and the stored {@code Tables} are those of 00.85.00, without the fields this
 * version adds. Synthetic data only.</p>
 */
@DisplayName("ER07-B.3 — a storage written by 00.85.00 receives the single-use token tables")
class SingleUseTokenLayoutCompatibilityTest {

  /** The release whose layout the child writes. */
  static final String RELEASE = "00.85.00";

  @TempDir
  Path tempDir;

  private Path storageDir;

  @BeforeEach
  void writeStorageWithTheRelease() throws Exception {
    storageDir = tempDir.resolve("written-by-" + RELEASE);
    Files.createDirectories(storageDir);
    try (ChildJvm child = ChildJvm.start(releaseClassPath(), TokenTablesWriter0850.class,
        storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.startsWith("storage-class ")
              && storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String fields = child.nextLine();
      assertTrue(fields.startsWith("tables-fields ") && fields.contains("passwordResetTokens")
          && !fields.contains("singleUseTokens"), () -> "the layout of " + RELEASE + ": " + fields);
      assertEquals("written", child.nextLine(), child::transcript);
      assertEquals(0, child.awaitExit(), child::transcript);
    }
  }

  @Test
  @DisplayName("opening creates the empty containers only; the first use of a purpose moves its"
      + " open tokens out of the earlier table")
  void openTokensMoveOnFirstUse() {
    Sha256TokenHasher hasher = new Sha256TokenHasher();
    String alice = hasher.hash("reset-alice".toCharArray());
    String dave = hasher.hash("reset-dave".toCharArray());
    String erin = hasher.hash("verify-erin".toCharArray());

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      assertNotNull(storage.tables().singleUseTokens, "created for the layout of " + RELEASE);
      assertNotNull(storage.tables().resetStatusBeforeReset);
      assertEquals(0, storage.tables().singleUseTokens.size(), "opening moves nothing");
      PasswordResetTokenRecord original =
          storage.passwordResetTokenStore().findByHash(alice).orElseThrow();

      SingleUseTokenStore<BasicSingleUseToken> resets =
          storage.singleUseTokenStore(BasicSingleUseToken.class);
      BasicSingleUseToken adopted = resets.find(TokenPurpose.PASSWORD_RESET_SUBJECT, alice)
          .orElseThrow();
      assertEquals(SingleUseState.OPEN, adopted.state());
      assertEquals(TokenOwner.of("alice"), adopted.owner());
      assertEquals(0L, adopted.version());
      assertEquals(original.createdAt(), adopted.issuedAt());
      assertEquals(original.expiresAt(), adopted.expiresAt());
      assertEquals(new TokenOwner(new TenantId("acme"), "dave"),
          resets.find(TokenPurpose.PASSWORD_RESET_SUBJECT, dave).orElseThrow().owner(),
          "the tenant is kept");
      for (String gone : List.of("reset-bob", "reset-carol")) {
        assertTrue(resets.find(TokenPurpose.PASSWORD_RESET_SUBJECT,
            hasher.hash(gone.toCharArray())).isEmpty(), gone + ": consumed or expired, not moved");
      }
      assertNull(storage.tables().singleUseTokens.get(TokenPurpose.EMAIL_VERIFICATION.name()),
          "a purpose no single-use store worked on keeps its tokens where they are");
      assertEquals(3, storage.tables().emailVerificationTokens.size());

      SingleUseTokenStore<EmailVerificationToken> verifications =
          storage.singleUseTokenStore(EmailVerificationToken.class);
      EmailVerificationToken verification =
          verifications.find(TokenPurpose.EMAIL_VERIFICATION, erin).orElseThrow();
      assertEquals("erin@example.test", verification.email());
      assertEquals(SingleUseState.OPEN, verification.state());
      for (String gone : List.of("verify-frank", "verify-grace")) {
        assertTrue(verifications.find(TokenPurpose.EMAIL_VERIFICATION,
            hasher.hash(gone.toCharArray())).isEmpty(), gone + ": consumed or expired, not moved");
      }
      assertEquals(2, storage.tables().singleUseTokens.get(
          TokenPurpose.PASSWORD_RESET_SUBJECT.name()).size());
      assertEquals(1, storage.tables().singleUseTokens.get(
          TokenPurpose.EMAIL_VERIFICATION.name()).size());

      assertEquals(2, storage.tables().passwordResetTokens.size(),
          "moved, not copied: only the consumed and the expired token stay behind");
      assertTrue(storage.passwordResetTokenStore().findByHash(alice).isEmpty());
      assertEquals(2, storage.tables().emailVerificationTokens.size());
      assertEquals(EclipseStoreJCustosStorage.SingleUseAdoption.NONE,
          storage.write(() -> storage.moveEarlierTokens(TokenPurpose.PASSWORD_RESET_SUBJECT,
              BasicSingleUseToken.class)), "a second move takes nothing");
    }
  }

  @Test
  @DisplayName("a moved link is redeemed once through the service on the single-use core, the"
      + " earlier wiring refuses it, and the next start does not move it again")
  void movedLinksAreRedeemableOnceAndNotMovedAgain() {
    Sha256TokenHasher hasher = new Sha256TokenHasher();
    RecordingAudit audit = new RecordingAudit();
    JCustosNotificationSender quiet = new DiscardingSender();

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      PasswordResetService resets = new PasswordResetService(
          storage.singleUseTokenStore(BasicSingleUseToken.class), hasher, audit, quiet,
          TenantId.DEFAULT, Clock.systemUTC());
      Optional<PasswordResetTokenRecord> consumed = resets.consume("reset-alice");
      assertTrue(consumed.isPresent(), "the link written by " + RELEASE + " works");
      assertEquals(new SubjectId("alice"), consumed.get().subjectId());
      assertTrue(resets.consume("reset-alice").isEmpty(), "and works once");
      assertTrue(resets.consume("reset-bob").isEmpty(), "a consumed link was not moved");
      @SuppressWarnings("deprecation")
      PasswordResetService earlierWiring = new PasswordResetService(
          storage.passwordResetTokenStore(), hasher, audit, quiet);
      assertTrue(earlierWiring.consume("reset-alice").isEmpty(),
          "a wiring rolled back to the earlier store cannot redeem it a second time");

      EmailVerificationService verifications = new EmailVerificationService(
          storage.singleUseTokenStore(EmailVerificationToken.class), hasher, audit, quiet,
          TenantId.DEFAULT, Clock.systemUTC());
      Optional<EmailVerificationTokenRecord> verified = verifications.consume("verify-erin");
      assertTrue(verified.isPresent());
      assertEquals("erin@example.test", verified.get().email());
      @SuppressWarnings("deprecation")
      EmailVerificationService earlierVerifications = new EmailVerificationService(
          storage.emailVerificationTokenStore(), hasher, audit, quiet);
      assertTrue(earlierVerifications.consume("verify-erin").isEmpty());
    }

    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(storageDir)) {
      SingleUseTokenStore<BasicSingleUseToken> resets =
          reopened.singleUseTokenStore(BasicSingleUseToken.class);
      String alice = hasher.hash("reset-alice".toCharArray());
      assertEquals(SingleUseState.CONSUMED,
          resets.find(TokenPurpose.PASSWORD_RESET_SUBJECT, alice).orElseThrow().state(),
          "the redemption survived the restart and the link was not moved a second time");
      assertTrue(reopened.passwordResetTokenStore().findByHash(alice).isEmpty(),
          "the earlier table does not hold it any more");
      assertNull(reopened.tables().singleUseTokens.get(TokenPurpose.PASSWORD_RESET.name()),
          "family A had no earlier table; nothing is invented for it");
    }
  }

  @Test
  @DisplayName("review scenario: links consumed or displaced through the deprecated wiring are"
      + " refused after the switch to the single-use store")
  void deprecatedWiringThenSwitch() {
    Sha256TokenHasher hasher = new Sha256TokenHasher();
    RecordingAudit audit = new RecordingAudit();
    JCustosNotificationSender quiet = new DiscardingSender();

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      // the application is upgraded but keeps the deprecated stores
      @SuppressWarnings("deprecation")
      PasswordResetService earlier = new PasswordResetService(storage.passwordResetTokenStore(),
          hasher, audit, quiet, TenantId.DEFAULT, Clock.systemUTC(), () -> "reset-alice-2");
      assertTrue(earlier.consume("reset-alice").isPresent());
      earlier.request(new SubjectId("alice"), Duration.ofHours(1));
      @SuppressWarnings("deprecation")
      PasswordResetService earlierAcme = new PasswordResetService(
          storage.passwordResetTokenStore(), hasher, audit, quiet, new TenantId("acme"),
          Clock.systemUTC(), () -> "reset-dave-2");
      earlierAcme.request(new SubjectId("dave"), Duration.ofHours(1));
      @SuppressWarnings("deprecation")
      EmailVerificationService earlierVerifications = new EmailVerificationService(
          storage.emailVerificationTokenStore(), hasher, audit, quiet);
      assertTrue(earlierVerifications.consume("verify-erin").isPresent());

      // within the links' lifetime the application switches to the single-use store
      PasswordResetService resets = new PasswordResetService(
          storage.singleUseTokenStore(BasicSingleUseToken.class), hasher, audit, quiet,
          TenantId.DEFAULT, Clock.systemUTC());
      PasswordResetService resetsAcme = new PasswordResetService(
          storage.singleUseTokenStore(BasicSingleUseToken.class), hasher, audit, quiet,
          new TenantId("acme"), Clock.systemUTC());
      EmailVerificationService verifications = new EmailVerificationService(
          storage.singleUseTokenStore(EmailVerificationToken.class), hasher, audit, quiet,
          TenantId.DEFAULT, Clock.systemUTC());

      assertTrue(resets.consume("reset-alice").isEmpty(), "consumed through the earlier store");
      assertTrue(resetsAcme.consume("reset-dave").isEmpty(), "displaced through the earlier store");
      assertTrue(verifications.consume("verify-erin").isEmpty(),
          "verified through the earlier store");
      assertTrue(resets.consume("reset-alice-2").isPresent(),
          "the link the earlier store issued last keeps working, once");
      assertTrue(resetsAcme.consume("reset-dave-2").isPresent());
      assertTrue(resets.consume("reset-alice-2").isEmpty());
    }
  }

  @Test
  @DisplayName("rollback boundary: a storage only opened by this version, and used through the"
      + " earlier stores, still opens with " + RELEASE)
  void openingAloneKeepsTheStorageReadableForTheRelease() throws Exception {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      @SuppressWarnings("deprecation")
      PasswordResetService earlier = new PasswordResetService(storage.passwordResetTokenStore(),
          new Sha256TokenHasher(), new RecordingAudit(), new DiscardingSender());
      earlier.request(new SubjectId("zoe"), Duration.ofHours(1));
      assertTrue(earlier.consume("reset-bob").isEmpty());
      assertEquals(0, storage.tables().singleUseTokens.size());
    }

    assertEquals("opened alice-open=true", readWithTheRelease(),
        "no purpose table was stored, so the release opens the storage and alice's link is open");
  }

  @Test
  @DisplayName("rollback boundary: once a single-use store moved tokens, " + RELEASE
      + " refuses the storage")
  void firstUseOfTheSingleUseStoreIsThePointOfNoReturn() throws Exception {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      assertTrue(storage.singleUseTokenStore(BasicSingleUseToken.class)
          .find(TokenPurpose.PASSWORD_RESET_SUBJECT,
              new Sha256TokenHasher().hash("reset-alice".toCharArray())).isPresent());
    }

    String outcome = readWithTheRelease();
    assertTrue(outcome.startsWith("refused ") && outcome.contains("Missing runtime type"),
        () -> "the documented one-way step (rollback-boundaries.md): " + outcome);
  }

  /** Opens the storage in a child JVM on the released artefacts and returns its verdict. */
  private String readWithTheRelease() throws Exception {
    try (ChildJvm child = ChildJvm.start(releaseClassPath(), TokenTablesReader0850.class,
        storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String outcome = child.nextLine();
      assertEquals(0, child.awaitExit(), child::transcript);
      return outcome;
    }
  }

  /**
   * The class path of the child: this module's test classes, the released artefacts of
   * {@value #RELEASE}, and every other entry of the running class path except the jCustos
   * classes under test.
   */
  private static String releaseClassPath() throws URISyntaxException {
    Path released = Path.of(System.getProperty("basedir", "."), "target", "released-" + RELEASE);
    Path core = released.resolve("jCustos-core-" + RELEASE + ".jar");
    Path persistence = released.resolve("jCustos-persistence-eclipsestore-" + RELEASE + ".jar");
    assertTrue(Files.isRegularFile(core) && Files.isRegularFile(persistence),
        () -> "the build copies the released artefacts of " + RELEASE + " to " + released);
    Path testClasses = Path.of(TokenTablesWriter0850.class.getProtectionDomain().getCodeSource()
        .getLocation().toURI());
    List<String> entries = new ArrayList<>();
    entries.add(testClasses.toString());
    entries.add(core.toString());
    entries.add(persistence.toString());
    Stream.of(System.getProperty("java.class.path").split(File.pathSeparator))
        .filter(entry -> !entry.isBlank())
        .filter(entry -> !Path.of(entry).equals(testClasses))
        .filter(entry -> !entry.contains("jCustos-"))
        .forEach(entries::add);
    return String.join(File.pathSeparator, entries);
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

  /** The services send nothing in this test. */
  private static final class DiscardingSender implements JCustosNotificationSender {
    @Override
    public void send(JCustosNotification notification) {
      // nothing to deliver
    }
  }
}
