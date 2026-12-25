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
package eu.jsentinel.jcustos.bruteforce;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.DefaultCompositeAuditService;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicyTest.MutableClock;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BiFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645): an operator can see and lift a targeted account lockout. Until 00.84.30 neither
 * shipped policy offered a way to do so: the rightful user was refused from every address until
 * the lockout ran out - and an attacker renewed it with a handful of requests - or the JVM was
 * restarted. Every behavioural test runs against {@link InMemoryLoginAttemptPolicy} (the resolver
 * default) and {@link StoreBackedLoginAttemptPolicy} over {@link InMemoryLoginAttemptStore}.
 * Real policies, real stores, a real {@link eu.jsentinel.jcustos.audit.RingBufferAuditSink}
 * behind {@link DefaultCompositeAuditService}, a clock the test moves.
 */
@DisplayName("SB07 - LoginAttemptAdministration: seeing and lifting lockouts")
class LoginAttemptAdministrationTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  /** The defaults: 5 failures within 15 min lock for 15 min, doubling up to 4 h. */
  private static final LoginAttemptLimits LIMITS = LoginAttemptLimits.defaults();
  private static final int THRESHOLD = LIMITS.perAccount().failureThreshold();
  private static final Duration LOCKOUT = LIMITS.perAccount().initialLockout();
  private static final String VICTIM_HOME = "192.0.2.10";
  private static final String OPERATOR = "operator-1";

  /** A policy under test together with what the test inspects. */
  private record Subject(String name, LoginAttemptPolicy policy,
                         LoginAttemptAdministration administration,
                         DefaultCompositeAuditService audit, MutableClock clock) {

    List<RoleRevoked> unlockEvents() {
      return audit.query(AuditQuery.all()).stream()
          .filter(RoleRevoked.class::isInstance)
          .map(RoleRevoked.class::cast)
          .toList();
    }
  }

  private static List<Subject> bothPolicies(LoginAttemptLimits limits) {
    List<BiFunction<MutableClock, DefaultCompositeAuditService, LoginAttemptPolicy>> factories =
        List.of(
            (clock, audit) -> new InMemoryLoginAttemptPolicy(limits, clock, audit),
            (clock, audit) -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(),
                limits, TenantId.DEFAULT, clock, SubjectKeyCanonicalizer.defaults(), audit));
    List<Subject> subjects = new ArrayList<>();
    for (var factory : factories) {
      MutableClock clock = new MutableClock(T0);
      DefaultCompositeAuditService audit = new DefaultCompositeAuditService();
      LoginAttemptPolicy policy = factory.apply(clock, audit);
      LoginAttemptAdministration administration = LoginAttemptAdministration.of(policy)
          .orElseThrow(() -> new AssertionError(policy.getClass().getSimpleName()
              + " must offer the administration"));
      subjects.add(new Subject(policy.getClass().getSimpleName(), policy, administration, audit,
          clock));
    }
    return subjects;
  }

  private static LoginAttemptContext ctx(String user, String address, MutableClock clock) {
    return new LoginAttemptContext(user, address, null, clock.instant());
  }

  /** An address of the attacker's pool: a different one for every {@code i}. */
  private static String attacker(int i) {
    return "198.51.100." + (i + 1);
  }

  /** One complete failed login; returns whether it was evaluated at all. */
  private static boolean failedLogin(LoginAttemptPolicy policy, LoginAttemptContext attempt) {
    if (policy.beforeAttempt(attempt) instanceof LoginAttemptDecision.LockedOut) {
      return false;
    }
    policy.recordFailure(attempt);
    return true;
  }

  /** The attacker's round: threshold-many failures for {@code user}, each from its own address. */
  private static void lockFromAttackerPool(Subject subject, String user) {
    for (int i = 0; i < THRESHOLD; i++) {
      assertTrue(failedLogin(subject.policy(), ctx(user, attacker(i), subject.clock())),
          subject.name() + ": guess " + (i + 1) + " is evaluated");
    }
  }

  /** The decision for {@code user} from {@code address}; an admitted attempt is given back. */
  private static LoginAttemptDecision probe(Subject subject, String user, String address) {
    LoginAttemptContext attempt = ctx(user, address, subject.clock());
    LoginAttemptDecision decision = subject.policy().beforeAttempt(attempt);
    if (decision instanceof LoginAttemptDecision.Allowed) {
      subject.policy().abandonAttempt(attempt);
    }
    return decision;
  }

  @Test
  @DisplayName("Acceptance 1: lock admin from five addresses, see the lockout, unlock - admitted at once, the next breach locks for the initial lockout, one audit event")
  void unlockLiftsTheTargetedLockout() {
    for (Subject subject : bothPolicies(LIMITS)) {
      String name = subject.name();
      lockFromAttackerPool(subject, "admin");
      Instant lockedUntil = T0.plus(LOCKOUT);

      assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "admin", VICTIM_HOME),
          name + ": the rightful user is refused from an address the attacker never used");

      List<LockoutInfo> lockouts = subject.administration().lockouts(10);
      LockoutInfo account = lockouts.stream()
          .filter(info -> info.scope() == LockoutInfo.Scope.ACCOUNT)
          .findFirst()
          .orElseThrow(() -> new AssertionError(name + ": the account lockout is listed: "
              + lockouts));
      assertEquals("admin", account.userName(), name);
      assertEquals(lockedUntil, account.lockedUntil(), name + ": the end of the lockout");
      assertEquals(THRESHOLD, account.failedAttempts(), name);
      assertEquals(Optional.of(account),
          subject.administration().lockoutOf(TenantId.DEFAULT, "admin"), name);

      Result<UnlockOutcome, UnlockError> unlocked =
          subject.administration().unlock(TenantId.DEFAULT, "admin", OPERATOR);
      assertTrue(unlocked.isSuccess(), name + ": " + unlocked);
      UnlockOutcome outcome = unlocked.getOrThrow();
      assertEquals("admin", outcome.userName(), name);
      assertEquals(THRESHOLD + 1, outcome.keysReset(),
          name + ": the account counter and the five (account, address) counters");

      assertEquals(LoginAttemptDecision.allowed(), probe(subject, "admin", VICTIM_HOME),
          name + ": the rightful user is admitted at once");
      for (int i = 0; i < THRESHOLD; i++) {
        assertEquals(LoginAttemptDecision.allowed(), probe(subject, "admin", attacker(i)),
            name + ": and from every address of the attacker");
      }
      assertEquals(List.of(), subject.administration().lockouts(10), name);
      assertEquals(Optional.empty(), subject.administration().lockoutOf(TenantId.DEFAULT, "admin"),
          name);

      List<RoleRevoked> events = subject.unlockEvents();
      assertEquals(1, events.size(), name + ": exactly one audit event: " + events);
      assertEquals("admin", events.getFirst().subjectId(), name + ": names the account");
      assertEquals(OPERATOR, events.getFirst().revokedBy(), name + ": and who lifted it");
      assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT,
          events.getFirst().role(), name);

      // the attacker's next round: the lockout level was reset with the lockout
      subject.clock().advance(Duration.ofMinutes(1));
      lockFromAttackerPool(subject, "admin");
      LoginAttemptDecision.LockedOut again = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          probe(subject, "admin", VICTIM_HOME), name);
      assertEquals(LOCKOUT, again.remaining(),
          name + ": the next breach locks for the initial lockout, not for a doubled one");
    }
  }

  @Test
  @DisplayName("Without an unlock the in-memory policy escalates - the level the unlock resets is real")
  void withoutUnlockTheLockoutDoubles() {
    Subject subject = bothPolicies(LIMITS).getFirst();
    lockFromAttackerPool(subject, "admin");
    subject.clock().advance(LOCKOUT.plusSeconds(1));
    lockFromAttackerPool(subject, "admin");
    LoginAttemptDecision.LockedOut again = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        probe(subject, "admin", VICTIM_HOME));
    assertEquals(LOCKOUT.multipliedBy(2), again.remaining());
  }

  @Test
  @DisplayName("Acceptance 2: an unlock keeps the attempts in flight - parallel attempts still cannot exceed the threshold")
  void unlockKeepsReservations() {
    for (Subject subject : bothPolicies(LIMITS)) {
      String name = subject.name();
      for (int i = 0; i < THRESHOLD - 1; i++) {
        assertTrue(failedLogin(subject.policy(), ctx("admin", attacker(i), subject.clock())), name);
      }
      LoginAttemptContext inFlight = ctx("admin", VICTIM_HOME, subject.clock());
      assertEquals(LoginAttemptDecision.allowed(), subject.policy().beforeAttempt(inFlight),
          name + ": the attempt that is being checked while the operator unlocks");

      assertTrue(subject.administration().unlock(TenantId.DEFAULT, "admin", OPERATOR).isSuccess(),
          name);

      int admitted = 0;
      List<LoginAttemptContext> parallel = new ArrayList<>();
      for (int i = 0; i < 2 * THRESHOLD; i++) {
        LoginAttemptContext attempt = ctx("admin", "203.0.113." + (i + 1), subject.clock());
        if (subject.policy().beforeAttempt(attempt) instanceof LoginAttemptDecision.Allowed) {
          admitted++;
          parallel.add(attempt);
        }
      }
      assertEquals(THRESHOLD - 1, admitted,
          name + ": the attempt in flight still holds its slot after the unlock");

      subject.policy().recordFailure(inFlight);
      for (LoginAttemptContext attempt : parallel) {
        subject.policy().recordFailure(attempt);
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "admin", VICTIM_HOME),
          name + ": threshold-many failures after the unlock lock the account again");
    }
  }

  @Test
  @DisplayName("Acceptance 3: the unlock canonicalises the user name as a login does")
  void unlockCanonicalisesTheUserName() {
    for (Subject subject : bothPolicies(LIMITS)) {
      String name = subject.name();
      lockFromAttackerPool(subject, "Admin");
      assertTrue(subject.administration().lockoutOf(TenantId.DEFAULT, " ADMIN ").isPresent(), name);

      UnlockOutcome outcome =
          subject.administration().unlock(TenantId.DEFAULT, "admin", OPERATOR).getOrThrow();
      assertEquals("admin", outcome.userName(), name);
      assertEquals(LoginAttemptDecision.allowed(), probe(subject, "Admin", VICTIM_HOME),
          name + ": the lockout of 'Admin' is lifted by unlocking 'admin'");
    }
  }

  @Test
  @DisplayName("Only the target account is lifted: another account's lockout stays")
  void otherAccountsStayLocked() {
    for (Subject subject : bothPolicies(LIMITS)) {
      lockFromAttackerPool(subject, "admin");
      lockFromAttackerPool(subject, "bob");
      subject.administration().unlock(TenantId.DEFAULT, "admin", OPERATOR).getOrThrow();
      assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "bob", VICTIM_HOME),
          subject.name());
      assertEquals(List.of("bob"), subject.administration().lockouts(10).stream()
          .filter(info -> info.scope() == LockoutInfo.Scope.ACCOUNT)
          .map(LockoutInfo::userName)
          .toList(), subject.name());
    }
  }

  @Test
  @DisplayName("An unlock without actor or target is refused, changes nothing and is not audited")
  void invalidUnlocksAreRefused() {
    for (Subject subject : bothPolicies(LIMITS)) {
      String name = subject.name();
      lockFromAttackerPool(subject, "admin");
      LoginAttemptAdministration administration = subject.administration();

      assertInstanceOf(UnlockError.MissingActor.class,
          administration.unlock(TenantId.DEFAULT, "admin", " ").fold(ok -> null, error -> error),
          name);
      assertInstanceOf(UnlockError.MissingActor.class,
          administration.unlock(TenantId.DEFAULT, "admin", null).fold(ok -> null, error -> error),
          name);
      assertInstanceOf(UnlockError.InvalidTarget.class,
          administration.unlock(TenantId.DEFAULT, "  ", OPERATOR).fold(ok -> null, error -> error),
          name);
      assertInstanceOf(UnlockError.InvalidTarget.class,
          administration.unlockAddress(TenantId.DEFAULT, "", OPERATOR)
              .fold(ok -> null, error -> error), name);

      assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "admin", VICTIM_HOME),
          name + ": nothing was lifted");
      assertEquals(List.of(), subject.unlockEvents(), name + ": nothing was audited");
      assertThrows(IllegalArgumentException.class, () -> administration.lockouts(0), name);
    }
  }

  @Test
  @DisplayName("A store-backed policy bound to a tenant answers for that tenant only")
  void storeBackedPolicyRefusesAForeignTenant() {
    MutableClock clock = new MutableClock(T0);
    TenantId home = new TenantId("home");
    TenantId other = new TenantId("other");
    StoreBackedLoginAttemptPolicy bound = new StoreBackedLoginAttemptPolicy(
        new InMemoryLoginAttemptStore(), LIMITS, home, clock, SubjectKeyCanonicalizer.defaults(),
        new DefaultCompositeAuditService());
    for (int i = 0; i < THRESHOLD; i++) {
      assertTrue(failedLogin(bound, ctx("admin", attacker(i), clock)));
    }

    assertTrue(bound.lockoutOf(home, "admin").isPresent());
    assertEquals(Optional.empty(), bound.lockoutOf(other, "admin"));
    UnlockError error = bound.unlock(other, "admin", OPERATOR)
        .fold(ok -> null, failure -> failure);
    assertInstanceOf(UnlockError.ForeignTenant.class, error);
    assertEquals("lockout/foreign-tenant", error.code());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        bound.beforeAttempt(ctx("admin", VICTIM_HOME, clock)));
  }

  @Test
  @DisplayName("SC008-D1: a store-backed policy for the default tenant serves every tenant, and an "
      + "unlock in another tenant lifts nothing of the default one")
  void storeBackedDefaultPolicyKeepsTenantsApart() {
    Subject subject = bothPolicies(LIMITS).get(1);
    lockFromAttackerPool(subject, "admin");
    TenantId other = new TenantId("other");

    assertEquals(Optional.empty(), subject.administration().lockoutOf(other, "admin"));
    UnlockOutcome outcome = subject.administration().unlock(other, "admin", OPERATOR)
        .getOrThrow();
    assertEquals(other, outcome.tenant());
    assertEquals(0, outcome.keysReset());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "admin", VICTIM_HOME),
        "the unlock in another tenant must not lift the lockout of the default tenant");
  }

  @Test
  @DisplayName("JS-SEC-062: an address lockout is listed and lifted with unlockAddress")
  void unlockAddressLiftsASprayLockout() {
    LoginAttemptLimits withAddress = LIMITS.withAddressLimit(
        new LoginAttemptLimits.AddressLimit(3, Duration.ofMinutes(15), Duration.ofMinutes(15),
            Duration.ofHours(1)));
    for (Subject subject : bothPolicies(withAddress)) {
      String name = subject.name();
      String sprayer = "203.0.113.77";
      for (int i = 0; i < 3; i++) {
        assertTrue(failedLogin(subject.policy(), ctx("user" + i, sprayer, subject.clock())), name);
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class, probe(subject, "fresh", sprayer),
          name + ": the address is locked across accounts");
      assertTrue(subject.administration().lockouts(10).stream()
          .anyMatch(info -> info.scope() == LockoutInfo.Scope.ADDRESS
              && info.address().equals(sprayer)), name + ": the address lockout is listed");

      UnlockOutcome outcome = subject.administration()
          .unlockAddress(TenantId.DEFAULT, sprayer, OPERATOR).getOrThrow();
      assertEquals(1, outcome.keysReset(), name);
      assertEquals(LoginAttemptDecision.allowed(), probe(subject, "fresh", sprayer), name);
      RoleRevoked event = subject.unlockEvents().getFirst();
      assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ADDRESS_LOCKOUT, event.role(), name);
      assertEquals(sprayer, event.subjectId(), name);
    }
  }

  @Test
  @DisplayName("JS-SEC-062: an IPv6 address lockout is lifted from the bucket text the listing shows, and from any address of the prefix")
  void unlockAddressLiftsAnIpv6PrefixFromItsListedBucket() {
    LoginAttemptLimits withAddress = LIMITS.withAddressLimit(
        new LoginAttemptLimits.AddressLimit(3, Duration.ofMinutes(15), Duration.ofMinutes(15),
            Duration.ofHours(1)));
    String bucket = "2001:db8:1:2::/64";
    for (Subject subject : bothPolicies(withAddress)) {
      String name = subject.name();
      // the sprayer rotates its source address within one /64, as SLAAC privacy addresses do
      for (int i = 0; i < 3; i++) {
        assertTrue(failedLogin(subject.policy(),
            ctx("user" + i, "2001:db8:1:2::" + (i + 1), subject.clock())), name);
      }
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          probe(subject, "fresh", "2001:db8:1:2:aaaa::99"), name + ": the whole prefix is locked");
      LockoutInfo listed = subject.administration().lockouts(10).stream()
          .filter(info -> info.scope() == LockoutInfo.Scope.ADDRESS)
          .findFirst()
          .orElseThrow(() -> new AssertionError(name + ": the prefix lockout is listed"));
      assertEquals(bucket, listed.address(), name);

      // what an operator does from the overview: hand the listed bucket text back
      UnlockOutcome outcome = subject.administration()
          .unlockAddress(listed.tenant(), listed.address(), OPERATOR).getOrThrow();

      assertEquals(1, outcome.keysReset(), name + ": the bucket text names the counter");
      assertEquals(bucket, outcome.address(), name);
      assertEquals(LoginAttemptDecision.allowed(),
          probe(subject, "fresh", "2001:db8:1:2:aaaa::99"), name);
      assertEquals(bucket, subject.unlockEvents().getFirst().subjectId(), name);
    }
    for (Subject subject : bothPolicies(withAddress)) {
      for (int i = 0; i < 3; i++) {
        failedLogin(subject.policy(), ctx("user" + i, "2001:db8:1:2::" + (i + 1), subject.clock()));
      }
      // a member address of the prefix and an upper-case spelling of the bucket name it as well
      assertEquals(1, subject.administration()
          .unlockAddress(TenantId.DEFAULT, "2001:DB8:1:2::/64", OPERATOR).getOrThrow().keysReset(),
          subject.name());
      for (int i = 0; i < 3; i++) {
        failedLogin(subject.policy(), ctx("user" + i, "2001:db8:1:2::" + (i + 1), subject.clock()));
      }
      UnlockOutcome byMember = subject.administration()
          .unlockAddress(TenantId.DEFAULT, "2001:db8:1:2:ffff::1", OPERATOR).getOrThrow();
      assertEquals(bucket, byMember.address(), subject.name());
      assertEquals(1, byMember.keysReset(), subject.name());
    }
  }

  @Test
  @DisplayName("The no-op policy offers no administration")
  void noopPolicyOffersNone() {
    assertEquals(Optional.empty(), LoginAttemptAdministration.of(NoopLoginAttemptPolicy.INSTANCE));
    assertEquals(Optional.empty(), LoginAttemptAdministration.of(null));
  }
}
