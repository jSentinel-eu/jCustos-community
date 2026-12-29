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
package eu.jsentinel.jcustos.authorization.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicy;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * ER29 (CWE-459): structural guard for {@link JCustosContext#resetAll()} and
 * {@link JCustosServiceResolver#resetAll()}.
 * <p>
 * {@code resetAll()} used to clear every slot but the JWT validator, so a validator installed by
 * one test stayed active in the next and tests depended on their execution order. A hand-kept list
 * of {@code set(null)} calls drifts whenever a slot is added, so this guard reads the slots by
 * reflection instead:
 * <ul>
 *   <li>every instance slot of {@link JCustosContext} is filled, the context is reset, and it must
 *       then be indistinguishable from a freshly constructed one — for an isolated context and for
 *       the default context behind the static facade;</li>
 *   <li>every static slot of the classes {@link JCustosServiceResolver#resetAll()} is documented to
 *       clear ({@link #RESET_SCOPE}) is filled and must be empty after the reset;</li>
 *   <li>every process-wide mutable static of jCustos-core lives in one of those classes or is a
 *       documented exception ({@link #DELIBERATE_EXCEPTIONS}), so a new holder class cannot
 *       escape the reset unnoticed.</li>
 *   <li>ER46 (CWE-665): every instance slot is put back by
 *       {@link JCustosContext#restore(JCustosContext.Snapshot)}, so a slot added to the context
 *       cannot escape the rollback of a refused bootstrap either.</li>
 * </ul>
 * A {@link ThreadLocal} static counts as mutable state too (exit review RF21): the reset clears
 * the calling thread's value - the correlation scope of {@link AuditCorrelation}, the audit
 * tenant scope of {@link AuditTenant} (SC022), the header
 * bound in {@link OutboundHeaderContext} - since that is the thread the next test runs on.
 * A slot of a kind the guard does not understand fails the test with instructions rather than
 * being skipped. No mocks: plain reference slots are filled with real framework types.
 */
class JCustosResetAllGuardTest {

  /** The classes whose static state {@link JCustosServiceResolver#resetAll()} clears. */
  private static final List<Class<?>> RESET_SCOPE = List.of(JCustosServiceResolver.class,
      JCustosContext.class, SubjectStores.class, CurrentSubject.class, AuditCorrelation.class,
      AuditTenant.class, OutboundHeaderContext.class,
      eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups.class,
      eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices.class,
      eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers.class);

  private static final String WARN_ONCE_AUDIT = "JS-SEC-080 warn-once flag of the Noop audit "
      + "fallback and its counter: JVM-wide by design, not state of a context, re-armed only by "
      + "JCustosContext.resetNoopAuditFallbackWarning()";
  private static final String WARN_ONCE_LOGIN = "JS-SEC-124 warn-once flag of a registered "
      + "NoopLoginAttemptPolicy and its counter: JVM-wide by design, re-armed only by "
      + "JCustosContext.resetNoopLoginAttemptPolicyWarning()";
  private static final String WARN_ONCE_LOGOUT = "JS-SEC-124 warn-once flag of the Noop logout "
      + "fallback and its counter: JVM-wide by design, re-armed only by "
      + "JCustosContext.resetNoopLogoutFallbackWarning()";
  private static final String SINK_FAILURE_THROTTLE = "JS-SEC-123 count and log throttle of failed "
      + "audit-sink writes: a JVM-wide diagnostic, not configuration, so a reset must not hide "
      + "earlier failures";
  private static final String CONSTANT = "constant set or lookup table, initialised once and "
      + "never mutated";
  private static final String WARN_ONCE_LEGACY_STORE = "SC055 warn-once set of the token-store "
      + "classes reported as keeping a legacy, non-atomic or trail-less implementation: a JVM-wide "
      + "diagnostic bounded by the number of store classes, not configuration, so a reset does not "
      + "repeat the warning";
  private static final String WARN_ONCE_CORRELATION = "R5 warn-once flag of a failing "
      + "correlation-id resolver: JVM-wide by design, like the Noop fallback warnings, so a reset "
      + "does not repeat the warning";

  /**
   * Static slots that deliberately survive {@link JCustosServiceResolver#resetAll()}, keyed by
   * {@code <binary class name>#<field>}, with the reason. A new entry needs a reason a reviewer
   * can check; {@link #everyDeliberateExceptionNamesAnExistingStaticSlot()} keeps the list from
   * going stale.
   */
  private static final Map<String, String> DELIBERATE_EXCEPTIONS = Map.ofEntries(
      Map.entry(JCustosContext.class.getName() + "#NOOP_AUDIT_WARNED", WARN_ONCE_AUDIT),
      Map.entry(JCustosContext.class.getName() + "#NOOP_AUDIT_WARNINGS", WARN_ONCE_AUDIT),
      Map.entry(JCustosContext.class.getName() + "#NOOP_LOGIN_ATTEMPT_WARNED", WARN_ONCE_LOGIN),
      Map.entry(JCustosContext.class.getName() + "#NOOP_LOGIN_ATTEMPT_WARNINGS", WARN_ONCE_LOGIN),
      Map.entry(JCustosContext.class.getName() + "#NOOP_LOGOUT_WARNED", WARN_ONCE_LOGOUT),
      Map.entry(JCustosContext.class.getName() + "#NOOP_LOGOUT_WARNINGS", WARN_ONCE_LOGOUT),
      Map.entry("eu.jsentinel.jcustos.bruteforce.LoginFailureAudit#SINK_FAILURES",
          SINK_FAILURE_THROTTLE),
      // SL004: the unmodifiable permission sets the token-directory check compares against
      Map.entry("eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore#GROUP_OR_OTHERS_WRITE",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore#OWNER_ONLY_DIRECTORY",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys#KEYS",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys#POLICY_KEYS",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore#OWNER_RW", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore#GROUP_OR_OTHERS", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore"
          + "#OWNER_RW", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore"
          + "#OWNER_RWX", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore"
          + "#GROUP_OR_OTHERS", CONSTANT),
      // S12: one lock per data file and JVM, because a FileLock does not exclude the threads
      // of one JVM; it holds no security state, and a reset must not separate two stores on
      // the same file that are still in use
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore"
          + "#JVM_LOCKS", "per-file lock registry of the JVM: no security state, and dropping "
          + "it while stores are in use would let two stores on one file interleave"),
      Map.entry("eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService#ALLOWED",
          CONSTANT),
      // SC076: the one JwtSigner provider of the class path, remembered only once it was found
      Map.entry("eu.jsentinel.jcustos.oauth2.http.JwtSigners#RESOLVED", "the single JwtSigner "
          + "provider of the class path; only a positive result is kept, it holds no per-test "
          + "state, and a test that needs another provider loads jCustos-core afresh"),
      // SC007: the immutable default causes of the API-key step
      Map.entry("eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener"
          + "#DEFAULT_API_KEY_CAUSES", CONSTANT),
      // SC045: the immutable causes of the enrolment-link step
      Map.entry("eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener"
          + "#DEFAULT_ENROLMENT_LINK_CAUSES", CONSTANT),
      // SC003: the whitelist of the failures that make a stored PUK hash unverifiable
      Map.entry("eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher"
          + "#UNVERIFIABLE_REASONS", CONSTANT),
      // SC002: warn-once flag per listener class, JVM-wide like the Noop fallback warnings
      Map.entry("eu.jsentinel.jcustos.credential.change.TenantIgnoredWarning#WARNED",
          "SC002 warn-once flag of a credential-change listener that ignores the tenant: "
              + "JVM-wide by design, not state of a context, so a reset does not repeat the "
              + "warning"),
      Map.entry("eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService"
          + "#VOLUME_DIMENSIONS", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.audit.AuditCorrelation#RESOLVER_FAILURE_WARNED",
          WARN_ONCE_CORRELATION),
      Map.entry("eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader#LOGIN_KEYS",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader#BOOTSTRAP_KEYS",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts#ATTRIBUTE_KEYS", CONSTANT),
      // an immutable Instant (the epoch), not a holder
      Map.entry("eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers#UNKNOWN_AUTH_TIME",
          CONSTANT),
      Map.entry("eu.jsentinel.jcustos.authentication.assurance.AmrValues#KNOWLEDGE", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.authentication.assurance.AmrValues#POSSESSION", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.authentication.assurance.AmrValues#INHERENCE", CONSTANT),
      Map.entry("eu.jsentinel.jcustos.authentication.assurance.AmrValues#REGISTERED", CONSTANT),
      // SC110: count and log throttle of an unresolvable session policy at the session bound
      Map.entry("eu.jsentinel.jcustos.session.SessionEvictionOrder#UNRESOLVED", "SC110 count and "
          + "log throttle of an unresolvable session policy at the session-store bound: a "
          + "JVM-wide diagnostic, not configuration, so a reset must not hide earlier failures"),
      Map.entry("eu.jsentinel.jcustos.authentication.TokenService#REPORTED_NOT_ATOMIC",
          WARN_ONCE_LEGACY_STORE),
      Map.entry(
          "eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService#REPORTED_NOT_ATOMIC",
          WARN_ONCE_LEGACY_STORE),
      Map.entry(
          "eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService#REPORTED_NO_TRAIL",
          WARN_ONCE_LEGACY_STORE));

  /** Real instances for plain reference slots, keyed by the declared type of the slot. */
  private static final Map<Class<?>, Supplier<Object>> SAMPLES = Map.of(
      LoginAttemptPolicy.class, NoopLoginAttemptPolicy::new,
      LoginAttemptConfigurationLoader.class,
      () -> new LoginAttemptConfigurationLoader(key -> null, key -> null),
      SessionPolicy.class, NoopSessionPolicy::new,
      PasswordHashingService.class, PasswordHashingServices::defaults);

  /** Fill value of holder slots; type erasure lets it into any {@code AtomicReference}. */
  private static final Object SENTINEL = new Object();
  private static final String SENTINEL_KEY = "er29-reset-guard";

  /**
   * Real values for {@link ThreadLocal} slots, keyed by the type argument of the slot: the code
   * that clears a thread-local may read the value it removes, so a plain sentinel would not do.
   */
  private static final Map<Class<?>, Supplier<Object>> THREAD_LOCAL_SAMPLES = Map.of(
      AuditCorrelation.Scope.class, () -> AuditCorrelation.open(SENTINEL_KEY),
      AuditTenant.Scope.class, () -> AuditTenant.open(TenantId.of(SENTINEL_KEY)),
      HeaderValue.class, () -> new HeaderValue("X-Er29-Reset-Guard", SENTINEL_KEY),
      // SC078: the owner of the innermost header scope, any wrapper instance
      Object.class, () -> new Object());

  /** How the guard fills and inspects a slot. */
  private enum Kind {
    REFERENCE_HOLDER, BOOLEAN_HOLDER, INT_HOLDER, LONG_HOLDER, MAP, COLLECTION, THREAD_LOCAL,
    PLAIN_REFERENCE, PLAIN_PRIMITIVE, CONSTANT, CONTEXT, UNKNOWN
  }

  /** Reference state compared by identity, so a sentinel never equals {@code null}. */
  private record Identity(Object value) {
    @Override
    public boolean equals(Object other) {
      return other instanceof Identity that && that.value == value;
    }

    @Override
    public int hashCode() {
      return System.identityHashCode(value);
    }
  }

  @BeforeEach
  @AfterEach
  void resetDefault() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("ER29: resetAll() forgets an installed JwtValidator, on the facade and on an isolated context")
  void resetAllForgetsTheJwtValidator() {
    JwtValidator validator = compactJwt -> {
      throw new AssertionError("this validator is never called");
    };
    JCustosServiceResolver.setJwtValidator(validator);
    assertSame(validator, JCustosServiceResolver.findJwtValidator().orElseThrow());

    JCustosServiceResolver.resetAll();

    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(),
        "a validator installed before the reset must not validate tokens after it");

    JCustosContext isolated = JCustosContext.createIsolated();
    isolated.setJwtValidator(validator);
    isolated.resetAll();
    assertTrue(isolated.findJwtValidator().isEmpty());
  }

  @Test
  @DisplayName("RF21: resetAll() ends the calling thread's correlation scopes and bound header; other threads keep theirs")
  void resetAllClearsTheCallingThreadsRequestState() throws InterruptedException {
    AuditCorrelation.Scope outer = AuditCorrelation.open("leaked-outer");
    AuditCorrelation.Scope inner = AuditCorrelation.open("leaked-inner");
    OutboundHeaderContext.bind(new HeaderValue("Authorization", "Bearer leaked"));
    CountDownLatch opened = new CountDownLatch(1);
    CountDownLatch resetDone = new CountDownLatch(1);
    AtomicReference<Optional<String>> seenByOtherThread = new AtomicReference<>();
    Thread other = new Thread(() -> {
      try (AuditCorrelation.Scope ignored = AuditCorrelation.open("other-thread")) {
        opened.countDown();
        resetDone.await();
        seenByOtherThread.set(AuditCorrelation.current());
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }, "rf21-other-request");
    other.start();
    opened.await();

    JCustosServiceResolver.resetAll();
    resetDone.countDown();
    other.join();

    assertEquals(Optional.empty(), AuditCorrelation.current(),
        "a scope left open must not lend its id to the next test on this thread");
    assertFalse(outer.isOpen() || inner.isOpen(), "every scope of the thread counts as closed");
    inner.close();
    outer.close();
    assertEquals(Optional.empty(), AuditCorrelation.current(), "a late close changes nothing");
    assertTrue(OutboundHeaderContext.current().isEmpty(), "the bound header is gone");
    OutboundHeaderContext.bind(new HeaderValue("Authorization", "Bearer next"));
    OutboundHeaderContext.clear();
    assertEquals(Optional.of("other-thread"), seenByOtherThread.get(),
        "only the calling thread is reset");
  }

  @Test
  @DisplayName("ER29: JCustosContext.resetAll() returns every instance slot to the fresh state")
  void contextResetAllClearsEveryInstanceSlot() throws ReflectiveOperationException {
    JCustosContext context = JCustosContext.createIsolated();
    fillResetAndCompare(context, context::resetAll);
  }

  @Test
  @DisplayName("ER46: restore(snapshot()) puts back every instance slot a bootstrap may have changed")
  void snapshotRestoresEveryInstanceSlot() throws ReflectiveOperationException {
    JCustosContext context = JCustosContext.createIsolated();
    List<Field> slots = instanceSlots();
    for (Field slot : slots) {
      fill(slot, context);
    }
    Map<Field, Object> filled = new LinkedHashMap<>();
    for (Field slot : slots) {
      filled.put(slot, snapshot(slot, context));
    }

    JCustosContext.Snapshot taken = context.snapshot();
    context.resetAll();
    context.restore(taken);

    List<String> notRestored = new ArrayList<>();
    for (Field slot : slots) {
      if (!filled.get(slot).equals(snapshot(slot, context))) {
        notRestored.add(slot.getName());
      }
    }
    assertEquals(List.of(), notRestored,
        "restore(snapshot()) does not put these JCustosContext slots back; capture them in "
            + "JCustosContext.snapshot()");
  }

  @Test
  @DisplayName("ER46: restoring a snapshot of the fresh state undoes what was set after it")
  void snapshotOfTheFreshStateUndoesLaterChanges() throws ReflectiveOperationException {
    JCustosContext context = JCustosContext.createIsolated();
    JCustosContext fresh = new JCustosContext();
    JCustosContext.Snapshot taken = context.snapshot();
    List<Field> slots = instanceSlots();
    for (Field slot : slots) {
      fill(slot, context);
    }

    context.restore(taken);

    List<String> leftOver = new ArrayList<>();
    for (Field slot : slots) {
      if (!snapshot(slot, fresh).equals(snapshot(slot, context))) {
        leftOver.add(slot.getName());
      }
    }
    assertEquals(List.of(), leftOver, "these slots keep the value set after the snapshot");
  }

  @Test
  @DisplayName("ER46: a snapshot is restored only into the context it was taken from")
  void snapshotOfAnotherContextIsRefused() {
    JCustosContext one = JCustosContext.createIsolated();
    JCustosContext other = JCustosContext.createIsolated();
    one.setDenyByDefault(true);
    JCustosContext.Snapshot taken = one.snapshot();

    assertThrows(IllegalArgumentException.class, () -> other.restore(taken));
    assertFalse(other.isDenyByDefault(), "a refused restore changes nothing");
    assertThrows(NullPointerException.class, () -> other.restore(null));
  }

  @Test
  @DisplayName("ER29: JCustosServiceResolver.resetAll() returns the default context to the fresh state")
  void resolverResetAllClearsTheDefaultContext() throws ReflectiveOperationException {
    JCustosContext context = JCustosServiceResolver.current();
    try {
      fillResetAndCompare(context, JCustosServiceResolver::resetAll);
    } finally {
      // Never leave a sentinel in the process-wide context, even when the guard fails.
      JCustosContext fresh = new JCustosContext();
      for (Field slot : instanceSlots()) {
        restore(slot, context, snapshot(slot, fresh));
      }
    }
  }

  @Test
  @DisplayName("ER29: JCustosServiceResolver.resetAll() empties every static slot of the reset scope")
  void resolverResetAllClearsEveryStaticSlot() throws ReflectiveOperationException {
    Map<Field, Object> saved = new LinkedHashMap<>();
    try {
      for (Class<?> owner : RESET_SCOPE) {
        for (Field slot : owner.getDeclaredFields()) {
          if (!Modifier.isStatic(slot.getModifiers()) || slot.isSynthetic()
              || DELIBERATE_EXCEPTIONS.containsKey(key(slot))) {
            continue;
          }
          slot.setAccessible(true);
          switch (kindOf(slot)) {
            case CONSTANT -> {
              // a primitive, String or enum constant holds no state
            }
            case CONTEXT -> assertSame(JCustosServiceResolver.current(), slot.get(null),
                "a static JCustosContext other than the default context is not reset: " + key(slot));
            case UNKNOWN -> fail(unknownKind(slot));
            default -> {
              Object before = snapshot(slot, null);
              try {
                fill(slot, null);
              } catch (UnsupportedOperationException immutable) {
                continue; // an unmodifiable collection constant holds no state
              }
              saved.put(slot, before);
              assertFalse(isEmpty(slot), "the guard could not fill " + key(slot));
            }
          }
        }
      }
      // ER36: SubjectStores holds no slot of its own since 00.87.00; its store is an instance
      // slot of the default context, which the instance guards cover.
      assertTrue(saved.containsKey(CurrentSubject.class.getDeclaredField("RESOLVER_WARNINGS")),
          "the guard must at least see the CurrentSubject warning throttle");
      assertTrue(saved.containsKey(AuditCorrelation.class.getDeclaredField("CURRENT")),
          "the guard must see the thread-local correlation scope (RF21)");
      assertTrue(saved.containsKey(AuditTenant.class.getDeclaredField("CURRENT")),
          "the guard must see the thread-local audit tenant scope (SC022)");

      JCustosServiceResolver.resetAll();

      List<String> leftOver = new ArrayList<>();
      for (Field slot : saved.keySet()) {
        if (!isEmpty(slot)) {
          leftOver.add(key(slot));
        }
      }
      assertEquals(List.of(), leftOver,
          "JCustosServiceResolver.resetAll() leaves these static slots populated; clear them "
              + "there, or list them in DELIBERATE_EXCEPTIONS with the reason");
    } finally {
      for (Map.Entry<Field, Object> entry : saved.entrySet()) {
        restore(entry.getKey(), null, entry.getValue());
      }
    }
  }

  @Test
  @DisplayName("ER29: every process-wide mutable slot of jCustos-core is reset or a documented exception")
  void everyMutableStaticOfCoreIsResetOrDocumented() throws Exception {
    List<Class<?>> classes = coreClasses();
    assertTrue(classes.containsAll(RESET_SCOPE), "the class scan must see the reset scope");

    List<String> uncovered = new ArrayList<>();
    for (Class<?> type : classes) {
      if (RESET_SCOPE.contains(type)) {
        continue; // filled and checked by resolverResetAllClearsEveryStaticSlot()
      }
      for (Field slot : type.getDeclaredFields()) {
        if (isProcessWideMutable(slot) && !DELIBERATE_EXCEPTIONS.containsKey(key(slot))) {
          uncovered.add(key(slot));
        }
      }
    }
    assertEquals(List.of(), uncovered,
        "process-wide mutable state outside the reset scope; clear it from "
            + "JCustosServiceResolver.resetAll() and add the class to RESET_SCOPE, or list the "
            + "slot in DELIBERATE_EXCEPTIONS with the reason");
  }

  @Test
  @DisplayName("ER29: every deliberate exception names an existing static slot")
  void everyDeliberateExceptionNamesAnExistingStaticSlot() throws ReflectiveOperationException {
    for (String key : DELIBERATE_EXCEPTIONS.keySet()) {
      String[] parts = key.split("#", 2);
      Field slot = Class.forName(parts[0], false, JCustosContext.class.getClassLoader())
          .getDeclaredField(parts[1]);
      assertTrue(Modifier.isStatic(slot.getModifiers()), key + " is not static");
      assertFalse(DELIBERATE_EXCEPTIONS.get(key).isBlank(), key + " has no reason");
    }
  }

  // ── guard mechanics ─────────────────────────────────────────────

  private static void fillResetAndCompare(JCustosContext context, Runnable reset)
      throws ReflectiveOperationException {
    JCustosContext fresh = new JCustosContext();
    List<Field> slots = instanceSlots();
    assertTrue(slots.size() > 20, "the guard must see the slots of JCustosContext, saw " + slots);
    for (Field slot : slots) {
      fill(slot, context);
      assertFalse(snapshot(slot, fresh).equals(snapshot(slot, context)),
          "the guard could not fill " + slot.getName());
    }

    reset.run();

    List<String> leftOver = new ArrayList<>();
    for (Field slot : slots) {
      if (!snapshot(slot, fresh).equals(snapshot(slot, context))) {
        leftOver.add(slot.getName());
      }
    }
    assertEquals(List.of(), leftOver,
        "resetAll() leaves these JCustosContext slots populated; clear them in "
            + "JCustosContext.resetAll()");
  }

  /** The stateful instance fields of {@link JCustosContext}. */
  private static List<Field> instanceSlots() {
    List<Field> slots = new ArrayList<>();
    for (Field slot : JCustosContext.class.getDeclaredFields()) {
      if (Modifier.isStatic(slot.getModifiers()) || slot.isSynthetic()) {
        continue;
      }
      Kind kind = kindOf(slot);
      if (kind == Kind.CONSTANT) {
        continue;
      }
      if (kind == Kind.UNKNOWN || kind == Kind.CONTEXT) {
        fail(unknownKind(slot));
      }
      slot.setAccessible(true);
      slots.add(slot);
    }
    return slots;
  }

  private static Kind kindOf(Field slot) {
    Class<?> type = slot.getType();
    if (ThreadLocal.class.isAssignableFrom(type)) {
      return Kind.THREAD_LOCAL;
    }
    if (AtomicReference.class.isAssignableFrom(type)) {
      return Kind.REFERENCE_HOLDER;
    }
    if (type == AtomicBoolean.class) {
      return Kind.BOOLEAN_HOLDER;
    }
    if (type == AtomicInteger.class) {
      return Kind.INT_HOLDER;
    }
    if (type == AtomicLong.class) {
      return Kind.LONG_HOLDER;
    }
    if (!Modifier.isFinal(slot.getModifiers())) {
      return type.isPrimitive() ? Kind.PLAIN_PRIMITIVE : Kind.PLAIN_REFERENCE;
    }
    if (Map.class.isAssignableFrom(type)) {
      return Kind.MAP;
    }
    if (Collection.class.isAssignableFrom(type)) {
      return Kind.COLLECTION;
    }
    if (type.isPrimitive() || type == String.class || type.isEnum()) {
      return Kind.CONSTANT;
    }
    if (type == Object.class) {
      // a final plain Object is a lock or a sentinel: it carries no state a reset could clear
      return Kind.CONSTANT;
    }
    if (type == JCustosContext.class) {
      return Kind.CONTEXT;
    }
    return Kind.UNKNOWN;
  }

  private static boolean isProcessWideMutable(Field slot) {
    if (!Modifier.isStatic(slot.getModifiers()) || slot.isSynthetic()) {
      return false;
    }
    Class<?> type = slot.getType();
    return !Modifier.isFinal(slot.getModifiers())
        || type.getPackageName().equals(AtomicReference.class.getPackageName())
        || Map.class.isAssignableFrom(type)
        || Collection.class.isAssignableFrom(type)
        || ThreadLocal.class.isAssignableFrom(type);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static void fill(Field slot, Object owner) throws IllegalAccessException {
    Object value = slot.get(owner);
    switch (kindOf(slot)) {
      case REFERENCE_HOLDER -> ((AtomicReference<Object>) value).set(SENTINEL);
      case BOOLEAN_HOLDER -> ((AtomicBoolean) value).set(!((AtomicBoolean) value).get());
      case INT_HOLDER -> ((AtomicInteger) value).incrementAndGet();
      case LONG_HOLDER -> ((AtomicLong) value).incrementAndGet();
      case MAP -> ((Map) value).put(SENTINEL_KEY, SENTINEL);
      case COLLECTION -> ((Collection) value).add(SENTINEL);
      case THREAD_LOCAL -> ((ThreadLocal<Object>) value).set(threadLocalSample(slot));
      case PLAIN_REFERENCE -> slot.set(owner, sample(slot));
      case PLAIN_PRIMITIVE -> slot.set(owner, otherPrimitive(slot, value));
      default -> fail(unknownKind(slot));
    }
  }

  /** A comparable picture of the slot's state; {@code owner} is {@code null} for statics. */
  private static Object snapshot(Field slot, Object owner) throws IllegalAccessException {
    Object value = slot.get(owner);
    return switch (kindOf(slot)) {
      case REFERENCE_HOLDER -> new Identity(((AtomicReference<?>) value).get());
      case BOOLEAN_HOLDER -> ((AtomicBoolean) value).get();
      case INT_HOLDER -> ((AtomicInteger) value).get();
      case LONG_HOLDER -> ((AtomicLong) value).get();
      case MAP -> new HashMap<>((Map<?, ?>) value);
      case COLLECTION -> new ArrayList<>((Collection<?>) value);
      case THREAD_LOCAL -> new Identity(((ThreadLocal<?>) value).get());
      case PLAIN_REFERENCE -> new Identity(value);
      case PLAIN_PRIMITIVE -> value;
      default -> throw new AssertionError(unknownKind(slot));
    };
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static void restore(Field slot, Object owner, Object snapshot)
      throws IllegalAccessException {
    Object value = slot.get(owner);
    switch (kindOf(slot)) {
      case REFERENCE_HOLDER -> ((AtomicReference<Object>) value).set(((Identity) snapshot).value());
      case BOOLEAN_HOLDER -> ((AtomicBoolean) value).set((Boolean) snapshot);
      case INT_HOLDER -> ((AtomicInteger) value).set((Integer) snapshot);
      case LONG_HOLDER -> ((AtomicLong) value).set((Long) snapshot);
      case MAP -> {
        ((Map) value).clear();
        ((Map) value).putAll((Map) snapshot);
      }
      case COLLECTION -> {
        ((Collection) value).clear();
        ((Collection) value).addAll((Collection) snapshot);
      }
      case THREAD_LOCAL -> {
        Object previous = ((Identity) snapshot).value();
        if (previous == null) {
          ((ThreadLocal<?>) value).remove();
        } else {
          ((ThreadLocal<Object>) value).set(previous);
        }
      }
      case PLAIN_REFERENCE -> slot.set(owner, ((Identity) snapshot).value());
      case PLAIN_PRIMITIVE -> slot.set(owner, snapshot);
      default -> throw new AssertionError(unknownKind(slot));
    }
  }

  /** Whether a static slot is in its zero state: {@code null}, {@code false}, 0 or empty. */
  private static boolean isEmpty(Field slot) throws IllegalAccessException {
    Object value = slot.get(null);
    return switch (kindOf(slot)) {
      case REFERENCE_HOLDER -> ((AtomicReference<?>) value).get() == null;
      case BOOLEAN_HOLDER -> !((AtomicBoolean) value).get();
      case INT_HOLDER -> ((AtomicInteger) value).get() == 0;
      case LONG_HOLDER -> ((AtomicLong) value).get() == 0L;
      case MAP -> ((Map<?, ?>) value).isEmpty();
      case COLLECTION -> ((Collection<?>) value).isEmpty();
      case THREAD_LOCAL -> ((ThreadLocal<?>) value).get() == null;
      case PLAIN_REFERENCE -> value == null;
      case PLAIN_PRIMITIVE -> isZero(value);
      default -> throw new AssertionError(unknownKind(slot));
    };
  }

  private static boolean isZero(Object primitive) {
    return primitive instanceof Boolean b ? !b
        : primitive instanceof Number n && n.doubleValue() == 0d;
  }

  private static Object sample(Field slot) {
    Supplier<Object> sample = SAMPLES.get(slot.getType());
    if (sample == null) {
      fail("no sample value for " + key(slot) + " of type " + slot.getType().getName()
          + "; add a real instance of that type to SAMPLES");
    }
    return sample.get();
  }

  /** A real value of the slot's type argument, so the reset can read what it clears. */
  private static Object threadLocalSample(Field slot) {
    Type generic = slot.getGenericType();
    Type argument = generic instanceof ParameterizedType parameterized
        ? parameterized.getActualTypeArguments()[0]
        : null;
    Supplier<Object> sample = argument instanceof Class<?> type ? THREAD_LOCAL_SAMPLES.get(type) : null;
    if (sample == null) {
      fail("no sample value for the thread-local " + key(slot) + " of type " + generic
          + "; add a real instance of its type argument to THREAD_LOCAL_SAMPLES");
    }
    return sample.get();
  }

  private static Object otherPrimitive(Field slot, Object value) {
    return switch (value) {
      case Boolean b -> !b;
      case Integer i -> i + 1;
      case Long l -> l + 1L;
      default -> throw new AssertionError("the guard cannot fill " + key(slot) + " of type "
          + slot.getType().getName() + "; teach fill() or use an Atomic* holder");
    };
  }

  private static String unknownKind(Field slot) {
    return key(slot) + " (" + slot.getType().getName() + ") is a slot kind the reset guard does "
        + "not understand: teach JCustosResetAllGuardTest how to fill and inspect it and clear it "
        + "in resetAll(), or list it in DELIBERATE_EXCEPTIONS with the reason";
  }

  private static String key(Field slot) {
    return slot.getDeclaringClass().getName() + "#" + slot.getName();
  }

  /** Every class compiled into jCustos-core, loaded without running static initialisers. */
  private static List<Class<?>> coreClasses() throws Exception {
    Path root = Path.of(JCustosContext.class.getProtectionDomain().getCodeSource().getLocation()
        .toURI());
    assertTrue(Files.isDirectory(root), "expected the jCustos-core classes in a directory: " + root);
    List<String> names;
    try (Stream<Path> files = Files.walk(root)) {
      names = files
          .map(file -> root.relativize(file).toString())
          .filter(name -> name.endsWith(".class"))
          .filter(name -> !name.endsWith("module-info.class") && !name.endsWith("package-info.class"))
          .map(name -> name.substring(0, name.length() - ".class".length())
              .replace(File.separatorChar, '.'))
          .sorted()
          .toList();
    }
    List<Class<?>> classes = new ArrayList<>();
    for (String name : names) {
      classes.add(Class.forName(name, false, JCustosContext.class.getClassLoader()));
    }
    return classes;
  }
}
