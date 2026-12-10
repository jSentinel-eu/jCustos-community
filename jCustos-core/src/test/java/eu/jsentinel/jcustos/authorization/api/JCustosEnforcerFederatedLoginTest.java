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

import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB82 (CWE-863): the method-security path ({@link JCustosEnforcer#enforce}, behind
 * {@code SecuredProxy} and the generated {@code @Secured} wrappers) copies the facts of the
 * subject's federated login from the {@link SubjectStore} into the access context, so a
 * restriction that needs them - {@code @OidcAuthenticated} - can be met on a method. The store
 * and the services are real in-memory implementations; no mocking framework.
 */
@DisplayName("JCustosEnforcer - facts of the federated login on method security (SB82)")
class JCustosEnforcerFederatedLoginTest {

  private static final String ISSUER = "https://idp.example";
  private static final FederatedLoginFacts FACTS = new FederatedLoginFacts(
      ISSUER, Optional.of("mfa"), List.of("pwd", "otp"), Optional.of(Instant.EPOCH));

  private FactsSubjectStore store;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new JCustosEnforcerTest.TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new JCustosEnforcerTest.TestAuthz());
    store = new FactsSubjectStore();
    SubjectStores.setSubjectStore(store);
    IssuerEvaluator.seen = null;
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    IssuerEvaluator.seen = null;
  }

  @Test
  @DisplayName("a bound subject whose store knows an OIDC login: the facts reach the evaluator")
  void factsOfTheStore_reachTheContext() throws NoSuchMethodException {
    bindAlice();
    store.facts = Optional.of(FACTS);

    assertDoesNotThrow(() -> JCustosEnforcer.enforce(method("guarded"), Service.class));

    assertEquals(FACTS.toAttributes(), IssuerEvaluator.seen.attributes());
    assertEquals("guarded", IssuerEvaluator.seen.operation());
  }

  @Test
  @DisplayName("a store without the facts (the default answer): the call is refused")
  void defaultStore_isRefused() throws NoSuchMethodException {
    SubjectStores.setSubjectStore(new JCustosEnforcerTest.HeapSubjectStore());
    SubjectStores.subjectStore().setCurrentSubject(alice(), JCustosEnforcerTest.TestUser.class);

    assertTrue(SubjectStores.subjectStore().currentFederatedLogin().isEmpty(),
        "the default of SubjectStore answers empty");
    assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(method("guarded"), Service.class));
    assertTrue(IssuerEvaluator.seen.attributes().isEmpty());
  }

  @Test
  @DisplayName("no subject bound: facts the store still holds are not copied")
  void noSubject_noFacts() throws NoSuchMethodException {
    store.facts = Optional.of(FACTS);

    assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(method("guarded"), Service.class));

    assertFalse(IssuerEvaluator.seen.subject().isPresent());
    assertTrue(IssuerEvaluator.seen.attributes().isEmpty(),
        "facts without a subject must not reach the context");
  }

  @Test
  @DisplayName("the facts of another issuer do not meet a restriction bound to an issuer")
  void otherIssuer_isRefused() throws NoSuchMethodException {
    bindAlice();
    store.facts = Optional.of(new FederatedLoginFacts(
        "https://idp.other", Optional.empty(), List.of(), Optional.empty()));

    assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(method("guarded"), Service.class));
  }

  @Test
  @DisplayName("a class-level restriction is decided with the same facts")
  void classLevelRestriction_seesTheFacts() throws NoSuchMethodException {
    bindAlice();
    store.facts = Optional.of(FACTS);

    assertDoesNotThrow(() -> JCustosEnforcer.enforce(
        GuardedService.class.getMethod("any"), GuardedService.class));
    assertEquals(ISSUER, IssuerEvaluator.seen.attributes().get(FederatedLoginFacts.ISSUER_ATTRIBUTE));
  }

  // ── fixtures ──

  private void bindAlice() {
    store.setCurrentSubject(alice(), JCustosEnforcerTest.TestUser.class);
  }

  private static JCustosEnforcerTest.TestUser alice() {
    return new JCustosEnforcerTest.TestUser("alice", Set.of(), Set.of());
  }

  private static Method method(String name) throws NoSuchMethodException {
    return Service.class.getMethod(name);
  }

  /** A store that knows the facts of the federated login of its subject. */
  static final class FactsSubjectStore implements SubjectStore {
    private final Map<Class<?>, Object> subjects = new HashMap<>();
    Optional<FederatedLoginFacts> facts = Optional.empty();

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(subjects.get(subjectType)));
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      subjects.put(subjectType, subject);
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      subjects.remove(subjectType);
    }

    @Override public Optional<FederatedLoginFacts> currentFederatedLogin() {
      return facts;
    }
  }

  /** Grants only when the context carries the facts of a login at {@link #ISSUER}. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(IssuerEvaluator.class)
  @interface RequiresIssuer {
  }

  /** Records the context it decided on. */
  public static final class IssuerEvaluator implements AuthorizationEvaluator<RequiresIssuer> {
    static AccessContext seen;

    /** Instantiated by the enforcer. */
    public IssuerEvaluator() {
    }

    @Override
    public AuthorizationDecision evaluate(AccessContext context, RequiresIssuer annotation) {
      seen = context;
      return ISSUER.equals(context.attributes().get(FederatedLoginFacts.ISSUER_ATTRIBUTE))
          ? AuthorizationDecision.granted()
          : AuthorizationDecision.unauthenticated("OIDC authentication required");
    }
  }

  public static class Service {
    @RequiresIssuer
    public String guarded() {
      return "guarded";
    }
  }

  @RequiresIssuer
  public static class GuardedService {
    public String any() {
      return "any";
    }
  }
}
