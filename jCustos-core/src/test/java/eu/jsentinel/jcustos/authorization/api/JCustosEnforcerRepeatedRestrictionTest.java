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
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SB14 (CWE-862): {@link JCustosEnforcer#enforce(Method, Class)} on a method that carries a
 * repeatable restriction twice. The scanner used to report no restriction, and with
 * deny-by-default off (the default) the call ran for every caller - even though the
 * evaluator of the restriction denies everybody. The services are the real in-memory
 * test implementations of {@link JCustosEnforcerTest}; no subject is bound.
 */
@DisplayName("JCustosEnforcer.enforce - repeated restriction annotation (SB14)")
class JCustosEnforcerRepeatedRestrictionTest {

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new JCustosEnforcerTest.TestAuthn());
    JCustosServiceResolver.setAuthorizationService(new JCustosEnforcerTest.TestAuthz());
    SubjectStores.setSubjectStore(new JCustosEnforcerTest.HeapSubjectStore());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("one @Scope: the evaluator runs and denies")
  void singleScope_isEvaluated() throws NoSuchMethodException {
    Method one = Vault.class.getMethod("one");

    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      assertThrows(AccessDeniedException.class, () -> JCustosEnforcer.enforce(one, Vault.class));
    }
  }

  @Test
  @DisplayName("two @Scope: enforce never returns normally, with or without deny-by-default")
  void repeatedScope_neverReturnsNormally() throws NoSuchMethodException {
    Method two = Vault.class.getMethod("two");

    JCustosServiceResolver.setDenyByDefault(false);
    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.enforce(two, Vault.class),
        "the call used to run for every caller");
    JCustosServiceResolver.setDenyByDefault(true);
    assertThrows(IllegalStateException.class, () -> JCustosEnforcer.enforce(two, Vault.class),
        "a repeated restriction is a configuration error, not an unannotated method");
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Repeatable(Scopes.class)
  @JCustosAnnotation(DenyAllScopes.class)
  @interface Scope {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @interface Scopes {
    Scope[] value();
  }

  /** No caller holds any scope in this test. */
  public static final class DenyAllScopes implements AccessEvaluator<Scope> {

    /** Instantiated by the enforcer. */
    public DenyAllScopes() {
    }

    @Override
    public AccessDecision evaluate(AccessContext context, Scope annotation) {
      return AccessDecision.deniedWithError(AccessDeniedException.class,
          "scope " + annotation.value() + " not granted");
    }
  }

  public static class Vault {
    @Scope("vault:open")
    public String one() {
      return "one";
    }

    @Scope("vault:open")
    @Scope("vault:audit")
    public String two() {
      return "two";
    }
  }
}
