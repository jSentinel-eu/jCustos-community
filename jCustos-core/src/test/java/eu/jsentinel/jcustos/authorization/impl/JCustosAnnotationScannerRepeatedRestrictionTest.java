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
package eu.jsentinel.jcustos.authorization.impl;

import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Annotation;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB14 (CWE-862): a restriction annotation declared {@code @Repeatable} and written twice
 * on one element reaches the scanner as its container annotation, which carries no
 * {@code @JCustosAnnotation}. The scanner used to answer "no restriction", so adding a
 * second {@code @Scope} to tighten a method opened it to every caller. The fixtures are
 * those of the proof of concept, scanned by the real scanner.
 */
@DisplayName("JCustosAnnotationScanner - repeated restriction annotations (SB14)")
class JCustosAnnotationScannerRepeatedRestrictionTest {

  private JCustosAnnotationScanner scanner;

  @BeforeEach
  void setUp() {
    scanner = new JCustosAnnotationScanner();
  }

  @Test
  @DisplayName("one @Scope on a method still scans as that restriction")
  void singleUse_isTheRestriction() throws NoSuchMethodException {
    Method one = Vault.class.getDeclaredMethod("one");

    var result = scanner.scan(one, Vault.class);

    assertTrue(result.isPresent());
    assertInstanceOf(Scope.class, result.get().annotation());
    assertEquals("vault:open", ((Scope) result.get().annotation()).value());
    assertEquals(StubEvaluator.class, result.get().evaluatorClass());
  }

  @Test
  @DisplayName("two @Scope on a method of an unrestricted class: every scan fails and names @Scope and the method")
  void twoUsesOnMethod_fail() throws NoSuchMethodException {
    Method two = Vault.class.getDeclaredMethod("two");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(two, Vault.class));
    assertNamesScopeAnd(failure, "two");
    assertThrows(IllegalStateException.class, () -> scanner.scan(two));
  }

  @Test
  @DisplayName("two @Scope on a method of a restricted class fail too - the class restriction does not stand in silently")
  void twoUsesOnMethodOfRestrictedClass_fail() throws NoSuchMethodException {
    Method two = RestrictedVault.class.getDeclaredMethod("two");

    assertThrows(IllegalStateException.class, () -> scanner.scan(two, RestrictedVault.class));
  }

  @Test
  @DisplayName("two @Scope on a class: scan(Class) fails, and so does a method of the class")
  void twoUsesOnClass_fail() throws NoSuchMethodException {
    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(DoubleScopedVault.class));
    assertNamesScopeAnd(failure, DoubleScopedVault.class.getName());

    Method open = DoubleScopedVault.class.getDeclaredMethod("open");
    assertThrows(IllegalStateException.class, () -> scanner.scan(open, DoubleScopedVault.class));
  }

  @Test
  @DisplayName("a subclass of a class with two @Scope fails instead of inheriting nothing")
  void subclassOfDoubleScopedClass_fails() {
    assertThrows(IllegalStateException.class, () -> scanner.scan(DoubleScopedSubVault.class));
  }

  @Test
  @DisplayName("an explicitly written container with a single @Scope fails as well")
  void explicitContainerWithOneElement_fails() throws NoSuchMethodException {
    Method explicit = Vault.class.getDeclaredMethod("explicitContainer");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(explicit, Vault.class));
    assertNamesScopeAnd(failure, "explicitContainer");
  }

  @Test
  @DisplayName("an empty explicitly written container fails as well")
  void emptyContainer_fails() throws NoSuchMethodException {
    Method empty = Vault.class.getDeclaredMethod("emptyContainer");

    assertThrows(IllegalStateException.class, () -> scanner.scan(empty, Vault.class));
  }

  @Test
  @DisplayName("a composed annotation carrying @Scope twice fails and names the composed type")
  void composedTypeWithRepeatedRestriction_fails() throws NoSuchMethodException {
    Method audit = Vault.class.getDeclaredMethod("audit");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(audit, Vault.class));
    assertNamesScopeAnd(failure, VaultAuditor.class.getName());
  }

  @Test
  @DisplayName("an annotation composing such a composed type fails through the nested-composition rule")
  void deeperCompositionOverContainer_fails() throws NoSuchMethodException {
    Method deep = Vault.class.getDeclaredMethod("deep");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(deep, Vault.class));
    assertTrue(failure.getMessage().contains(VaultAuditor.class.getName()), failure.getMessage());
  }

  @Test
  @DisplayName("a repeatable composed annotation written twice fails")
  void repeatedComposedAnnotation_fails() throws NoSuchMethodException {
    Method marked = Vault.class.getDeclaredMethod("twiceMarked");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(marked, Vault.class));
    assertTrue(failure.getMessage().contains(AdminMark.class.getName()), failure.getMessage());
  }

  @Test
  @DisplayName("counter-check: a repeatable annotation without a restriction binding, used twice, changes nothing")
  void repeatedNonRestriction_isIgnored() throws NoSuchMethodException {
    Method labelledOpen = Vault.class.getDeclaredMethod("labelledOpen");
    Method labelledScoped = Vault.class.getDeclaredMethod("labelledScoped");

    assertTrue(scanner.scan(labelledOpen, Vault.class).isEmpty());
    var scoped = scanner.scan(labelledScoped, Vault.class);
    assertTrue(scoped.isPresent());
    assertInstanceOf(Scope.class, scoped.get().annotation());
  }

  private static void assertNamesScopeAnd(IllegalStateException failure, String element) {
    String message = failure.getMessage();
    assertTrue(message.contains(Scope.class.getName()), message);
    assertTrue(message.contains(element), message);
    assertTrue(message.contains("one restriction only"), message);
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Repeatable(Scopes.class)
  @JCustosAnnotation(StubEvaluator.class)
  @interface Scope {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @interface Scopes {
    Scope[] value();
  }

  /** A composed restriction that carries the repeatable one twice - stored as {@code @Scopes}. */
  @Retention(RetentionPolicy.RUNTIME)
  @Scope("vault:open")
  @Scope("vault:audit")
  @interface VaultAuditor {
  }

  /** One level above {@link VaultAuditor}. */
  @Retention(RetentionPolicy.RUNTIME)
  @VaultAuditor
  @interface DeepAuditor {
  }

  /** A composed restriction that is itself repeatable. */
  @Retention(RetentionPolicy.RUNTIME)
  @Repeatable(AdminMarks.class)
  @Scope("vault:admin")
  @interface AdminMark {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @interface AdminMarks {
    AdminMark[] value();
  }

  /** Repeatable, but bound to nothing: not a restriction. */
  @Retention(RetentionPolicy.RUNTIME)
  @Repeatable(Labels.class)
  @interface Label {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @interface Labels {
    Label[] value();
  }

  static class StubEvaluator implements AccessEvaluator<Annotation> {
    @Override
    public AccessDecision evaluate(AccessContext context, Annotation annotation) {
      return AccessDecision.granted();
    }
  }

  static class Vault {
    @Scope("vault:open")
    public String one() {
      return "one";
    }

    @Scope("vault:open")
    @Scope("vault:audit")
    public String two() {
      return "two";
    }

    @Scopes({@Scope("vault:open")})
    public String explicitContainer() {
      return "explicit";
    }

    @Scopes({})
    public String emptyContainer() {
      return "empty";
    }

    @VaultAuditor
    public String audit() {
      return "audit";
    }

    @DeepAuditor
    public String deep() {
      return "deep";
    }

    @AdminMark("a")
    @AdminMark("b")
    public String twiceMarked() {
      return "marked";
    }

    @Label("x")
    @Label("y")
    public String labelledOpen() {
      return "open";
    }

    @Label("x")
    @Label("y")
    @Scope("vault:open")
    public String labelledScoped() {
      return "scoped";
    }
  }

  @Scope("vault:base")
  static class RestrictedVault {
    @Scope("vault:open")
    @Scope("vault:audit")
    public String two() {
      return "two";
    }
  }

  @Scope("vault:open")
  @Scope("vault:audit")
  static class DoubleScopedVault {
    public String open() {
      return "open";
    }
  }

  static class DoubleScopedSubVault extends DoubleScopedVault {
  }
}
