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
package eu.jsentinel.jcustos.test;

import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcer;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.platform.testkit.engine.EngineTestKit;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.testkit.engine.Events;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

/**
 * SL180 (CWE-440): {@link JCustosTestExtension} finds a class-level {@link WithJCustosSubject} on
 * enclosing classes of {@code @Nested} tests and on superclasses, in the documented order. The
 * scenarios run through the real Jupiter engine ({@link EngineTestKit}); each one records what it
 * saw, and the outer test checks the records. Until 00.87.00 the nested and inherited scenarios
 * ran without a subject, and a negative role check passed with "No authenticated subject".
 *
 * <p>The scenario classes are static nested classes, which the surefire run skips; they run only
 * here. No mocks: the real extension, fixture and {@link JCustosEnforcer}.
 */
@DisplayName("SL180 - @WithJCustosSubject is found on enclosing classes and superclasses")
class WithJCustosSubjectHierarchyTest {

  private static final String ANONYMOUS = "<no subject>";
  private static final String ROLE_MISSING = "Missing required role";
  private static final String DENIED = "denied: ";

  /** What each scenario saw: key -> subject id with its roles, or the denial message. */
  static final Map<String, String> SEEN = new ConcurrentHashMap<>();

  @Test
  @DisplayName("(a) @Nested in an annotated class runs as the declared subject; the admin check fails for the role")
  void nestedClass_seesTheEnclosingAnnotation() {
    run(AnnotatedOuter.class);

    assertEquals("user[ROLE_USER]", SEEN.get("a.subject"));
    assertTrue(SEEN.get("a.denial").startsWith(DENIED + ROLE_MISSING), SEEN.get("a.denial"));
  }

  @Test
  @DisplayName("(b) a test class extending an annotated abstract base runs as the declared subject")
  void subclass_seesTheBaseAnnotation() {
    run(InheritingTests.class);

    assertEquals("user[ROLE_USER]", SEEN.get("b.subject"));
    assertTrue(SEEN.get("b.denial").startsWith(DENIED + ROLE_MISSING), SEEN.get("b.denial"));
  }

  @Test
  @DisplayName("(c) a method annotation in a @Nested class wins over the enclosing class")
  void methodInNestedClass_overridesTheEnclosingAnnotation() {
    run(AnnotatedOuter.class);

    assertEquals("admin[ROLE_ADMIN]", SEEN.get("c.subject"));
    assertEquals("granted", SEEN.get("c.denial"));
  }

  @Test
  @DisplayName("(d) doubly nested: the innermost annotated level wins; without one the outermost applies")
  void doublyNested_innermostWins() {
    run(AnnotatedOuter.class);

    assertEquals("middle[ROLE_MIDDLE]", SEEN.get("d.inner"));
    assertEquals("user[ROLE_USER]", SEEN.get("d.plain"));
  }

  @Test
  @DisplayName("a composed annotation carrying @WithJCustosSubject on the method is honoured")
  void composedAnnotation_isHonoured() {
    run(AnnotatedOuter.class);

    assertEquals("composed[ROLE_COMPOSED]", SEEN.get("composed.subject"));
  }

  @Test
  @DisplayName("(e) without any annotation the test stays anonymous, and nothing stays bound after it")
  void noAnnotation_staysAnonymous() {
    run(PlainTests.class);

    assertEquals(ANONYMOUS, SEEN.get("e.subject"));
    assertTrue(SEEN.get("e.denial").startsWith(DENIED), SEEN.get("e.denial"));
    assertTrue(!SEEN.get("e.denial").contains(ROLE_MISSING), SEEN.get("e.denial"));
    assertEquals(ANONYMOUS, SEEN.get("e.afterAll"), "the extension unbinds after each test");
  }

  // ── scenario runner and probes ─────────────────────────────────

  private static void run(Class<?> scenario) {
    SEEN.clear();
    Events tests = EngineTestKit.engine("junit-jupiter")
        .selectors(selectClass(scenario))
        .execute()
        .testEvents();
    assertEquals(List.of(), tests.failed().stream()
            .map(event -> event.getTestDescriptor().getDisplayName() + ": "
                + event.getPayload(TestExecutionResult.class)
                    .flatMap(TestExecutionResult::getThrowable).map(Throwable::toString).orElse(""))
            .toList(),
        () -> "scenario " + scenario.getSimpleName() + " failed");
    assertTrue(tests.succeeded().count() > 0,
        () -> "scenario " + scenario.getSimpleName() + " ran no test");
  }

  static String boundSubject() {
    return SubjectStores.findSubjectStore()
        .flatMap(store -> store.currentSubject(JCustosSubject.class))
        .map(subject -> subject.subjectId() + subject.roles().stream()
            .map(RoleName::roleName).sorted().toList())
        .orElse(ANONYMOUS);
  }

  /**
   * Runs the admin-only check and returns {@code granted}, or {@code denied: } with the reason.
   * Without any subject set-up the enforcer may also refuse for want of services; that counts as
   * denied as well.
   */
  static String adminCheck() {
    try {
      JCustosEnforcer.enforce(AdminOnly.class.getMethod("wipe"), AdminOnly.class);
      return "granted";
    } catch (NoSuchMethodException impossible) {
      throw new IllegalStateException(impossible);
    } catch (RuntimeException denied) {
      return DENIED + denied.getMessage();
    }
  }

  /** The guarded operation of the scenarios. */
  public interface AdminOnly {
    @RequiresRole("ROLE_ADMIN")
    void wipe();
  }

  /** A consumer's composed annotation. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.METHOD)
  @WithJCustosSubject(value = "composed", roles = "ROLE_COMPOSED")
  public @interface AsComposedUser {
  }

  // ── scenarios (run only through EngineTestKit) ─────────────────

  @ExtendWith(JCustosTestExtension.class)
  @WithJCustosSubject(value = "user", roles = "ROLE_USER")
  static class AnnotatedOuter {

    @Nested
    class Inner {
      @Test
      void seesOuter() {
        SEEN.put("a.subject", boundSubject());
        SEEN.put("a.denial", adminCheck());
        assertThrows(AccessDeniedException.class,
            () -> JCustosEnforcer.enforce(AdminOnly.class.getMethod("wipe"), AdminOnly.class));
      }

      @Test
      @WithJCustosSubject(value = "admin", roles = "ROLE_ADMIN")
      void methodWins() {
        SEEN.put("c.subject", boundSubject());
        SEEN.put("c.denial", adminCheck());
      }

      @Test
      @AsComposedUser
      void composed() {
        SEEN.put("composed.subject", boundSubject());
      }

      @Nested
      class Plain {
        @Test
        void seesOutermost() {
          SEEN.put("d.plain", boundSubject());
        }
      }
    }

    @Nested
    @WithJCustosSubject(value = "middle", roles = "ROLE_MIDDLE")
    class Middle {
      @Nested
      class Innermost {
        @Test
        void seesMiddle() {
          SEEN.put("d.inner", boundSubject());
        }
      }
    }
  }

  @ExtendWith(JCustosTestExtension.class)
  @WithJCustosSubject(value = "user", roles = "ROLE_USER")
  abstract static class AnnotatedBase {
    @Test
    void inherited() {
      SEEN.put("b.subject", boundSubject());
      SEEN.put("b.denial", adminCheck());
    }
  }

  static class InheritingTests extends AnnotatedBase {
  }

  @ExtendWith(JCustosTestExtension.class)
  static class PlainTests {
    @Test
    void anonymous() {
      SEEN.put("e.subject", boundSubject());
      SEEN.put("e.denial", adminCheck());
    }

    @AfterAll
    static void afterAll() {
      SEEN.put("e.afterAll", boundSubject());
    }
  }
}
