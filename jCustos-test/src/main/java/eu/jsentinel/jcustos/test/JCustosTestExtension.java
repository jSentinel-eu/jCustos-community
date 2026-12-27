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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.platform.commons.support.AnnotationSupport;

import java.util.Optional;

/**
 * JUnit 5 extension that calls
 * {@link JCustosServiceResolver#resetAll()} before <em>and</em>
 * after every test, ensuring SPI caches, subject stores, and the
 * policy / resource registries start clean for each test method.
 *
 * <p>V00.74: also reads {@link WithJCustosSubject} annotations on
 * the test method (preferred) or test class (fallback). When
 * present, the extension builds a {@link JCustosTestFixture} with
 * the declared roles / permissions and binds the subject before the
 * test method runs. The fixture is closed automatically after the
 * test method completes (or fails).
 *
 * <p>Since 00.87.00 (SL180, CWE-440) the search follows the test's
 * structure: the test method first (a composed annotation that carries
 * {@code @WithJCustosSubject} counts), then the test class with its
 * superclasses and interfaces, then - for a {@code @Nested} class - the
 * enclosing classes from the innermost to the outermost. The first
 * annotation found applies. Until then a class-level annotation on an
 * enclosing class or an abstract base class was not seen, the test ran
 * without a subject, and a negative check such as
 * {@code assertThrows(AccessDeniedException.class, ...)} passed for the
 * wrong reason ("No authenticated subject"). Without any annotation the
 * test runs without a subject; the extension logs that on DEBUG as
 * {@link #NO_SUBJECT_DECLARED}.
 *
 * <p>Activate by annotating the test class with
 * {@code @ExtendWith(JCustosTestExtension.class)}; the extension is
 * stateless so multiple test classes share it safely.
 *
 * <pre>
 *   &#64;ExtendWith(JCustosTestExtension.class)
 *   class DocumentServiceTest {
 *
 *     &#64;Test
 *     &#64;WithJCustosSubject(roles = "ROLE_ADMIN")
 *     void onlyAdminsCanDelete() {
 *       documentService.delete(doc);  // passes
 *     }
 *   }
 * </pre>
 */
public final class JCustosTestExtension implements BeforeEachCallback, AfterEachCallback {

  /**
   * Key of the DEBUG line logged when no {@link WithJCustosSubject} applies to a test, so that a
   * test meant to run with a subject but running anonymously can be found in the log (SL180).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String NO_SUBJECT_DECLARED = "test/no-subject-declared";

  private static final ExtensionContext.Namespace NS =
      ExtensionContext.Namespace.create(JCustosTestExtension.class);

  /** Creates the extension. */
  public JCustosTestExtension() {
  }

  @Override
  public void beforeEach(ExtensionContext context) {
    JCustosServiceResolver.resetAll();
    if (context == null) {
      return;
    }
    WithJCustosSubject annotation = findAnnotation(context);
    if (annotation != null) {
      JCustosTestFixture.Builder builder = JCustosTestFixture.builder()
          .subject(annotation.value());
      if (!annotation.displayName().isEmpty()) {
        builder.displayName(annotation.displayName());
      }
      for (String role : annotation.roles()) {
        builder.role(role);
      }
      for (String perm : annotation.permissions()) {
        builder.permission(perm);
      }
      JCustosTestFixture fixture = builder.build();
      context.getStore(NS).put(JCustosTestFixture.class, fixture);
    }
  }

  @Override
  public void afterEach(ExtensionContext context) {
    if (context != null) {
      JCustosTestFixture fixture = context.getStore(NS)
          .remove(JCustosTestFixture.class, JCustosTestFixture.class);
      if (fixture != null) {
        fixture.close();
      }
    }
    JCustosServiceResolver.resetAll();
  }

  /**
   * SL180 (CWE-440): the annotation that applies to the running test, searched in this order -
   * the test method (also as a meta-annotation of a composed annotation), then the test class
   * with its superclasses and interfaces, then the enclosing classes of a {@code @Nested} test
   * class from the innermost to the outermost. Until 00.87.00 only the method and the test class
   * itself were read, so a class-level annotation on an enclosing class or on a superclass was
   * missed and the test ran without a subject.
   */
  private static WithJCustosSubject findAnnotation(ExtensionContext context) {
    Optional<WithJCustosSubject> onMethod =
        AnnotationSupport.findAnnotation(context.getTestMethod(), WithJCustosSubject.class);
    if (onMethod.isPresent()) {
      return onMethod.get();
    }
    Optional<WithJCustosSubject> onClass = context.getTestClass()
        .flatMap(testClass -> AnnotationSupport.findAnnotation(testClass,
            WithJCustosSubject.class, context.getEnclosingTestClasses()));
    if (onClass.isEmpty()) {
      HasLogger.staticLogger().debug("{}: no @WithJCustosSubject for {}; the test runs without a "
          + "subject", NO_SUBJECT_DECLARED, context.getUniqueId());
    }
    return onClass.orElse(null);
  }
}
