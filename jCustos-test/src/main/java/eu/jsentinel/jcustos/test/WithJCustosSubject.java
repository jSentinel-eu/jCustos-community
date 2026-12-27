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

import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Test annotation that binds a {@code JCustosSubject} with the
 * declared roles and permissions for the duration of a JUnit-5 test
 * method (or every test method of an annotated class).
 *
 * <p>Activated by {@link JCustosTestExtension}; combine via
 * {@code @ExtendWith(JCustosTestExtension.class)} on the test
 * class.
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
 *
 * <p>Class-level annotation applies the same subject to every
 * {@code @Test} method in the class; a method-level annotation
 * overrides the class-level one.
 *
 * <p><strong>Search order (since 00.87.00, SL180).</strong> The method
 * comes before the class, an inner class before an outer one, and a
 * subclass before its superclass:
 * <ol>
 *   <li>the test method, directly or through a composed annotation that
 *       is itself annotated with {@code @WithJCustosSubject};</li>
 *   <li>the test class, then its superclasses (the annotation is
 *       {@link Inherited}) and interfaces;</li>
 *   <li>for a {@code @Nested} test class, the enclosing classes from the
 *       innermost to the outermost.</li>
 * </ol>
 * Until 00.87.00 only the method and the test class itself were read, so
 * {@code @Nested} classes and subclasses of an annotated base class ran
 * without a subject.
 *
 * @since 00.74.00
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.ANNOTATION_TYPE})
@Inherited
public @interface WithJCustosSubject {

  /** Subject id; defaults to {@code "test-subject"}. */
  String value() default "test-subject";

  /** Display name; defaults to {@link #value()}. */
  String displayName() default "";

  /** Role names to assign (e.g. {@code "ROLE_ADMIN"}). Order preserved. */
  String[] roles() default {};

  /** Permission names to assign (e.g. {@code "doc:read"}). Order preserved. */
  String[] permissions() default {};
}
