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

import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB12 (CWE-863): a type without a restriction of its own that inherits different
 * restrictions from several supertypes is ambiguous. The scanner used to take the first
 * restriction it met - the superclass before the interfaces, the interfaces in declaration
 * order - so {@code DocumentService extends DocumentReader, DocumentAdmin} let a
 * {@code USER} call {@code DocumentAdmin#purge}. The fixtures are the ones of the proof of
 * concept, scanned by the real scanner.
 */
@DisplayName("JCustosAnnotationScanner - restrictions inherited from several supertypes (SB12)")
class JCustosAnnotationScannerSupertypeConflictTest {

  private JCustosAnnotationScanner scanner;

  @BeforeEach
  void setUp() {
    scanner = new JCustosAnnotationScanner();
  }

  // ── conflicts ──

  @Test
  @DisplayName("two interfaces with different restrictions: scan(Class) fails in either order and names both sources")
  void twoInterfaces_differentRestrictions_failInEitherOrder() {
    for (Class<?> type : new Class<?>[]{DocumentService.class, DocumentServiceReordered.class}) {
      IllegalStateException failure = assertThrows(IllegalStateException.class, () -> scanner.scan(type));
      assertNamesBothSources(failure, DocumentReader.class, DocumentAdmin.class);
      assertTrue(failure.getMessage().contains(type.getName()), failure.getMessage());
    }
  }

  @Test
  @DisplayName("the admin method called on the composed interface fails instead of taking USER from the reader")
  void adminMethodOnComposedInterface_fails() throws NoSuchMethodException {
    Method purge = DocumentAdmin.class.getMethod("purge");

    for (Class<?> type : new Class<?>[]{DocumentService.class, DocumentServiceReordered.class}) {
      IllegalStateException failure = assertThrows(IllegalStateException.class,
          () -> scanner.scan(purge, type));
      assertNamesBothSources(failure, DocumentReader.class, DocumentAdmin.class);
    }
  }

  @Test
  @DisplayName("the failure is not cached as a result: the second scan fails again")
  void failureIsRepeated() {
    assertThrows(IllegalStateException.class, () -> scanner.scan(DocumentService.class));
    assertThrows(IllegalStateException.class, () -> scanner.scan(DocumentService.class));
  }

  @Test
  @DisplayName("superclass plus interface with different restrictions fails")
  void superclassAndInterface_differentRestrictions_fail() throws NoSuchMethodException {
    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(AdminPanel.class));
    assertNamesBothSources(failure, BaseView.class, AdminArea.class);

    Method open = AdminPanel.class.getMethod("open");
    assertThrows(IllegalStateException.class, () -> scanner.scan(open, AdminPanel.class));
  }

  @Test
  @DisplayName("sibling place: two interfaces declare purge() with different restrictions, the implementation has none")
  void overriddenDeclarations_differentRestrictions_fail() throws NoSuchMethodException {
    Method purge = PurgeImpl.class.getMethod("purge");

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> scanner.scan(purge, PurgeImpl.class));
    assertNamesBothSources(failure, UserPurge.class, AdminPurge.class);
    assertThrows(IllegalStateException.class, () -> scanner.scan(purge));
  }

  // ── no conflict ──

  @Test
  @DisplayName("two interfaces with equal restrictions yield that restriction")
  void twoInterfaces_equalRestrictions_yieldIt() {
    assertRole(scanner.scan(BothAdmin.class).orElseThrow().annotation(), "ADMIN");
  }

  @Test
  @DisplayName("a diamond over the same interface yields its restriction")
  void diamond_yieldsTheSharedRestriction() {
    assertRole(scanner.scan(Diamond.class).orElseThrow().annotation(), "ADMIN");
    assertRole(scanner.scan(DiamondClass.class).orElseThrow().annotation(), "ADMIN");
  }

  @Test
  @DisplayName("an own restriction on the composed type wins and ends the search")
  void ownRestriction_wins() throws NoSuchMethodException {
    assertRole(scanner.scan(AnnotatedDocumentService.class).orElseThrow().annotation(), "ADMIN");
    Method read = DocumentReader.class.getMethod("read");
    assertRole(scanner.scan(read, AnnotatedDocumentService.class).orElseThrow().annotation(), "ADMIN");
  }

  @Test
  @DisplayName("a single restricted supertype is inherited as before")
  void singleSupertype_unchanged() {
    assertRole(scanner.scan(ReaderOnly.class).orElseThrow().annotation(), "USER");
    assertRole(scanner.scan(ReaderPanel.class).orElseThrow().annotation(), "USER");
  }

  @Test
  @DisplayName("a supertype overridden by a more derived restriction is no conflict")
  void overriddenSupertype_isNoConflict() throws NoSuchMethodException {
    // AdminBase (ADMIN) implements DocumentReader (USER); ReListing extends AdminBase and
    // names DocumentReader again. AdminBase already overrides the reader's restriction.
    assertRole(scanner.scan(ReListing.class).orElseThrow().annotation(), "ADMIN");

    // AdminOverride#purge (ADMIN) overrides UserPurge#purge (USER); the class names UserPurge again.
    Method purge = ReListingPurge.class.getMethod("purge");
    assertRole(scanner.scan(purge, ReListingPurge.class).orElseThrow().annotation(), "ADMIN");
  }

  @Test
  @DisplayName("the declaring interface of the method alone still decides when the type adds no other restriction")
  void declaringInterface_alone() throws NoSuchMethodException {
    Method purge = DocumentAdmin.class.getMethod("purge");
    assertRole(scanner.scan(purge).orElseThrow().annotation(), "ADMIN");
  }

  // ── helpers ──

  private static void assertNamesBothSources(IllegalStateException failure, Class<?> first, Class<?> second) {
    String message = failure.getMessage();
    assertTrue(message.startsWith("Ambiguous inherited restriction on "), message);
    assertTrue(message.contains(first.getName()), message);
    assertTrue(message.contains(second.getName()), message);
  }

  private static void assertRole(Annotation annotation, String role) {
    RequiresRole requiresRole = assertInstanceOf(RequiresRole.class, annotation);
    assertArrayEquals(new String[]{role}, requiresRole.value());
    assertEquals(RequiresRole.class, annotation.annotationType());
  }

  // ── fixtures ──

  @RequiresRole("USER")
  public interface DocumentReader {
    void read();
  }

  @RequiresRole("ADMIN")
  public interface DocumentAdmin {
    void purge();
  }

  public interface DocumentService extends DocumentReader, DocumentAdmin {
  }

  public interface DocumentServiceReordered extends DocumentAdmin, DocumentReader {
  }

  @RequiresRole("ADMIN")
  public interface AnnotatedDocumentService extends DocumentReader, DocumentAdmin {
  }

  public interface ReaderOnly extends DocumentReader {
  }

  @RequiresRole("USER")
  public static class BaseView {
  }

  @RequiresRole("ADMIN")
  public interface AdminArea {
  }

  public static class AdminPanel extends BaseView implements AdminArea {
    public void open() {
    }
  }

  public static class ReaderPanel extends BaseView {
  }

  @RequiresRole("ADMIN")
  public interface OtherAdmin {
  }

  public interface BothAdmin extends DocumentAdmin, OtherAdmin {
  }

  public interface LeftAdmin extends DocumentAdmin {
  }

  public interface RightAdmin extends DocumentAdmin {
  }

  public interface Diamond extends LeftAdmin, RightAdmin {
  }

  public static class DiamondClass implements LeftAdmin, RightAdmin {
    @Override
    public void purge() {
    }
  }

  @RequiresRole("ADMIN")
  public abstract static class AdminBase implements DocumentReader {
  }

  public abstract static class ReListing extends AdminBase implements DocumentReader {
  }

  public interface UserPurge {
    @RequiresRole("USER")
    void purge();
  }

  public interface AdminPurge {
    @RequiresRole("ADMIN")
    void purge();
  }

  public static class PurgeImpl implements UserPurge, AdminPurge {
    @Override
    public void purge() {
    }
  }

  public abstract static class AdminOverride implements UserPurge {
    @Override
    @RequiresRole("ADMIN")
    public abstract void purge();
  }

  public static class ReListingPurge extends AdminOverride implements UserPurge {
    @Override
    public void purge() {
    }
  }
}
