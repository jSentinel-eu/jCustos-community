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

import java.util.Optional;
import java.util.ServiceLoader;

/**
 * Resolver for the active {@link SubjectStore}.
 * <p>
 * The concrete store is provided through Java {@link ServiceLoader}. Vaadin
 * applications get their implementation from the adapter module.
 * <p>
 * Since 00.87.00 (ER36, CWE-1041) this class holds no state of its own: it is a
 * facade over the subject-store slot of the default context
 * ({@link JCustosServiceResolver#current()}), like every other SPI service. An
 * isolated context ({@link JCustosContext#createIsolated()}) owns its own store
 * and is not affected by the methods of this class.
 */
public final class SubjectStores {

  private SubjectStores() {
  }

  /**
   * Returns the registered {@link SubjectStore} of the default context.
   *
   * @return the resolved subject store
   * @throws IllegalStateException if no implementation, or more than one, is registered
   * @see JCustosContext#subjectStore()
   */
  public static SubjectStore subjectStore() {
    return JCustosServiceResolver.current().subjectStore();
  }

  /**
   * Returns the registered {@link SubjectStore} of the default context, or
   * empty if none is registered.
   *
   * @return the subject store, or empty
   * @see JCustosContext#findSubjectStore()
   */
  public static Optional<SubjectStore> findSubjectStore() {
    return JCustosServiceResolver.current().findSubjectStore();
  }

  /**
   * Returns the store the default context holds already, without a {@link java.util.ServiceLoader}
   * lookup and without caching anything (SL172).
   *
   * @return the store held by the default context, or empty
   * @see JCustosContext#configuredSubjectStore()
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Optional<SubjectStore> configuredSubjectStore() {
    return JCustosServiceResolver.current().configuredSubjectStore();
  }

  /**
   * Replaces the active store of the default context. Intended for tests and
   * for the bootstraps.
   *
   * @param store the subject store, or {@code null} to clear it
   * @see JCustosContext#setSubjectStore(SubjectStore)
   */
  public static void setSubjectStore(SubjectStore store) {
    JCustosServiceResolver.current().setSubjectStore(store);
  }

  /**
   * Clears the store of the default context. The other slots of the context
   * are not touched; {@link JCustosServiceResolver#resetAll()} clears them all.
   */
  public static void reset() {
    JCustosServiceResolver.current().resetSubjectStore();
  }
}
