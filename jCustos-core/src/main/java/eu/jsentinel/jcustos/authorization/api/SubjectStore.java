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

import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;

import java.util.Optional;

/**
 * Abstraction for storing and retrieving the current security subject (user).
 * <p>
 * This decouples subject management from adapter-specific session
 * implementations.
 *
 * @see SubjectStores
 */
public interface SubjectStore {

  /**
   * Returns the current subject, if one is present in the store.
   *
   * @param subjectType the expected class of the subject
   * @param <T>         the subject type
   * @return an {@link Optional} containing the subject, or empty if absent
   */
  <T> Optional<T> currentSubject(Class<T> subjectType);

  /**
   * Stores the given subject as the current subject.
   *
   * @param subject     the subject to store; must not be null
   * @param subjectType the class token for the subject type
   * @param <T>         the subject type
   */
  <T> void setCurrentSubject(T subject, Class<T> subjectType);

  /**
   * Removes the current subject from the store.
   *
   * @param subjectType the class token for the subject type
   * @param <T>         the subject type
   */
  <T> void deleteCurrentSubject(Class<T> subjectType);

  /**
   * Returns whether a subject is currently present in the store.
   *
   * @param subjectType the class token for the subject type
   * @param <T>         the subject type
   * @return true if a subject is stored
   */
  default <T> boolean hasSubject(Class<T> subjectType) {
    return currentSubject(subjectType).isPresent();
  }

  /**
   * Returns whether this store is confined to the calling thread.
   *
   * <p>{@code true} means that every thread has its own entry, invisible to
   * other threads: writing on one thread never changes what another thread
   * reads. {@code ThreadLocalSubjectStore} is such a store. A store that all
   * threads share (one entry per process, per session or per instance) must
   * answer {@code false}.
   *
   * <p>Callers that bind a subject on a worker thread for the duration of a
   * task and restore the previous entry afterwards rely on this answer. On a
   * shared store such a rebinding would replace the identity seen by every
   * other thread and could restore a subject that has since logged out
   * (SB59, CWE-362, CWE-613), so they must leave a shared store untouched.
   * {@code StandaloneThreadPropagationContext.wrap(...)} propagates only into
   * a thread-confined store, and the standalone bootstrap reports
   * {@code inheritOnSubmit()} combined with a shared store as
   * {@code standalone/thread-propagation-with-shared-store}.
   *
   * <p>The default answer is {@code false}, the safe assumption for an
   * implementation that does not state its scope. A custom store that keeps
   * one entry per thread must override this method and return {@code true},
   * otherwise thread propagation is not applied to it.
   *
   * @return {@code true} if each thread has its own entry that no other
   *         thread can see; {@code false} otherwise
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default boolean threadConfined() {
    return false;
  }

  /**
   * Returns the facts of the federated (OIDC) login that established the subject this store
   * currently holds.
   *
   * <p>SB82 (CWE-863): {@link JCustosEnforcer} - and with it {@code SecuredProxy} and the
   * generated {@code @Secured} wrappers - copies these facts into the access context of a
   * method call, under the {@code oidc.*} keys of {@link FederatedLoginFacts}, and only while a
   * subject is bound. {@code @OidcAuthenticated} on a method or class therefore admits a caller
   * only when the store answers here. The answer must come from where the login recorded it,
   * never from request data, and must belong to the subject that is bound now.
   *
   * <p>The default answers empty, so a method guarded by {@code @OidcAuthenticated} refuses
   * every caller of a store that does not override this method (fail closed). The Vaadin
   * adapter's {@code VaadinSessionSubjectStore} answers with what
   * {@code AbstractOAuth2CallbackView.recordFederatedLogin(..)} recorded on the session. A
   * custom store - for example one used with {@code SecuredProxy} outside Vaadin - overrides
   * this method when its application signs subjects in through OIDC.
   *
   * @return the facts of the current subject's OIDC login; empty when there is none, when the
   *         subject signed in by any other method, or when the store does not know
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default Optional<FederatedLoginFacts> currentFederatedLogin() {
    return Optional.empty();
  }
}
