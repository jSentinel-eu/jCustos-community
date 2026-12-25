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

import eu.jsentinel.jcustos.authorization.api.SubjectStore;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;

/**
 * Simple {@link SubjectStore} backed by a per-instance
 * {@link ConcurrentHashMap}, one slot per subject type.
 * <p>
 * Thread-safe (ER49): consumers may set, read and delete subjects from
 * parallel tests without corrupting the store. There is still only one
 * slot per subject type and instance, shared by every thread - the store
 * is not thread-local, so parallel tests that need different current
 * subjects must use their own instance.
 * <p>
 * As the {@link SubjectStore} contract requires, the subject must not be
 * {@code null}; use {@link #deleteCurrentSubject(Class)} to remove it.
 */
public final class InMemorySubjectStore implements SubjectStore {

  private final Map<Class<?>, Object> store = new ConcurrentHashMap<>();

  /** Creates an empty store. */
  public InMemorySubjectStore() {
  }

  @Override
  public <T> Optional<T> currentSubject(Class<T> subjectType) {
    requireNonNull(subjectType, "subjectType must not be null");
    return Optional.ofNullable(subjectType.cast(store.get(subjectType)));
  }

  /**
   * {@inheritDoc}
   *
   * @throws NullPointerException if {@code subject} or {@code subjectType}
   *                              is {@code null}
   */
  @Override
  public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    requireNonNull(subject, "subject must not be null");
    requireNonNull(subjectType, "subjectType must not be null");
    store.put(subjectType, subject);
  }

  @Override
  public <T> void deleteCurrentSubject(Class<T> subjectType) {
    requireNonNull(subjectType, "subjectType must not be null");
    store.remove(subjectType);
  }
}
