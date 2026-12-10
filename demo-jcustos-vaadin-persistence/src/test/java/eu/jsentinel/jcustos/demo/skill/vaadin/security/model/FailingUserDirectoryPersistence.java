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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import java.util.Map;
import java.util.Objects;

/**
 * SB77 test seam: a real {@link InMemoryUserDirectoryPersistence} whose writes can be made to
 * fail, as a full disk, an I/O error or a closed storage would. A failing write leaves the stored
 * state untouched, as the {@link UserDirectoryPersistence} contract demands. No mock framework:
 * every call that is not switched to fail reaches the real in-memory store.
 */
public final class FailingUserDirectoryPersistence implements UserDirectoryPersistence {

  private final InMemoryUserDirectoryPersistence delegate = new InMemoryUserDirectoryPersistence();
  private Throwable failure;
  private boolean failOnce;
  private int failedSaves;

  /** Fails the next write only, with {@code failure} (a {@link RuntimeException} or an {@link Error}). */
  public synchronized void failNextSave(Throwable failure) {
    this.failure = requireUnchecked(failure);
    this.failOnce = true;
  }

  /** Fails every write with {@code failure} until {@link #heal()}. */
  public synchronized void failEverySave(Throwable failure) {
    this.failure = requireUnchecked(failure);
    this.failOnce = false;
  }

  /** Lets the writes through again. */
  public synchronized void heal() {
    this.failure = null;
  }

  /** The number of writes refused so far. */
  public synchronized int failedSaves() {
    return failedSaves;
  }

  @Override
  public synchronized Map<String, StoredUser> load() {
    return delegate.load();
  }

  @Override
  public synchronized long loadHighestIssuedId() {
    return delegate.loadHighestIssuedId();
  }

  @Override
  public synchronized void save(Map<String, StoredUser> snapshot) {
    failIfSwitchedOn();
    delegate.save(snapshot);
  }

  @Override
  public synchronized void save(Map<String, StoredUser> snapshot, long highestIssuedId) {
    failIfSwitchedOn();
    delegate.save(snapshot, highestIssuedId);
  }

  @Override
  public void close() {
    // the state outlives a directory, so a new directory on this persistence acts as a restart
  }

  private void failIfSwitchedOn() {
    Throwable current = failure;
    if (current == null) {
      return;
    }
    if (failOnce) {
      failure = null;
    }
    failedSaves++;
    if (current instanceof RuntimeException runtime) {
      throw runtime;
    }
    throw (Error) current;
  }

  private static Throwable requireUnchecked(Throwable failure) {
    Objects.requireNonNull(failure, "failure");
    if (!(failure instanceof RuntimeException) && !(failure instanceof Error)) {
      throw new IllegalArgumentException("a write failure is a RuntimeException or an Error");
    }
    return failure;
  }
}
