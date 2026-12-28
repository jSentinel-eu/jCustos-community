/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.credential.propagation;


import java.util.Objects;
import java.util.Optional;

/**
 * One slot for the whole JVM - every caller and every user sees the last bound credential, and
 * any {@link #clear()} empties it for everyone. For unit tests and single-user tooling only;
 * never use it in a multi-user application: there the last sign-in of any user decides the
 * token every other user sends downstream (SC042, CWE-488, CWE-668). Production code uses the
 * adapter stores ({@code VaadinSessionTokenCredentialStore} for calls from the UI,
 * {@code ThreadLocalTokenCredentialStore} for REST and standalone).
 *
 * <p>The class carries the {@link ProcessWideTokenCredentialStore} marker (since 00.87.00): the
 * DX bootstrap reports it as {@code propagation/store-process-wide} and refuses it in
 * {@code STRICT}. The slot is {@code volatile}, so that the single-user use is well defined across
 * threads; it is no isolation between users.</p>
 *
 * @since 00.74.00
 */
public final class InMemoryTokenCredentialStore implements ProcessWideTokenCredentialStore {

  private volatile TokenCredential current;

  /** A store with an empty slot. */
  public InMemoryTokenCredentialStore() {
  }

  @Override
  public void bind(TokenCredential credential) {
    this.current = Objects.requireNonNull(credential, "credential");
  }

  @Override
  public Optional<TokenCredential> current() {
    return Optional.ofNullable(current);
  }

  @Override
  public void clear() {
    this.current = null;
  }
}
