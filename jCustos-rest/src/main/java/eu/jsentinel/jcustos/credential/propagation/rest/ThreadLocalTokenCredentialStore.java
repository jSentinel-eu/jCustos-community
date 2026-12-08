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
package eu.jsentinel.jcustos.credential.propagation.rest;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.propagation.ThreadSafeTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;

import java.util.Objects;
import java.util.Optional;

/**
 * REST-adapter default {@link TokenCredentialStore} backed by a
 * per-thread {@link ThreadLocal} slot. Bound by
 * {@code RestTokenCredentialFilter} for the duration of a single
 * request and cleared in the filter's {@code finally} block.
 *
 * <p>The slot belongs to the worker thread, and servers reuse worker
 * threads for the next request (SB61, CWE-226). Code that binds outside
 * {@code RestTokenCredentialFilter.runWithCredential(...)} - a subject
 * resolver that binds the validated token, for instance - must make sure
 * {@link #clear()} runs in the same pass through the request.
 * {@code RestAuthorizationFilter}, {@code RestAuthenticationFilter},
 * {@code RestJCustosVersionFilter.allow(...)} and
 * {@code RestSessionRevocation.allow(...)} restore the slot to its state on
 * entry when they return (since 00.84.30), which covers a resolver that binds
 * while one of them runs; code of its own that asks a resolver outside them
 * runs through {@code RestCredentialSlotScope}.
 *
 * <p>Not inherited across threads — async / background handlers that
 * need the credential must rebind it themselves on the worker thread.
 * V00.74 is synchronous by contract; reactive variants are deferred to
 * V00.76.
 *
 * <p>Marked {@code ThreadSafeTokenCredentialStore} (see V00.74 Phase 1
 * prompt 006).
 *
 * @since 00.74.00
 */
@ExperimentalJCustosApi
public final class ThreadLocalTokenCredentialStore
    implements TokenCredentialStore, ThreadSafeTokenCredentialStore {

  private static final ThreadLocal<TokenCredential> SLOT = new ThreadLocal<>();

  public ThreadLocalTokenCredentialStore() {
  }

  @Override
  public void bind(TokenCredential credential) {
    SLOT.set(Objects.requireNonNull(credential, "credential"));
  }

  @Override
  public Optional<TokenCredential> current() {
    return Optional.ofNullable(SLOT.get());
  }

  @Override
  public void clear() {
    SLOT.remove();
  }
}
