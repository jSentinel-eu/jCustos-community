/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.propagation.diagnostics;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.credential.propagation.ProcessWideTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.ThreadSafeTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticContributor;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;

import java.util.Optional;

/**
 * V00.74 propagation diagnostics. Surfaces the documented warning
 * codes (Konzept §13.2) about the runtime propagation surface.
 *
 * <p>Rules emitted:
 * <ul>
 *   <li>{@code propagation/missing-credential-store} — no SPI store
 *       registered and no {@code .propagation(p -> p.credentialStore(...))}
 *       chain.</li>
 *   <li>{@code propagation/store-process-wide} — the registered store
 *       carries the {@link ProcessWideTokenCredentialStore} marker: one slot
 *       for the whole process, so every user sends the last bound token
 *       (SC042, since 00.87.00). Such a store gets no other code; the DX
 *       bootstrap reports the same code (ERROR in STRICT).</li>
 *   <li>{@code propagation/store-not-thread-safe} — INFO when the
 *       registered store lacks the {@link ThreadSafeTokenCredentialStore}
 *       marker. The hint no longer calls such a store fine as such: only a
 *       session-bound store accessed from UI request threads is (SC042).</li>
 *   <li>{@code propagation/credential-store-ambiguous} — several stores
 *       are registered through {@code META-INF/services} and none was set
 *       explicitly; the resolver refuses to pick one, and the finding names
 *       the implementations (ER50, since 00.87.00; until then the generic
 *       {@code propagation/rule-failed}).</li>
 * </ul>
 *
 * Wrapper-presence checks (the {@code propagation/wrapper-without-*}
 * codes) live in the wrapper-index-driven report and stay out of this
 * contributor.
 *
 * @since 00.74.00
 */
@JCustosAutoService(DiagnosticContributor.class)
public final class PropagationDiagnosticContributor implements DiagnosticContributor {

  /**
   * ER50: code of the finding for several registered {@link TokenCredentialStore}
   * implementations; the DX bootstrap reports the same code.
   */
  static final String CREDENTIAL_STORE_AMBIGUOUS = "propagation/credential-store-ambiguous";

  /**
   * SC042: code of the finding for a store with the {@link ProcessWideTokenCredentialStore}
   * marker; the DX bootstrap reports the same code.
   */
  static final String STORE_PROCESS_WIDE = "propagation/store-process-wide";

  /** Code of the finding for a store without the thread-safety marker. */
  static final String STORE_NOT_THREAD_SAFE = "propagation/store-not-thread-safe";

  /** ServiceLoader requires a public no-arg constructor. */
  public PropagationDiagnosticContributor() {
  }

  @Override
  public String id() {
    return "propagation";
  }

  @Override
  public void contribute(DiagnosticReportBuilder builder) {
    try {
      Optional<TokenCredentialStore> store;
      try {
        store = JCustosServiceResolver.findTokenCredentialStore();
      } catch (IllegalStateException severalStores) {
        // ER50: the resolver refuses to pick one of several registrations and names them
        builder.addWarning(new ServiceWarning(
            CREDENTIAL_STORE_AMBIGUOUS,
            "Several TokenCredentialStore implementations are registered and none was set "
                + "explicitly: " + severalStores.getMessage(),
            "Call .propagation(p -> p.credentialStore(...)) or register exactly one "
                + "TokenCredentialStore via META-INF/services."));
        return;
      }
      if (store.isEmpty()) {
        builder.addWarning(new ServiceWarning(
            "propagation/missing-credential-store",
            "No TokenCredentialStore is registered.",
            "Register an adapter default via @JCustosAutoService or pass an explicit "
                + "store via .propagation(p -> p.credentialStore(...))."));
        return;
      }
      if (store.get() instanceof ProcessWideTokenCredentialStore) {
        // SC042: one slot for every user - never "fine", whatever the threading model
        builder.addWarning(new ServiceWarning(
            STORE_PROCESS_WIDE,
            "Registered TokenCredentialStore '" + store.get().getClass().getName()
                + "' keeps one slot for the whole process; every user sends the last bound "
                + "token, and every sign-out clears it for all.",
            "Use VaadinSessionTokenCredentialStore for UI-originated calls or "
                + "ThreadLocalTokenCredentialStore for REST/standalone."));
        return;
      }
      if (!(store.get() instanceof ThreadSafeTokenCredentialStore)) {
        builder.addWarning(new ServiceWarning(
            STORE_NOT_THREAD_SAFE,
            "Registered TokenCredentialStore '" + store.get().getClass().getName()
                + "' does not carry the ThreadSafeTokenCredentialStore marker.",
            "Session-bound stores such as VaadinSessionTokenCredentialStore are fine when "
                + "accessed from UI request threads only; multi-thread REST / standalone "
                + "set-ups need a ThreadSafe store."));
      }
    } catch (RuntimeException e) {
      builder.addWarning(new ServiceWarning(
          "propagation/rule-failed",
          "propagation diagnostic failed: " + e.getClass().getSimpleName() + ": "
              + e.getMessage(),
          "Inspect JCustosServiceResolver state."));
    }
  }
}
