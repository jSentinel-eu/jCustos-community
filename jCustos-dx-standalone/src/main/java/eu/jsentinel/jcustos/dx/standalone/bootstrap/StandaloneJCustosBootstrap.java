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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.CommonJCustosBootstrap;

import java.util.function.Consumer;

/**
 * Standalone-specific fluent bootstrap. Entry point:
 * {@link StandaloneSecurity#bootstrap()}.
 *
 * @since 00.72.00
 */
public interface StandaloneJCustosBootstrap
    extends CommonJCustosBootstrap<StandaloneJCustosBootstrap> {

  /**
   * Replaces the default {@code ThreadLocalSubjectStore} with
   * {@code store} and wires it through {@code SubjectStores}.
   *
   * <p>Without this call {@code install()} leaves a store set in
   * {@code SubjectStores} beforehand in place and reports it with the
   * source {@code pre-set}; otherwise it resolves the store registered
   * through {@code META-INF/services} ({@code ThreadLocalSubjectStore}
   * from {@code jCustos-standalone}) and reports it as
   * {@code spi-registered}. No registration, or more than one, is
   * reported as {@code missing-subject-store} or
   * {@code ambiguous-subject-store}, an ERROR in every mode that refuses
   * the start in {@code STRICT} (SL172, since 00.87.00; until then the
   * report named a {@code ThreadLocalSubjectStore} as
   * {@code bootstrap-default} that was never installed).
   *
   * <p>A store that all threads share (one entry per process) suits an
   * application with exactly one user per process. It must not be
   * combined with {@code .threadPropagation(t -> t.inheritOnSubmit())}:
   * since 00.84.30 (SB59) the bootstrap reports that combination as
   * {@code standalone/thread-propagation-with-shared-store} (ERROR in
   * {@code STRICT} and {@code PRODUCTION}, WARNING otherwise), and
   * {@link StandaloneThreadPropagationContext#wrap(java.util.concurrent.Executor)}
   * does not propagate into such a store. Background workers are served by
   * the default store together with {@code wrap(...)}. A custom store that
   * keeps one entry per thread must override
   * {@link SubjectStore#threadConfined()} to return {@code true}.
   *
   * @param store non-null subject store
   * @return this builder
   */
  StandaloneJCustosBootstrap subjectStore(SubjectStore store);

  /**
   * @deprecated since 00.74.00 — use
   *             {@link CommonJCustosBootstrap#bruteForce(LoginAttemptPolicy)}
   *             instead. The two methods are wired identically; the
   *             standalone-specific method is kept for source-backwards
   *             compatibility.
   */
  @Deprecated(since = "00.74.00")
  StandaloneJCustosBootstrap loginAttemptPolicy(LoginAttemptPolicy policy);

  /**
   * V00.74: Configures the thread-propagation strategy. The
   * published {@link ThreadPropagationStrategy} is consumed by
   * {@link StandaloneThreadPropagationContext#wrap(java.util.concurrent.Executor)}
   * so submitted tasks inherit the submitter's subject on the
   * worker thread (when {@code INHERIT_ON_SUBMIT} is selected).
   *
   * <p>Inheritance needs a thread-confined {@link SubjectStore}
   * ({@link SubjectStore#threadConfined()}), such as the default
   * {@code ThreadLocalSubjectStore}; see {@link #subjectStore(SubjectStore)}.
   *
   * @param consumer non-null consumer that configures the
   *                 {@link ThreadPropagationBuilder}
   * @return this builder
   * @since 00.74.00
   */
  StandaloneJCustosBootstrap threadPropagation(Consumer<ThreadPropagationBuilder> consumer);

  /**
   * V00.74: Configures the interactive (CLI / desktop) login
   * pattern. The published {@link InteractiveLoginConfiguration}
   * is consumed by the application's login loop — the library
   * does not run the loop itself.
   *
   * @param consumer non-null consumer that configures the
   *                 {@link InteractiveLoginBuilder}
   * @return this builder
   * @since 00.74.00
   */
  StandaloneJCustosBootstrap interactiveLogin(Consumer<InteractiveLoginBuilder> consumer);
}
