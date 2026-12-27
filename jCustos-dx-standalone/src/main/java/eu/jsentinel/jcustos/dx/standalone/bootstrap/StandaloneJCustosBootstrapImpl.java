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
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.GateClass;
import eu.jsentinel.jcustos.dx.internal.ServiceSource;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Package-private implementation of {@link StandaloneJCustosBootstrap}.
 *
 * @since 00.72.00
 */
final class StandaloneJCustosBootstrapImpl
    extends AbstractJCustosBootstrap<StandaloneJCustosBootstrap>
    implements StandaloneJCustosBootstrap {

  /**
   * SB59 (00.84.30): {@code inheritOnSubmit()} combined with a store that is not
   * thread-confined ({@link SubjectStore#threadConfined()}).
   */
  static final String THREAD_PROPAGATION_WITH_SHARED_STORE =
      "standalone/thread-propagation-with-shared-store";

  /**
   * SL172 (00.87.00): no {@code .subjectStore(...)}, none set before, and no {@link SubjectStore}
   * registered through {@code META-INF/services}; the first login would fail.
   */
  static final String MISSING_SUBJECT_STORE = "missing-subject-store";

  /**
   * SL172 (00.87.00): no {@code .subjectStore(...)}, none set before, and more than one
   * {@link SubjectStore} registered through {@code META-INF/services}; the first login would
   * fail with {@link IllegalStateException}.
   */
  static final String AMBIGUOUS_SUBJECT_STORE = "ambiguous-subject-store";

  /**
   * SL174 (00.87.00): the process-global {@link StandaloneThreadPropagationContext} already holds
   * a different strategy; the start is refused in every mode.
   */
  static final String THREAD_PROPAGATION_CONFLICT = "standalone/thread-propagation-conflict";

  /**
   * SL174 (00.87.00): the process-global {@link StandaloneInteractiveLoginContext} already holds
   * a different configuration; the start is refused in every mode.
   */
  static final String INTERACTIVE_LOGIN_CONFLICT = "standalone/interactive-login-conflict";

  private SubjectStore subjectStore;
  private ThreadPropagationStrategy threadPropagation;
  private InteractiveLoginConfiguration interactiveLogin;
  private boolean installed;

  @Override
  public StandaloneJCustosBootstrap subjectStore(SubjectStore store) {
    this.subjectStore = Objects.requireNonNull(store, "store");
    return this;
  }

  /**
   * Legacy V00.73 entry point — kept for source-backwards-compat.
   * Delegates to {@link #bruteForce(LoginAttemptPolicy)} introduced
   * in V00.74 on {@code CommonJCustosBootstrap}.
   *
   * @param policy non-null login-attempt policy
   * @return this builder
   * @deprecated since 00.74.00 — use {@link #bruteForce(LoginAttemptPolicy)}
   *             instead. Both methods point at the same wiring.
   */
  @Deprecated(since = "00.74.00")
  @Override
  public StandaloneJCustosBootstrap loginAttemptPolicy(LoginAttemptPolicy policy) {
    return bruteForce(policy);
  }

  @Override
  public StandaloneJCustosBootstrap threadPropagation(
      Consumer<ThreadPropagationBuilder> consumer) {
    Objects.requireNonNull(consumer, "consumer");
    ThreadPropagationBuilder builder = new ThreadPropagationBuilder();
    consumer.accept(builder);
    this.threadPropagation = builder.toStrategy();
    return this;
  }

  @Override
  public StandaloneJCustosBootstrap interactiveLogin(
      Consumer<InteractiveLoginBuilder> consumer) {
    Objects.requireNonNull(consumer, "consumer");
    InteractiveLoginBuilder builder = new InteractiveLoginBuilder();
    consumer.accept(builder);
    this.interactiveLogin = builder.toConfiguration();
    return this;
  }

  /**
   * Installs the configuration. SL119 (00.87.00, CWE-665, CWE-636): the body runs through
   * {@link #installAtomically}, as the REST bootstrap's has since ER46, so a refused start - the
   * {@code STRICT} gate, an extension that refuses the start, or any other
   * {@link RuntimeException} - puts every process-wide holder back: the services and flags of
   * the resolver, the subject store, and the thread-propagation and interactive-login holders
   * of this adapter ({@link #captureAdapterState()}). Until 00.87.00 such a start left
   * authentication, authorisation, deny-by-default, login throttling and audit of the refused
   * configuration in force behind the exception.
   */
  @Override
  public JCustosRuntime install() {
    if (installed) {
      throw new IllegalStateException("install() may only be called once on the same builder");
    }
    installed = true;
    return installAtomically(this::installOnce);
  }

  /**
   * SL119: the standalone holders {@code install()} publishes into - the thread-propagation
   * strategy and the interactive-login configuration - captured so a refused start can put
   * them back. A holder is only touched when this install changed it.
   */
  @Override
  protected Runnable captureAdapterState() {
    ThreadPropagationStrategy propagation =
        StandaloneThreadPropagationContext.strategy().orElse(null);
    InteractiveLoginConfiguration login =
        StandaloneInteractiveLoginContext.configuration().orElse(null);
    return () -> {
      if (StandaloneThreadPropagationContext.strategy().orElse(null) != propagation) {
        StandaloneThreadPropagationContext.reset();
        if (propagation != null) {
          StandaloneThreadPropagationContext.publish(propagation);
        }
      }
      if (StandaloneInteractiveLoginContext.configuration().orElse(null) != login) {
        StandaloneInteractiveLoginContext.reset();
        if (login != null) {
          StandaloneInteractiveLoginContext.publish(login);
        }
      }
    };
  }

  private JCustosRuntime installOnce() {
    List<RegisteredJCustosService> services = new ArrayList<>();
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();

    // The explicit service wins; otherwise the one registered through META-INF/services, as
    // the resolver finds it at run time (StandaloneLoginFlow's default constructor does).
    applyAuthenticationAndAuthorization("StandaloneSecurity.bootstrap()", services, warnings);

    SubjectStore effectiveSubjectStore = resolveSubjectStore(services, warnings);

    // V00.74: apply direct-set services from CommonJCustosBootstrap
    // (logout / bruteForce / rateLimit / apiKeys / refreshTokens).
    // The legacy .loginAttemptPolicy(...) builder method on
    // StandaloneJCustosBootstrap delegates to .bruteForce(...).
    // R05-Rest (V00.76.10): the shared per-concern sub-builder consumption is
    // hoisted into the base. Standalone symmetry is preserved inside the applyX
    // methods (e.g. sessions emit standalone/sessions-not-applicable INFO).
    applyCommonConfiguration(AdapterKind.STANDALONE, services, warnings);

    // SL174 (CWE-665): a holder that already carries a different value is a finding, checked
    // before anything is published into it, so the refusal names its cause
    boolean holderConflict = reportHolderConflicts(warnings);

    // V00.74 (A2.3): publish thread-propagation strategy.
    if (threadPropagation != null && !holderConflict) {
      StandaloneThreadPropagationContext.publish(threadPropagation);
      services.add(new RegisteredJCustosService(
          StandaloneThreadPropagationContext.class,
          ThreadPropagationStrategy.class,
          ServiceSource.THREAD_PROPAGATION.value(threadPropagation.mode()),
          false));
      // SL172: the store in force, not a stand-in; without one the ERROR above applies
      if (effectiveSubjectStore != null) {
        reportPropagationIntoSharedStore(effectiveSubjectStore, warnings);
      }
    }
    // V00.74 (A2.3): publish interactive-login configuration.
    if (interactiveLogin != null && !holderConflict) {
      StandaloneInteractiveLoginContext.publish(interactiveLogin);
      services.add(new RegisteredJCustosService(
          StandaloneInteractiveLoginContext.class,
          InteractiveLoginConfiguration.class,
          ServiceSource.INTERACTIVE_LOGIN.value(), false));
    }
    // SL174-D1: a holder conflict refuses the start in every mode, like an ambiguous
    // registration (ER32-D1); installAtomically puts back what this start changed
    if (holderConflict) {
      throw new JCustosBootstrapException(warnings);
    }

    // SA12-2-D1: editions learn the mode here and may add findings or refuse the start
    applyBootstrapExtensions(warnings);

    JCustosBootstrapMode mode = state.mode();
    if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
      throw new JCustosBootstrapException(warnings);
    }

    return new JCustosRuntime(services, warnings, mode);
  }

  /**
   * The subject store the resolver hands out after {@code install()}, reported with its actual
   * class and source.
   *
   * <p>R008: a store passed to {@code .subjectStore(...)} is wired into the resolver - caller
   * wins. SL172 (00.87.00, CWE-684, CWE-392): without one the bootstrap used to report a
   * {@link ThreadLocalSubjectStore} it never installed, as {@code bootstrap-default}, while the
   * resolver handed out a store set before {@code install()} or failed at the first login on two
   * registrations; the SB59 check then examined the unused instance. The bootstrap now leaves an
   * existing store in place and reports it as {@code pre-set}, resolves the registered one
   * through {@code META-INF/services} as {@code spi-registered}, and reports an unresolvable
   * store as {@link #MISSING_SUBJECT_STORE} or {@link #AMBIGUOUS_SUBJECT_STORE}, ERROR in every
   * mode.
   *
   * @return the store in force, or {@code null} when none can be resolved (the ERROR is
   * reported)
   */
  private SubjectStore resolveSubjectStore(List<RegisteredJCustosService> services,
                                           List<JCustosBootstrapWarning> warnings) {
    if (subjectStore != null) {
      SubjectStores.setSubjectStore(subjectStore);
      services.add(new RegisteredJCustosService(SubjectStore.class, subjectStore.getClass(),
          ServiceSource.EXPLICIT.value(), false));
      return subjectStore;
    }
    Optional<SubjectStore> preSet = SubjectStores.configuredSubjectStore();
    if (preSet.isPresent()) {
      services.add(new RegisteredJCustosService(SubjectStore.class, preSet.get().getClass(),
          ServiceSource.PRE_SET.value(), false));
      return preSet.get();
    }
    try {
      Optional<SubjectStore> registered = SubjectStores.findSubjectStore();
      if (registered.isPresent()) {
        services.add(new RegisteredJCustosService(SubjectStore.class,
            registered.get().getClass(), ServiceSource.SPI_REGISTERED.value(), false));
        return registered.get();
      }
      GateClass.FATAL.warningIn(state.mode(), MISSING_SUBJECT_STORE,
          "No SubjectStore is configured for StandaloneSecurity.bootstrap(): none was passed to "
              + ".subjectStore(...), none was set before install(), and none is registered "
              + "through META-INF/services. The first login would fail.",
          "Add jCustos-standalone (ThreadLocalSubjectStore) to the class path, or call "
              + ".subjectStore(...).")
          .ifPresent(warnings::add);
    } catch (IllegalStateException ambiguous) {
      GateClass.FATAL.warningIn(state.mode(), AMBIGUOUS_SUBJECT_STORE,
          "No SubjectStore is passed to .subjectStore(...) and none was set before install(), "
              + "and META-INF/services registers more than one: " + ambiguous.getMessage()
              + ". The first login would fail.",
          "Call .subjectStore(...) with the store to use, or remove all but one registration "
              + "from the class path.")
          .ifPresent(warnings::add);
    }
    return null;
  }

  /**
   * SL174 (00.87.00, CWE-665): the thread-propagation and interactive-login holders are
   * process-global and refuse a different value ({@link StandaloneThreadPropagationContext#publish}
   * and {@link StandaloneInteractiveLoginContext#publish}, R06). Until 00.87.00 a second
   * bootstrap in the same JVM with another strategy or configuration failed inside
   * {@code publish(...)} with a bare {@link IllegalStateException} that carried no findings. The
   * conflict is now reported before anything is published, as {@link #THREAD_PROPAGATION_CONFLICT}
   * or {@link #INTERACTIVE_LOGIN_CONFLICT} - an ERROR in every mode - and the caller refuses the
   * start with {@link JCustosBootstrapException}. The value already held stays in force.
   *
   * @return {@code true} when at least one conflict was reported
   */
  private boolean reportHolderConflicts(List<JCustosBootstrapWarning> warnings) {
    int before = warnings.size();
    ThreadPropagationStrategy heldStrategy =
        StandaloneThreadPropagationContext.strategy().orElse(null);
    if (threadPropagation != null && heldStrategy != null
        && !heldStrategy.equals(threadPropagation)) {
      GateClass.FATAL.warningIn(state.mode(), THREAD_PROPAGATION_CONFLICT,
          "threadPropagation(...) asks for " + threadPropagation.mode() + ", but the "
              + "process-global StandaloneThreadPropagationContext already holds "
              + heldStrategy.mode() + " from an earlier bootstrap in this JVM.",
          "Run one bootstrap per JVM with one thread-propagation strategy, or call "
              + "StandaloneThreadPropagationContext.reset() before an intentional re-init.")
          .ifPresent(warnings::add);
    }
    InteractiveLoginConfiguration heldLogin =
        StandaloneInteractiveLoginContext.configuration().orElse(null);
    if (interactiveLogin != null && heldLogin != null && !heldLogin.equals(interactiveLogin)) {
      GateClass.FATAL.warningIn(state.mode(), INTERACTIVE_LOGIN_CONFLICT,
          "interactiveLogin(...) differs from the configuration the process-global "
              + "StandaloneInteractiveLoginContext already holds from an earlier bootstrap in "
              + "this JVM.",
          "Run one bootstrap per JVM with one interactive-login configuration, or call "
              + "StandaloneInteractiveLoginContext.reset() before an intentional re-init.")
          .ifPresent(warnings::add);
    }
    return warnings.size() > before;
  }

  /**
   * SB59 (00.84.30, CWE-362, CWE-613): inheriting the submitter's subject rebinds
   * and restores the store entry on the worker thread. On a store that all threads
   * share that entry is the process-wide login state, so the wrapper would undo a
   * logout or swap in another user's identity. The wrapper now leaves such a store
   * alone; this finding makes the ineffective configuration visible at boot.
   */
  private void reportPropagationIntoSharedStore(
      SubjectStore effectiveSubjectStore, List<JCustosBootstrapWarning> warnings) {
    if (threadPropagation.mode() != ThreadPropagationMode.INHERIT_ON_SUBMIT
        || effectiveSubjectStore.threadConfined()) {
      return;
    }
    GateClass.BROKEN.warningIn(state.mode(), THREAD_PROPAGATION_WITH_SHARED_STORE,
        "threadPropagation(t -> t.inheritOnSubmit()) is configured, but the subject store "
            + effectiveSubjectStore.getClass().getName()
            + " is not thread-confined (SubjectStore#threadConfined() is false). Rebinding "
            + "the subject on a worker thread would change the login state of every thread, "
            + "so StandaloneThreadPropagationContext.wrap(...) does not propagate into it.",
        "Use the default ThreadLocalSubjectStore with inheritOnSubmit(), or drop "
            + "inheritOnSubmit() when the store is shared by all threads.")
        .ifPresent(warnings::add);
  }
}
