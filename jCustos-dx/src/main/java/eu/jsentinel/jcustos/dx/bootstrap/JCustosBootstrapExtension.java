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
package eu.jsentinel.jcustos.dx.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;

import java.util.List;
import java.util.Objects;

/**
 * Extension point through which an edition built on jCustos takes part in
 * {@code install()} of the fluent bootstrap (SA12-2-D1). Every adapter
 * bootstrap — standalone, REST and Vaadin — discovers the implementations
 * registered under {@code META-INF/services/} with the name of this interface
 * and calls each of them once per {@code install()}, after its own
 * configuration has been applied and before the {@code STRICT} gate.
 *
 * <p>The extension learns the mode from the bootstrap that is installing; it
 * cannot be told the mode any other way. That is the point of the extension
 * point: a check that depends on the mode — the licence check of jCustos
 * Enterprise is the first — gets it from the same place as every other
 * decision of the bootstrap, not from a setting next to it.
 *
 * <p>An extension can only <em>add</em>: findings to the runtime, or a refusal
 * of the start. It sees the findings collected so far as an unmodifiable copy
 * and cannot remove or weaken any of them.
 *
 * <ul>
 *   <li>{@link Result#success(Object) success} — the start continues; the
 *       returned findings are appended to the runtime (and take part in the
 *       {@code STRICT} gate like every other finding).</li>
 *   <li>{@link Result#failure(Object) failure} — the start is refused in every
 *       mode: {@code install()} throws {@link JCustosBootstrapException} with all
 *       findings, the refusing ones included. A refusal without findings is
 *       reported as {@code bootstrap/extension-refused}.</li>
 * </ul>
 *
 * <p>An extension that cannot be loaded, throws, or returns {@code null} is
 * reported as {@code bootstrap/extension-load-failure} or
 * {@code bootstrap/extension-failed}: an {@link
 * eu.jsentinel.jcustos.dx.runtime.Severity#ERROR ERROR} in {@code PRODUCTION}
 * and {@code STRICT}, a {@code WARNING} otherwise. The broken extension refuses
 * nothing by itself; {@code STRICT} refuses the start because of the error.
 *
 * <p>Implementations need a public no-argument constructor (they are created
 * by {@link java.util.ServiceLoader}) and are called in the order of their
 * {@link #id()}. They run on the thread that calls {@code install()}.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public interface JCustosBootstrapExtension {

  /** A registered extension could not be loaded or instantiated. */
  String LOAD_FAILURE_CODE = "bootstrap/extension-load-failure";

  /** An extension threw, or returned {@code null} instead of a result. */
  String FAILED_CODE = "bootstrap/extension-failed";

  /** An extension refused the start without naming a finding of its own. */
  String REFUSED_CODE = "bootstrap/extension-refused";

  /**
   * @return a stable name of the extension; orders the calls and names the
   *         extension in findings. Defaults to the implementation class name.
   */
  default String id() {
    return getClass().getName();
  }

  /**
   * Called once per {@code install()}.
   *
   * @param context the mode of the bootstrap and the findings so far
   * @return the findings to add on success; the findings that refuse the start
   *         on failure
   */
  Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>> onInstall(Context context);

  /**
   * What an extension learns about the {@code install()} it takes part in.
   *
   * @param mode     the mode of the bootstrap that is installing
   * @param findings the findings collected so far, unmodifiable
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  record Context(JCustosBootstrapMode mode, List<JCustosBootstrapWarning> findings) {

    public Context {
      Objects.requireNonNull(mode, "mode");
      findings = List.copyOf(Objects.requireNonNull(findings, "findings"));
    }
  }
}
