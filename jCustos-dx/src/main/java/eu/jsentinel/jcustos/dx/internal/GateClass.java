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
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;

import java.util.Objects;
import java.util.Optional;

/**
 * ER47: how grave a bootstrap finding is; the {@link JCustosBootstrapMode} turns the class into
 * a {@link Severity}, or into no finding at all. This table is the one place that maps a mode to
 * a severity - every finding of the shared bootstrap names its class through
 * {@link FindingCode}, the security-key checks through {@link SecurityKeyChecks.Finding#gate()},
 * and the adapter bootstraps through {@link #warningIn} for their own codes. Until 00.87.00 the
 * bootstrap carried sixteen hand-written copies of the mode switch in at least four shapes, and
 * a copy that drifted went unnoticed (ER06).
 *
 * <p>The columns are {@code DEVELOPMENT}, {@code COMMUNITY_DEFAULTS}, {@code PRODUCTION} and
 * {@code STRICT}; {@code STRICT} refuses to start on every {@link Severity#ERROR}. SL120 (since
 * 00.87.00, CWE-1188): {@code COMMUNITY_DEFAULTS} is the mode of a bootstrap that never calls
 * {@code .mode(...)}, not a development mode. It answers like {@code DEVELOPMENT} except for the
 * classes that describe a secure default switched off - {@link #DEVELOPMENT_ONLY},
 * {@link #INSECURE_TRANSPORT} and {@link #SECURE_DEFAULT_OFF} - where it answers like
 * {@code PRODUCTION}; {@code DEVELOPMENT}
 * is the only lenient mode for them. Until 00.87.00 both modes shared one column, so
 * allow-by-omission was not reported at all without {@code .mode(...)}.</p>
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.87.00
 */
public enum GateClass {

  /** The start cannot be allowed in any mode: ERROR everywhere. */
  FATAL(Severity.ERROR, Severity.ERROR, Severity.ERROR, Severity.ERROR),

  /** The configuration does not work: ERROR in STRICT and PRODUCTION, WARNING otherwise. */
  BROKEN(Severity.WARNING, Severity.WARNING, Severity.ERROR, Severity.ERROR),

  /**
   * Acceptable for local development only: INFO in DEVELOPMENT, ERROR in every other mode -
   * since 00.87.00 (SL120) also in COMMUNITY_DEFAULTS, where a development switch is not
   * honoured either.
   */
  DEVELOPMENT_ONLY(Severity.INFO, Severity.ERROR, Severity.ERROR, Severity.ERROR),

  /**
   * Plain transport where a secure one is required, without the development switch that would
   * admit it (SL120, since 00.87.00): WARNING in DEVELOPMENT, ERROR in every other mode. Never
   * milder than {@link #DEVELOPMENT_ONLY}, the class of the same transport with the switch.
   */
  INSECURE_TRANSPORT(Severity.WARNING, Severity.ERROR, Severity.ERROR, Severity.ERROR),

  /** A protection is missing or inert: ERROR in STRICT, WARNING otherwise. */
  UNSAFE(Severity.WARNING, Severity.WARNING, Severity.WARNING, Severity.ERROR),

  /** Data is lost with the process: ERROR in STRICT, WARNING in PRODUCTION, INFO otherwise. */
  NOT_DURABLE(Severity.INFO, Severity.INFO, Severity.WARNING, Severity.ERROR),

  /**
   * A risk of a production deployment only: ERROR in STRICT, WARNING in PRODUCTION, no finding
   * in the development modes.
   */
  PRODUCTION_RISK(null, null, Severity.WARNING, Severity.ERROR),

  /**
   * A secure default is switched off (SL120, since 00.87.00): ERROR in STRICT, WARNING in
   * PRODUCTION and COMMUNITY_DEFAULTS, INFO in DEVELOPMENT - reported in every mode, so a
   * bootstrap without {@code .mode(...)} learns of it.
   */
  SECURE_DEFAULT_OFF(Severity.INFO, Severity.WARNING, Severity.WARNING, Severity.ERROR),

  /**
   * Worth knowing in a production deployment, never a reason to refuse the start: WARNING in
   * STRICT and PRODUCTION, no finding in the development modes.
   */
  PRODUCTION_ADVISORY(null, null, Severity.WARNING, Severity.WARNING),

  /**
   * Worth knowing everywhere, louder in a production deployment, never a reason to refuse the
   * start: WARNING in STRICT and PRODUCTION, INFO otherwise.
   */
  PRODUCTION_NOTICE(Severity.INFO, Severity.INFO, Severity.WARNING, Severity.WARNING),

  /** Worth knowing, never a reason to refuse the start: WARNING in every mode. */
  ADVISORY(Severity.WARNING, Severity.WARNING, Severity.WARNING, Severity.WARNING),

  /** A hint: INFO in every mode. */
  NOTE(Severity.INFO, Severity.INFO, Severity.INFO, Severity.INFO);

  private final Severity development;
  private final Severity communityDefaults;
  private final Severity production;
  private final Severity strict;

  GateClass(Severity development, Severity communityDefaults, Severity production,
            Severity strict) {
    this.development = development;
    this.communityDefaults = communityDefaults;
    this.production = production;
    this.strict = strict;
  }

  /**
   * @param mode the bootstrap mode; non-null
   * @return the severity of a finding of this class in {@code mode}, or empty when the finding
   *         is not reported in that mode
   */
  public Optional<Severity> severityIn(JCustosBootstrapMode mode) {
    Objects.requireNonNull(mode, "mode");
    return Optional.ofNullable(switch (mode) {
      case DEVELOPMENT -> development;
      case COMMUNITY_DEFAULTS -> communityDefaults;
      case PRODUCTION -> production;
      case STRICT -> strict;
    });
  }

  /**
   * A finding of this class.
   *
   * @param mode         the bootstrap mode; non-null
   * @param code         the stable code; non-null
   * @param message      what is wrong, without secrets; non-null
   * @param suggestedFix how to fix it, without secrets; non-null
   * @return the finding, or empty when a finding of this class is not reported in {@code mode}
   */
  public Optional<JCustosBootstrapWarning> warningIn(JCustosBootstrapMode mode, String code,
                                                     String message, String suggestedFix) {
    Objects.requireNonNull(code, "code");
    Objects.requireNonNull(message, "message");
    Objects.requireNonNull(suggestedFix, "suggestedFix");
    return severityIn(mode)
        .map(severity -> new JCustosBootstrapWarning(severity, code, message, suggestedFix));
  }

  /**
   * @param mode the bootstrap mode; non-null
   * @return whether a finding of this class in {@code mode} refuses a {@code STRICT} start, that
   *         is whether it is an {@link Severity#ERROR}
   */
  public boolean isErrorIn(JCustosBootstrapMode mode) {
    return severityIn(mode).filter(Severity.ERROR::equals).isPresent();
  }
}
