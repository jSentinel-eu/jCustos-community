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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.server.VaadinService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Compares the jCustos bootstrap mode with Vaadin's production mode (SC089, CWE-1188, since
 * 00.87.00). The profile {@code VaadinJCustosStarter.developmentDefaults()} runs jCustos as
 * {@code DEVELOPMENT}, which downgrades or silences diagnostics - allow-by-omission, broken
 * security-key configuration, restricted error views, licence findings of the Enterprise edition.
 * A production build that keeps that profile used to start without any sign of the
 * contradiction. {@code VaadinSecurity.bootstrap().install()} now reports it:
 * <ul>
 *   <li>{@value #CODE_DEVELOPMENT_MODE_IN_PRODUCTION} - WARNING, so the health check is at least
 *   {@code DEGRADED} and the line is logged at start: Vaadin runs in production mode, jCustos in
 *   {@code DEVELOPMENT}. The start is not refused.</li>
 *   <li>{@value #CODE_CHECK_UNAVAILABLE} - INFO: jCustos runs in {@code DEVELOPMENT}, but no
 *   {@code VaadinService} is current (a bootstrap outside {@code VaadinServiceInitListener}) and
 *   the system property {@value #PRODUCTION_MODE_PROPERTY} does not say {@code true}, so the
 *   check is skipped, not passed. {@code VaadinJCustosStarter.serviceInit(...)} repeats it with
 *   the service of its event ({@link #takePendingCheck()}).</li>
 * </ul>
 * Without a service the system property can only confirm the production mode, never rule it out:
 * Vaadin also takes the mode from the build information of a production build and from servlet
 * init parameters. {@code vaadin.productionMode=false} therefore leaves the check pending, like
 * an absent property.
 * A bootstrap that never chose a mode runs as {@code COMMUNITY_DEFAULTS} and is already reported
 * as {@code bootstrap/mode-defaulted} (SL120); it gets no second finding.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class VaadinProductionModeCheck {

  /** WARNING: Vaadin runs in production mode, jCustos in {@code DEVELOPMENT}. */
  public static final String CODE_DEVELOPMENT_MODE_IN_PRODUCTION =
      "bootstrap/development-mode-in-production";

  /** INFO: jCustos runs in {@code DEVELOPMENT}, and Vaadin's production mode is not known. */
  public static final String CODE_CHECK_UNAVAILABLE = "bootstrap/production-mode-check-unavailable";

  /**
   * The system property read when no {@code VaadinService} is current. Vaadin also takes the
   * production mode from servlet init parameters and from the build information of a production
   * build, so the property alone is no complete substitute.
   */
  public static final String PRODUCTION_MODE_PROPERTY = "vaadin.productionMode";

  /** The last {@code install()} ran in {@code DEVELOPMENT} and could not tell the mode. */
  private static final AtomicBoolean PENDING = new AtomicBoolean(false);

  private VaadinProductionModeCheck() {
  }

  /** What is known about Vaadin's production mode. */
  enum VaadinMode {
    /** Vaadin runs in production mode: the current service or the system property says so. */
    PRODUCTION,
    /** Vaadin runs in development mode: only the current service can tell. */
    DEVELOPMENT,
    /** No service is current, and the system property does not report production mode. */
    UNKNOWN
  }

  /**
   * Whether the last bootstrap ran in {@code DEVELOPMENT} without knowing Vaadin's production
   * mode, and forgets it: a {@code VaadinServiceInitListener} that has a service repeats the
   * check once.
   *
   * @return {@code true} when the check is still to be made
   */
  public static boolean takePendingCheck() {
    return PENDING.getAndSet(false);
  }

  /**
   * Vaadin's production mode as {@code configuration} reports it.
   *
   * @param configuration the deployment configuration of a service; {@code null} for none
   * @return {@code true} only for a configuration in production mode
   */
  public static boolean isProductionMode(DeploymentConfiguration configuration) {
    return configuration != null && configuration.isProductionMode();
  }

  /**
   * The current service's mode; without a service {@code PRODUCTION} when the system property
   * says {@code true}, else unknown. A property of {@code false} does not count as development
   * mode: the build information or a servlet init parameter can still switch Vaadin to production
   * mode, which only the service knows.
   */
  static VaadinMode detect() {
    VaadinService service = VaadinService.getCurrent();
    if (service != null && service.getDeploymentConfiguration() != null) {
      return isProductionMode(service.getDeploymentConfiguration())
          ? VaadinMode.PRODUCTION : VaadinMode.DEVELOPMENT;
    }
    String property = System.getProperty(PRODUCTION_MODE_PROPERTY);
    return property != null && Boolean.parseBoolean(property.trim())
        ? VaadinMode.PRODUCTION : VaadinMode.UNKNOWN;
  }

  /** Remembers whether the check is still to be made; set by every {@code install()}. */
  static void pending(boolean pending) {
    PENDING.set(pending);
  }
}
