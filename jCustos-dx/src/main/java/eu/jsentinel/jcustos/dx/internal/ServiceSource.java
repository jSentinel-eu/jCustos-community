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

import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;

import java.util.Objects;

/**
 * ER47: where a service listed in {@code JCustosRuntime.services()} came from, for the shared
 * bootstrap and the three adapter bootstraps. {@link RegisteredJCustosService#source()} stays a
 * {@code String} (stable since 00.73); the constants only supply the value, byte for byte the
 * literal the bootstraps used before 00.87.00.
 *
 * <p>Some sources carry a detail, for example the name of a strategy or a configured route:
 * {@link #value(Object)} appends it behind the separator of the source, {@code bootstrap-strategy}
 * and {@code :} giving {@code bootstrap-strategy:audit}, {@code bootstrap-login-route} and
 * {@code =} giving {@code bootstrap-login-route=login}.</p>
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.87.00
 */
public enum ServiceSource {

  // ---- shared bootstrap ----------------------------------------------------------------------

  /** Passed to the bootstrap explicitly. */
  EXPLICIT("bootstrap-explicit"),
  /** A default the bootstrap applied because nothing was configured. */
  DEFAULT("bootstrap-default"),
  /** Composed by the bootstrap from the recorded configuration. */
  COMPOSED("bootstrap-composed"),
  /** Found through {@code META-INF/services}, as the resolver default. */
  SPI_DEFAULT("spi-default"),
  /** Found through {@code META-INF/services}, for example written by {@code @JCustosAutoService}. */
  SPI_REGISTERED("spi-registered"),
  /**
   * SL172: set in the resolver before the bootstrap ran - by application code, a test fixture or
   * the bootstrap of another adapter - and left in place.
   */
  PRE_SET("pre-set"),
  /** The default outbound token strategy of {@code .propagation(...)}. */
  DEFAULT_STRATEGY("bootstrap-default-strategy"),
  /** A named outbound token strategy of {@code .propagation(...)}; detail: the name. */
  STRATEGY("bootstrap-strategy", ":"),
  /** A JWT validator built from {@code .jwksUri(...)}. */
  JWKS("bootstrap-jwks"),
  /** Wired by {@code .securityKeys(...)}. */
  SECURITY_KEYS("bootstrap-security-keys"),
  /** The {@code .denyByDefault(...)} switch; detail: the configured value. */
  DENY_BY_DEFAULT("bootstrap-deny-by-default", "="),
  /** A policy of {@code .policies(...)} in force; detail: the policy name (SL124). */
  POLICY("bootstrap-policy", ":"),
  /**
   * A resource resolver of {@code .policies(...)} in force; detail: the resource type (SL124).
   */
  RESOURCE_RESOLVER("bootstrap-resolver", ":"),

  // ---- REST adapter --------------------------------------------------------------------------

  /** The origin guard of credentialed CORS. */
  ORIGIN_GUARD("bootstrap-origin-guard"),
  /** The session revocation check of the adapter. */
  SESSION_REVOCATION("bootstrap-session-revocation"),
  /** The CORS configuration. */
  CORS("bootstrap-cors"),
  /** A CORS configuration refused for a credentialed wildcard. */
  CORS_REFUSED_CREDENTIALED_WILDCARD("bootstrap-cors-refused-credentialed-wildcard"),
  /** The OpenAPI metadata. */
  OPENAPI_METADATA("bootstrap-openapi-metadata"),

  // ---- Vaadin adapter ------------------------------------------------------------------------

  /** The login route; detail: the route. */
  LOGIN_ROUTE("bootstrap-login-route", "="),
  /** Activated by the adapter. */
  ACTIVATED("bootstrap-activated"),
  /** The error view. */
  ERROR_VIEW("bootstrap-error-view"),
  /**
   * The route after login; detail: the route. No longer emitted since 00.87.00 (SL209): the
   * route has no reader and is reported as {@code vaadin/route-hint-not-consumed} instead.
   */
  AFTER_LOGIN("bootstrap-after-login", "="),
  /**
   * The password reset route; detail: the route. No longer emitted since 00.87.00 (SL209), as
   * {@link #AFTER_LOGIN}.
   */
  PASSWORD_RESET("bootstrap-password-reset", "="),

  // ---- standalone adapter --------------------------------------------------------------------

  /** The thread propagation of the subject; detail: the mode. */
  THREAD_PROPAGATION("bootstrap-thread-propagation", "="),
  /** The interactive login. */
  INTERACTIVE_LOGIN("bootstrap-interactive-login");

  private final String value;
  private final String detailSeparator;

  ServiceSource(String value) {
    this(value, null);
  }

  ServiceSource(String value, String detailSeparator) {
    this.value = Objects.requireNonNull(value, "value");
    this.detailSeparator = detailSeparator;
  }

  /**
   * @return the stable source value, as {@link RegisteredJCustosService#source()} carries it
   */
  public String value() {
    return value;
  }

  /**
   * @return whether the source carries a detail, see {@link #value(Object)}
   */
  public boolean takesDetail() {
    return detailSeparator != null;
  }

  /**
   * @param detail the detail, for example a strategy name or a route; non-null
   * @return the source value, its separator and the detail
   * @throws IllegalStateException when the source carries no detail - a programming error
   */
  public String value(Object detail) {
    Objects.requireNonNull(detail, "detail");
    if (detailSeparator == null) {
      throw new IllegalStateException("the source " + value + " carries no detail");
    }
    return value + detailSeparator + detail;
  }
}
