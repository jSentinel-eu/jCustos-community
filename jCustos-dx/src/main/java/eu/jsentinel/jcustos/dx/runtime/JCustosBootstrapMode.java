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
package eu.jsentinel.jcustos.dx.runtime;

/**
 * Operational mode of the fluent bootstrap.
 *
 * <ul>
 *   <li>{@link #COMMUNITY_DEFAULTS} – the default mode, in force when
 *       {@code .mode(...)} is never called. It reports deviations from the
 *       secure defaults - deny-by-default switched off, a plain-{@code http}
 *       endpoint admitted by the development switch, a public OAuth2 client
 *       without PKCE, OIDC without nonce - as {@code PRODUCTION} does, but
 *       never refuses the start. Since 00.87.00 (SL120) the defaulted mode
 *       itself is the WARNING {@code bootstrap/mode-defaulted}; until then
 *       this mode answered like {@code DEVELOPMENT} and reported
 *       allow-by-omission not at all.</li>
 *   <li>{@link #DEVELOPMENT} – the explicitly lenient mode for local
 *       development: verbose diagnostics, safe in-memory defaults are
 *       explicitly allowed, and deviations from the secure defaults are
 *       only INFO.</li>
 *   <li>{@link #PRODUCTION} – all critical SPIs must be set; missing ones
 *       are recorded as findings on the {@link JCustosRuntime}, and the
 *       application still starts.</li>
 *   <li>{@link #STRICT} – any missing critical SPI is rejected via
 *       {@code JCustosBootstrapException}.</li>
 * </ul>
 * <p>In every mode {@code install()} also logs each finding on the level of
 * its severity (ERROR, WARN, DEBUG for INFO) and a summary line, a refused
 * start before the exception leaves it (SL215, since 00.87.00). Until
 * 00.87.00 the findings reached only the returned runtime.
 *
 * @since 00.72.00
 * @apiNote V00.73 — promoted to stable. Enum constants added in a
 *          future release would not break source compatibility.
 */
public enum JCustosBootstrapMode {
  COMMUNITY_DEFAULTS,
  DEVELOPMENT,
  PRODUCTION,
  STRICT
}
