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
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * The stable codes of the security-key findings of {@code .securityKeys(...)} and of
 * {@link WebAuthnDiagnosticContributor} (Architecture-WebAuthn 2.4 of 00.86.00, work package
 * S9).
 *
 * <p>Severity by mode - {@code STRICT} refuses to start on every {@code ERROR}:</p>
 * <table>
 *   <caption>Severity of the security-key findings</caption>
 *   <tr><th>Code</th><th>STRICT</th><th>PRODUCTION</th><th>COMMUNITY_DEFAULTS</th>
 *       <th>DEVELOPMENT</th></tr>
 *   <tr><td>{@value #RP_ID_ORIGIN_MISMATCH}, {@value #INVALID_ORIGIN},
 *       {@value #INVALID_RP_ID}, {@value #POLICY_CONFLICT} (and {@code totp/policy-conflict}),
 *       {@value #ATTESTED_HARDWARE_WITHOUT_TRUST_ANCHOR}</td>
 *       <td>ERROR</td><td>ERROR</td><td>WARNING</td><td>WARNING</td></tr>
 *   <tr><td>{@value #INSECURE_ORIGIN} - plain HTTP other than to a loopback host with
 *       {@code -Djcustos.dev=true}</td><td>ERROR</td><td>ERROR</td><td>ERROR</td>
 *       <td>WARNING</td></tr>
 *   <tr><td>{@value #INSECURE_ORIGIN} - plain HTTP to a loopback host with
 *       {@code -Djcustos.dev=true}</td><td>ERROR</td><td>ERROR</td><td>ERROR</td>
 *       <td>INFO</td></tr>
 *   <tr><td>{@value #SIGN_IN_GATE_ALLOW_ALL}, {@value #REQUIRED_ROLE_WITHOUT_ALLOWLIST},
 *       {@value #NO_VERSION_STORE}, {@value #CONFIG_KEY_INVALID},
 *       {@value #CONFIG_KEYS_IGNORED}</td>
 *       <td>ERROR</td><td>WARNING</td><td>WARNING</td><td>WARNING</td></tr>
 *   <tr><td>{@value #IN_MEMORY_STORE}</td><td>ERROR</td><td>WARNING</td><td>INFO</td>
 *       <td>INFO</td></tr>
 *   <tr><td>{@value #MDS_STALE}, {@value #REQUIRING_ROLE_IMPLIED},
 *       {@value #WITHHOLDING_WITHOUT_ASSURANCE}, {@value #ASSURANCE_CLEANUP_NOT_INSTALLED}
 *       (INFO until RF02)</td>
 *       <td>WARNING</td><td>WARNING</td><td>WARNING</td><td>WARNING</td></tr>
 *   <tr><td>{@value #REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER}</td>
 *       <td>INFO</td><td>INFO</td><td>INFO</td><td>INFO</td></tr>
 * </table>
 *
 * <p>SL120 (since 00.87.00): a bootstrap without {@code .mode(...)} runs as
 * {@code COMMUNITY_DEFAULTS}, which no longer honours the development switch -
 * {@value #INSECURE_ORIGIN} is an ERROR there, as in {@code PRODUCTION}.</p>
 *
 * <p>{@value #CONFIG_KEYS_IGNORED} refuses {@code STRICT} like the other inert configuration
 * ({@code dx/*-recorded-not-wired}, JS-SEC-055): a step-up age or an RP ID set by the operator
 * that the bundle does not run with has no effect.</p>
 *
 * <p>{@value #WITHHOLDING_NOT_IN_EFFECT} is found only by {@link WebAuthnDiagnosticContributor}
 * when the diagnostics run: after {@code install()}, the registered authorization service was
 * replaced by one without the role withholding. The diagnostics report every finding without
 * a severity.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SecurityKeyDiagnosticCodes {

  /** An origin whose host is neither the RP ID nor a subdomain of it. */
  public static final String RP_ID_ORIGIN_MISMATCH = "webauthn/rp-id-origin-mismatch";

  /** An origin over plain HTTP; browsers and jCustos accept it only on a loopback host. */
  public static final String INSECURE_ORIGIN = "webauthn/insecure-origin";

  /** An origin that is not {@code scheme://host[:port]}. */
  public static final String INVALID_ORIGIN = "webauthn/invalid-origin";

  /** An RP ID that is not a lower-case domain name. */
  public static final String INVALID_RP_ID = "webauthn/invalid-rp-id";

  /** Keys, account states, TOTP credentials or recovery codes kept in memory only - lost with the process. */
  public static final String IN_MEMORY_STORE = "webauthn/in-memory-store";

  /** A role with a hardware requirement whose key class names no AAGUID allow list. */
  public static final String REQUIRED_ROLE_WITHOUT_ALLOWLIST =
      "webauthn/required-role-without-allowlist";

  /** Rules that cannot be merged (Architecture 4.2); TOTP conflicts use {@code totp/policy-conflict}. */
  public static final String POLICY_CONFLICT = "webauthn/policy-conflict";

  /** No account-aware {@code SubjectSignInGate}: the administrative lock misses the key path. */
  public static final String SIGN_IN_GATE_ALLOW_ALL = "webauthn/sign-in-gate-allow-all";

  /** A rule consults the FIDO Metadata Service, but no current BLOB is loaded. */
  public static final String MDS_STALE = "webauthn/mds-stale";

  /** A rule with attested hardware while the ceremony service holds no trust anchor. */
  public static final String ATTESTED_HARDWARE_WITHOUT_TRUST_ANCHOR =
      "webauthn/attested-hardware-without-trust-anchor";

  /**
   * A role with a requirement is implied by another role: the implying role is withheld as well
   * until the account meets the rule (decision S5c-D2, recommendation b).
   */
  public static final String REQUIRING_ROLE_IMPLIED = "webauthn/requiring-role-implied";

  /** Configuration keys are set, but the bundle runs with other values; the keys have no effect. */
  public static final String CONFIG_KEYS_IGNORED = "webauthn/config-keys-ignored";

  /** A configuration key is set to a value that cannot be read or is out of range. */
  public static final String CONFIG_KEY_INVALID = "webauthn/config-key-invalid";

  /** No {@code JCustosVersionStore}: a role change does not end the subject's sessions. */
  public static final String NO_VERSION_STORE = "webauthn/no-version-store";

  /** Role withholding without a source of the session assurance: requiring roles never apply. */
  public static final String WITHHOLDING_WITHOUT_ASSURANCE =
      "webauthn/withholding-without-assurance";

  /**
   * A role has a security-key requirement, but the bundle has no {@code JCustosNotificationSender}:
   * the account learns of a new key, a used recovery code or a suspended key only through the
   * audit trail (open point 16, a hint).
   */
  public static final String REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER =
      "webauthn/requiring-role-without-notification-sender";

  /**
   * A role has a security-key requirement, but the registered authorization service does not
   * withhold it: it was replaced after {@code install()} or registered later.
   */
  public static final String WITHHOLDING_NOT_IN_EFFECT = "webauthn/withholding-not-in-effect";

  /**
   * Vaadin: the session-destroy cleanup of the assurance store is not installed yet; the
   * assurances of ended sessions stay in the bounded store until they age out. A WARNING since
   * the exit review of 00.86.00 (RF02).
   */
  public static final String ASSURANCE_CLEANUP_NOT_INSTALLED =
      "webauthn/assurance-cleanup-not-installed";

  private SecurityKeyDiagnosticCodes() {
    throw new AssertionError("no instances");
  }
}
