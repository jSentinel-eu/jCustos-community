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

import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * The inputs of {@link SecurityKeyChecks} that {@code .securityKeys(...)} was configured with -
 * known roles, configuration-key source and clock - published by {@code install()} together
 * with the registered bundle, so {@code WebAuthnDiagnosticContributor} judges with the same
 * inputs as the bootstrap (00.86.00, S9).
 *
 * <p>The inputs count only for the bundle they were published with: after
 * {@code JCustosServiceResolver.resetAll()} or a bundle registered by other means, the
 * contributor falls back to the defaults.</p>
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.86.00
 */
public final class SecurityKeyCheckInputs {

  private static volatile Snapshot current;

  private SecurityKeyCheckInputs() {
    throw new AssertionError("no instances");
  }

  /**
   * The inputs of one {@code install()}.
   *
   * @param bundle     the bundle registered by that {@code install()}; non-null
   * @param knownRoles the known roles of the sub-builder; non-null
   * @param keys       the configuration-key source; non-null
   * @param clock      the clock; non-null
   * @param assuranceSourceMissing whether the adapter's runtime source of the session assurance
   *                   is missing, asked whenever the diagnostics run (SC014, since 00.87.00);
   *                   non-null
   */
  public record Snapshot(WebAuthnServices bundle, Set<RoleName> knownRoles,
                         WebAuthnConfigurationKeys keys, Clock clock,
                         BooleanSupplier assuranceSourceMissing) {

    /**
     * The answer of a source that cannot go missing at runtime: an explicit
     * {@code .currentAssurance(...)}, the Vaadin adapter, or no source at all - which
     * {@code install()} reports itself.
     *
     * @since 00.87.00
     */
    public static final BooleanSupplier SOURCE_PRESENT = () -> false;

    /** Validates the components. */
    public Snapshot {
      Objects.requireNonNull(bundle, "bundle");
      knownRoles = Set.copyOf(Objects.requireNonNull(knownRoles, "knownRoles"));
      Objects.requireNonNull(keys, "keys");
      Objects.requireNonNull(clock, "clock");
      Objects.requireNonNull(assuranceSourceMissing, "assuranceSourceMissing");
    }

    /**
     * Inputs without a runtime source to check.
     *
     * @param bundle     as in the canonical constructor
     * @param knownRoles as in the canonical constructor
     * @param keys       as in the canonical constructor
     * @param clock      as in the canonical constructor
     */
    public Snapshot(WebAuthnServices bundle, Set<RoleName> knownRoles,
                    WebAuthnConfigurationKeys keys, Clock clock) {
      this(bundle, knownRoles, keys, clock, SOURCE_PRESENT);
    }
  }

  /**
   * Publishes the inputs of an {@code install()}.
   *
   * @param snapshot the inputs; non-null
   */
  public static void publish(Snapshot snapshot) {
    current = Objects.requireNonNull(snapshot, "snapshot");
  }

  /**
   * @param registered the bundle registered now; non-null
   * @return the inputs published with exactly this bundle, or empty
   */
  public static Optional<Snapshot> forBundle(WebAuthnServices registered) {
    Objects.requireNonNull(registered, "registered");
    Snapshot snapshot = current;
    return snapshot != null && snapshot.bundle() == registered
        ? Optional.of(snapshot)
        : Optional.empty();
  }

  /**
   * ER46: the inputs published last, whichever bundle they belong to, so a refused
   * {@code install()} can put them back.
   *
   * @return the published inputs, or empty
   * @since 00.87.00
   */
  static Optional<Snapshot> current() {
    return Optional.ofNullable(current);
  }

  /** Forgets the published inputs; for tests and the rollback of a refused {@code install()}. */
  public static void reset() {
    current = null;
  }
}
