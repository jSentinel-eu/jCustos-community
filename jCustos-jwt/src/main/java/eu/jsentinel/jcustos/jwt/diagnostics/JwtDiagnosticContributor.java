package eu.jsentinel.jcustos.jwt.diagnostics;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticContributor;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.jwt.api.JwtSigner;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;

/**
 * V00.76 JWT diagnostics. Surfaces a warning when {@code .jwt(...)} was never
 * wired (no {@link JwtValidator} registered). Reads only the core resolver SPI —
 * no JOSE types — so it stays side-effect-free and JOSE-agnostic.
 *
 * <p>SC076 (since 00.87.00): reports {@value #SIGNER_AMBIGUOUS_CODE} when more than one
 * {@link JwtSigner} provider is visible to the thread context class loader, naming them. The
 * {@code private_key_jwt} form-{@code POST} refuses that situation at the first use; the finding
 * shows it before. Providers are counted by class name and never instantiated.
 *
 * @since 00.76.00
 */
@JCustosAutoService(DiagnosticContributor.class)
public final class JwtDiagnosticContributor implements DiagnosticContributor {

  /**
   * SC076: more than one {@link JwtSigner} provider is visible. The same code as the
   * package-private {@code JwtSigners.AMBIGUOUS_CODE} of {@code jCustos-core}, which is not
   * reachable from here; {@code JwtSignerResolutionTest.diagnosticCodeMatchesProducerCode} pins
   * the two to each other.
   */
  private static final String SIGNER_AMBIGUOUS_CODE = "oauth2/jwt-signer-ambiguous";

  /** ServiceLoader requires a public no-arg constructor. */
  public JwtDiagnosticContributor() {
  }

  @Override
  public String id() {
    return "jwt";
  }

  @Override
  public void contribute(DiagnosticReportBuilder builder) {
    try {
      Optional<JwtValidator> validator = JCustosServiceResolver.findJwtValidator();
      if (validator.isEmpty()) {
        builder.addWarning(new ServiceWarning(
            "jwt/no-validator",
            "No JwtValidator is registered.",
            "Configure one via .jwt(j -> j.jwksUri(...).algorithmProfile(...)) "
                + "or .jwt(j -> j.validator(...))."));
      }
      Set<String> signers = visibleSigners();
      if (signers.size() > 1) {
        builder.addWarning(new ServiceWarning(SIGNER_AMBIGUOUS_CODE,
            signers.size() + " JwtSigner providers are visible (" + String.join(", ", signers)
                + "); private_key_jwt refuses to choose one.",
            "Register exactly one implementation to avoid classpath-order dependent "
                + "security behavior."));
      }
    } catch (RuntimeException | ServiceConfigurationError e) {
      builder.addWarning(new ServiceWarning(
          "jwt/rule-failed",
          "JWT diagnostic failed: " + e.getClass().getSimpleName(),
          "Inspect JCustosServiceResolver state."));
    }
  }

  /** The class names of the visible {@link JwtSigner} providers, none of them instantiated. */
  private static Set<String> visibleSigners() {
    Set<String> names = new LinkedHashSet<>();
    ServiceLoader.load(JwtSigner.class).stream().forEach(p -> names.add(p.type().getName()));
    return names;
  }
}
