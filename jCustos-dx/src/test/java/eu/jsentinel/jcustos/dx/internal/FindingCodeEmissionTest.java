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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER47: the findings a real bootstrap pass emits carry the severity their {@link FindingCode}
 * names for the mode - the call sites take the gate from the enumeration and add none of their
 * own. Runs the shared configuration passes on a test subclass, in every mode.
 */
@DisplayName("ER47 - emitted bootstrap findings follow the FindingCode table in every mode")
class FindingCodeEmissionTest {

  /** Exposes the protected configuration passes. */
  static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    final List<RegisteredJCustosService> services = new ArrayList<>();
    final List<JCustosBootstrapWarning> warnings = new ArrayList<>();

    TestBootstrap run() {
      applyDenyByDefaultConfiguration(services, warnings);
      applyOAuth2Configuration(services, warnings);
      applyOidcConfiguration(services, warnings);
      return this;
    }
  }

  private static final Map<String, FindingCode> BY_CODE = Arrays.stream(FindingCode.values())
      .collect(Collectors.toMap(FindingCode::code, Function.identity()));

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  private static TestBootstrap run(JCustosBootstrapMode mode) {
    return new TestBootstrap().mode(mode)
        .oauth2(o -> o.clientId("rp")
            .tokenEndpoint(URI.create("https://idp.example/token"))
            .redirectUri(URI.create("https://app.example/oauth2/callback"))
            .scope("openid")
            .pkceRequired(false))
        .oidc(o -> o.issuer("https://idp.example/realm").clientId("rp").scope("openid")
            .requireNonce(false))
        .run();
  }

  private static Optional<Severity> severity(List<JCustosBootstrapWarning> warnings,
                                             FindingCode code) {
    return warnings.stream().filter(w -> w.code().equals(code.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  @Test
  @DisplayName("each gated finding is present with the severity of the table, or absent")
  void gatedFindingsFollowTheTable() {
    assertFalse(EndpointSecurity.devModeEnabled(), "the test must run without the dev flag");
    List<FindingCode> expected = List.of(FindingCode.AUTHORIZATION_ALLOW_BY_OMISSION,
        FindingCode.OAUTH2_PUBLIC_CLIENT_WITHOUT_PKCE, FindingCode.OAUTH2_RECORDED_NOT_WIRED,
        FindingCode.OIDC_NONCE_DISABLED, FindingCode.OIDC_RECORDED_NOT_WIRED);
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapWarning> warnings = run(mode).warnings;
      for (FindingCode code : expected) {
        assertEquals(code.severityIn(mode), severity(warnings, code),
            code + " in " + mode + ": " + warnings);
      }
    }
  }

  @Test
  @DisplayName("every emitted finding of the shared bootstrap has a FindingCode and its severity")
  void everyEmittedFindingIsKnown() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      for (JCustosBootstrapWarning warning : run(mode).warnings) {
        FindingCode code = BY_CODE.get(warning.code());
        assertTrue(code != null, "no FindingCode for " + warning.code());
        Optional<Severity> actual = Optional.of(warning.severity());
        assertTrue(actual.equals(code.severityIn(mode))
                || code.relaxedGate().map(g -> g.severityIn(mode)).filter(actual::equals)
                .isPresent(),
            warning + " in " + mode);
      }
    }
  }

  @Test
  @DisplayName("a refused endpoint is the grave form, plain http to loopback the milder one")
  void endpointFormsFollowTheGates() {
    assertFalse(EndpointSecurity.devModeEnabled(), "the test must run without the dev flag");
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap().mode(mode)
          .oauth2(o -> o.clientId("rp").tokenEndpoint(URI.create("http://idp.example/token")))
          .run().warnings;
      assertEquals(Optional.of(Severity.ERROR),
          severity(warnings, FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS), mode + ": " + warnings);
    }
  }
}
