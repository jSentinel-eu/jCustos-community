package eu.jsentinel.jcustos.jwt.impl;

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

import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;
import eu.jsentinel.jcustos.net.Tls13HttpClients;

import java.time.Instant;
import java.util.Objects;

/**
 * Nimbus-backed {@link JwtValidatorFactory}. Registered via
 * {@code @JCustosAutoService} so {@code jCustos-dx} can discover it through
 * {@link java.util.ServiceLoader} and assemble a validator from a
 * {@link JwtValidatorSpec} without ever compiling against a JOSE type.
 *
 * <p>With {@link JwtValidatorSpec#tls13Only()} the keys are fetched through a client that
 * negotiates TLS 1.3 only ({@link Tls13HttpClients}); a JWKS endpoint that offers no more than
 * TLS 1.2 is refused at the handshake and the key lookup fails (SC176, since 00.87.00). The DX
 * bootstrap asks for it with {@code .algorithmProfile(AlgorithmProfile.FIPS_140_3)}. Without it
 * the JDK default client is used (TLS 1.3 and TLS 1.2).
 *
 * @since 00.76.00
 */
@JCustosAutoService(JwtValidatorFactory.class)
public final class NimbusJwtValidatorFactory implements JwtValidatorFactory {

  /** ServiceLoader requires a public no-arg constructor. */
  public NimbusJwtValidatorFactory() {
  }

  @Override
  public JwtValidator create(JwtValidatorSpec spec) {
    Objects.requireNonNull(spec, "spec");
    HttpJwksClient keys = spec.tls13Only()
        ? new HttpJwksClient(spec.jwksUri(), Tls13HttpClients.newClient(), Instant::now)
        : new HttpJwksClient(spec.jwksUri());
    return new NimbusJwtValidator(spec.allowList(), keys, spec.expectations());
  }
}
