package eu.jsentinel.jcustos.jwt.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * SPI that assembles a {@link JwtValidator} from a {@link JwtValidatorSpec}. The
 * Nimbus-backed implementation lives in {@code jCustos-jwt} and registers via
 * {@link java.util.ServiceLoader}; {@code jCustos-dx} discovers it at bootstrap
 * time so the DX layer never compiles against a JOSE library.
 *
 * <p>SC100 (since 00.87.00): the factory builds the trust anchor for inbound tokens, so the DX
 * bootstrap never picks one by class-path order. Exactly one provider must be visible: two or
 * more are the bootstrap ERROR {@code jwt/factory-ambiguous}, a registration that cannot be
 * loaded the ERROR {@code jwt/factory-unloadable}, and in both cases no validator is installed.
 * Where a second implementation is needed, build the validator yourself and pass it through
 * {@code .jwt(j -> j.validator(...))}.
 *
 * @since 00.76.00
 */
@ExperimentalJCustosApi
public interface JwtValidatorFactory {

  /**
   * @param spec the declarative validator configuration
   * @return a ready-to-use validator
   */
  JwtValidator create(JwtValidatorSpec spec);
}
