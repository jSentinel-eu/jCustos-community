package eu.jsentinel.jcustos.jwt.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.net.URI;
import java.util.Objects;

/**
 * The declarative inputs a {@link JwtValidatorFactory} needs to assemble a
 * validator: where to fetch keys ({@code jwksUri}), which algorithms to accept
 * ({@code allowList}) and what to require of the claims ({@code expectations}).
 *
 * <p>This is the seam that keeps {@code jCustos-dx} JOSE-free: the DX bootstrap
 * builds a spec from the {@code .jwt(...)} sub-builder and hands it to the
 * ServiceLoader-discovered factory, never touching a Nimbus type itself.
 *
 * <p>{@code tls13Only} asks the factory to fetch the keys over TLS 1.3 only, refusing a JWKS
 * endpoint that offers no more than TLS 1.2 (SC176, since 00.87.00). The DX bootstrap sets it
 * when {@code .algorithmProfile(AlgorithmProfile.FIPS_140_3)} is chosen, because the FIPS
 * profile admits TLS 1.3 only for the JWKS endpoint; the three-argument constructor leaves it
 * {@code false}, the JDK default (TLS 1.3 and TLS 1.2).
 *
 * @param jwksUri      the JWKS endpoint (must be absolute; https enforced by impl)
 * @param allowList    the mandatory algorithm allow-list
 * @param expectations the claim expectations
 * @param tls13Only    {@code true} to fetch the keys over TLS 1.3 only (since 00.87.00)
 * @since 00.76.00
 */
@ExperimentalJCustosApi
public record JwtValidatorSpec(
    URI jwksUri,
    AlgorithmAllowList allowList,
    ClaimExpectations expectations,
    boolean tls13Only) {

  public JwtValidatorSpec {
    Objects.requireNonNull(jwksUri, "jwksUri");
    allowList = Objects.requireNonNull(allowList, "allowList");
    expectations = Objects.requireNonNull(expectations, "expectations");
  }

  /**
   * A spec whose keys are fetched with the JDK's default protocols (TLS 1.3 and TLS 1.2), as up
   * to 00.86.00.
   *
   * @param jwksUri      the JWKS endpoint
   * @param allowList    the mandatory algorithm allow-list
   * @param expectations the claim expectations
   */
  public JwtValidatorSpec(URI jwksUri, AlgorithmAllowList allowList, ClaimExpectations expectations) {
    this(jwksUri, allowList, expectations, false);
  }
}
