package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.dx.bootstrap.JwtBootstrap;
import eu.jsentinel.jcustos.jwt.api.AlgorithmAllowList;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * Default {@link JwtBootstrap} that records the chain into a {@link JwtState}.
 * Mutually-exclusive configurations raise here, at configuration time, rather
 * than being deferred — matching the {@code RecordingPropagationBootstrap}
 * pattern.
 *
 * <p>SB42 (00.84.30): a pre-built {@link #validator(JwtValidator)} excludes every
 * method of the {@code .jwksUri(...)} shape - not only {@code .jwksUri(...)}, but also
 * the algorithm selection and the claim expectations ({@code .issuer}, {@code .audience},
 * {@code .clockSkew}, {@code .tokenType}). The bootstrap cannot add expectations to a
 * finished validator; until 00.84.30 they were recorded and then dropped without a
 * finding. Both orders raise {@code jwt/conflicting-validator-config}, also across
 * several {@code .jwt(...)} calls on the same builder, since they share one state.
 *
 * @since 00.76.00
 */
public final class RecordingJwtBootstrap implements JwtBootstrap {

  /** Code of the configuration error for a validator mixed with the {@code .jwksUri(...)} shape. */
  static final String CONFLICTING_VALIDATOR_CONFIG = "jwt/conflicting-validator-config";

  private final JwtState state;

  public RecordingJwtBootstrap(JwtState state) {
    this.state = Objects.requireNonNull(state, "state");
  }

  @Override
  public JwtBootstrap validator(JwtValidator validator) {
    Objects.requireNonNull(validator, "validator");
    List<String> recorded = state.jwksShapeSelection();
    if (!recorded.isEmpty()) {
      throw new IllegalStateException(CONFLICTING_VALIDATOR_CONFIG + ": "
          + String.join(", ", recorded) + " already set; .validator(...) excludes them. "
          + "Either move these expectations into the pre-built validator (its ClaimExpectations "
          + "/ the JwtValidatorSpec it is built from) and drop them here, or drop "
          + ".validator(...) and use the .jwksUri(...) shape.");
    }
    state.validator(validator);
    return this;
  }

  @Override
  public JwtBootstrap jwksUri(URI jwksUri) {
    Objects.requireNonNull(jwksUri, "jwksUri");
    rejectBesideValidator(".jwksUri(...)");
    state.jwksUri(jwksUri);
    return this;
  }

  @Override
  public JwtBootstrap algorithmProfile(AlgorithmProfile profile) {
    Objects.requireNonNull(profile, "profile");
    rejectBesideValidator(".algorithmProfile(...)");
    if (state.allowList() != null) {
      throw new IllegalStateException("jwt/conflicting-algorithm-config: .algorithmAllowList(...) "
          + "already set; remove either it or .algorithmProfile(...) — pick one.");
    }
    state.profile(profile);
    return this;
  }

  @Override
  public JwtBootstrap algorithmAllowList(AlgorithmAllowList allowList) {
    Objects.requireNonNull(allowList, "allowList");
    rejectBesideValidator(".algorithmAllowList(...)");
    if (state.profile() != null) {
      throw new IllegalStateException("jwt/conflicting-algorithm-config: .algorithmProfile(...) "
          + "already set; remove either it or .algorithmAllowList(...) — pick one.");
    }
    state.allowList(allowList);
    return this;
  }

  @Override
  public JwtBootstrap issuer(String expectedIssuer) {
    Objects.requireNonNull(expectedIssuer, "expectedIssuer");
    rejectBesideValidator(".issuer(...)");
    state.issuer(expectedIssuer);
    return this;
  }

  @Override
  public JwtBootstrap audience(String... acceptedAudiences) {
    Objects.requireNonNull(acceptedAudiences, "acceptedAudiences");
    rejectBesideValidator(".audience(...)");
    state.addAudiences(acceptedAudiences);
    return this;
  }

  @Override
  public JwtBootstrap clockSkew(Duration leeway) {
    Objects.requireNonNull(leeway, "leeway");
    rejectBesideValidator(".clockSkew(...)");
    // SL184: refuse an excessive leeway at configuration time, before install() builds the
    // validator - the policy's own bound, so both places cannot drift apart
    new ClockSkewPolicy(leeway);
    state.clockSkew(leeway);
    return this;
  }

  @Override
  public JwtBootstrap tokenType(String tokenType) {
    Objects.requireNonNull(tokenType, "tokenType");
    rejectBesideValidator(".tokenType(...)");
    state.tokenType(tokenType);
    return this;
  }

  /**
   * SB42: refuses a method of the {@code .jwksUri(...)} shape once a pre-built validator is
   * recorded, since the bootstrap would drop its value.
   */
  private void rejectBesideValidator(String method) {
    if (state.validator() != null) {
      throw new IllegalStateException(CONFLICTING_VALIDATOR_CONFIG + ": .validator(...) already "
          + "set; " + method + " cannot be applied to a pre-built validator. Either move this "
          + "expectation into the validator (its ClaimExpectations / the JwtValidatorSpec it is "
          + "built from) and drop " + method + ", or drop .validator(...) and use the "
          + ".jwksUri(...) shape.");
    }
  }
}
