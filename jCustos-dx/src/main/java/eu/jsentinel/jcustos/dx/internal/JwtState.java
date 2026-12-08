package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.jwt.api.AlgorithmAllowList;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Sub-aggregate of {@link BootstrapState} holding everything the {@code .jwt(...)}
 * sub-builder records. Internal — consumed by the adapter-DX {@code install()}
 * paths via {@code AbstractJCustosBootstrap.applyJwtConfiguration(...)}.
 *
 * @since 00.76.00
 */
public final class JwtState {

  private JwtValidator validator;
  private URI jwksUri;
  private AlgorithmProfile profile;
  private AlgorithmAllowList allowList;
  private String issuer;
  private final Set<String> audiences = new LinkedHashSet<>();
  private Duration clockSkew;
  private String tokenType;

  public JwtValidator validator() {
    return validator;
  }

  public void validator(JwtValidator v) {
    this.validator = v;
  }

  public URI jwksUri() {
    return jwksUri;
  }

  public void jwksUri(URI uri) {
    this.jwksUri = uri;
  }

  public AlgorithmProfile profile() {
    return profile;
  }

  public void profile(AlgorithmProfile p) {
    this.profile = p;
  }

  public AlgorithmAllowList allowList() {
    return allowList;
  }

  public void allowList(AlgorithmAllowList a) {
    this.allowList = a;
  }

  public String issuer() {
    return issuer;
  }

  public void issuer(String i) {
    this.issuer = i;
  }

  public Set<String> audiences() {
    return Set.copyOf(audiences);
  }

  public void addAudiences(String... values) {
    for (String v : values) {
      if (v != null) {
        audiences.add(v);
      }
    }
  }

  public Duration clockSkew() {
    return clockSkew;
  }

  public void clockSkew(Duration d) {
    this.clockSkew = d;
  }

  public String tokenType() {
    return tokenType;
  }

  public void tokenType(String t) {
    this.tokenType = t;
  }

  /**
   * SB42 (00.84.30): whether anything of the {@code .jwksUri(...)} shape has been recorded - the
   * JWKS URI, an algorithm profile or allow-list, or one of the claim expectations (issuer,
   * audience, clock skew, token type). None of these may stand beside a pre-built
   * {@code .validator(...)}: the bootstrap cannot add expectations to a finished validator, so
   * they would be dropped without a word.
   *
   * @return true if at least one field of the {@code .jwksUri(...)} shape is set
   * @since 00.84.30
   */
  public boolean hasJwksShapeSelection() {
    return !jwksShapeSelection().isEmpty();
  }

  /**
   * SB42 (00.84.30): the builder methods of the {@code .jwksUri(...)} shape whose values have been
   * recorded, in declaration order, for the messages of {@code jwt/conflicting-validator-config}
   * and {@code jwt/expectations-ignored-with-validator}.
   *
   * @return the names of the recorded fields, such as {@code .issuer(...)}; empty if none
   * @since 00.84.30
   */
  public List<String> jwksShapeSelection() {
    List<String> fields = new ArrayList<>();
    if (jwksUri != null) {
      fields.add(".jwksUri(...)");
    }
    if (profile != null) {
      fields.add(".algorithmProfile(...)");
    }
    if (allowList != null) {
      fields.add(".algorithmAllowList(...)");
    }
    if (issuer != null) {
      fields.add(".issuer(...)");
    }
    if (!audiences.isEmpty()) {
      fields.add(".audience(...)");
    }
    if (clockSkew != null) {
      fields.add(".clockSkew(...)");
    }
    if (tokenType != null) {
      fields.add(".tokenType(...)");
    }
    return List.copyOf(fields);
  }

  /** @return true if the sub-builder recorded anything (an empty {@code .jwt(j -> {})} is a no-op). */
  public boolean hasAnySelection() {
    return validator != null || hasJwksShapeSelection();
  }
}
