/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.DeviceAuthorizationClient;
import eu.jsentinel.jcustos.oauth2.api.DeviceAuthorizationResponse;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost;
import eu.jsentinel.jcustos.oauth2.internal.OAuth2Json;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * RFC 8628 §3.1/§3.2 device-authorization endpoint over JDK {@link HttpClient}
 * (V00.77): exchanges scopes for a {@code device_code} + {@code user_code}. The
 * absolute {@code expiresAt} is derived from {@code expires_in} against the
 * injected clock; a missing {@code interval} defaults per RFC 8628.
 *
 * <p>ER32 (CWE-20, CWE-319, CWE-755, since 00.87.00): {@code verification_uri} and
 * {@code verification_uri_complete} - the addresses the user is sent to - must be valid URIs
 * that {@link EndpointSecurity#requireHttps(URI, String)} accepts. A value that is no valid URI,
 * or that names a plain-{@code http} or relative address, makes
 * {@link #requestDeviceCode(Set)} return {@link OAuth2Error.MalformedResponse} naming the
 * member; until 00.86.00 the former escaped as an {@link IllegalArgumentException} and the
 * latter was handed to the user. The failure message names the member only, never its value.
 *
 * <p>SL191 (CWE-190, CWE-248, since 00.87.00): {@code expires_in} and {@code interval} must lie
 * in {@code [0, BoundedJson.MAX_LIFETIME_SECONDS]} (ten years); a value outside that range is an
 * {@link OAuth2Error.MalformedResponse} naming the member, never its value. Up to 00.86.00 an
 * {@code expires_in} near {@link Long#MAX_VALUE} escaped as an {@link ArithmeticException} or
 * {@link java.time.DateTimeException}, a negative one gave a device code that had already expired,
 * and a negative {@code interval} escaped as an {@link IllegalArgumentException}.
 */
public final class HttpDeviceAuthorizationClient implements DeviceAuthorizationClient {

  private static final String CODE = "oauth2/device-authorization-endpoint";
  private static final String VERIFICATION_URI = "verification_uri";
  private static final String VERIFICATION_URI_COMPLETE = "verification_uri_complete";
  private static final String EXPIRES_IN = "expires_in";
  private static final String INTERVAL = "interval";
  private static final String OUT_OF_RANGE_SUFFIX = " out of range in device-authorization response";
  /** Lifetime of the device code when the server omits {@code expires_in}. */
  private static final long DEFAULT_EXPIRES_IN_SECONDS = 600L;

  private final HttpClient http;
  private final URI endpoint;
  private final ClientAuthentication clientAuthentication;
  private final Supplier<Instant> clock;

  public HttpDeviceAuthorizationClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication) {
    this(http, endpoint, clientAuthentication, Instant::now);
  }

  public HttpDeviceAuthorizationClient(HttpClient http, URI endpoint,
      ClientAuthentication clientAuthentication, Supplier<Instant> clock) {
    this.http = Objects.requireNonNull(http, "http");
    this.endpoint = EndpointSecurity.requireHttps(Objects.requireNonNull(endpoint, "endpoint"), CODE);
    this.clientAuthentication = Objects.requireNonNull(clientAuthentication, "clientAuthentication");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  @Override
  public Result<DeviceAuthorizationResponse, OAuth2Error> requestDeviceCode(Set<String> scopes) {
    Map<String, String> form = new LinkedHashMap<>();
    if (scopes != null && !scopes.isEmpty()) {
      form.put("scope", String.join(" ", scopes));
    }
    return OAuth2FormPost.post(http, endpoint, form, clientAuthentication).flatMap(outcome -> {
      if (outcome.status() < HttpStatus.OK.code()
          || outcome.status() >= HttpStatus.MULTIPLE_CHOICES.code()) {
        return OAuth2Json.string(outcome.body(), "error")
            .<Result<DeviceAuthorizationResponse, OAuth2Error>>map(
                e -> Result.failure(new OAuth2Error.ProtocolError(e)))
            .orElseGet(() -> Result.failure(new OAuth2Error.EndpointError(outcome.status())));
      }
      return parse(outcome.body());
    });
  }

  private Result<DeviceAuthorizationResponse, OAuth2Error> parse(String body) {
    // JS-SEC-098: read the body once; a body that is no well-formed JSON object lacks every field.
    Map<String, Object> json = OAuth2Json.object(body).orElse(Map.of());
    String deviceCode = OAuth2Json.string(json, "device_code").orElse(null);
    String userCode = OAuth2Json.string(json, "user_code").orElse(null);
    String verificationUri = OAuth2Json.string(json, VERIFICATION_URI).orElse(null);
    if (deviceCode == null || userCode == null || verificationUri == null) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "device-authorization response missing device_code/user_code/verification_uri"));
    }
    Result<URI, OAuth2Error> verification = verificationAddress(VERIFICATION_URI, verificationUri);
    if (verification.isFailure()) {
      return Result.failure(verification.fold(ignored -> null, error -> error));
    }
    Optional<String> completeValue = OAuth2Json.string(json, VERIFICATION_URI_COMPLETE);
    Optional<URI> complete = Optional.empty();
    if (completeValue.isPresent()) {
      Result<URI, OAuth2Error> checked =
          verificationAddress(VERIFICATION_URI_COMPLETE, completeValue.get());
      if (checked.isFailure()) {
        return Result.failure(checked.fold(ignored -> null, error -> error));
      }
      complete = Optional.of(checked.getOrThrow());
    }
    // SL191 (CWE-190, CWE-248): both lifetimes are bounded before they reach the clock arithmetic
    // and the record. Up to 00.86.00 an expires_in near Long.MAX_VALUE threw an
    // ArithmeticException or DateTimeException out of requestDeviceCode, a negative one gave an
    // expiry in the past, and a negative interval threw an IllegalArgumentException.
    Result<Optional<Long>, String> lifetime = OAuth2Json.lifetimeSeconds(json, EXPIRES_IN);
    if (lifetime.isFailure()) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          EXPIRES_IN + OUT_OF_RANGE_SUFFIX));
    }
    Result<Optional<Long>, String> pollInterval = OAuth2Json.lifetimeSeconds(json, INTERVAL);
    if (pollInterval.isFailure()) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          INTERVAL + OUT_OF_RANGE_SUFFIX));
    }
    long interval = pollInterval.getOrThrow()
        .orElse(DeviceAuthorizationResponse.DEFAULT_INTERVAL_SECONDS);
    Instant expiresAt = clock.get().plusSeconds(
        lifetime.getOrThrow().orElse(DEFAULT_EXPIRES_IN_SECONDS));
    return Result.success(new DeviceAuthorizationResponse(
        deviceCode, userCode, verification.getOrThrow(), complete,
        expiresAt, interval));
  }

  /**
   * ER32: {@code value} of the member {@code key} as a URI that
   * {@link EndpointSecurity#requireHttps(URI, String)} accepts; a failure otherwise. The failure
   * names the member, not the value.
   */
  private static Result<URI, OAuth2Error> verificationAddress(String key, String value) {
    URI uri;
    try {
      uri = new URI(value);
    } catch (URISyntaxException invalid) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "invalid " + key + " in device-authorization response"));
    }
    try {
      EndpointSecurity.requireHttps(uri, CODE);
    } catch (IllegalArgumentException notHttps) {
      return Result.failure(new OAuth2Error.MalformedResponse(
          "non-https " + key + " in device-authorization response"));
    }
    return Result.success(uri);
  }
}
