package eu.jsentinel.jcustos.demo.skill.vaadin.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;

/**
 * {@link BackendGateway} over {@link HttpClient}.
 *
 * <p>Note what this class does <em>not</em> do: it never touches the
 * Vaadin session and never spells out {@code "Bearer " + token}. The
 * outbound header arrives through {@link OutboundHeaderContext}, bound
 * by the propagation strategy that the bootstrap configured. Swapping
 * pass-through for token exchange is therefore a bootstrap change, not
 * a change here. The one call with an explicit header is
 * {@link #revoke(HeaderValue)} for a session that ends without a
 * sign-out (SB79); {@link RestBackendClient#revoke(String)} builds that
 * header from the token the session still holds.
 */
final class HttpBackendGateway implements BackendGateway {

  /** Request timeout of the backend logout; a sign-out never waits longer for the backend. */
  static final Duration LOGOUT_TIMEOUT = Duration.ofSeconds(5);

  private static final String LOGOUT_PATH = "/api/auth/logout";

  private static final HttpClient CLIENT = HttpClient.newBuilder()
      .connectTimeout(Duration.ofSeconds(5))
      .build();

  @Override
  public Optional<String> whoami() {
    HttpRequest.Builder builder = HttpRequest.newBuilder()
        .uri(URI.create(RestBackendClient.backendBaseUri() + "/api/whoami"))
        .GET()
        .timeout(Duration.ofSeconds(10));
    if (!applyPropagatedHeader(builder)) {
      return Optional.empty();
    }
    try {
      HttpResponse<String> response =
          CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != HttpStatus.OK.code()) {
        return Optional.empty();
      }
      return Optional.of(response.body());
    } catch (Exception e) {
      return Optional.empty();
    }
  }

  /**
   * Revokes the propagated token at the backend. Best-effort, see
   * {@link #revoke(HeaderValue)}; without a bound header there is nothing to revoke.
   */
  @Override
  public void logout() {
    Optional<HeaderValue> header = OutboundHeaderContext.current();
    if (header.isEmpty()) {
      return;
    }
    revoke(header.get());
  }

  /**
   * {@code POST /api/auth/logout} with {@code authorization} as credential header (SB79,
   * CWE-613). Used by {@link #logout()} with the propagated header, and by
   * {@link RestBackendClient#revoke(String)} for a session that ends without a sign-out,
   * where no propagation context exists.
   *
   * <p>Best-effort and never thrown, so that a failed revocation never blocks the local
   * logout: a transport failure, a timeout or an answer other than {@code 200} is logged as
   * a warning - never with the header value - and the token then stays valid at the backend
   * until it expires. An interrupt leaves the thread's interrupt flag set.
   *
   * @param authorization the credential header of the token to revoke
   */
  static void revoke(HeaderValue authorization) {
    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(RestBackendClient.backendBaseUri() + LOGOUT_PATH))
        .header(authorization.name(), authorization.value())
        .POST(HttpRequest.BodyPublishers.noBody())
        .timeout(LOGOUT_TIMEOUT)
        .build();
    try {
      HttpResponse<Void> response = CLIENT.send(request, HttpResponse.BodyHandlers.discarding());
      if (response.statusCode() != HttpStatus.OK.code()) {
        HasLogger.staticLogger().warn("Backend logout answered {}; the token may stay valid "
            + "at the backend until it expires", response.statusCode());
      }
    } catch (IOException transportFailure) {
      HasLogger.staticLogger().warn("Backend logout could not be carried out ({}); the token "
          + "stays valid at the backend until it expires", transportFailure.getClass().getName());
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      HasLogger.staticLogger().warn("Backend logout was interrupted; the token stays valid "
          + "at the backend until it expires");
    }
  }

  /**
   * Copies the header the strategy bound for this call onto the request.
   *
   * @return {@code false} when no header was bound, meaning there is no
   *         usable credential and the call should be skipped
   */
  private static boolean applyPropagatedHeader(HttpRequest.Builder builder) {
    Optional<HeaderValue> header = OutboundHeaderContext.current();
    if (header.isEmpty()) {
      return false;
    }
    builder.header(header.get().name(), header.get().value());
    return true;
  }
}
