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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateService;
import eu.jsentinel.jcustos.bootstrap.BootstrapStatus;
import eu.jsentinel.jcustos.bootstrap.CreateInitialAdminCommand;
import eu.jsentinel.jcustos.bootstrap.InitialAdminBootstrapService;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.BodyRestRequest;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.rest.BootstrapRestStatusMapper;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * REST handlers for {@code /api/bootstrap/*}.
 * <p>
 * The handlers never log the bootstrap token, never echo it in responses,
 * and never put it in error messages. The security decision lives in
 * {@link InitialAdminBootstrapService}; the handlers translate the result
 * to an HTTP status via {@link BootstrapRestStatusMapper}.
 * <p>
 * Both handlers are reachable without a subject and carry {@link PublicRoute}, so the start-up
 * check of deny-by-default recognises them as public on purpose (SL074).
 */
public final class DemoBootstrapHandlers {

  private static final BootstrapRestStatusMapper STATUS_MAPPER = new BootstrapRestStatusMapper();

  /**
   * Prefix of the pseudo-username used as the throttling key for the bootstrap endpoint, and
   * the shared key of every request whose client address is unknown.
   * <p>
   * The bootstrap flow does not have a real authenticating subject yet, but
   * {@link eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy} counts per user name as
   * well as per (user name, address). With one fixed name for every client that second counter
   * was a single bucket for the whole process: three wrong tokens from any address locked the
   * creation of the first administrator for every client, the one with the right token
   * included (SC114, CWE-645). The key is therefore {@link #throttleKey(String)}: this prefix
   * and the resolved client address.
   */
  static final String BOOTSTRAP_THROTTLE_KEY = "__bootstrap__";

  /** Separates {@link #BOOTSTRAP_THROTTLE_KEY} from the client address in the throttling key. */
  static final String THROTTLE_KEY_SEPARATOR = "|";

  private final BootstrapStateService stateService;
  private final InitialAdminBootstrapService bootstrapService;
  private final LoginAttemptPolicy bootstrapAttemptPolicy;

  public DemoBootstrapHandlers(
      BootstrapStateService stateService,
      InitialAdminBootstrapService bootstrapService) {
    this(stateService, bootstrapService, NoopLoginAttemptPolicy.INSTANCE);
  }

  public DemoBootstrapHandlers(
      BootstrapStateService stateService,
      InitialAdminBootstrapService bootstrapService,
      LoginAttemptPolicy bootstrapAttemptPolicy) {
    this.stateService = stateService;
    this.bootstrapService = bootstrapService;
    this.bootstrapAttemptPolicy = Objects.requireNonNull(
        bootstrapAttemptPolicy, "bootstrapAttemptPolicy");
  }

  @PublicRoute
  public void status(RestRequest request, RestResponse response) {
    BootstrapStatus snapshot = BootstrapStatus.from(stateService);
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("bootstrapRequired", snapshot.bootstrapRequired());
    payload.put("mode", snapshot.mode().name());
    response.status(HttpStatus.OK);
    response.body(DemoJson.encode(payload));
  }

  /**
   * The pseudo-username under which the bootstrap throttle counts an attempt from
   * {@code clientAddress} (SC114, CWE-645): {@link #BOOTSTRAP_THROTTLE_KEY}, the separator and
   * the address, so both counters of the policy - per user name and per (user name, address) -
   * are bound to the client. A wrong token from one address no longer counts against another.
   * Without a known address the key falls back to {@link #BOOTSTRAP_THROTTLE_KEY} alone, a
   * bucket all such requests share (fail-closed).
   * <p>
   * Behind a trusted proxy the forwarded address is the key. With
   * {@code -Djcustos.demo.rest.trusted-proxies=127.0.0.1} every local process chooses that
   * address itself and can step round the per-address counter; with a 256-bit token that only
   * affects guessing, which is hopeless anyway, not the lockout of others. Without a trusted
   * proxy every local client has the address {@code 127.0.0.1} and shares one counter.
   *
   * @param clientAddress the resolved client address, or {@code null} when unknown
   * @return the throttling key for that address
   */
  static String throttleKey(String clientAddress) {
    return clientAddress == null
        ? BOOTSTRAP_THROTTLE_KEY
        : BOOTSTRAP_THROTTLE_KEY + THROTTLE_KEY_SEPARATOR + clientAddress;
  }

  /**
   * Creates the first administrator from the bootstrap token. Throttled per resolved client
   * address ({@link #throttleKey(String)}, SC114): a lockout answers {@code 429} with
   * {@code Retry-After} before the body is read.
   *
   * @param request  the request carrying {@code bootstrapToken}, {@code username} and
   *                 {@code password}
   * @param response the response
   */
  @PublicRoute
  public void createInitialAdmin(RestRequest request, RestResponse response) {
    // JS-SEC-061 (CWE-348): resolved through the registered ClientAddressResolver.
    String clientAddress = RestClientAddress.resolve(request).orElse(null);
    // SC114 (CWE-645): counted per client address - see throttleKey
    LoginAttemptContext attempt = LoginAttemptContext.now(
        throttleKey(clientAddress), clientAddress, null);

    LoginAttemptDecision throttleDecision = bootstrapAttemptPolicy.beforeAttempt(attempt);
    if (throttleDecision instanceof LoginAttemptDecision.LockedOut lockout) {
      response.header("Retry-After",
          Long.toString(Math.max(1L, lockout.remaining().toSeconds())));
      writeJson(response, HttpStatus.TOO_MANY_REQUESTS.code(), Map.of("error", "too_many_requests"));
      return;
    }

    // JS-SEC-123: the allowed attempt is a reservation - every path that ends without a
    // verdict on the token gives it back, otherwise it would hold a slot until it lapses.
    // SL079 (CWE-755): the reservation is given back in a finally block, so an exit by an
    // Error or an unexpected exception gives it back too - until 00.86.00 only the
    // RuntimeException of the JSON decoder did, and a StackOverflowError kept the slot.
    boolean reported = false;
    try {
      reported = attemptWithReservation(request, response, attempt, clientAddress);
    } finally {
      if (!reported) {
        bootstrapAttemptPolicy.abandonAttempt(attempt);
      }
    }
  }

  /**
   * The bootstrap attempt after the throttle let it through.
   *
   * @return {@code true} when the outcome was reported to the throttle
   *         ({@code recordSuccess}, {@code recordFailure} or {@code abandonAttempt}); on
   *         {@code false}, and on any exit by a throwable, the caller gives the reservation
   *         back
   */
  private boolean attemptWithReservation(RestRequest request, RestResponse response,
                                         LoginAttemptContext attempt, String clientAddress) {
    if (!(request instanceof BodyRestRequest bodyRequest)) {
      writeJson(response, HttpStatus.BAD_REQUEST.code(), Map.of("error", "bad_request"));
      return false;
    }
    Map<String, Object> body;
    try {
      body = DemoJson.decodeObject(bodyRequest.bodyAsUtf8());
    } catch (RuntimeException e) {
      writeJson(response, HttpStatus.BAD_REQUEST.code(), Map.of("error", "bad_request"));
      return false;
    }
    String token = string(body, "bootstrapToken");
    String username = string(body, "username");
    String password = string(body, "password");
    String displayName = string(body, "displayName");
    String email = string(body, "email");
    if (token == null || username == null || password == null) {
      writeJson(response, HttpStatus.BAD_REQUEST.code(), Map.of("error", "bad_request"));
      return false;
    }
    char[] pwd = password.toCharArray();
    // SL001 (CWE-778): the resolved address reaches the bootstrap audit events
    InitialAdminCreationResult result = bootstrapService.createInitialAdmin(
        new CreateInitialAdminCommand(token, username, pwd, displayName, email, clientAddress));

    if (result instanceof InitialAdminCreationResult.Created) {
      bootstrapAttemptPolicy.recordSuccess(attempt);
    } else if (result instanceof InitialAdminCreationResult.InvalidBootstrapToken) {
      // only token-rejection counts toward brute-force throttling.
      // policy violations / bad usernames are operator errors, not attacks.
      bootstrapAttemptPolicy.recordFailure(attempt);
    } else {
      bootstrapAttemptPolicy.abandonAttempt(attempt);
    }

    int status = STATUS_MAPPER.statusFor(result);
    String code = STATUS_MAPPER.errorCodeFor(result);
    Map<String, Object> payload = new LinkedHashMap<>();
    if (result instanceof InitialAdminCreationResult.Created) {
      payload.put("status", code);
    } else {
      payload.put("error", code);
      if (result instanceof InitialAdminCreationResult.PasswordPolicyViolation policy) {
        payload.put("reason", policy.reason() == null ? "" : policy.reason());
      } else if (result instanceof InitialAdminCreationResult.InvalidUsername invalid) {
        payload.put("reason", invalid.reason() == null ? "" : invalid.reason());
      }
    }
    writeJson(response, status, payload);
    return true;
  }

  private static String string(Map<String, Object> body, String key) {
    Object value = body.get(key);
    return value instanceof String s ? s : null;
  }

  private static void writeJson(RestResponse response, int status, Map<String, Object> payload) {
    response.status(status);
    response.body(DemoJson.encode(payload));
  }
}
