/*-
 * #%L
 * Security Credentials — HIBP (HaveIBeenPwned) Opt-In
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.compromised.hibp;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.net.EndpointSecurity;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.IntFunction;

/**
 * Opt-in online {@link CompromisedPasswordChecker} that talks to a
 * HaveIBeenPwned-style k-anonymity range API.
 *
 * <p>Protocol (CWE-359, CWE-201):</p>
 * <ol>
 *   <li>Compute the SHA-1 hex digest of the candidate password.</li>
 *   <li>Send only the first five hex characters to
 *       {@code GET https://api.pwnedpasswords.com/range/{prefix}}.</li>
 *   <li>The service returns a text body of {@code SUFFIX:COUNT} pairs
 *       — one per matching hash in its data set.</li>
 *   <li>Locally scan for the candidate's suffix (remaining 35 hex
 *       chars). If found, report {@link CompromisedPasswordResult.Pwned}
 *       with the reported count.</li>
 * </ol>
 *
 * <p>The plain candidate never leaves the JVM. The SHA-1 digest is
 * computed in process and only the 5-char prefix is transmitted.
 * SHA-1 is used for protocol compatibility — it is *not* used for
 * password storage (CWE-916).</p>
 *
 * <p>The implementation accepts an injected {@link Function range
 * lookup} so tests can run without network. The static factory
 * {@link #usingJdkHttpClient(URI, Duration)} wires a default
 * implementation built on {@link HttpClient}.</p>
 *
 * <p>The UTF-8 bytes of the candidate are encoded into one buffer that is
 * zeroed once the digest is computed, and nowhere else (since 00.84.00;
 * before, the encoder's own buffer kept them on the heap).</p>
 *
 * <p>Only a well-formed range response yields a verdict (since 00.85.00, SB70,
 * CWE-636, CWE-754). Every non-empty line of the body must have exactly the form
 * {@code SUFFIX:COUNT} - 35 hexadecimal characters, a colon and 1 to 19 decimal
 * digits, with {@code \n} or {@code \r\n} line endings - and the whole body is
 * validated, even after the candidate's suffix has been found. A body with any
 * other line (an HTML block page, a JSON error document, a comment), a count that
 * does not fit into a {@code long}, or an empty body is a
 * {@link CompromisedPasswordResult.CheckFailed} with
 * {@link CompromisedPasswordResult.FailureReason#MALFORMED_RESPONSE}, so a
 * {@code CheckFailurePolicy.BLOCK} applies to it. Before 00.85.00 every non-empty
 * 2xx body that did not happen to contain the suffix was {@code Clean}, and a
 * non-numeric count was {@code Pwned(1)}.</p>
 *
 * <p>Every check without a verdict is logged at WARN (since 00.87.00, SL034,
 * SL038, CWE-778): {@code hibp/range-status} for a non-2xx status other than
 * {@code 429}, {@code hibp/range-rate-limited} for a {@code 429},
 * {@code hibp/range-unreachable} for a transport failure or timeout and
 * {@code hibp/range-check-failed} for an unexpected exception - each with the
 * status or the exception class, never a message, a prefix or a body, and each
 * kind at most once a minute with the number of occurrences so far. Up to
 * 00.86.00 only a malformed range response was logged, so under the
 * {@code ALLOW} policy an unreachable service stayed unnoticed.</p>
 */
public final class HaveIBeenPwnedCompromisedPasswordChecker
    implements CompromisedPasswordChecker, HasLogger {

  /**
   * Default endpoint per the HaveIBeenPwned k-anonymity API.
   * Operators with private mirrors point this elsewhere: an absolute
   * {@code https} URI with a host and no user info, query or fragment, whose
   * path is the directory of the range resources - a missing trailing
   * {@code /} is added (since 00.87.00, SL038).
   */
  public static final URI DEFAULT_ENDPOINT =
      URI.create("https://api.pwnedpasswords.com/range/");

  /**
   * Largest range response that is read: {@value} bytes. A padded HIBP range response is a
   * few tens of KB; a larger body is a network failure, not a verdict (R12).
   */
  static final int MAX_RANGE_BYTES = 1024 * 1024;

  /**
   * Fewest well-formed entries a range response from {@link #usingJdkHttpClient(URI, Duration)}
   * must carry: {@value}. The factory requests {@code Add-Padding: true}, and a padded response
   * of the HaveIBeenPwned API carries at least about 800 entries; the bound leaves room for a
   * mirror that pads less. A response with fewer entries is a
   * {@link CompromisedPasswordResult.FailureReason#MALFORMED_RESPONSE} failure. A mirror without
   * padding is wired with {@link #usingJdkHttpClient(URI, Duration, int)}.
   *
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_MIN_RANGE_ENTRIES = 100;

  /** Error code of an endpoint that is not a plain base URI (SL038); starts the message. */
  static final String ERROR_ENDPOINT_SHAPE = "hibp/endpoint-shape";
  /** Key of the WARN line about a non-2xx status other than 429 (SL038). */
  static final String RANGE_STATUS = "hibp/range-status";
  /** Key of the WARN line about a 429 (SL034). */
  static final String RANGE_RATE_LIMITED = "hibp/range-rate-limited";
  /** Key of the WARN line about a transport failure or a timeout (SL034). */
  static final String RANGE_UNREACHABLE = "hibp/range-unreachable";
  /** Key of the WARN line about an unexpected exception during a check (SL034). */
  static final String RANGE_CHECK_FAILED = "hibp/range-check-failed";
  /** Shortest time between two WARN lines of one kind (SL034). */
  private static final Duration WARNING_INTERVAL = Duration.ofMinutes(1);
  private static final char PATH_SEPARATOR = '/';

  /** Length of the suffix part of a range line: the SHA-1 hex digest without its prefix. */
  private static final int SUFFIX_LENGTH = 35;
  /** Most digits a count may have; a 19-digit count above {@link Long#MAX_VALUE} is refused too. */
  private static final int MAX_COUNT_DIGITS = 19;
  private static final String CONTENT_TYPE = "Content-Type";

  private final Function<String, RangeResponse> rangeLookup;
  /** Hands out the buffer the candidate's UTF-8 bytes are encoded into; a test seam. */
  private final IntFunction<byte[]> utf8Buffers;
  /** Fewest well-formed entries a body must carry to yield a verdict. */
  private final int minEntries;
  /** SL034: lets the warning about an unexpected exception through once per interval. */
  private final RateLimitedWarning unexpectedWarning = new RateLimitedWarning(WARNING_INTERVAL);

  HaveIBeenPwnedCompromisedPasswordChecker(
      Function<String, RangeResponse> rangeLookup) {
    this(rangeLookup, byte[]::new);
  }

  /** Test seam: {@code utf8Buffers} allocates the buffer the candidate is encoded into. */
  HaveIBeenPwnedCompromisedPasswordChecker(
      Function<String, RangeResponse> rangeLookup, IntFunction<byte[]> utf8Buffers) {
    this(rangeLookup, utf8Buffers, 1);
  }

  /**
   * @param minEntries fewest well-formed entries a body must carry; at least 1 (an empty body
   *                   is never a verdict, JS-SEC-046)
   */
  HaveIBeenPwnedCompromisedPasswordChecker(
      Function<String, RangeResponse> rangeLookup, IntFunction<byte[]> utf8Buffers,
      int minEntries) {
    this.rangeLookup = Objects.requireNonNull(rangeLookup, "rangeLookup");
    this.utf8Buffers = Objects.requireNonNull(utf8Buffers, "utf8Buffers");
    this.minEntries = requireMinEntries(minEntries);
  }

  private static int requireMinEntries(int minEntries) {
    if (minEntries < 1) {
      throw new IllegalArgumentException("minEntries must be at least 1: " + minEntries);
    }
    return minEntries;
  }

  /**
   * Builds an instance that performs the range lookup via the
   * JDK {@link HttpClient}, with padded responses
   * ({@code Add-Padding: true}) of at least {@link #DEFAULT_MIN_RANGE_ENTRIES}
   * entries.
   *
   * <p>Since 00.85.00 (SB70) only a {@code 200} answer is a range response: another 2xx (such
   * as {@code 203} or {@code 204}), a {@code Content-Type} other than {@code text/plain}
   * (parameters such as {@code charset} aside; a missing header is accepted), a line that is not
   * {@code SUFFIX:COUNT} or fewer than {@link #DEFAULT_MIN_RANGE_ENTRIES} entries are a
   * {@link CompromisedPasswordResult.FailureReason#MALFORMED_RESPONSE} failure, not a verdict.
   * A TLS-intercepting proxy that answers with a block page, or a mirror that answers an unknown
   * path with an index page, therefore no longer passes every password as {@code Clean}. A
   * mirror must support padding, or be wired with
   * {@link #usingJdkHttpClient(URI, Duration, int)} and a lower bound.</p>
   *
   * @param endpoint base URI; the 5-char prefix is appended as a
   *                 path segment. {@code https}; plain {@code http} only
   *                 to a loopback host with {@code -Djcustos.dev=true}
   *                 (since 00.84.00, see {@link EndpointSecurity}). It must
   *                 be absolute, name a host and carry no user info, query
   *                 or fragment; a path without a trailing {@code /} gets
   *                 one, so {@code https://mirror.example/range} queries
   *                 {@code https://mirror.example/range/5BAA6} (since
   *                 00.87.00, SL038 - before, {@code URI.resolve} replaced the
   *                 last path segment and queried
   *                 {@code https://mirror.example/5BAA6}, and a query or
   *                 fragment was dropped without notice)
   * @param timeout  deadline of one range query - connection, response
   *                 headers and the whole body. Since 00.84.00 it covers the
   *                 body on every JDK, and a body that does not arrive in
   *                 time is a {@code TIMEOUT} failure; before, the JDK's
   *                 request timeout bounded the headers only on some JDKs,
   *                 and where it did bound the body, its expiry was reported
   *                 as {@code NETWORK}.
   * @return the checker
   * @throws IllegalArgumentException if the endpoint is not {@code https}
   *                                  ({@code hibp/endpoint-not-https}) or not a
   *                                  plain base URI ({@code hibp/endpoint-shape},
   *                                  since 00.87.00)
   */
  public static HaveIBeenPwnedCompromisedPasswordChecker usingJdkHttpClient(
      URI endpoint, Duration timeout) {
    return usingJdkHttpClient(endpoint, timeout, DEFAULT_MIN_RANGE_ENTRIES);
  }

  /**
   * {@link #usingJdkHttpClient(URI, Duration)} with an explicit lower bound for the number of
   * well-formed entries a range response must carry - for a mirror that does not pad its
   * responses. Every other rule of the two-argument factory applies unchanged.
   *
   * @param endpoint   base URI, as for {@link #usingJdkHttpClient(URI, Duration)}
   * @param timeout    deadline of one range query, as for
   *                   {@link #usingJdkHttpClient(URI, Duration)}
   * @param minEntries fewest well-formed entries a range response must carry, at least 1; a
   *                   response with fewer is a
   *                   {@link CompromisedPasswordResult.FailureReason#MALFORMED_RESPONSE} failure
   * @return the checker
   * @throws IllegalArgumentException if {@code minEntries} is below 1, the endpoint is not
   *                                  {@code https} ({@code hibp/endpoint-not-https}) or not a
   *                                  plain base URI ({@code hibp/endpoint-shape}, since
   *                                  00.87.00)
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static HaveIBeenPwnedCompromisedPasswordChecker usingJdkHttpClient(
      URI endpoint, Duration timeout, int minEntries) {
    Objects.requireNonNull(endpoint, "endpoint");
    Objects.requireNonNull(timeout, "timeout");
    requireMinEntries(minEntries);
    // JS-SEC-046 (CWE-319): the operator-supplied endpoint must be https. A plaintext hop would
    // expose the 5-char SHA-1 prefix of every candidate password (eroding the documented
    // k-anonymity guarantee) and let a MITM strip the body to force every breached password to
    // 'Clean'. JS-SEC-098: the one https rule of jCustos - loopback http (a local mirror, a test
    // stub) only with -Djcustos.dev=true; up to 00.83.00 loopback http needed no flag.
    EndpointSecurity.requireHttps(endpoint, "hibp/endpoint-not-https");
    // SL038 (CWE-20, CWE-636): a base URI the prefix is appended to - URI.resolve replaced the
    // last segment of a path without a trailing slash and dropped query and fragment, so a
    // mirror configured as ".../range" answered every query with 404, silently under ALLOW.
    String base = baseOf(endpoint);
    // R12 (V00.76.10): cap the response body so a hostile / compromised mirror
    // (operators may repoint the endpoint) cannot return a multi-GB body and OOM
    // the verifying JVM - MAX_RANGE_BYTES sits far above any legitimate response.
    HttpClient http = HttpClient.newBuilder()
        .connectTimeout(timeout)
        // R12: never follow redirects — the HIBP range API does not redirect, and
        // a redirect from a hostile mirror is a request-forwarding / SSRF vector.
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
    long deadlineNanos = saturatedNanos(timeout);
    // SL034 (CWE-778): one limiter per kind, so a lasting outage is reported once a minute.
    RateLimitedWarning statusWarning = new RateLimitedWarning(WARNING_INTERVAL);
    RateLimitedWarning rateLimitWarning = new RateLimitedWarning(WARNING_INTERVAL);
    RateLimitedWarning transportWarning = new RateLimitedWarning(WARNING_INTERVAL);
    Function<String, RangeResponse> lookup = prefix -> {
      HttpRequest req = HttpRequest.newBuilder()
          // the prefix is five upper-case hex characters of the SHA-1 digest: no escaping needed
          .uri(URI.create(base + prefix))
          .header("Accept", MediaType.TEXT_PLAIN.mime())
          // R022: request padded range responses so a network observer cannot
          // infer the queried bucket size. Padding entries arrive with a count
          // of 0 and are tolerated by scan().
          .header("Add-Padding", "true")
          .GET()
          .build();
      // One deadline for the whole exchange, body included. HttpRequest.timeout bounds the
      // headers only on some JDKs; where it bounds the body, an expired body surfaces as a
      // plain IOException. The request therefore carries none, and the deadline is the wait
      // for the complete response; on expiry the exchange is cancelled.
      CompletableFuture<HttpResponse<byte[]>> pending = http.sendAsync(req,
          HttpResponse.BodyHandlers.limiting(
              HaveIBeenPwnedCompromisedPasswordChecker::rangeBody, MAX_RANGE_BYTES));
      HttpResponse<byte[]> res;
      try {
        res = pending.get(deadlineNanos, TimeUnit.NANOSECONDS);
      } catch (TimeoutException expired) {
        pending.cancel(true);
        return unreachable(transportWarning, expired,
            CompromisedPasswordResult.FailureReason.TIMEOUT);
      } catch (ExecutionException failed) {
        Throwable cause = failed.getCause();
        if (cause instanceof HttpTimeoutException) {
          // the connect timeout
          return unreachable(transportWarning, cause,
              CompromisedPasswordResult.FailureReason.TIMEOUT);
        }
        // R12: a body over the cap is an IOException of the limiting handler - a network
        // failure rather than a body buffered into the heap
        return unreachable(transportWarning, cause == null ? failed : cause,
            cause instanceof IOException
                ? CompromisedPasswordResult.FailureReason.NETWORK
                : CompromisedPasswordResult.FailureReason.UNKNOWN);
      } catch (InterruptedException ie) {
        pending.cancel(true);
        Thread.currentThread().interrupt();
        return unreachable(transportWarning, ie,
            CompromisedPasswordResult.FailureReason.NETWORK);
      }
      int status = res.statusCode();
      if (status == HttpStatus.TOO_MANY_REQUESTS.code()) {
        rateLimitWarning.occurred(count -> HasLogger.staticLogger().warn("{}: status {} from"
            + " the range API; no verdict ({} so far)", RANGE_RATE_LIMITED, status, count));
        return new RangeResponse(null,
            CompromisedPasswordResult.FailureReason.RATE_LIMITED);
      }
      if (!successful(status)) {
        // SL038: a 404 of a mirror queried on the wrong path is visible under ALLOW too
        statusWarning.occurred(count -> HasLogger.staticLogger().warn("{}: status {} from the"
            + " range API; no verdict ({} so far)", RANGE_STATUS, status, count));
        return new RangeResponse(null,
            CompromisedPasswordResult.FailureReason.NETWORK);
      }
      if (!isRangeResponse(status, res.headers())) {
        // SB70 (CWE-636): a 2xx other than 200, or an HTML / JSON body, is not a range response
        // - a block page of an intercepting proxy, an index page of a mirror. Not a verdict.
        HasLogger.staticLogger().warn("hibp/malformed-range-response: status {}, content type {};"
                + " not a range response, no verdict", status,
            LogFieldScrubber.scrubAndBound(res.headers().firstValue(CONTENT_TYPE).orElse("-")));
        return new RangeResponse(null,
            CompromisedPasswordResult.FailureReason.MALFORMED_RESPONSE);
      }
      return new RangeResponse(new String(res.body(), StandardCharsets.US_ASCII), null);
    };
    return new HaveIBeenPwnedCompromisedPasswordChecker(lookup, byte[]::new, minEntries);
  }

  /**
   * SL038: the endpoint as the base the prefix is appended to - absolute, with a host, without
   * user info, query or fragment, its path ending in {@code /}.
   *
   * @throws IllegalArgumentException {@code hibp/endpoint-shape}; the message names the rule,
   *                                  not the URI, which may carry a credential
   */
  static String baseOf(URI endpoint) {
    if (!endpoint.isAbsolute() || endpoint.isOpaque() || endpoint.getHost() == null
        || endpoint.getRawUserInfo() != null || endpoint.getRawQuery() != null
        || endpoint.getRawFragment() != null) {
      throw new IllegalArgumentException(ERROR_ENDPOINT_SHAPE + ": the range endpoint must be"
          + " an absolute URI with a host and without user info, query or fragment");
    }
    String path = endpoint.getRawPath() == null ? "" : endpoint.getRawPath();
    if (path.isEmpty() || path.charAt(path.length() - 1) != PATH_SEPARATOR) {
      path = path + PATH_SEPARATOR;
    }
    return endpoint.getScheme() + "://" + endpoint.getRawAuthority() + path;
  }

  /**
   * SL034: a transport failure or timeout - logged with the exception class only, never its
   * message, which may name the host and path - and its failure.
   */
  private static RangeResponse unreachable(RateLimitedWarning warning, Throwable failure,
                                           CompromisedPasswordResult.FailureReason reason) {
    warning.occurred(count -> HasLogger.staticLogger().warn("{}: {} ({}); no verdict ({} so"
        + " far)", RANGE_UNREACHABLE, failure.getClass().getName(), reason, count));
    return new RangeResponse(null, reason);
  }

  /**
   * SB70: whether a 2xx answer is a range response - status {@code 200}, and a
   * {@code Content-Type} that is {@code text/plain} or missing (a plain mirror may send none).
   * Parameters such as {@code charset} are ignored.
   */
  private static boolean isRangeResponse(int status, HttpHeaders headers) {
    if (status != HttpStatus.OK.code()) {
      return false;
    }
    return headers.firstValue(CONTENT_TYPE)
        .map(HaveIBeenPwnedCompromisedPasswordChecker::isTextPlain)
        .orElse(true);
  }

  private static boolean isTextPlain(String contentType) {
    int parameters = contentType.indexOf(';');
    String mime = (parameters < 0 ? contentType : contentType.substring(0, parameters)).strip();
    return mime.equalsIgnoreCase(MediaType.TEXT_PLAIN.mime());
  }

  /** @return {@code duration} in nanoseconds, {@link Long#MAX_VALUE} for a longer one */
  private static long saturatedNanos(Duration duration) {
    try {
      return duration.toNanos();
    } catch (ArithmeticException beyondLong) {
      return Long.MAX_VALUE;
    }
  }

  /** @return whether {@code status} is a 2xx */
  private static boolean successful(int status) {
    return status >= HttpStatus.OK.code() && status < HttpStatus.MULTIPLE_CHOICES.code();
  }

  /**
   * The body of a range response: read in full for a {@code 200} with an acceptable
   * {@code Content-Type}, within the limit of the handler around it; not read at all otherwise
   * - status and type decide, and a hostile mirror cannot hold the thread with the body of an
   * error or of a block page (SB70).
   */
  private static HttpResponse.BodySubscriber<byte[]> rangeBody(HttpResponse.ResponseInfo info) {
    if (isRangeResponse(info.statusCode(), info.headers())) {
      return HttpResponse.BodySubscribers.ofByteArray();
    }
    return HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofInputStream(),
        HaveIBeenPwnedCompromisedPasswordChecker::unread);
  }

  /** Closes a body that is not read; closing the stream cancels its subscription. */
  private static byte[] unread(InputStream body) {
    try {
      body.close();
    } catch (IOException ignored) {
      // nothing of the body is used
    }
    return new byte[0];
  }

  @Override
  public CompromisedPasswordResult check(SecretValue password) {
    Objects.requireNonNull(password, "password");
    char[] chars = password.asChars();
    byte[] utf8 = null;
    try {
      // UTF-8 needs at most three bytes per char: a surrogate pair takes four for two
      utf8 = utf8Buffers.apply(Math.multiplyExact(chars.length, 3));
      int length = encodeUtf8(chars, utf8);
      String hex = sha1Hex(utf8, length);
      String prefix = hex.substring(0, 5);
      String suffix = hex.substring(5);
      RangeResponse response = rangeLookup.apply(prefix);
      if (response.failure() != null) {
        return new CompromisedPasswordResult.CheckFailed(response.failure());
      }
      // JS-SEC-046 (CWE-319): with Add-Padding a legitimate range response is never empty, so a 2xx
      // with an empty/blank body means a hostile or broken mirror. Fail CLOSED (CheckFailed) rather
      // than treating it as Clean, so a stripped body cannot silently pass a breached password.
      if (response.body() == null || response.body().isBlank()) {
        // Exit-review F3: an empty 2xx body is a protocol anomaly, not a transport failure —
        // MALFORMED_RESPONSE labels it precisely (still fail-closed via CheckFailed).
        return new CompromisedPasswordResult.CheckFailed(
            CompromisedPasswordResult.FailureReason.MALFORMED_RESPONSE);
      }
      // SB70 (CWE-636, CWE-754): a non-empty body is a verdict only if it is a well-formed range
      // response as a whole - a block page or an error document is MALFORMED_RESPONSE too.
      return scan(response.body(), suffix);
    } catch (RuntimeException unexpected) {
      // SL034: class name only - the message might repeat a URI or a body
      unexpectedWarning.occurred(count -> logger().warn("{}: {}; no verdict ({} so far)",
          RANGE_CHECK_FAILED, unexpected.getClass().getName(), count));
      return new CompromisedPasswordResult.CheckFailed(
          CompromisedPasswordResult.FailureReason.UNKNOWN);
    } finally {
      Arrays.fill(chars, '\0');
      if (utf8 != null) {
        Arrays.fill(utf8, (byte) 0);
      }
    }
  }

  /**
   * Validates the whole body and then reports the verdict for {@code suffix} (SB70). Every
   * non-empty line must be {@code SUFFIX:COUNT} (35 hex characters, a colon, 1 to 19 digits; a
   * trailing {@code \r} is removed, empty lines are skipped), the count must fit into a
   * {@code long}, and the body must carry at least {@code minEntries} entries; otherwise the
   * result is {@code MALFORMED_RESPONSE}. A match found before a malformed line is no verdict.
   */
  private CompromisedPasswordResult scan(String body, String suffix) {
    int entries = 0;
    long matchCount = -1L;
    int from = 0;
    int len = body.length();
    while (from < len) {
      int eol = body.indexOf('\n', from);
      int end = eol < 0 ? len : eol;
      if (end > from && body.charAt(end - 1) == '\r') {
        end--;
      }
      if (end > from) {
        long count = parseEntry(body, from, end);
        if (count < 0) {
          return malformed(entries, "a line is not SUFFIX:COUNT");
        }
        entries++;
        if (equalsIgnoreCaseRange(body, from, suffix)) {
          matchCount = Math.max(matchCount, count);
        }
      }
      if (eol < 0) {
        break;
      }
      from = eol + 1;
    }
    if (entries < minEntries) {
      return malformed(entries, "fewer entries than " + minEntries);
    }
    // R022: with Add-Padding, padding entries carry a count of 0. A real suffix match with
    // count 0 means the password is NOT in any breach - returning Pwned would be a false
    // positive.
    return matchCount > 0
        ? new CompromisedPasswordResult.Pwned(matchCount)
        : CompromisedPasswordResult.Clean.INSTANCE;
  }

  /** Logs the anomaly - never the body, the prefix or the suffix - and fails the check. */
  private CompromisedPasswordResult malformed(int validEntries, String what) {
    logger().warn("hibp/malformed-range-response: {} ({} valid entries); no verdict", what,
        validEntries);
    return new CompromisedPasswordResult.CheckFailed(
        CompromisedPasswordResult.FailureReason.MALFORMED_RESPONSE);
  }

  /**
   * Parses one range line {@code body[start, end)} of the exact form
   * {@code [0-9A-Fa-f]{35}:[0-9]{1,19}}.
   *
   * @return the count, or {@code -1} for a line of another form or a count beyond
   *     {@link Long#MAX_VALUE}
   */
  private static long parseEntry(String body, int start, int end) {
    int colon = start + SUFFIX_LENGTH;
    int digits = end - colon - 1;
    if (digits < 1 || digits > MAX_COUNT_DIGITS || body.charAt(colon) != ':') {
      return -1L;
    }
    for (int i = start; i < colon; i++) {
      if (!isAsciiHex(body.charAt(i))) {
        return -1L;
      }
    }
    long count = 0L;
    for (int i = colon + 1; i < end; i++) {
      char c = body.charAt(i);
      if (c < '0' || c > '9') {
        return -1L;
      }
      int digit = c - '0';
      if (count > (Long.MAX_VALUE - digit) / 10) {
        return -1L;
      }
      count = count * 10 + digit;
    }
    return count;
  }

  private static boolean isAsciiHex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
  }

  /** Whether the 35-char suffix part starting at {@code start} equals {@code suffix}, ignoring case. */
  private static boolean equalsIgnoreCaseRange(String body, int start, String suffix) {
    return body.regionMatches(true, start, suffix, 0, SUFFIX_LENGTH);
  }

  /**
   * Encodes {@code chars} as UTF-8 straight into {@code into}, which the caller zeroes - no
   * other buffer ever holds the bytes. Malformed input (an unpaired surrogate) becomes
   * {@code ?}, as {@code StandardCharsets.UTF_8.encode} does.
   *
   * @return the number of bytes written
   */
  static int encodeUtf8(char[] chars, byte[] into) {
    CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE);
    ByteBuffer out = ByteBuffer.wrap(into);
    try {
      CoderResult encoded = encoder.encode(CharBuffer.wrap(chars), out, true);
      if (!encoded.isUnderflow()) {
        encoded.throwException();
      }
      CoderResult flushed = encoder.flush(out);
      if (!flushed.isUnderflow()) {
        flushed.throwException();
      }
    } catch (CharacterCodingException overflow) {
      // cannot happen with three bytes per char; never a partial digest
      throw new IllegalStateException("the UTF-8 buffer is too small", overflow);
    }
    return out.position();
  }

  private static String sha1Hex(byte[] bytes, int length) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-1");
      md.update(bytes, 0, length);
      byte[] digest = md.digest();
      StringBuilder sb = new StringBuilder(digest.length * 2);
      for (byte b : digest) {
        sb.append(Character.forDigit((b >> 4) & 0xF, 16));
        sb.append(Character.forDigit(b & 0xF, 16));
      }
      return sb.toString().toUpperCase(Locale.ROOT);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(
          "JCA must always provide SHA-1", e);
    }
  }

  /**
   * Result envelope from the injected range lookup. Either
   * {@code body} or {@code failure} is non-null; never both.
   */
  public record RangeResponse(
      String body,
      CompromisedPasswordResult.FailureReason failure) {
    public RangeResponse {
      if ((body == null) == (failure == null)) {
        throw new IllegalArgumentException(
            "exactly one of body / failure must be non-null");
      }
    }
  }
}
