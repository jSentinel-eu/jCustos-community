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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * The length bound of a text field in an audit event (SL007, CWE-770, CWE-779).
 *
 * <p>Several audit records carry text a client chooses without signing in: the user name of a
 * login attempt, the client address, the request path of an authorisation decision, the
 * reason. Until 00.87.00 nothing bounded them but the request limit of the transport: a
 * login with a user name of two megabytes produced an audit line of two megabytes, and the ring
 * buffer, the audit store and every other sink kept the event as it was. A collector that cuts
 * over-long lines then loses exactly the fields behind the oversized one, {@code corr=}
 * included.</p>
 *
 * <p>The bound is applied in two places, so neither a producer that forgets it nor a sink that
 * keeps the event can lift it (decision SL007-D1):</p>
 * <ul>
 *   <li>the compact constructors of the records a client fills without signing in -
 *       {@link LoginSucceeded}, {@link LoginFailed}, {@link BruteForceLimitReached},
 *       {@link AccessGranted}, {@link AccessDenied}, {@link StepUpChallenged} and
 *       {@link SessionStale} - pass their text components through {@link #bound(String)};</li>
 *   <li>{@link LoggingAuditSink} bounds every field it writes the same way, after scrubbing.</li>
 * </ul>
 *
 * <p>A bounded value is the start of the original, followed by the marker
 * {@value #TRUNCATION_MARKER_PREFIX}<em>original length</em>{@value #TRUNCATION_MARKER_SUFFIX},
 * and is never longer than {@link #MAX_FIELD_LENGTH}; bounding is therefore idempotent. The
 * bound lies well above the {@code 256} code units the login throttles accept for a user name
 * ({@code SubjectKeyCanonicalizer.MAX_RAW_LENGTH}), so no name the throttles count is changed.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class AuditFieldLimits {

  /** Longest text field, in UTF-16 code units, that an audit event or audit line carries. */
  public static final int MAX_FIELD_LENGTH = 1024;

  /** Start of the marker that ends a bounded value; the original length follows. */
  public static final String TRUNCATION_MARKER_PREFIX = "~(len=";

  /** End of the marker that ends a bounded value. */
  public static final String TRUNCATION_MARKER_SUFFIX = ")";

  private AuditFieldLimits() {
    throw new AssertionError("no instances");
  }

  /**
   * Bounds a text field to {@link #MAX_FIELD_LENGTH} code units. A value within the bound is
   * returned as it is - the same instance; a longer one becomes its start followed by
   * {@value #TRUNCATION_MARKER_PREFIX}<em>original length</em>{@value #TRUNCATION_MARKER_SUFFIX},
   * {@link #MAX_FIELD_LENGTH} code units in all. The cut never splits a surrogate pair. The
   * value is not scrubbed; {@link LogFieldScrubber} does that where a line is written.
   *
   * @param value the field value; may be {@code null}
   * @return the bounded value; {@code null} for {@code null}
   */
  public static String bound(String value) {
    if (value == null || value.length() <= MAX_FIELD_LENGTH) {
      return value;
    }
    String marker = TRUNCATION_MARKER_PREFIX + value.length() + TRUNCATION_MARKER_SUFFIX;
    int end = MAX_FIELD_LENGTH - marker.length();
    if (Character.isHighSurrogate(value.charAt(end - 1))) {
      end--;
    }
    return value.substring(0, end) + marker;
  }
}
