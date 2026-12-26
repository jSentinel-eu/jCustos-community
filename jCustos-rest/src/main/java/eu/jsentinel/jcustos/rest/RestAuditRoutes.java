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
package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.audit.AuditFieldLimits;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;

/**
 * The route the REST producers record in an audit event (SL207, CWE-117, CWE-116).
 *
 * <p>JS-SEC-031 neutralised the request path at the adapter boundary, but only in
 * {@link RestAccessContextFactory}: {@link RestAuthenticationFilter}, {@link RestOriginGuard} and
 * {@link RestJCustosVersionFilter} put {@link RestRequest#path()} into their events as the client
 * sent it - CR, LF, spaces and Unicode separators included - and one request path was stored in
 * two spellings, depending on which filter refused it. Every REST producer now takes its route
 * from here: the path scrubbed with {@link LogFieldScrubber#scrub(String)}, the function
 * {@link RestAccessContextFactory} applies, and bounded with {@link AuditFieldLimits#bound(String)},
 * the bound the audit records apply themselves (SL007). The route of an event is therefore the
 * same, character for character, whichever REST producer refused the request.
 */
final class RestAuditRoutes {

  private RestAuditRoutes() {
    throw new AssertionError("no instances");
  }

  /**
   * @param request the request; may be {@code null}
   * @return the scrubbed, bounded path of the request; {@code null} for a {@code null} request or
   *         path
   */
  static String of(RestRequest request) {
    return request == null ? null : of(request.path());
  }

  /**
   * @param path the request path or a route a caller passed; may be {@code null}
   * @return the scrubbed, bounded route; {@code null} for {@code null}
   */
  static String of(String path) {
    return AuditFieldLimits.bound(LogFieldScrubber.scrub(path));
  }
}
