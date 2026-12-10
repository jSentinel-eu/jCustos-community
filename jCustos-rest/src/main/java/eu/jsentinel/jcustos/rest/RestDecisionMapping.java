package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;

/**
 * Turns an {@link AuthorizationDecision} into an HTTP response.
 *
 * <p>This is the seam {@code RestAuthorizationFilter} enforces through.
 * It lives in {@code jCustos-rest} rather than in the DX module so the
 * filter can accept an application-supplied mapper without the
 * enforcement layer depending on the bootstrap layer — the dependency
 * runs {@code core → rest → dx-rest} and must keep running that way.
 *
 * <p>{@code jCustos-dx-rest} exposes this contract as
 * {@code RestDecisionMapper}, which extends it; a mapper written
 * against either name works with both.
 *
 * <p><strong>The mapper renders a refusal, it does not decide it</strong>
 * (JS-SEC-086, JS-SEC-131, SB86; CWE-863, CWE-636). Every jCustos REST
 * filter - {@code RestAuthenticationFilter}, {@code RestAuthorizationFilter},
 * {@code RestJCustosVersionFilter}, the session revocation check and
 * {@code RestOriginGuard} - stops a request whose decision is not
 * {@link AuthorizationDecision.Granted Granted}, whatever the mapper
 * returns. The return value counts for a {@code Granted} decision only,
 * where {@code false} vetoes the handler. Since 00.85.00 this holds for
 * the annotation decision of {@code RestAuthorizationFilter} as well; a
 * mapper that returns {@code true} for a refusal is logged there under
 * {@code rest/decision-mapper-admitted-denial}.
 *
 * @since 00.83.00
 */
@FunctionalInterface
public interface RestDecisionMapping {

  /**
   * Applies a decision to the response.
   *
   * <p>For a decision other than {@code Granted} the mapper writes the
   * refusal and should return {@code false}; the filters stop the request
   * in any case, so a {@code true} there does not let it pass (SB86). For a
   * {@code Granted} decision, {@code false} keeps the handler from running.
   *
   * @param decision the decision to render
   * @param response the response to write to
   * @return {@code true} if the protected handler may continue; honoured
   *     for a {@code Granted} decision only
   */
  boolean apply(AuthorizationDecision decision, RestResponse response);
}
