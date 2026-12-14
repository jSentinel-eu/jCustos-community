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
package eu.jsentinel.jcustos.authorization.vaadin;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import com.vaadin.flow.server.VaadinSession;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Objects;
import java.util.Optional;

/**
 * Keeps the {@link FederatedLoginFacts} of a federated (OIDC) login with the
 * {@link VaadinSession} of that login (SB82, CWE-863). {@code VaadinAccessContextFactory} copies
 * them into every navigation's {@code AccessContext}, which is how {@code @OidcAuthenticated}
 * learns that - and with which {@code acr} - the subject signed in at an identity provider.
 *
 * <p>The facts are bound to the subject id ({@link CurrentSubject#subjectIdOf(Object)}) of the
 * subject bound when they are recorded, and {@link #current()} returns them only while that
 * subject is still the current one. They are removed by every login that runs
 * {@code LoginSessionRotation.afterLogin(...)} (form login and OAuth2 callback alike), by
 * {@code VaadinLogoutService} and {@code AbstractOidcLogoutView}, and by every teardown of the
 * session's identity (idle timeout, absolute lifetime, revocation, version drift, a failed
 * rotation). The attribute lives on the {@code VaadinSession}, not on the HTTP session, so it
 * survives the rotation of the session id.
 *
 * <p>The facts reach method security as well: {@code VaadinSessionSubjectStore} answers
 * {@code SubjectStore.currentFederatedLogin()} with {@link #current()}, and {@code JCustosEnforcer}
 * copies that answer into the access context of a {@code SecuredProxy} or {@code @Secured} call.
 *
 * <p><strong>Subject id.</strong> Without a registered {@code SubjectIdResolver},
 * {@link CurrentSubject#subjectIdOf(Object)} yields the identity handle of the subject object
 * ({@code SimpleClassName@identityHash}). The facts then match only as long as the session
 * keeps that very object: a {@code SubjectStore} that returns a new subject instance on each
 * lookup, or a session restored from its serialised form, no longer matches, and
 * {@code @OidcAuthenticated} refuses the user (fail closed). Applications that use
 * {@code @OidcAuthenticated} register a {@code SubjectIdResolver}, which the DX bootstrap of
 * the Vaadin adapter recommends anyway ({@code audit/no-subject-id-resolver}).
 *
 * <p><strong>Serialisation.</strong> The session attribute is {@link Serializable}; a persisted
 * or replicated session keeps the facts.
 *
 * <p><strong>Subject at the identity provider (since 00.86.00, TOTP/bridge concept B.1, item 4).</strong>
 * {@link #record(FederatedLoginFacts, FederatedSubject)} keeps the {@code iss}/{@code sub} of the
 * login next to the facts, and {@link #currentSubject()} returns them under the same rule as
 * {@link #current()}. A step-up at the identity provider compares the {@code iss}/{@code sub} of
 * its new ID token with them and replaces the facts only when both are equal. Facts recorded with
 * {@link #record(FederatedLoginFacts)} alone - or a session serialised by an earlier version -
 * carry no subject, and a step-up at the identity provider is then not offered (fail closed).
 *
 * <p>Applications normally do not call {@link #record(FederatedLoginFacts)} themselves:
 * {@code AbstractOAuth2CallbackView.recordFederatedLogin(ValidatedIdToken)} records the facts
 * once the session id has rotated. A callback that does not extend that view records them
 * after its own call to {@code LoginSessionRotation.afterLogin(...)}.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class VaadinFederatedLogin {

  /** The {@link VaadinSession} attribute that holds the facts and the subject they belong to. */
  public static final String SESSION_ATTRIBUTE = VaadinFederatedLogin.class.getName() + ".facts";

  private VaadinFederatedLogin() {
    // utility
  }

  /**
   * Records {@code facts} on the current session for the subject bound right now, replacing
   * any facts recorded before.
   *
   * @param facts the facts of the login; non-null
   * @return the recorded facts, or a failure when no session or no subject is bound - then
   *     nothing is recorded and {@code @OidcAuthenticated} keeps refusing the session
   */
  public static Result<FederatedLoginFacts, String> record(FederatedLoginFacts facts) {
    Objects.requireNonNull(facts, "facts");
    return store(facts, null);
  }

  /**
   * Records {@code facts} together with the {@code iss}/{@code sub} the identity provider
   * named, for the subject bound right now, replacing anything recorded before. The subject is
   * what a step-up at the identity provider compares its new ID token with.
   *
   * @param facts    the facts of the login; non-null
   * @param upstream the {@code iss}/{@code sub} of the validated ID token; non-null, with the
   *                 issuer of {@code facts}
   * @return the recorded facts, or a failure when no session or no subject is bound or when
   *     {@code upstream} names another issuer than {@code facts} - then nothing is recorded
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<FederatedLoginFacts, String> record(FederatedLoginFacts facts,
                                                           FederatedSubject upstream) {
    Objects.requireNonNull(facts, "facts");
    Objects.requireNonNull(upstream, "upstream");
    if (!facts.issuer().equals(upstream.issuer())) {
      return Result.failure("the subject names another issuer than the facts");
    }
    return store(facts, upstream.subject());
  }

  private static Result<FederatedLoginFacts, String> store(FederatedLoginFacts facts,
                                                          String upstreamSubject) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Result.failure("no VaadinSession is bound to the thread");
    }
    Optional<Object> subject = CurrentSubject.current();
    if (subject.isEmpty()) {
      return Result.failure("no subject is bound to the session");
    }
    session.setAttribute(SESSION_ATTRIBUTE,
        new Binding(CurrentSubject.subjectIdOf(subject.get()), facts, upstreamSubject));
    return Result.success(facts);
  }

  /**
   * The facts of the current session's federated login, provided they were recorded for the
   * subject that is bound now.
   *
   * @return the facts; empty without a session, without facts, without a bound subject or when
   *     the facts belong to another subject
   */
  public static Optional<FederatedLoginFacts> current() {
    return currentBinding().map(Binding::facts);
  }

  /**
   * The {@code iss}/{@code sub} of the current session's federated login, provided they were
   * recorded - with {@link #record(FederatedLoginFacts, FederatedSubject)} - for the subject that
   * is bound now.
   *
   * @return the subject at the identity provider; empty under the conditions of
   *     {@link #current()} and when the facts were recorded without a subject
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Optional<FederatedSubject> currentSubject() {
    return currentBinding().flatMap(Binding::upstream);
  }

  private static Optional<Binding> currentBinding() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Optional.empty();
    }
    if (!(session.getAttribute(SESSION_ATTRIBUTE) instanceof Binding binding)) {
      return Optional.empty();
    }
    return CurrentSubject.current()
        .map(CurrentSubject::subjectIdOf)
        .filter(binding.subjectId()::equals)
        .map(ignored -> binding);
  }

  /**
   * Removes the facts from {@code session}. Never throws.
   *
   * @param session the session; {@code null} is a no-op
   */
  public static void clear(VaadinSession session) {
    if (session == null) {
      return;
    }
    try {
      session.setAttribute(SESSION_ATTRIBUTE, null);
    } catch (RuntimeException closedOrInvalidated) {
      // nothing left to remove from
    }
  }

  /** Removes the facts from {@link VaadinSession#getCurrent()}. Never throws. */
  public static void clear() {
    clear(VaadinSession.getCurrent());
  }

  /**
   * The facts and the id of the subject they were recorded for. Serializable, so a session that
   * the container persists or replicates keeps them: the facts travel as plain values
   * ({@link FederatedLoginFacts} holds {@code Optional}s, which are not serializable) and are
   * rebuilt - and validated again - on read.
   */
  private static final class Binding implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String subjectId;
    private final String issuer;
    private final String acr;
    private final ArrayList<String> amr;
    private final Instant authTime;
    /**
     * The {@code sub} at the identity provider (since 00.86.00); {@code null} when the facts were
     * recorded without it or by an earlier version, whose serialised form lacks the field.
     */
    private final String upstreamSubject;

    Binding(String subjectId, FederatedLoginFacts facts, String upstreamSubject) {
      this.subjectId = Objects.requireNonNull(subjectId, "subjectId");
      this.issuer = facts.issuer();
      this.acr = facts.acr().orElse(null);
      this.amr = new ArrayList<>(facts.amr());
      this.authTime = facts.authTime().orElse(null);
      this.upstreamSubject = upstreamSubject;
    }

    Optional<FederatedSubject> upstream() {
      if (upstreamSubject == null || upstreamSubject.isBlank()) {
        return Optional.empty();
      }
      return Optional.of(new FederatedSubject(issuer, upstreamSubject));
    }

    String subjectId() {
      return subjectId;
    }

    FederatedLoginFacts facts() {
      return new FederatedLoginFacts(issuer, Optional.ofNullable(acr), amr,
          Optional.ofNullable(authTime));
    }
  }
}
