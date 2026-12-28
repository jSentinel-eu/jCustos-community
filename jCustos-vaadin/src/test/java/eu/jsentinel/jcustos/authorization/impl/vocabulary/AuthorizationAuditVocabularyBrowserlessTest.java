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
package eu.jsentinel.jcustos.authorization.impl.vocabulary;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationAuditReasons;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * SC096 (CWE-778, CWE-223): the Vaadin authorisation listener writes the reason keys of the
 * REST filter and the method path - {@link AuthorizationAuditReasons} - for anonymous access,
 * deny-by-default, an empty or missing {@code Forbidden} reason and a step-up. Real navigation
 * over the browserless router; a real {@link RecordingAuditSink}; no mocking framework.
 */
@DisplayName("SC096 - the Vaadin listener audits with the reason keys of every adapter")
@ViewPackages
class AuthorizationAuditVocabularyBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    JCustosServiceResolver.setStepUpRouteName(StepUpView.ROUTE);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("anonymous visit of a @RequiresRole view: Unauthenticated:<reason>, not Reroute:login")
  void anonymous_onRoleView_isUnauthenticated() {
    UI.getCurrent().navigate(AdminView.ROUTE);

    assertEquals("Unauthenticated:No authenticated subject", deniedReason(AdminView.class));
    assertFalse(getCurrentView() instanceof AdminView);
  }

  @Test
  @DisplayName("deny-by-default, anonymous: Unauthenticated:deny-by-default:no-security-annotation")
  void denyByDefault_anonymous() {
    JCustosServiceResolver.setDenyByDefault(true);

    UI.getCurrent().navigate(PlainView.ROUTE);

    assertEquals("Unauthenticated:" + AuthorizationAuditReasons.DENY_BY_DEFAULT, deniedReason(PlainView.class));
    assertFalse(getCurrentView() instanceof PlainView);
  }

  @Test
  @DisplayName("deny-by-default, signed in: Forbidden:deny-by-default:no-security-annotation")
  void denyByDefault_signedIn() {
    JCustosServiceResolver.setDenyByDefault(true);
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    UI.getCurrent().navigate(PlainView.ROUTE);

    AccessDenied denied = denied(PlainView.class);
    assertEquals("Forbidden:" + AuthorizationAuditReasons.DENY_BY_DEFAULT, denied.reason(),
        "until 00.86.00 Error:SecurityException, for every visitor");
    assertEquals("alice", denied.subjectId());
    assertFalse(getCurrentView() instanceof PlainView);
  }

  @Test
  @DisplayName("Forbidden(\"\") is Forbidden:, as on REST")
  void emptyForbidden_keepsTheColon() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    UI.getCurrent().navigate(EmptyForbiddenView.ROUTE);

    assertEquals("Forbidden:", deniedReason(EmptyForbiddenView.class));
  }

  @Test
  @DisplayName("Forbidden(null) is audited as Forbidden: - no NullPointerException, no lost event")
  void nullForbidden_isAudited() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    UI.getCurrent().navigate(NullForbiddenView.ROUTE);

    assertEquals("Forbidden:", deniedReason(NullForbiddenView.class));
    assertFalse(getCurrentView() instanceof NullForbiddenView);
  }

  @Test
  @DisplayName("step-up: one AccessDenied StepUpRequired:<method>:<reason> and one StepUpChallenged")
  void stepUp_deniedAndChallenged() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    UI.getCurrent().navigate(StepUpProtectedView.ROUTE);

    assertEquals("StepUpRequired:TOTP:fresh-proof", deniedReason(StepUpProtectedView.class));
    StepUpChallenged challenged = audit.single(StepUpChallenged.class);
    assertEquals("TOTP", challenged.method());
    assertInstanceOf(StepUpView.class, getCurrentView());
  }

  // ── helpers ──

  private String deniedReason(Class<?> view) {
    return denied(view).reason();
  }

  private AccessDenied denied(Class<?> view) {
    List<AccessDenied> denials = audit.events().stream()
        .filter(AccessDenied.class::isInstance)
        .map(AccessDenied.class::cast)
        .filter(d -> view.getSimpleName().equals(d.route()))
        .toList();
    assertEquals(1, denials.size(), "exactly one AccessDenied for " + view.getSimpleName() + ": "
        + audit.events().stream().map(AuditEvent::toString).toList());
    return denials.getFirst();
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(EmptyForbiddenEvaluator.class)
  public @interface EmptyForbidden {
  }

  public static final class EmptyForbiddenEvaluator implements AuthorizationEvaluator<EmptyForbidden> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, EmptyForbidden annotation) {
      return new AuthorizationDecision.Forbidden("");
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(NullForbiddenEvaluator.class)
  public @interface NullForbidden {
  }

  public static final class NullForbiddenEvaluator implements AuthorizationEvaluator<NullForbidden> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, NullForbidden annotation) {
      return new AuthorizationDecision.Forbidden(null);
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(StepUpEvaluator.class)
  public @interface NeedsStepUp {
  }

  public static final class StepUpEvaluator implements AuthorizationEvaluator<NeedsStepUp> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, NeedsStepUp annotation) {
      return new AuthorizationDecision.StepUpRequired("fresh-proof", "TOTP");
    }
  }

  @Route(AdminView.ROUTE)
  @RequiresRole("ADMIN")
  public static class AdminView extends Div {
    static final String ROUTE = "sc096/admin";
  }

  @Route(PlainView.ROUTE)
  public static class PlainView extends Div {
    static final String ROUTE = "sc096/plain";
  }

  @Route(EmptyForbiddenView.ROUTE)
  @EmptyForbidden
  public static class EmptyForbiddenView extends Div {
    static final String ROUTE = "sc096/empty-forbidden";
  }

  @Route(NullForbiddenView.ROUTE)
  @NullForbidden
  public static class NullForbiddenView extends Div {
    static final String ROUTE = "sc096/null-forbidden";
  }

  @Route(StepUpProtectedView.ROUTE)
  @NeedsStepUp
  public static class StepUpProtectedView extends Div {
    static final String ROUTE = "sc096/step-up-protected";
  }

  @Route(StepUpView.ROUTE)
  @eu.jsentinel.jcustos.authorization.annotations.PublicRoute
  public static class StepUpView extends Div {
    static final String ROUTE = "sc096-step-up";
  }

  /** The login route the listener sends an anonymous visitor to. */
  @Route("login")
  @eu.jsentinel.jcustos.authorization.annotations.PublicRoute
  public static class SignInView extends Div {
  }
}
