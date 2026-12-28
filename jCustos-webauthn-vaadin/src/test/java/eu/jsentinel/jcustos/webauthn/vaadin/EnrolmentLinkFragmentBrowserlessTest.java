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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.communication.IndexHtmlResponse;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC090 (CWE-598, CWE-532): the enrolment link carries its token in the fragment, which a browser
 * sends neither in the request line nor in a {@code Referer}, so no access log of a proxy or
 * container sees it. The page reads the fragment in the browser, removes it from the address and
 * the history, and gets the token in the body of the answer; the deprecated query form is still
 * accepted. The bootstrap page of the route carries {@code Referrer-Policy: no-referrer} and
 * {@code Cache-Control: no-store}. Browserless through the real view, the real redemption and the
 * in-memory link store of {@link AdministrationFixture}; the request and response of the
 * bootstrap page are JDK dynamic proxies. No mocks.
 */
@DisplayName("SC090 - the enrolment link carries its token in the fragment")
class EnrolmentLinkFragmentBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private AdministrationFixture fixture;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(assurances);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    fixture = new AdministrationFixture(assurances, audit);
    AdministrationFixture.AdminView.fixture = fixture;
    AdministrationFixture.AdminView.listed = List.of();
    EnrolmentLinkView.resetQueryFormReport();
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  /** A link for the passwordless account {@code dave}, issued by the real link store. */
  private String issueToken() {
    fixture.register("dave", newKey());
    return new String(fixture.links.issue(TenantId.DEFAULT, SubjectId.of("dave"),
        SecurityKeyFixture.RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(SubjectId.of("admin")), Duration.ofHours(1)).getOrThrow().token().asChars());
  }

  /** Opens the route without a query, as a browser requests a link of the fragment form. */
  private PendingJavaScriptInvocation openWithoutQuery() {
    navigate("test/s6-enrolment", AdministrationFixture.EnrolmentView.class);
    return SecurityKeyFixture.fragmentRead();
  }

  private static String text(String id) {
    return find(Span.class, id).filter(Span::isVisible).map(Span::getText).orElse("");
  }

  private static boolean visible(Class<? extends Component> type, String id) {
    return find(type, id).map(Component::isVisible).orElse(false);
  }

  private static <T extends Component> Optional<T> find(Class<T> type, String id) {
    return descendants(UI.getCurrent())
        .filter(type::isInstance)
        .filter(component -> component.getId().filter(id::equals).isPresent())
        .map(type::cast)
        .findFirst();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        EnrolmentLinkFragmentBrowserlessTest::descendants));
  }

  // ---------------------------------------------------------------------------------------
  // the link

  @Test
  @DisplayName("linkUrl builds the fragment form: no query, #token= with the URL-encoded token")
  void linkUrl_fragmentForm() {
    String token = issueToken();

    String url = EnrolmentLinkView.linkUrl(AdministrationFixture.ENROLMENT_ROUTE_URL, token);

    assertFalse(url.contains("?"), url);
    assertTrue(url.startsWith(AdministrationFixture.ENROLMENT_ROUTE_URL + "#token="), url);
    assertNull(URI.create(url).getRawQuery(), "the request line carries no token");
    assertEquals(EnrolmentLinkView.FRAGMENT_PARAMETER + "="
        + URLEncoder.encode(token, StandardCharsets.UTF_8), URI.create(url).getRawFragment());
    assertEquals("https://example.com/e#token=a%2Bb%3D%26c",
        EnrolmentLinkView.linkUrl("https://example.com/e", "a+b=&c"), "the token is encoded");
  }

  @Test
  @DisplayName("linkUrl refuses a route URL with a fragment of its own and a blank token")
  void linkUrl_refusals() {
    assertThrows(IllegalArgumentException.class,
        () -> EnrolmentLinkView.linkUrl("https://example.com/e#x", "t"));
    assertThrows(IllegalArgumentException.class,
        () -> EnrolmentLinkView.linkUrl(" ", "t"));
    assertThrows(IllegalArgumentException.class,
        () -> EnrolmentLinkView.linkUrl("https://example.com/e", " "));
    assertThrows(NullPointerException.class, () -> EnrolmentLinkView.linkUrl(null, "t"));
  }

  // ---------------------------------------------------------------------------------------
  // the page

  @Test
  @DisplayName("the page reads the fragment in the browser, removes it at once and inspects the link without consuming it")
  void fragmentIsReadAndInspected() {
    String token = issueToken();

    PendingJavaScriptInvocation read = openWithoutQuery();

    String script = read.getInvocation().getExpression();
    assertTrue(script.contains("window.location.hash"), script);
    assertTrue(script.contains("history.replaceState"), "the fragment leaves the address: " + script);
    answer(read, "#token=" + URLEncoder.encode(token, StandardCharsets.UTF_8));

    assertTrue(text(EnrolmentLinkView.INTRO_ID).startsWith("Set up the security keys of dave."),
        text(EnrolmentLinkView.INTRO_ID));
    assertTrue(visible(Button.class, EnrolmentLinkView.BTN_CONTINUE_ID), "the confirm stage");
    assertTrue(audit.all(EnrolmentLinkRedeemed.class).isEmpty(), "inspection consumes nothing");
    assertTrue(audit.all(EnrolmentLinkRejected.class).isEmpty());
  }

  @Test
  @DisplayName("a fragment without a token, an empty one, a foreign parameter or an overlong token is ignored")
  void foreignFragmentsAreIgnored() {
    issueToken();
    for (String hash : List.of("", "#", "#other=x", "#token=", "#token=a&other=b",
        "#token=" + "x".repeat(EnrolmentLinkView.MAX_FRAGMENT_TOKEN_LENGTH + 1), "#token=%zz")) {
      PendingJavaScriptInvocation read = openWithoutQuery();
      answer(read, hash);

      assertTrue(visible(TextField.class, EnrolmentLinkView.TF_LINK_ID),
          "the page still asks for a link after " + hash);
      assertFalse(visible(Button.class, EnrolmentLinkView.BTN_CONTINUE_ID), hash);
    }
    assertTrue(audit.all(EnrolmentLinkRejected.class).isEmpty(),
        "no value of these fragments reached the link store");
  }

  @Test
  @DisplayName("a fragment that arrives after a link was entered changes nothing")
  void lateFragmentIsIgnored() {
    String token = issueToken();
    PendingJavaScriptInvocation read = openWithoutQuery();
    EnrolmentLinkView view = (EnrolmentLinkView) UI.getCurrent().getCurrentView();
    view.accept(token);

    answer(read, "#token=other");

    assertTrue(text(EnrolmentLinkView.INTRO_ID).startsWith("Set up the security keys of dave."));
    assertTrue(audit.all(EnrolmentLinkRejected.class).isEmpty(), "the late fragment was not checked");
  }

  @Test
  @DisplayName("the deprecated query form is still accepted - links already sent keep working - and reads no fragment")
  @SuppressWarnings("removal")
  void queryFormStillAccepted() {
    String token = issueToken();

    navigate("test/s6-enrolment?" + EnrolmentLinkView.QUERY_PARAMETER + "="
        + URLEncoder.encode(token, StandardCharsets.UTF_8), AdministrationFixture.EnrolmentView.class);

    assertTrue(text(EnrolmentLinkView.INTRO_ID).startsWith("Set up the security keys of dave."));
    List<String> sent = UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
        .map(call -> call.getInvocation().getExpression()).toList();
    assertTrue(sent.stream().noneMatch(js -> js.contains(EnrolmentLinkView.READ_FRAGMENT_SCRIPT)),
        String.valueOf(sent));
  }

  // ---------------------------------------------------------------------------------------
  // the bootstrap page

  /** The bootstrap request of {@code path}, as a JDK dynamic proxy. */
  private static VaadinRequest requestFor(String path) {
    return (VaadinRequest) Proxy.newProxyInstance(VaadinRequest.class.getClassLoader(),
        new Class<?>[] {VaadinRequest.class}, (proxy, method, args) -> switch (method.getName()) {
          case "getPathInfo" -> path;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "request " + path;
          default -> null;
        });
  }

  /** A response that records the headers it is given, as a JDK dynamic proxy. */
  private static VaadinResponse recording(Map<String, String> headers) {
    return (VaadinResponse) Proxy.newProxyInstance(VaadinResponse.class.getClassLoader(),
        new Class<?>[] {VaadinResponse.class}, (proxy, method, args) -> {
          switch (method.getName()) {
            case "setHeader" -> headers.put((String) args[0], (String) args[1]);
            case "hashCode" -> {
              return System.identityHashCode(proxy);
            }
            case "equals" -> {
              return proxy == args[0];
            }
            case "toString" -> {
              return "recording response";
            }
            default -> {
              return null;
            }
          }
          return null;
        });
  }

  @Test
  @DisplayName("the bootstrap page of the enrolment route says no-referrer and no-store, in the headers and in the document")
  void enrolmentPageHeaders() {
    Map<String, String> headers = new HashMap<>();
    Document document = Document.createShell("");

    new EnrolmentLinkResponseHeaders().modifyIndexHtmlResponse(
        new IndexHtmlResponse(requestFor("/test/s6-enrolment"), recording(headers), document));

    assertEquals("no-referrer", headers.get("Referrer-Policy"));
    assertEquals("no-store", headers.get("Cache-Control"));
    Element meta = document.head().selectFirst("meta[name=referrer]");
    assertTrue(meta != null && "no-referrer".equals(meta.attr("content")), document.head().html());
  }

  @Test
  @DisplayName("other routes and unknown paths keep their headers and their document")
  void otherPagesUnchanged() {
    for (String path : List.of("/test/s6-sign-in", "/no/such/route", "/")) {
      Map<String, String> headers = new HashMap<>();
      Document document = Document.createShell("");

      new EnrolmentLinkResponseHeaders().modifyIndexHtmlResponse(
          new IndexHtmlResponse(requestFor(path), recording(headers), document));

      assertTrue(headers.isEmpty(), path + ": " + headers);
      assertNull(document.head().selectFirst("meta[name=referrer]"), path);
    }
  }
}
