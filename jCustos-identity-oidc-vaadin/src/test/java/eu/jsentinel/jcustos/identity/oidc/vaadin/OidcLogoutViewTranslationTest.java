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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.oidc.api.LogoutRequest;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.router.Route;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * F29 follow-up: the confirmation of the OIDC logout route - shown when the request carries no
 * valid logout token - takes its texts from the application's Vaadin {@code I18NProvider}
 * (Vaadin's own {@code DefaultI18NProvider} over the test bundles in {@code vaadin-i18n/}) and
 * falls back to the English texts of 00.84.00. Browserless Vaadin, no mocking framework.
 */
@DisplayName("F29 follow-up - the OIDC logout confirmation follows the application's translations, English without one")
class OidcLogoutViewTranslationTest {

  /** Strong reference: Vaadin's CurrentInstance holds the UI weakly. */
  private UI ui;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.setAuthenticationService(
        FakeAuthenticationService.<String, String>forType(String.class));
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(PlainLogoutView.class, CustomTextLogoutView.class));
    MockVaadin.setup(MockedUI::new, new MockVaadinServlet(routes, MockedUI::new));
    ui = UI.getCurrent();
  }

  @AfterEach
  void stop() {
    try {
      MockVaadin.tearDown();
    } finally {
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
    }
  }

  @Test
  @DisplayName("without a translation for the locale the confirmation is the English text of 00.84.00")
  void noTranslation_showsTheEnglishFallback() {
    ui.setLocale(Locale.ENGLISH);

    ui.navigate(PlainLogoutView.class);

    assertEquals(List.of("Do you want to sign out?", "Sign out"), confirmationTexts());
  }

  @Test
  @DisplayName("with translations_de.properties the confirmation is German")
  void germanTranslation_isShown() {
    ui.setLocale(Locale.GERMAN);

    ui.navigate(PlainLogoutView.class);

    assertEquals(List.of("Möchten Sie sich abmelden?", "Abmelden"), confirmationTexts());
  }

  @Test
  @DisplayName("with translations_fr.properties the confirmation is French")
  void frenchTranslation_isShown() {
    ui.setLocale(Locale.FRENCH);

    ui.navigate(PlainLogoutView.class);

    assertEquals(List.of("Voulez-vous vous déconnecter ?", "Se déconnecter"), confirmationTexts());
  }

  @Test
  @DisplayName("an application's override of the two hooks wins over the translation")
  void override_winsOverTheTranslation() {
    ui.setLocale(Locale.GERMAN);

    ui.navigate(CustomTextLogoutView.class);

    assertEquals(List.of("Leave the workshop?", "Leave"), confirmationTexts());
  }

  @Test
  @DisplayName("the key contract is stable: jcustos.logout.confirmation.*")
  void keysAreStable() {
    assertEquals("jcustos.logout.confirmation.message",
        AbstractOidcLogoutView.KEY_CONFIRMATION_MESSAGE);
    assertEquals("jcustos.logout.confirmation.button",
        AbstractOidcLogoutView.KEY_CONFIRMATION_BUTTON);
  }

  /** The text of the paragraph and the caption of the confirmation button. */
  private List<String> confirmationTexts() {
    List<Component> shown = ui.getInternals().getActiveRouterTargetsChain().getFirst().getElement()
        .getChildren()
        .map(element -> element.getComponent().orElseThrow())
        .toList();
    Paragraph message = shown.stream().filter(Paragraph.class::isInstance)
        .map(Paragraph.class::cast).findFirst().orElseThrow();
    Button confirm = shown.stream().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(button -> AbstractOidcLogoutView.CONFIRM_BUTTON_ID.equals(button.getId().orElse(null)))
        .findFirst().orElseThrow();
    return List.of(message.getText(), confirm.getText());
  }

  /** An application's logout route that leaves the confirmation texts to the base class. */
  @Route("f29/logout")
  public static class PlainLogoutView extends AbstractOidcLogoutView {
    @Override protected URI endSessionEndpoint() {
      return URI.create("https://idp.example/oidc/logout");
    }

    @Override protected LogoutRequest logoutRequest() {
      return new LogoutRequest("ID-TOKEN", Optional.empty(), Optional.empty());
    }
  }

  /** An application's logout route that words the confirmation itself. */
  @Route("f29/custom-logout")
  public static class CustomTextLogoutView extends PlainLogoutView {
    @Override protected String confirmationMessage() {
      return "Leave the workshop?";
    }

    @Override protected String confirmationButtonText() {
      return "Leave";
    }
  }
}
