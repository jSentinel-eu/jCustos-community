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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.checkbox.Checkbox;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * F29 follow-up: the texts of the library {@link LoginView} come from the application's Vaadin
 * {@code I18NProvider} - here Vaadin's own {@code DefaultI18NProvider} over the test bundles in
 * {@code vaadin-i18n/} - and fall back to the English texts of 00.84.00 where there is no
 * translation. The view is a plain subclass that translates nothing itself. No mocking
 * framework.
 */
@DisplayName("F29 follow-up - LoginView texts follow the application's translations, English without one")
class LoginViewTranslationBrowserlessTest extends BrowserlessTest {

  /** The English texts of 00.84.00, in the order of {@link #shownTexts()}. */
  private static final List<String> ENGLISH = List.of(
      "Sign In", "Username", "Enter your username", "Password", "Enter your password",
      "Remember me", "Sign In", "Clear");

  private static final List<String> GERMAN = List.of(
      "Anmelden", "Benutzername", "Benutzernamen eingeben", "Passwort", "Passwort eingeben",
      "Angemeldet bleiben", "Anmelden", "Leeren");

  /** translations_fr.properties leaves the password placeholder out: that one stays English. */
  private static final List<String> FRENCH = List.of(
      "Connexion", "Nom d'utilisateur", "Saisissez votre nom d'utilisateur", "Mot de passe",
      "Enter your password", "Se souvenir de moi", "Se connecter", "Effacer");

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("without a translation for the locale every text is the English text of 00.84.00")
  void noTranslation_showsTheEnglishFallback() {
    UI.getCurrent().setLocale(Locale.ENGLISH);

    navigate(PlainLoginView.class);

    assertEquals(ENGLISH, shownTexts());
  }

  @Test
  @DisplayName("with translations_de.properties the view is German without a subclass translating anything")
  void germanTranslation_isShown() {
    UI.getCurrent().setLocale(Locale.GERMAN);

    navigate(PlainLoginView.class);

    assertEquals(GERMAN, shownTexts());
  }

  @Test
  @DisplayName("with translations_fr.properties the view is French; a key the bundle lacks falls back to English")
  void frenchTranslation_isShownKeyByKey() {
    UI.getCurrent().setLocale(Locale.FRENCH);

    navigate(PlainLoginView.class);

    assertEquals(FRENCH, shownTexts());
  }

  @Test
  @DisplayName("UI.setLocale translates the open view again, also back to the English fallback")
  void localeChange_translatesTheOpenView() {
    UI.getCurrent().setLocale(Locale.GERMAN);
    navigate(PlainLoginView.class);
    assertEquals(GERMAN, shownTexts());

    UI.getCurrent().setLocale(Locale.FRENCH);
    assertEquals(FRENCH, shownTexts());

    UI.getCurrent().setLocale(Locale.ENGLISH);
    assertEquals(ENGLISH, shownTexts());
  }

  @Test
  @DisplayName("the key contract is stable: jcustos.login.*")
  void keysAreStable() {
    assertEquals("jcustos.login.title", LoginView.KEY_TITLE);
    assertEquals("jcustos.login.username.label", LoginView.KEY_USERNAME_LABEL);
    assertEquals("jcustos.login.username.placeholder", LoginView.KEY_USERNAME_PLACEHOLDER);
    assertEquals("jcustos.login.password.label", LoginView.KEY_PASSWORD_LABEL);
    assertEquals("jcustos.login.password.placeholder", LoginView.KEY_PASSWORD_PLACEHOLDER);
    assertEquals("jcustos.login.remember-me", LoginView.KEY_REMEMBER_ME);
    assertEquals("jcustos.login.sign-in", LoginView.KEY_SIGN_IN);
    assertEquals("jcustos.login.clear", LoginView.KEY_CLEAR);
  }

  /** Title, username label and placeholder, password label and placeholder, remember-me, buttons. */
  private List<String> shownTexts() {
    TextField username = $view(TextField.class).id(LoginView.TF_USERNAME_ID);
    PasswordField password = $view(PasswordField.class).id(LoginView.PF_PASSWORD_ID);
    return List.of(
        $view(H2.class).single().getText(),
        username.getLabel(),
        username.getPlaceholder(),
        password.getLabel(),
        password.getPlaceholder(),
        $view(Checkbox.class).id(LoginView.CB_REMEMBER_ME_ID).getLabel(),
        $view(Button.class).id(LoginView.BTN_LOGIN_ID).getText(),
        $view(Button.class).id(LoginView.BTN_CANCEL_ID).getText());
  }

  /**
   * An application's login view that leaves every text to the base class. It offers remember-me,
   * so the checkbox and its label are shown (hidden by default since 00.87.00, ER44).
   */
  @Route("test/i18n-login")
  public static class PlainLoginView extends LoginView {
    @Override protected boolean offerRememberMe() {
      return true;
    }

    @Override public boolean checkCredentials() {
      return false;
    }

    @Override public void navigateToApp() {
      // not reached in these tests
    }

    @Override public void reactOnFailedLogin() {
      // not reached in these tests
    }
  }
}
