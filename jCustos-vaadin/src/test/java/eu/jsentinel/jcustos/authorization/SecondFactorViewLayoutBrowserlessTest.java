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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.radiobutton.RadioButtonGroup;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.LoginViewSecondFactorBrowserlessTest.TestSecondFactorView;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4a/T4 (00.86.00): the {@link SecondFactorView} as its constructor builds it, before a
 * pending login is shown - the centred card of fixed width, the hidden choice with its labels,
 * the container of the factor and the tertiary cancel button. Browserless; the view is the
 * concrete test view of {@link LoginViewSecondFactorBrowserlessTest}. No mocks.
 */
@DisplayName("S4a - SecondFactorView layout")
class SecondFactorViewLayoutBrowserlessTest extends BrowserlessTest {

  @BeforeEach
  void english() {
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @SuppressWarnings("unchecked")
  private static <T extends Component> T find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return (T) root;
    }
    return (T) root.getChildren().map(child -> (Component) find(child, id))
        .filter(Objects::nonNull).findFirst().orElse(null);
  }

  @Test
  @DisplayName("the view as built: centred card, hidden choice with labels, full-width container, tertiary cancel")
  void asBuilt() {
    TestSecondFactorView view = new TestSecondFactorView();

    VerticalLayout wrapper = (VerticalLayout) view.getChildren().findFirst().orElseThrow();
    assertTrue(wrapper.hasClassName("second-factor-view"));
    assertEquals("100%", wrapper.getWidth());
    assertEquals("100%", wrapper.getHeight());
    assertEquals(FlexComponent.Alignment.CENTER, wrapper.getDefaultHorizontalComponentAlignment());
    assertEquals(FlexComponent.JustifyContentMode.CENTER, wrapper.getJustifyContentMode());

    VerticalLayout card = (VerticalLayout) wrapper.getChildren().findFirst().orElseThrow();
    assertTrue(card.hasClassName("second-factor-card"));
    assertEquals(FlexComponent.Alignment.STRETCH, card.getAlignItems());
    assertEquals("22em", card.getWidth());
    assertTrue(card.isPadding());
    assertFalse(card.isSpacing());

    RadioButtonGroup<ProofMethod> choice = find(view, SecondFactorView.RG_FACTOR_ID);
    assertFalse(choice.isVisible(), "the choice appears only with more than one factor");
    assertEquals("Authenticator app (TOTP)",
        choice.getItemLabelGenerator().apply(ProofMethod.TOTP));
    assertEquals("Security key", choice.getItemLabelGenerator().apply(ProofMethod.SECURITY_KEY));
    assertEquals("Use a recovery code",
        choice.getItemLabelGenerator().apply(ProofMethod.RECOVERY_CODE));

    Div container = find(view, SecondFactorView.FACTOR_CONTAINER_ID);
    assertEquals("100%", container.getWidth());
    Button cancel = find(view, SecondFactorView.BTN_CANCEL_ID);
    assertEquals("Cancel", cancel.getText());
    assertTrue(cancel.hasThemeName(ButtonVariant.LUMO_TERTIARY.getVariantName()));
  }
}
