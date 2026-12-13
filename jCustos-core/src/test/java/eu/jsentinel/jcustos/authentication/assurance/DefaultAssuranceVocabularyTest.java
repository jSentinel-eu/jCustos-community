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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.HARDWARE_BOUND;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.MULTI_FACTOR;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.PHISHING_RESISTANT;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.SINGLE_FACTOR;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/** B1: the standard vocabulary - table 0.2 of the TOTP/bridge concept and decision BR-1. */
@DisplayName("B1 - DefaultAssuranceVocabulary")
class DefaultAssuranceVocabularyTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final String IDP = "https://idp.example";
  private static final DefaultAssuranceVocabulary VOCABULARY = DefaultAssuranceVocabulary.standard();

  private static AuthenticationProof password() {
    return AuthenticationProof.password(T0);
  }

  private static AuthenticationProof totp() {
    return AuthenticationProof.totp(T0);
  }

  private static AuthenticationProof recoveryCode() {
    return AuthenticationProof.recoveryCode(T0);
  }

  private static AuthenticationProof enrolmentLink() {
    return AuthenticationProof.enrolmentLink(T0);
  }

  private static AuthenticationProof hardwareKey(boolean uv) {
    return AuthenticationProof.deviceBoundKey(T0, uv);
  }

  private static AuthenticationProof passkey(boolean uv) {
    return AuthenticationProof.syncedPasskey(T0, uv);
  }

  private static AuthenticationProof federated(AssuranceLevel level, String... amr) {
    return AuthenticationProof.federated(T0, new UpstreamAuthentication(IDP, Optional.empty(),
        new LinkedHashSet<>(List.of(amr)), level));
  }

  /** Table 0.2, one row per case: proofs, the expected amr in order, the expected level. */
  static Stream<Arguments> standardMapping() {
    return Stream.of(
        arguments("password", List.of(password()), List.of("pwd"), SINGLE_FACTOR),
        arguments("TOTP alone", List.of(totp()), List.of("otp"), SINGLE_FACTOR),
        arguments("password + TOTP", List.of(password(), totp()),
            List.of("pwd", "otp", "mfa"), MULTI_FACTOR),
        arguments("recovery code alone (passwordless)", List.of(recoveryCode()),
            List.of("otp"), SINGLE_FACTOR),
        arguments("password + recovery code", List.of(password(), recoveryCode()),
            List.of("pwd", "otp", "mfa"), MULTI_FACTOR),
        arguments("synced passkey without UV", List.of(passkey(false)), List.of("swk"),
            PHISHING_RESISTANT),
        arguments("synced passkey with UV", List.of(passkey(true)), List.of("swk", "user"),
            PHISHING_RESISTANT),
        arguments("device-bound key without UV", List.of(hardwareKey(false)), List.of("hwk"),
            HARDWARE_BOUND),
        arguments("device-bound key with UV", List.of(hardwareKey(true)),
            List.of("hwk", "user"), HARDWARE_BOUND),
        arguments("password + synced passkey", List.of(password(), passkey(true)),
            List.of("pwd", "swk", "user", "mfa"), PHISHING_RESISTANT),
        arguments("password + device-bound key", List.of(password(), hardwareKey(false)),
            List.of("pwd", "hwk", "mfa"), HARDWARE_BOUND),
        arguments("TOTP + recovery code (one factor)", List.of(totp(), recoveryCode()),
            List.of("otp"), SINGLE_FACTOR),
        arguments("TOTP + device-bound key (one factor)", List.of(totp(), hardwareKey(false)),
            List.of("otp", "hwk"), HARDWARE_BOUND),
        arguments("password twice", List.of(password(), password()), List.of("pwd"),
            SINGLE_FACTOR),
        arguments("enrolment link alone", List.of(enrolmentLink()), List.of(), SINGLE_FACTOR),
        arguments("password + enrolment link", List.of(password(), enrolmentLink()),
            List.of("pwd"), SINGLE_FACTOR),
        arguments("enrolment link + device-bound key", List.of(enrolmentLink(),
            hardwareKey(true)), List.of("hwk", "user"), HARDWARE_BOUND),
        arguments("federated, single factor", List.of(federated(SINGLE_FACTOR, "pwd")),
            List.of("pwd"), SINGLE_FACTOR),
        arguments("federated, provider's values kept", List.of(federated(HARDWARE_BOUND,
            "pwd", "mfa", "hwk")), List.of("pwd", "mfa", "hwk"), HARDWARE_BOUND),
        arguments("federated without amr keeps its level", List.of(federated(
            PHISHING_RESISTANT)), List.of(), PHISHING_RESISTANT),
        arguments("federated pwd + local TOTP", List.of(federated(SINGLE_FACTOR, "pwd"),
            totp()), List.of("pwd", "otp", "mfa"), MULTI_FACTOR),
        arguments("federated with unknown amr + local TOTP", List.of(federated(SINGLE_FACTOR,
            "x-unknown"), totp()), List.of("x-unknown", "otp"), SINGLE_FACTOR),
        arguments("federated biometric + local password (one claimed factor counts)",
            List.of(federated(SINGLE_FACTOR, "fpt"), password()), List.of("fpt", "pwd", "mfa"),
            MULTI_FACTOR),
        arguments("federated single factor, otp + sms (one factor) + local password", List.of(
            federated(SINGLE_FACTOR, "otp", "sms"), password()),
            List.of("otp", "sms", "pwd", "mfa"), MULTI_FACTOR),
        // the mapper's rating binds: amr claims never raise a federated login on their own
        arguments("federated SF with amr pwd + otp alone stays SINGLE_FACTOR, amr unchanged",
            List.of(federated(SINGLE_FACTOR, "pwd", "otp")), List.of("pwd", "otp"),
            SINGLE_FACTOR),
        arguments("federated SF with amr pwd + fpt alone stays SINGLE_FACTOR, amr unchanged",
            List.of(federated(SINGLE_FACTOR, "pwd", "fpt")), List.of("pwd", "fpt"),
            SINGLE_FACTOR),
        arguments("federated SF with amr mfa alone stays SINGLE_FACTOR", List.of(
            federated(SINGLE_FACTOR, "pwd", "mfa")), List.of("pwd", "mfa"), SINGLE_FACTOR),
        arguments("federated SF claiming two factors + local TOTP contributes none", List.of(
            federated(SINGLE_FACTOR, "pwd", "otp"), totp()), List.of("pwd", "otp"),
            SINGLE_FACTOR),
        arguments("federated SF claiming two factors + local password contributes none", List.of(
            federated(SINGLE_FACTOR, "pwd", "otp"), password()), List.of("pwd", "otp"),
            SINGLE_FACTOR),
        arguments("federated MF with amr pwd + otp alone adds no mfa", List.of(
            federated(MULTI_FACTOR, "pwd", "otp")), List.of("pwd", "otp"), MULTI_FACTOR),
        arguments("federated MF with amr pwd + otp + local TOTP adds mfa", List.of(
            federated(MULTI_FACTOR, "pwd", "otp"), totp()), List.of("pwd", "otp", "mfa"),
            MULTI_FACTOR),
        arguments("two federated SF logins of different factors, no local proof", List.of(
            federated(SINGLE_FACTOR, "pwd"), federated(SINGLE_FACTOR, "otp")),
            List.of("pwd", "otp"), SINGLE_FACTOR),
        arguments("two federated SF logins + enrolment link (local, but no factor)", List.of(
            federated(SINGLE_FACTOR, "pwd"), federated(SINGLE_FACTOR, "otp"), enrolmentLink()),
            List.of("pwd", "otp"), SINGLE_FACTOR),
        arguments("federated SF otp + federated SF pwd + local TOTP", List.of(
            federated(SINGLE_FACTOR, "otp"), federated(SINGLE_FACTOR, "pwd"), totp()),
            List.of("otp", "pwd", "mfa"), MULTI_FACTOR),
        arguments("federated single factor + local device-bound key", List.of(
            federated(SINGLE_FACTOR, "otp"), hardwareKey(false)), List.of("otp", "hwk"),
            HARDWARE_BOUND),
        arguments("federated multi-factor + local password", List.of(
            federated(MULTI_FACTOR), password()), List.of("pwd"), MULTI_FACTOR),
        arguments("federated phishing-resistant + local device-bound key", List.of(
            federated(PHISHING_RESISTANT), hardwareKey(false)), List.of("hwk"), HARDWARE_BOUND));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("standardMapping")
  @DisplayName("table 0.2: amr after RFC 8176 and the level of the proofs")
  void standardMappingTable(String name, List<AuthenticationProof> proofs, List<String> amr,
                            AssuranceLevel level) {
    assertEquals(amr, List.copyOf(VOCABULARY.amrOf(proofs)), "amr of " + name);
    assertEquals(level, VOCABULARY.levelOf(proofs), "level of " + name);
  }

  @Test
  @DisplayName("amrOf answers an unmodifiable set, and an empty one for no proof")
  void amrOfShape() {
    Set<String> amr = VOCABULARY.amrOf(List.of(password(), totp()));
    assertThrows(UnsupportedOperationException.class, () -> amr.add("x"));
    assertTrue(VOCABULARY.amrOf(List.of()).isEmpty());
    assertThrows(NullPointerException.class, () -> VOCABULARY.amrOf(null));
  }

  @Test
  @DisplayName("levelOf refuses an empty list: without a proof there is nothing to rate")
  void levelOfNeedsAProof() {
    assertThrows(IllegalArgumentException.class, () -> VOCABULARY.levelOf(List.of()));
    assertThrows(NullPointerException.class, () -> VOCABULARY.levelOf(null));
  }

  @Nested
  @DisplayName("acr (decision BR-1, option a)")
  class Acr {

    @Test
    @DisplayName("outgoing: own URNs for the lower levels, phr/phrh for the strong ones")
    void outgoing() {
      assertEquals(Optional.of("urn:jcustos:acr:sf"), VOCABULARY.acrOf(SINGLE_FACTOR));
      assertEquals(Optional.of("urn:jcustos:acr:mfa"), VOCABULARY.acrOf(MULTI_FACTOR));
      assertEquals(Optional.of("phr"), VOCABULARY.acrOf(PHISHING_RESISTANT));
      assertEquals(Optional.of("phrh"), VOCABULARY.acrOf(HARDWARE_BOUND));
      assertEquals(DefaultAssuranceVocabulary.ACR_SINGLE_FACTOR, "urn:jcustos:acr:sf");
      assertEquals(DefaultAssuranceVocabulary.ACR_MULTI_FACTOR, "urn:jcustos:acr:mfa");
      assertEquals(DefaultAssuranceVocabulary.ACR_PHISHING_RESISTANT, "phr");
      assertEquals(DefaultAssuranceVocabulary.ACR_PHISHING_RESISTANT_HARDWARE, "phrh");
      assertThrows(NullPointerException.class, () -> VOCABULARY.acrOf(null));
    }

    @Test
    @DisplayName("supportedAcrValues lists the values weakest first")
    void supported() {
      assertEquals(List.of("urn:jcustos:acr:sf", "urn:jcustos:acr:mfa", "phr", "phrh"),
          VOCABULARY.supportedAcrValues());
    }

    @Test
    @DisplayName("incoming: every outgoing value maps back to its level, from any issuer")
    void incomingRoundTrip() {
      for (AssuranceLevel level : AssuranceLevel.values()) {
        String acr = VOCABULARY.acrOf(level).orElseThrow();
        assertEquals(Optional.of(level), VOCABULARY.levelOfAcr(IDP, acr), acr);
        assertEquals(Optional.of(level), VOCABULARY.levelOfAcr("https://other.example", acr));
      }
    }

    @Test
    @DisplayName("incoming: an unknown value maps to nothing; the match is exact")
    void incomingUnknown() {
      for (String acr : List.of("", "PHR", "phr ", "0", "1", "urn:jcustos:acr:", "mfa",
          "http://idmanagement.gov/ns/assurance/aal/2")) {
        assertEquals(Optional.empty(), VOCABULARY.levelOfAcr(IDP, acr), acr);
      }
      assertThrows(NullPointerException.class, () -> VOCABULARY.levelOfAcr(null, "phr"));
      assertThrows(NullPointerException.class, () -> VOCABULARY.levelOfAcr(IDP, null));
    }

    @Test
    @DisplayName("standard() is one shared instance, also through the interface")
    void standardInstance() {
      assertSame(DefaultAssuranceVocabulary.standard(), AssuranceVocabulary.standard());
      assertEquals(Optional.of("phrh"),
          DefaultAssuranceVocabulary.standard().acrOf(HARDWARE_BOUND));
      assertEquals(Optional.of("urn:jcustos:acr:sf"),
          AssuranceVocabulary.standard().acrOf(SINGLE_FACTOR));
      assertTrue(VOCABULARY.toString().contains("phrh"));
    }
  }

  @Nested
  @DisplayName("configured acr values")
  class Configured {

    @Test
    @DisplayName("replace the standard values; a level without an entry has no acr")
    void replace() {
      Map<AssuranceLevel, String> values = new HashMap<>();
      values.put(MULTI_FACTOR, "silver");
      values.put(HARDWARE_BOUND, "gold");
      DefaultAssuranceVocabulary vocabulary =
          DefaultAssuranceVocabulary.withAcrValues(values).getOrThrow();
      values.put(SINGLE_FACTOR, "bronze");

      assertEquals(Optional.empty(), vocabulary.acrOf(SINGLE_FACTOR), "copied on creation");
      assertEquals(Optional.of("silver"), vocabulary.acrOf(MULTI_FACTOR));
      assertEquals(Optional.empty(), vocabulary.acrOf(PHISHING_RESISTANT));
      assertEquals(Optional.of("gold"), vocabulary.acrOf(HARDWARE_BOUND));
      assertEquals(List.of("silver", "gold"), vocabulary.supportedAcrValues());
      assertEquals(Optional.of(HARDWARE_BOUND), vocabulary.levelOfAcr(IDP, "gold"));
      assertEquals(Optional.empty(), vocabulary.levelOfAcr(IDP, "phrh"), "standard replaced");
      assertEquals(Optional.empty(), vocabulary.levelOfAcr(IDP, "bronze"));
      assertEquals(List.of("pwd", "otp", "mfa"),
          List.copyOf(vocabulary.amrOf(List.of(password(), totp()))), "amr unchanged");
    }

    @Test
    @DisplayName("an empty map gives a vocabulary without acr")
    void empty() {
      DefaultAssuranceVocabulary vocabulary =
          DefaultAssuranceVocabulary.withAcrValues(Map.of()).getOrThrow();
      for (AssuranceLevel level : AssuranceLevel.values()) {
        assertEquals(Optional.empty(), vocabulary.acrOf(level));
      }
      assertEquals(List.of(), vocabulary.supportedAcrValues());
      assertEquals(Optional.empty(), vocabulary.levelOfAcr(IDP, "phr"));
    }

    @Test
    @DisplayName("refuse empty values, whitespace, duplicates and null entries")
    void invalid() {
      assertFailure(Map.of(SINGLE_FACTOR, ""), "SINGLE_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, " "), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a b"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "ab\t"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\"b"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\\b"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\u0000"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\u001F"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\u007F"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "gr\u00FCn"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "a\u00A0b"), "MULTI_FACTOR");
      assertFailure(Map.of(MULTI_FACTOR, "same", HARDWARE_BOUND, "same"),
          "'same' is used for both MULTI_FACTOR and HARDWARE_BOUND");
      Map<AssuranceLevel, String> nullValue = new EnumMap<>(AssuranceLevel.class);
      nullValue.put(PHISHING_RESISTANT, null);
      assertFailure(nullValue, "PHISHING_RESISTANT");
      Map<AssuranceLevel, String> nullKey = new HashMap<>();
      nullKey.put(null, "x");
      assertFailure(nullKey, "null level");
      assertThrows(NullPointerException.class,
          () -> DefaultAssuranceVocabulary.withAcrValues(null));
    }

    @Test
    @DisplayName("accept every RFC 6749 NQCHAR, including the edges of its ranges")
    void nqChars() {
      StringBuilder all = new StringBuilder();
      for (char c = 0x21; c <= 0x7E; c++) {
        if (c != '"' && c != '\\') {
          all.append(c);
        }
      }
      DefaultAssuranceVocabulary vocabulary = DefaultAssuranceVocabulary.withAcrValues(
          Map.of(SINGLE_FACTOR, all.toString(), MULTI_FACTOR, "!", PHISHING_RESISTANT, "#[]~",
              HARDWARE_BOUND, "urn:example:acr:2")).getOrThrow();
      assertEquals(Optional.of(all.toString()), vocabulary.acrOf(SINGLE_FACTOR));
      assertEquals(Optional.of("#[]~"), vocabulary.acrOf(PHISHING_RESISTANT));
    }

    @Test
    @DisplayName("the first invalid entry is reported weakest level first")
    void firstInvalidEntry() {
      Map<AssuranceLevel, String> values = new HashMap<>();
      values.put(HARDWARE_BOUND, "");
      values.put(SINGLE_FACTOR, "");
      assertFailure(values, "SINGLE_FACTOR");
    }

    private static void assertFailure(Map<AssuranceLevel, String> values, String fragment) {
      Result<DefaultAssuranceVocabulary, String> result =
          DefaultAssuranceVocabulary.withAcrValues(values);
      assertTrue(result.isFailure(), values.toString());
      String message = result.fold(ok -> "", error -> error);
      assertTrue(message.contains(fragment), message);
    }
  }

  @Nested
  @DisplayName("incoming amr")
  class IncomingAmr {

    static Stream<Arguments> amrLevels() {
      return Stream.of(
          arguments(List.of(), Optional.empty()),
          arguments(List.of("x-unknown"), Optional.empty()),
          arguments(List.of("fido"), Optional.empty()),
          arguments(List.of("pwd"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("hwk"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("swk", "user"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("user"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("pwd", "x-unknown"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("otp", "hwk", "sms", "tel", "sc", "swk"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("face", "iris", "retina", "vbm", "fpt"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("pin", "kba"), Optional.of(SINGLE_FACTOR)),
          arguments(List.of("mfa"), Optional.of(MULTI_FACTOR)),
          arguments(List.of("pwd", "otp"), Optional.of(MULTI_FACTOR)),
          arguments(List.of("pin", "hwk"), Optional.of(MULTI_FACTOR)),
          arguments(List.of("kba", "fpt"), Optional.of(MULTI_FACTOR)),
          arguments(List.of("face", "sc"), Optional.of(MULTI_FACTOR)),
          arguments(List.of("pwd", "hwk", "mfa", "user"), Optional.of(MULTI_FACTOR)));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("amrLevels")
    @DisplayName("amr reaches MULTI_FACTOR at most; unknown values map to nothing")
    void amrLevel(List<String> amr, Optional<AssuranceLevel> expected) {
      assertEquals(expected, VOCABULARY.levelOfAmr(IDP, new LinkedHashSet<>(amr)));
    }

    @Test
    @DisplayName("null arguments are refused")
    void nulls() {
      assertThrows(NullPointerException.class, () -> VOCABULARY.levelOfAmr(null, Set.of()));
      assertThrows(NullPointerException.class, () -> VOCABULARY.levelOfAmr(IDP, null));
    }
  }

  @Nested
  @DisplayName("interface defaults")
  class InterfaceDefaults {

    /** A minimal application vocabulary: one acr for every level, no amr mapping. */
    private final AssuranceVocabulary flat = new AssuranceVocabulary() {
      @Override
      public Set<String> amrOf(List<AuthenticationProof> proofs) {
        return Set.of();
      }

      @Override
      public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
        return SINGLE_FACTOR;
      }

      @Override
      public Optional<String> acrOf(AssuranceLevel level) {
        return level == PHISHING_RESISTANT ? Optional.empty() : Optional.of("one");
      }

      @Override
      public Optional<AssuranceLevel> levelOfAcr(String issuer, String acr) {
        return Optional.empty();
      }
    };

    @Test
    @DisplayName("levelOfAmr knows no value by default")
    void levelOfAmrDefault() {
      assertEquals(Optional.empty(), flat.levelOfAmr(IDP, Set.of("pwd", "otp", "mfa")));
      assertThrows(NullPointerException.class, () -> flat.levelOfAmr(null, Set.of()));
      assertThrows(NullPointerException.class, () -> flat.levelOfAmr(IDP, null));
    }

    @Test
    @DisplayName("supportedAcrValues drops duplicates and levels without a value")
    void supportedDefault() {
      List<String> supported = new ArrayList<>(flat.supportedAcrValues());
      assertEquals(List.of("one"), supported);
    }
  }
}
