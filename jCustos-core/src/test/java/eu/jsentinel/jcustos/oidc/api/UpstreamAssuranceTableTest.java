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
package eu.jsentinel.jcustos.oidc.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.DefaultAssuranceVocabulary;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2; decisions BR-2, B1-D2): the issuer-bound table mapper.
 * Real tables and the real standard vocabulary; no mocks.
 */
@DisplayName("B3 — UpstreamAssuranceTable rates acr/amr of one issuer")
class UpstreamAssuranceTableTest {

  private static final String ISSUER = "https://idp.example";
  private static final String OTHER = "https://other.example";

  private static UpstreamAssuranceTable table() {
    return UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acr("loa4", AssuranceLevel.HARDWARE_BOUND)
        .amr("vendor-mfa", AssuranceLevel.MULTI_FACTOR)
        .amr("vendor-fido", AssuranceLevel.PHISHING_RESISTANT)
        .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .build()
        .getOrThrow();
  }

  private static Optional<AssuranceLevel> rate(UpstreamAssuranceMapper mapper, String issuer,
                                               String acr, String... amr) {
    return mapper.levelOf(issuer, Optional.ofNullable(acr), Set.of(amr));
  }

  @Nested
  @DisplayName("precedence")
  class Precedence {

    @Test
    @DisplayName("a known acr decides, whatever the amr claims")
    void knownAcrDecides() {
      assertEquals(Optional.of(AssuranceLevel.SINGLE_FACTOR),
          rate(table(), ISSUER, "loa1", "vendor-fido"),
          "the provider's context class is not overruled by a stronger amr");
      assertEquals(Optional.of(AssuranceLevel.HARDWARE_BOUND),
          rate(table(), ISSUER, "loa4", "pwd"));
    }

    @Test
    @DisplayName("without a known acr, the strongest known amr value rates the login")
    void amrRatesWithoutKnownAcr() {
      assertEquals(Optional.of(AssuranceLevel.PHISHING_RESISTANT),
          rate(table(), ISSUER, "unknown-acr", "pwd", "vendor-fido", "x"));
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR),
          rate(table(), ISSUER, null, "pwd", "vendor-mfa"));
      assertEquals(Optional.of(AssuranceLevel.SINGLE_FACTOR), rate(table(), ISSUER, null, "pwd"));
    }

    @Test
    @DisplayName("BR-2: nothing known gives empty, so the caller applies SINGLE_FACTOR")
    void nothingKnownIsEmpty() {
      assertEquals(Optional.empty(), rate(table(), ISSUER, "loa9", "face-scan"));
      assertEquals(Optional.empty(), rate(table(), ISSUER, null));
    }

    @Test
    @DisplayName("B1-D2: claims of another issuer are never rated")
    void otherIssuerIsNotRated() {
      assertEquals(Optional.empty(), rate(table(), OTHER, "loa4", "vendor-fido"));
      assertFalse(table().recognizesAcr(OTHER, "loa4"));
      assertFalse(table().recognizesAmr(OTHER, "pwd"));
    }
  }

  @Nested
  @DisplayName("vocabulary")
  class Vocabulary {

    @Test
    @DisplayName("acrValuesOf trusts the issuer with the vocabulary's acr values; an explicit entry wins")
    void acrValuesOfVocabulary() {
      UpstreamAssuranceTable table = UpstreamAssuranceTable.forIssuer(ISSUER)
          .acr(DefaultAssuranceVocabulary.ACR_PHISHING_RESISTANT, AssuranceLevel.MULTI_FACTOR)
          .acrValuesOf(AssuranceVocabulary.standard())
          .build().getOrThrow();
      assertEquals(Optional.of(AssuranceLevel.HARDWARE_BOUND), rate(table, ISSUER, "phrh"));
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR), rate(table, ISSUER, "phr"),
          "the explicit, more cautious entry takes precedence over the vocabulary");
      assertTrue(table.recognizesAcr(ISSUER, "urn:jcustos:acr:mfa"));
      assertFalse(table.recognizesAcr(ISSUER, "loa2"));
    }

    @Test
    @DisplayName("amrValuesOf rates the RFC 8176 set: two factors or mfa reach MULTI_FACTOR, never more")
    void amrValuesOfVocabulary() {
      UpstreamAssuranceTable table = UpstreamAssuranceTable.forIssuer(ISSUER)
          .amrValuesOf(AssuranceVocabulary.standard())
          .build().getOrThrow();
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR), rate(table, ISSUER, null, "pwd", "otp"));
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR), rate(table, ISSUER, null, "mfa"));
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR), rate(table, ISSUER, null, "hwk", "pin"),
          "amr does not prove an origin-bound key");
      assertEquals(Optional.of(AssuranceLevel.SINGLE_FACTOR), rate(table, ISSUER, null, "pwd"));
      assertTrue(table.recognizesAmr(ISSUER, "otp"));
      assertFalse(table.recognizesAmr(ISSUER, "ngcmfa"));
    }

    @Test
    @DisplayName("a table entry and the vocabulary together: the stronger rating of the amr set counts")
    void tableAndVocabularyTogether() {
      UpstreamAssuranceTable table = UpstreamAssuranceTable.forIssuer(ISSUER)
          .amr("vendor-fido", AssuranceLevel.PHISHING_RESISTANT)
          .amrValuesOf(AssuranceVocabulary.standard())
          .build().getOrThrow();
      assertEquals(Optional.of(AssuranceLevel.PHISHING_RESISTANT),
          rate(table, ISSUER, null, "pwd", "otp", "vendor-fido"));
      assertEquals(Optional.of(AssuranceLevel.MULTI_FACTOR), rate(table, ISSUER, null, "pwd", "otp"));
    }

    @Test
    @DisplayName("UpstreamAssuranceMapper.standard is bound to its issuer")
    void standardFactory() {
      UpstreamAssuranceMapper mapper =
          UpstreamAssuranceMapper.standard(ISSUER, AssuranceVocabulary.standard()).getOrThrow();
      assertEquals(Optional.of(AssuranceLevel.PHISHING_RESISTANT), rate(mapper, ISSUER, "phr"));
      assertEquals(Optional.empty(), rate(mapper, OTHER, "phr"));
      assertTrue(UpstreamAssuranceMapper.standard(" ", AssuranceVocabulary.standard()).isFailure());
    }
  }

  @Nested
  @DisplayName("builder")
  class BuilderRules {

    @Test
    @DisplayName("a blank issuer, a blank value, a null level and a contradiction are refused")
    void invalidEntriesAreRefused() {
      assertFailure("the issuer must not be blank", UpstreamAssuranceTable.forIssuer(" ").build());
      assertFailure("the issuer must not be blank", UpstreamAssuranceTable.forIssuer(null).build());
      assertFailure("an acr value must not be blank",
          UpstreamAssuranceTable.forIssuer(ISSUER).acr(" ", AssuranceLevel.SINGLE_FACTOR).build());
      assertFailure("an amr value must not be blank",
          UpstreamAssuranceTable.forIssuer(ISSUER).amr(null, AssuranceLevel.SINGLE_FACTOR).build());
      assertFailure("the level of amr value 'otp' must not be null",
          UpstreamAssuranceTable.forIssuer(ISSUER).amr("otp", null).build());
      assertFailure("acr value 'loa' is given both SINGLE_FACTOR and MULTI_FACTOR",
          UpstreamAssuranceTable.forIssuer(ISSUER)
              .acr("loa", AssuranceLevel.SINGLE_FACTOR)
              .acr("loa", AssuranceLevel.MULTI_FACTOR)
              .acr("later", AssuranceLevel.MULTI_FACTOR)
              .build());
    }

    @Test
    @DisplayName("the first problem is reported; a repeated identical entry is no problem")
    void firstProblemWins() {
      assertFailure("an acr value must not be blank",
          UpstreamAssuranceTable.forIssuer(ISSUER)
              .acr("", AssuranceLevel.SINGLE_FACTOR)
              .amr("x", null)
              .build());
      assertTrue(UpstreamAssuranceTable.forIssuer(ISSUER)
          .amr("otp", AssuranceLevel.SINGLE_FACTOR)
          .amr("otp", AssuranceLevel.SINGLE_FACTOR)
          .build().isSuccess());
    }

    @Test
    @DisplayName("a null vocabulary is a programming error")
    void nullVocabulary() {
      assertThrows(NullPointerException.class,
          () -> UpstreamAssuranceTable.forIssuer(ISSUER).acrValuesOf(null));
      assertThrows(NullPointerException.class,
          () -> UpstreamAssuranceTable.forIssuer(ISSUER).amrValuesOf(null));
    }

    @Test
    @DisplayName("the issuer and the table are visible in toString, nothing else")
    void describesItself() {
      UpstreamAssuranceTable table = table();
      assertEquals(ISSUER, table.issuer());
      assertTrue(table.toString().contains(ISSUER));
      assertTrue(table.toString().contains("loa2"));
    }
  }

  @Nested
  @DisplayName("byIssuer")
  class ByIssuer {

    @Test
    @DisplayName("each issuer goes to its own mapper; an unknown issuer is rated by nobody")
    void dispatchesOnTheExactIssuer() {
      Map<String, UpstreamAssuranceMapper> mappers = new LinkedHashMap<>();
      mappers.put(ISSUER, table());
      mappers.put(OTHER, UpstreamAssuranceTable.forIssuer(OTHER)
          .acr("loa1", AssuranceLevel.HARDWARE_BOUND).build().getOrThrow());
      UpstreamAssuranceMapper mapper = UpstreamAssuranceMapper.byIssuer(mappers).getOrThrow();

      assertEquals(Optional.of(AssuranceLevel.SINGLE_FACTOR), rate(mapper, ISSUER, "loa1"));
      assertEquals(Optional.of(AssuranceLevel.HARDWARE_BOUND), rate(mapper, OTHER, "loa1"));
      assertEquals(Optional.empty(), rate(mapper, ISSUER + "/", "loa1"));
      assertTrue(mapper.recognizesAcr(ISSUER, "loa2"));
      assertTrue(mapper.recognizesAmr(ISSUER, "vendor-mfa"));
      assertFalse(mapper.recognizesAcr("https://third.example", "loa2"));
      assertFalse(mapper.recognizesAmr("https://third.example", "pwd"));
      assertTrue(mapper.toString().contains(OTHER));
    }

    @Test
    @DisplayName("a blank issuer or a null mapper is refused")
    void invalidEntries() {
      Map<String, UpstreamAssuranceMapper> blank = new LinkedHashMap<>();
      blank.put(" ", UpstreamAssuranceMapper.none());
      assertFailure("an issuer must not be blank", UpstreamAssuranceMapper.byIssuer(blank));
      Map<String, UpstreamAssuranceMapper> nullMapper = new LinkedHashMap<>();
      nullMapper.put(ISSUER, null);
      assertFailure("the mapper of issuer " + ISSUER + " must not be null",
          UpstreamAssuranceMapper.byIssuer(nullMapper));
    }
  }

  @Nested
  @DisplayName("RF17: the way back from a level to the acr a step-up requests")
  class WayBack {

    private UpstreamAssuranceTable requesting() {
      return UpstreamAssuranceTable.forIssuer(ISSUER)
          .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
          .acr("loa2", AssuranceLevel.MULTI_FACTOR)
          .acr("loa4", AssuranceLevel.HARDWARE_BOUND)
          .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
          .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "loa4")
          .build()
          .getOrThrow();
    }

    @Test
    @DisplayName("acrForLevel names the value for its level, nothing for another level or issuer")
    void explicitEntries() {
      UpstreamAssuranceTable table = requesting();
      assertEquals(Optional.of("loa2"), table.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
      assertEquals(Optional.of("loa4"), table.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
      assertEquals(Optional.empty(), table.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT));
      assertEquals(Optional.empty(), table.acrOf(OTHER, AssuranceLevel.MULTI_FACTOR),
          "B1-D2: no acr is named for another issuer");
    }

    @Test
    @DisplayName("a table without acrForLevel or vocabulary names no acr")
    void ratingOnlyTableNamesNothing() {
      for (AssuranceLevel level : AssuranceLevel.values()) {
        assertEquals(Optional.empty(), table().acrOf(ISSUER, level), level.name());
      }
    }

    @Test
    @DisplayName("a vocabulary table names the vocabulary's acr; an explicit entry rating it otherwise suppresses it")
    void vocabularyFallback() {
      UpstreamAssuranceMapper standard =
          UpstreamAssuranceMapper.standard(ISSUER, AssuranceVocabulary.standard()).getOrThrow();
      assertEquals(Optional.of("urn:jcustos:acr:mfa"),
          standard.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
      assertEquals(Optional.of("phr"), standard.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT));
      assertEquals(Optional.of("phrh"), standard.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
      assertEquals(Optional.empty(), standard.acrOf(OTHER, AssuranceLevel.HARDWARE_BOUND));

      UpstreamAssuranceTable downgraded = UpstreamAssuranceTable.forIssuer(ISSUER)
          .acr("phr", AssuranceLevel.MULTI_FACTOR)
          .acrValuesOf(AssuranceVocabulary.standard())
          .build()
          .getOrThrow();
      assertEquals(Optional.empty(), downgraded.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT),
          "the table rates phr MULTI_FACTOR; requesting it for PHISHING_RESISTANT could never meet it");
    }

    @Test
    @DisplayName("build() refuses a requested acr the table rates at another level or not at all")
    void inconsistentEntryRefused() {
      assertFailure("the requested acr value 'loa1' for MULTI_FACTOR is rated SINGLE_FACTOR by "
              + "this table; a provider honouring the request would not meet the requirement",
          UpstreamAssuranceTable.forIssuer(ISSUER)
              .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
              .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa1")
              .build());
      assertFailure("the requested acr value 'gold' for HARDWARE_BOUND is rated by nothing by "
              + "this table; a provider honouring the request would not meet the requirement",
          UpstreamAssuranceTable.forIssuer(ISSUER)
              .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "gold")
              .build());
    }

    @Test
    @DisplayName("build() refuses an unsafe value, a null level and two values for one level")
    void malformedEntriesRefused() {
      String unsafe = "the requested acr value for MULTI_FACTOR must be visible ASCII without "
          + "white space, double quotes or backslashes";
      for (String value : new String[] {null, "", "a b", "a\"b", "a\\b", "a\nb", "\u00e9"}) {
        assertFailure(unsafe, UpstreamAssuranceTable.forIssuer(ISSUER)
            .acrForLevel(AssuranceLevel.MULTI_FACTOR, value).build());
      }
      assertFailure("the level of a requested acr value must not be null",
          UpstreamAssuranceTable.forIssuer(ISSUER).acrForLevel(null, "loa2").build());
      assertFailure("level MULTI_FACTOR is given both requested acr values 'loa2' and 'loa3'",
          UpstreamAssuranceTable.forIssuer(ISSUER)
              .acr("loa2", AssuranceLevel.MULTI_FACTOR)
              .acr("loa3", AssuranceLevel.MULTI_FACTOR)
              .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
              .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa3")
              .build());
      assertTrue(UpstreamAssuranceTable.forIssuer(ISSUER)
          .acr("loa2", AssuranceLevel.MULTI_FACTOR)
          .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
          .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
          .build().isSuccess(), "the same value twice is no conflict");
    }

    @Test
    @DisplayName("byIssuer hands acrOf to the issuer's mapper; none() and a lambda name nothing")
    void byIssuerAndDefaults() {
      UpstreamAssuranceMapper combined = UpstreamAssuranceMapper.byIssuer(Map.of(
          ISSUER, requesting(),
          OTHER, UpstreamAssuranceMapper.none())).getOrThrow();
      assertEquals(Optional.of("loa2"), combined.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
      assertEquals(Optional.empty(), combined.acrOf(OTHER, AssuranceLevel.MULTI_FACTOR));
      assertEquals(Optional.empty(),
          combined.acrOf("https://unknown.example", AssuranceLevel.MULTI_FACTOR));
      UpstreamAssuranceMapper lambda =
          (issuer, acr, amr) -> Optional.of(AssuranceLevel.HARDWARE_BOUND);
      assertEquals(Optional.empty(), lambda.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
      assertThrows(NullPointerException.class, () -> lambda.acrOf(ISSUER, null));
    }

    @Test
    @DisplayName("isRequestableAcr admits visible ASCII without space, quote and backslash")
    void requestable() {
      assertTrue(UpstreamAssuranceTable.isRequestableAcr("urn:okta:loa:2fa:any"));
      assertTrue(UpstreamAssuranceTable.isRequestableAcr(
          "http://schemas.openid.net/pape/policies/2007/06/multi-factor"));
      assertFalse(UpstreamAssuranceTable.isRequestableAcr(null));
      assertFalse(UpstreamAssuranceTable.isRequestableAcr("two words"));
      assertFalse(UpstreamAssuranceTable.isRequestableAcr("q\"uote"));
    }
  }

  @Test
  @DisplayName("none() knows nothing, and the default recognise methods follow levelOf")
  void noneKnowsNothing() {
    UpstreamAssuranceMapper none = UpstreamAssuranceMapper.none();
    assertEquals(Optional.empty(), rate(none, ISSUER, "phrh", "mfa"));
    assertFalse(none.recognizesAcr(ISSUER, "phrh"));
    assertFalse(none.recognizesAmr(ISSUER, "mfa"));
    UpstreamAssuranceMapper lambda = (issuer, acr, amr) -> amr.contains("mfa")
        ? Optional.of(AssuranceLevel.MULTI_FACTOR)
        : acr.filter("gold"::equals).map(ignored -> AssuranceLevel.HARDWARE_BOUND);
    assertTrue(lambda.recognizesAmr(ISSUER, "mfa"));
    assertFalse(lambda.recognizesAmr(ISSUER, "pwd"));
    assertTrue(lambda.recognizesAcr(ISSUER, "gold"));
    assertFalse(lambda.recognizesAcr(ISSUER, "silver"));
  }

  private static void assertFailure(String expected, Result<?, String> result) {
    assertTrue(result.isFailure(), "expected a failure, got " + result);
    assertEquals(expected, result.fold(ok -> "", error -> error));
  }
}
