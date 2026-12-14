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
