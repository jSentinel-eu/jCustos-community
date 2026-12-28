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
package eu.jsentinel.jcustos.webauthn.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S10a: every {@link CeremonyError} of a refused registration has its HTTP status (the table
 * covers every permitted variant, so a new one fails here), and the JSON writer writes back what
 * {@link BoundedJson} read.
 */
@DisplayName("S10a - status of every registration error, JSON written back")
class WebAuthnRestErrorMappingTest {

  private static final Map<CeremonyError, HttpStatus> TABLE = table();

  private static Map<CeremonyError, HttpStatus> table() {
    Map<CeremonyError, HttpStatus> table = new LinkedHashMap<>();
    table.put(new CeremonyError.Malformed(), HttpStatus.BAD_REQUEST);
    table.put(new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)), HttpStatus.UNAUTHORIZED);
    table.put(new CeremonyError.OriginRejected(), HttpStatus.FORBIDDEN);
    table.put(new CeremonyError.BindingMismatch(), HttpStatus.FORBIDDEN);
    table.put(new CeremonyError.AccountRefused(), HttpStatus.FORBIDDEN);
    table.put(new CeremonyError.EnrolmentLinkRejected(), HttpStatus.FORBIDDEN);
    table.put(new CeremonyError.EnrolmentPeriodEnded(), HttpStatus.FORBIDDEN);
    table.put(new CeremonyError.DuplicateCredential(), HttpStatus.CONFLICT);
    table.put(new CeremonyError.ChallengeUnknownOrUsed(), HttpStatus.GONE);
    table.put(new CeremonyError.ChallengeExpired(), HttpStatus.GONE);
    table.put(new CeremonyError.KeysReset(), HttpStatus.GONE);
    table.put(new CeremonyError.ChallengeMismatch(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.RpIdMismatch(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.SignatureInvalid(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.UserVerificationMissing(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.UserPresenceMissing(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.AttestationRejected("untrusted"), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.KeyClassRejected(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.CredentialUnknown(), HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.CredentialNotUsable(KeyStatus.REVOKED),
        HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.SignCountRegressed(new CredentialId(new byte[]{1, 2, 3})),
        HttpStatus.UNPROCESSABLE_CONTENT);
    table.put(new CeremonyError.Throttled(Duration.ofSeconds(30)), HttpStatus.TOO_MANY_REQUESTS);
    table.put(new CeremonyError.Unavailable(), HttpStatus.SERVICE_UNAVAILABLE);
    return table;
  }

  @Test
  @DisplayName("the table covers every permitted CeremonyError")
  void tableIsComplete() {
    Set<String> permitted = Arrays.stream(CeremonyError.class.getPermittedSubclasses())
        .map(Class::getSimpleName).collect(Collectors.toSet());
    Set<String> covered = TABLE.keySet().stream().map(error -> error.getClass().getSimpleName())
        .collect(Collectors.toSet());
    assertEquals(permitted, covered);
  }

  @Test
  @DisplayName("every refused registration has its status")
  void statusOfEveryError() {
    TABLE.forEach((error, status) ->
        assertEquals(status, WebAuthnRestHandler.registrationStatus(error), error.code()));
  }

  @Test
  @DisplayName("what BoundedJson read is written back as the same JSON")
  void jsonRoundTrip() {
    String original = "{\"id\":\"AAEC\",\"rawId\":\"AAEC\",\"type\":\"public-key\","
        + "\"response\":{\"clientDataJSON\":\"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0\",\"n\":[1,-2,3.5,"
        + "true,false,null,{}]},\"name\":\"quote \\\" backslash \\\\ tab \\t <tag> & \\u2028\"}";
    Map<String, Object> read = BoundedJson.parseObject(original).getOrThrow();

    String written = JsonText.write(read);

    assertEquals(read, BoundedJson.parseObject(written).getOrThrow());
    assertFalse(written.contains("<"), "markup characters are escaped");
    assertFalse(written.contains("\u2028"), "line separators are escaped");
  }

  @Test
  @DisplayName("values BoundedJson never produces are refused")
  void foreignValues() {
    assertThrows(IllegalArgumentException.class, () -> JsonText.write(new Object()));
    assertThrows(IllegalArgumentException.class, () -> JsonText.write(Double.NaN));
    Map<Object, Object> nonStringKey = new LinkedHashMap<>();
    nonStringKey.put(1, "x");
    assertThrows(IllegalArgumentException.class, () -> JsonText.write(nonStringKey));
    List<Object> list = new ArrayList<>();
    list.add(7);
    assertEquals("[7]", JsonText.write(list));
  }
}
