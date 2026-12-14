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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministrationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The configuration rules of {@link TotpRestHandler.Builder} and the status mapping of the
 * service refusals (00.86.00, T5).
 */
@DisplayName("T5 - TotpRestHandler configuration and status mapping")
class TotpRestHandlerBuilderTest {

  @Test
  @DisplayName("signIn without onSignIn is refused: the access token would be known to nobody")
  void signInNeedsHook() {
    TokenService tokens = new TokenService(new InMemoryRefreshTokenStore(),
        new Sha256TokenHasher(), new RecordingAuditSink());
    TotpRestHandler.Builder builder = TotpRestHandler.builder().signIn(tokens);
    assertThrows(IllegalStateException.class, builder::build);
  }

  @Test
  @DisplayName("interim tokens of another tenant are refused")
  void interimTenantMustMatch() {
    RestSecondFactorTokens other = RestSecondFactorTokens.builder()
        .tenant(new TenantId("other")).build();
    TotpRestHandler.Builder builder = TotpRestHandler.builder().secondFactor(other);
    assertThrows(IllegalArgumentException.class, builder::build);
  }

  @Test
  @DisplayName("a step-up requirement that TOTP cannot meet is refused")
  void stepUpRequirementMustAcceptTotp() {
    TotpRestHandler.Builder builder = TotpRestHandler.builder();
    assertThrows(IllegalArgumentException.class, () -> builder.stepUpRequirement(
        StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE)));
    builder.stepUpRequirement(StepUpRequirement.secondFactor(Duration.ofMinutes(2)));
  }

  @Test
  @DisplayName("paths start with /, are not / and do not end with /; mount and administration differ")
  void paths() {
    TotpRestHandler.Builder builder = TotpRestHandler.builder();
    assertThrows(IllegalArgumentException.class, () -> builder.mountPath("/"));
    assertThrows(IllegalArgumentException.class, () -> builder.mountPath("auth/totp"));
    assertThrows(IllegalArgumentException.class, () -> builder.mountPath("/auth/totp/"));
    assertThrows(IllegalArgumentException.class, () -> builder.administrationPath(""));
    builder.mountPath("/same").administrationPath("/same");
    assertThrows(IllegalArgumentException.class, builder::build);
    TotpRestHandler handler = TotpRestHandler.builder().build();
    assertEquals(TotpRestHandler.DEFAULT_MOUNT_PATH, handler.mountPath());
    assertEquals(TotpRestHandler.DEFAULT_ADMINISTRATION_PATH, handler.administrationPath());
  }

  @Test
  @DisplayName("every service refusal has its status")
  void statuses() {
    StepUpRequirement requirement = StepUpRequirement.secondFactor(Duration.ofMinutes(5));
    assertEquals(HttpStatus.FORBIDDEN,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.NotAllowedForAccount()));
    assertEquals(HttpStatus.UNAUTHORIZED,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.FreshProofRequired(requirement)));
    assertEquals(HttpStatus.UNPROCESSABLE_CONTENT,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.CodeRejected()));
    assertEquals(HttpStatus.GONE,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.EnrolmentInvalid()));
    assertEquals(HttpStatus.NOT_FOUND,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.NotEnrolled()));
    assertEquals(HttpStatus.CONFLICT,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.RemovalRefused()));
    assertEquals(HttpStatus.TOO_MANY_REQUESTS,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.Throttled(Duration.ofSeconds(9))));
    assertEquals(HttpStatus.SERVICE_UNAVAILABLE,
        TotpRestHandler.enrolmentStatus(new TotpEnrolmentError.Unavailable()));

    assertEquals(HttpStatus.UNAUTHORIZED,
        TotpRestHandler.verificationStatus(new TotpVerificationError.Rejected()));
    assertEquals(HttpStatus.FORBIDDEN,
        TotpRestHandler.verificationStatus(new TotpVerificationError.NotAccepted(requirement)));
    assertEquals(HttpStatus.TOO_MANY_REQUESTS, TotpRestHandler.verificationStatus(
        new TotpVerificationError.Throttled(Duration.ofSeconds(9))));
    assertEquals(HttpStatus.SERVICE_UNAVAILABLE,
        TotpRestHandler.verificationStatus(new TotpVerificationError.Unavailable()));

    assertEquals(HttpStatus.FORBIDDEN,
        TotpRestHandler.administrationStatus(new TotpAdministrationError.SelfResetRefused()));
    assertEquals(HttpStatus.UNAUTHORIZED, TotpRestHandler.administrationStatus(
        new TotpAdministrationError.FreshProofRequired(requirement)));
    assertEquals(HttpStatus.NOT_FOUND,
        TotpRestHandler.administrationStatus(new TotpAdministrationError.NotEnrolled()));
    assertEquals(HttpStatus.SERVICE_UNAVAILABLE,
        TotpRestHandler.administrationStatus(new TotpAdministrationError.Unavailable()));
  }

  @Test
  @DisplayName("only a checked and refused code counts against the interim token")
  void countsAgainstInterimToken() {
    assertTrue(TotpRestHandler.countsAgainstInterimToken(new TotpVerificationError.Rejected()));
    assertFalse(TotpRestHandler.countsAgainstInterimToken(
        new TotpVerificationError.Throttled(Duration.ofSeconds(1))));
    assertFalse(TotpRestHandler.countsAgainstInterimToken(
        new TotpVerificationError.Unavailable()));
    assertFalse(TotpRestHandler.countsAgainstInterimToken(new TotpVerificationError.NotAccepted(
        StepUpRequirement.secondFactor(Duration.ofMinutes(5)))));
  }
}
