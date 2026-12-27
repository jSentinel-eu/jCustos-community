/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.handlers;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.CommitFailingStorages;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.rest.RestSecondFactorTokens;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL196 (CWE-460, CWE-307), decision SL196-D1: the interim token of the REST second factor over
 * the Eclipse-Store single-use store while that store cannot write. {@code recordFailure}
 * counts each failed factor as a record of {@code FAILURE_PURPOSE}; a failure that cannot be
 * counted uses the token up, and the token is burnt through {@code claim}, whose failure the
 * service logs and swallows. The claim only closes the token, so it has to stay in force: were
 * it taken back with the failed commit, the token would be open again for another guess, over
 * and over, while the volume stays full. Real {@link RestSecondFactorTokens}, real stores in a
 * temporary directory, a real manager whose commits fail behind a JDK proxy
 * ({@link CommitFailingStorages}).
 */
@DisplayName("SL196 - an interim token burnt while the storage cannot write stays closed")
class RestSecondFactorTokensFailedCommitTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);
  private static final SubjectId ALICE = SubjectId.of("alice");

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("a failed factor that cannot be counted burns the token for good, in memory and after the next write")
  void burntTokenStaysClosed() {
    CommitFailingStorages.Opened opened = CommitFailingStorages.open(tempDir,
        EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE, CLOCK);
    String token;
    try (EclipseStoreJCustosStorage storage = opened.storage()) {
      RestSecondFactorTokens tokens = interimTokens(storage);
      RestSecondFactorTokens.Issued issued = success(tokens.issue(ALICE, "203.0.113.7"));
      token = new String(issued.token().asChars());
      RestSecondFactorTokens.Pending pending = success(tokens.peek(token));

      // a full volume: the failure cannot be counted, so the token is used up (fail closed)
      opened.failing().failNextCommits(Integer.MAX_VALUE);
      assertTrue(tokens.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null));
      for (int guess = 0; guess < 2 * RestSecondFactorTokens.MAX_FAILURES; guess++) {
        assertTrue(tokens.peek(token).isFailure(),
            "the burnt token must not come back for another guess while the storage fails");
        assertTrue(tokens.redeem(token).isFailure(), "no redemption of the burnt token");
      }

      opened.failing().failNextCommits(0);
      assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(token)));
      assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(token)));
      // the next successful write of an unrelated store
      storage.rateLimitStore().recordEvent(new RateLimitKey(TenantId.DEFAULT, "login"), T0);
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RestSecondFactorTokens tokens = interimTokens(reopened);
      assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(token)),
          "the kept claim was stored with the next successful write");
      assertTrue(reopened.auditEventStore().query(TenantId.DEFAULT, AuditQuery.all()).stream()
              .anyMatch(envelope -> envelope.event() instanceof SecondFactorFailedAfterPassword),
          "the audit evidence of the failed factor was kept and stored as well");
    }
  }

  private static RestSecondFactorTokens interimTokens(EclipseStoreJCustosStorage storage) {
    return RestSecondFactorTokens.builder()
        .store(storage.singleUseTokenStore(BasicSingleUseToken.class))
        .clock(CLOCK)
        .audit(new StoreBackedJCustosAuditService(storage.auditEventStore()))
        .build();
  }

  private static <T> T success(Result<T, String> result) {
    return result.fold(value -> value, error -> {
      throw new AssertionError("expected success, got " + error);
    });
  }

  private static String failure(Result<?, String> result) {
    return result.fold(value -> {
      throw new AssertionError("expected a failure, got " + value);
    }, error -> error);
  }
}
