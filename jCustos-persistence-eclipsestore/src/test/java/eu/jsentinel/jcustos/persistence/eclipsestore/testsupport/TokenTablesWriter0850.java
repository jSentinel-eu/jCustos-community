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
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;

/**
 * Writes a security store in the layout of 00.85.00 (ER07-B.3): run in a child JVM whose class
 * path carries the released artefacts {@code jCustos-core} and
 * {@code jCustos-persistence-eclipsestore} 00.85.00 instead of the ones under test. It uses only
 * public API that exists unchanged in both releases, so it is compiled with the tests and linked
 * against the 00.85.00 classes when it runs. Synthetic data only.
 *
 * <p>Writes, through the stores of the account lifecycle of 00.85.00:</p>
 * <ul>
 *   <li>password-reset tokens: alice and dave (tenant {@code acme}) open, bob consumed, carol
 *       expired;</li>
 *   <li>e-mail verification tokens: erin open, frank consumed, grace expired.</li>
 * </ul>
 * The plain token of each is its name with the prefix {@code reset-} or {@code verify-}; the
 * stored hash is SHA-256 hex as the services write it.
 *
 * <p>Protocol (lines with {@link ChildJvm#PREFIX}): {@code storage-class <code source>} - where
 * the storage class was loaded from; {@code tables-fields <names>} - the fields of the stored
 * {@code Tables} type; {@code written}.</p>
 */
public final class TokenTablesWriter0850 {

  private TokenTablesWriter0850() {
  }

  /**
   * @param args the empty storage directory
   */
  public static void main(String[] args) throws Exception {
    Path directory = Path.of(args[0]);
    Instant now = Instant.now();
    Instant openFrom = now.minus(Duration.ofMinutes(5));
    Instant openUntil = now.plus(Duration.ofHours(2));
    Instant lapsedFrom = now.minus(Duration.ofHours(3));
    Instant lapsedUntil = now.minus(Duration.ofHours(1));
    Sha256TokenHasher hasher = new Sha256TokenHasher();

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory)) {
      // RF08-D3: the stores of the release are reached by name; the classes under test lack them
      Object resets = ReleasedApi.call(storage, "passwordResetTokenStore");
      ReleasedApi.call(resets, "save",
          new PasswordResetTokenRecord(hasher.hash("reset-alice".toCharArray()),
          TenantId.DEFAULT, new SubjectId("alice"), openFrom, openUntil, Optional.empty()));
      ReleasedApi.call(resets, "save",
          new PasswordResetTokenRecord(hasher.hash("reset-dave".toCharArray()),
          new TenantId("acme"), new SubjectId("dave"), openFrom, openUntil, Optional.empty()));
      ReleasedApi.call(resets, "save",
          new PasswordResetTokenRecord(hasher.hash("reset-bob".toCharArray()),
          TenantId.DEFAULT, new SubjectId("bob"), openFrom, openUntil,
          Optional.of(now.minus(Duration.ofMinutes(1)))));
      ReleasedApi.call(resets, "save",
          new PasswordResetTokenRecord(hasher.hash("reset-carol".toCharArray()),
          TenantId.DEFAULT, new SubjectId("carol"), lapsedFrom, lapsedUntil, Optional.empty()));

      Object verifications = ReleasedApi.call(storage, "emailVerificationTokenStore");
      ReleasedApi.call(verifications, "save",
          new EmailVerificationTokenRecord(hasher.hash("verify-erin".toCharArray()),
          TenantId.DEFAULT, new SubjectId("erin"), "erin@example.test", openFrom, openUntil,
          Optional.empty()));
      ReleasedApi.call(verifications, "save", new EmailVerificationTokenRecord(
          hasher.hash("verify-frank".toCharArray()), TenantId.DEFAULT, new SubjectId("frank"),
          "frank@example.test", openFrom, openUntil, Optional.of(now.minus(Duration.ofMinutes(1)))));
      ReleasedApi.call(verifications, "save", new EmailVerificationTokenRecord(
          hasher.hash("verify-grace".toCharArray()), TenantId.DEFAULT, new SubjectId("grace"),
          "grace@example.test", lapsedFrom, lapsedUntil, Optional.empty()));
    }

    System.out.println(ChildJvm.PREFIX + "storage-class " + EclipseStoreJCustosStorage.class
        .getProtectionDomain().getCodeSource().getLocation());
    Class<?> tables = Class.forName(
        "eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot$Tables");
    System.out.println(ChildJvm.PREFIX + "tables-fields " + String.join(",", Arrays.stream(
        tables.getDeclaredFields()).map(java.lang.reflect.Field::getName).toList()));
    System.out.println(ChildJvm.PREFIX + "written");
  }
}
