/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.pepper;

import com.svenruppert.functional.result.Result;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * Test oracle for the pepper sources since 00.85.00, where no source hands out key bytes any
 * more: the expected tag is computed here with the JDK's {@code HmacSHA256} directly, so a test
 * can tell from {@code mac(keyId, INPUT)} which key a source holds.
 */
final class ExpectedTags {

  /** A fixed KDF output to tag. */
  static final byte[] INPUT = "kdf-output".getBytes(StandardCharsets.US_ASCII);

  private ExpectedTags() {
  }

  /** {@code HMAC-SHA-256(key, INPUT)}, computed independently of the code under test. */
  static byte[] tag(byte[] key) {
    return tag(key, INPUT);
  }

  /** {@code HMAC-SHA-256(key, input)}, computed independently of the code under test. */
  static byte[] tag(byte[] key, byte[] input) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key, "HmacSHA256"));
      return mac.doFinal(input);
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The tag {@code source} computes with {@code keyId} over {@link #INPUT}; fails otherwise. */
  static byte[] tagOf(PepperService source, String keyId) {
    return source.mac(keyId, INPUT).getOrThrow();
  }

  /** The failure of {@code result}, or {@code null} when it is a tag. */
  static PepperMacFailure failureOf(Result<byte[], PepperMacFailure> result) {
    return result.fold(tag -> null, failure -> failure);
  }
}
