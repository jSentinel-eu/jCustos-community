package eu.jsentinel.jcustos.events.api;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Set;

/**
 * Hash algorithm used to derive {@code canonicalPayloadHash} from the
 * canonical payload bytes (Konzept §342). The signature binds the payload via
 * this hash, so the verifier can check the payload hash before validating the
 * full signature base.
 *
 * <p>The producer names the digest in the envelope; the name is part of the
 * signature base, so nobody without the producer's key can change it. The
 * strength of the binding is the consumer's to decide, though (SL163,
 * CWE-327, since 00.87.00): a {@code ConsumePipeline} accepts only the digests
 * of its allow-list — {@link #DEFAULT_ALLOWED} unless configured — and a
 * {@code PublishPipeline} refuses to sign with any other. Names are compared
 * exactly: {@code SHA256} is not {@code SHA-256}. Up to 00.86.00 every JCA
 * digest was accepted, MD5, SHA-1 and MD2 included, so a key holder could sign
 * one envelope that is valid for two colliding payloads.
 *
 * @param value non-blank JCA digest algorithm name
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public record PayloadHashAlgorithm(String value) {

  /** Default payload hash. */
  public static final PayloadHashAlgorithm SHA_256 = new PayloadHashAlgorithm("SHA-256");

  /**
   * SHA-384.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final PayloadHashAlgorithm SHA_384 = new PayloadHashAlgorithm("SHA-384");

  /**
   * SHA-512.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final PayloadHashAlgorithm SHA_512 = new PayloadHashAlgorithm("SHA-512");

  /**
   * SHA3-256.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final PayloadHashAlgorithm SHA3_256 = new PayloadHashAlgorithm("SHA3-256");

  /**
   * SHA3-384.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final PayloadHashAlgorithm SHA3_384 = new PayloadHashAlgorithm("SHA3-384");

  /**
   * SHA3-512.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final PayloadHashAlgorithm SHA3_512 = new PayloadHashAlgorithm("SHA3-512");

  /**
   * The digests the publish and consume pipelines accept by default (SL163):
   * the SHA-2 digests of at least 256 bits and the SHA-3 family. Immutable.
   * The same six digests the audit chain of the enterprise edition allows.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Set<PayloadHashAlgorithm> DEFAULT_ALLOWED =
      Set.of(SHA_256, SHA_384, SHA_512, SHA3_256, SHA3_384, SHA3_512);

  public PayloadHashAlgorithm {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("PayloadHashAlgorithm value must not be null or blank");
    }
  }

  public static PayloadHashAlgorithm of(String value) {
    return new PayloadHashAlgorithm(value);
  }
}
