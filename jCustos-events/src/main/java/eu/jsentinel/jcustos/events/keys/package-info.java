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

/**
 * V00.75 key-management SPI (Konzept §567-§615): the signer-side
 * {@link eu.jsentinel.jcustos.events.keys.JCustosEventSigningKeyProvider}
 * and verifier-side {@link
 * eu.jsentinel.jcustos.events.keys.JCustosEventVerificationKeyResolver},
 * the {@link eu.jsentinel.jcustos.events.keys.KeyStatus} lifecycle enum,
 * and two implementations: {@link
 * eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement} (default /
 * tests, with rotation + revocation) and {@link
 * eu.jsentinel.jcustos.events.keys.JdkKeyStoreKeyManagement} (PKCS12
 * reference). HSM / Cloud-KMS can follow later behind the same SPI.
 *
 * <p>Since 00.87.00 (SC106) {@code JdkKeyStoreKeyManagement.loadPkcs12} reads
 * the key-store file only under the rules of the pepper key store — owner
 * only ({@code chmod 600}), no symbolic or hard link, bounded — and refuses a
 * PKCS12 without an integrity MAC and an empty store password.</p>
 *
 * @since 00.75.00
 */
package eu.jsentinel.jcustos.events.keys;
