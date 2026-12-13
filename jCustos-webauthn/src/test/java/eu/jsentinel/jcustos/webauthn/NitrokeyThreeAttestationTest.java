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
package eu.jsentinel.jcustos.webauthn;

import com.webauthn4j.data.attestation.statement.AttestationCertificate;
import com.webauthn4j.verifier.exception.CertificateException;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S1 — the Nitrokey 3 identifiers documented in
 * {@code docs/security/webauthn/nitrokey-3.md}, checked against the certificates Nitrokey
 * publishes (repository {@code Nitrokey/nitrokey-3-firmware}, {@code utils/certificates}, and
 * the vendor metadata in {@code utils/fido2-mds}; retrieved 2026-12-13; stored as PEM text under
 * {@code src/test/resources/nitrokey3/*.crt}, because the repository ignores {@code *.pem} as
 * possible key material). The test pins what
 * the documentation states, so that a typo in an AAGUID or a fingerprint fails the build:
 *
 * <ul>
 *   <li>the AAGUID inside each attestation certificate (extension
 *       {@code 1.3.6.1.4.1.45724.1.1.4}) is the documented one;</li>
 *   <li>the SHA-256 fingerprints match the table in the vendor's {@code docs/identifiers.md};</li>
 *   <li>every attestation certificate chains to the Nitrokey "Root 3", and to the intermediate
 *       recommended as trust anchor;</li>
 *   <li>the current attestation certificates meet the packed-attestation certificate
 *       requirements webauthn4j enforces, the one of NK3 xN firmware before 1.0.3 does not.</li>
 * </ul>
 *
 * <p>Whether a real key presents exactly these certificates is Sven's manual acceptance
 * (Architecture 9, step 0), not this test.</p>
 */
@DisplayName("S1 — Nitrokey 3 AAGUIDs and attestation certificates")
class NitrokeyThreeAttestationTest {

  /** Nitrokey 3 with LPC55 (NK3 A NFC, NK3 C NFC); not listed in FIDO MDS BLOB no. 309. */
  static final UUID NK3_XN = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  /** Nitrokey 3 with nRF52 (NK3 A Mini); FIDO MDS, FIDO_CERTIFIED_L1 since 2024-06-13. */
  static final UUID NK3_AM = UUID.fromString("2cd2f727-f6ca-44da-8f48-5c2e5da000a2");

  private static final String AAGUID_EXTENSION = "1.3.6.1.4.1.45724.1.1.4";

  @Test
  @DisplayName("the attestation certificates carry the documented AAGUIDs")
  void aaguidExtension() throws Exception {
    assertEquals(NK3_XN, aaguidOf(load("nk3xn-attestation.crt")));
    assertEquals(NK3_AM, aaguidOf(load("nk3am-attestation.crt")));
  }

  @Test
  @DisplayName("fingerprints match the vendor's identifier table and the FIDO MDS entry")
  void fingerprints() throws Exception {
    assertEquals("2dcfc36b68d3089d389f37b965c79fccad2693a53758de14163f3e5e9c59a6ff", sha256(load("root-3.crt")));
    assertEquals("3932c1240a56553c73e800524c5829fb7efc3ec07f75e4b055f6215e63fe2469", sha256(load("fido-ca-3.crt")));
    // Root certificate of the NK3 AM entry in FIDO MDS BLOB no. 309.
    assertEquals("a7b409e665fd918d5c79cbe707ed56eedd387cbb8d14110cc479be25462cab01", sha256(load("fido-ca-4.crt")));
    // Attestation certificates, vendor docs/identifiers.md.
    assertEquals("aa1cb760c2879530e7d7fed3da75345d25774be9cfdbbcbd36fdee767025f34b",
        sha256(load("nk3xn-attestation.crt")), "NK3 xN, firmware 1.0.3 and later");
    assertEquals("4c331d7af869fd1d8217198b917a33d1fa503e9778da7638504a64a438661ae0",
        sha256(load("nk3am-attestation.crt")), "NK3 AM, all firmware");
    assertEquals("ad8fd1d16f59104b9e06ef323cc03f777ed5303cd421a101c9cb00bb3fdf722d",
        sha256(load("fido-ca-3-firmware-before-1.0.3.crt")), "NK3 xN, firmware before 1.0.3");
  }

  @Test
  @DisplayName("each attestation certificate chains to the recommended anchors")
  void chains() throws Exception {
    X509Certificate root = load("root-3.crt");
    X509Certificate caXn = load("fido-ca-3.crt");
    X509Certificate caAm = load("fido-ca-4.crt");
    X509Certificate xn = load("nk3xn-attestation.crt");
    X509Certificate am = load("nk3am-attestation.crt");
    X509Certificate legacy = load("fido-ca-3-firmware-before-1.0.3.crt");
    // An authenticator sends its attestation certificate only (x5c of length 1): the
    // intermediate is the anchor, as in FIDO MDS.
    validate(List.of(xn), caXn);
    validate(List.of(am), caAm);
    // With the intermediate in the path, the root suffices.
    validate(List.of(xn, caXn), root);
    validate(List.of(am, caAm), root);
    validate(List.of(legacy), root);
    // The intermediates do not vouch for each other's variant.
    assertThrows(java.security.cert.CertPathValidatorException.class, () -> validate(List.of(am), caXn));
    assertThrows(java.security.cert.CertPathValidatorException.class, () -> validate(List.of(xn), caAm));
  }

  @Test
  @DisplayName("current certificates meet the packed attestation rules, the pre-1.0.3 one does not")
  void packedCertificateRequirements() throws Exception {
    assertDoesNotThrow(() -> new AttestationCertificate(load("nk3xn-attestation.crt")).validate());
    assertDoesNotThrow(() -> new AttestationCertificate(load("nk3am-attestation.crt")).validate());
    // A CA certificate without OU "Authenticator Attestation": a NK3 xN on firmware before
    // 1.0.3 cannot register as attested hardware; the firmware has to be updated first.
    assertThrows(CertificateException.class,
        () -> new AttestationCertificate(load("fido-ca-3-firmware-before-1.0.3.crt")).validate());
  }

  @Test
  @DisplayName("the documented allow list builds the hardware key class")
  void allowListBuildsKeyClass() {
    AcceptedKeyClass.AttestedHardware nitrokeys = new AcceptedKeyClass.AttestedHardware(Set.of(NK3_XN, NK3_AM));
    assertEquals(Set.of(NK3_XN, NK3_AM), nitrokeys.aaguidAllowList());
  }

  private static void validate(List<X509Certificate> path, X509Certificate anchor) throws Exception {
    CertificateFactory factory = CertificateFactory.getInstance("X.509");
    CertPath certPath = factory.generateCertPath(path);
    PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
    parameters.setRevocationEnabled(false);
    parameters.setDate(Date.from(java.time.Instant.parse("2026-12-13T00:00:00Z")));
    CertPathValidator.getInstance("PKIX").validate(certPath, parameters);
  }

  private static UUID aaguidOf(X509Certificate certificate) {
    byte[] extension = certificate.getExtensionValue(AAGUID_EXTENSION);
    // OCTET STRING (outer, from getExtensionValue) containing OCTET STRING of 16 bytes.
    assertEquals(0x04, extension[0]);
    assertEquals(0x04, extension[2]);
    assertEquals(16, extension[3]);
    ByteBuffer buffer = ByteBuffer.wrap(extension, 4, 16);
    return new UUID(buffer.getLong(), buffer.getLong());
  }

  private static String sha256(X509Certificate certificate) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
  }

  static X509Certificate load(String name) throws Exception {
    try (InputStream in = NitrokeyThreeAttestationTest.class.getResourceAsStream("/nitrokey3/" + name)) {
      if (in == null) {
        throw new IOException("missing test resource /nitrokey3/" + name);
      }
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    }
  }
}
