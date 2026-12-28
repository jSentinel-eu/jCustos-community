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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.AttestedCredentialDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AttestationConveyancePreference;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticatorSelectionCriteria;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredentialCreationOptions;
import com.webauthn4j.data.PublicKeyCredentialDescriptor;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialRequestOptions;
import com.webauthn4j.data.PublicKeyCredentialRpEntity;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.PublicKeyCredentialUserEntity;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.ResidentKeyRequirement;
import com.webauthn4j.data.UserVerificationRequirement;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.AttestationStatement;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.CertificateBaseAttestationStatement;
import com.webauthn4j.data.client.CollectedClientData;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.data.extension.client.AuthenticationExtensionsClientInputs;
import com.webauthn4j.data.extension.client.AuthenticationExtensionsClientOutputs;
import com.webauthn4j.data.extension.client.CredentialPropertiesOutput;
import com.webauthn4j.data.extension.client.RegistrationExtensionClientInput;
import com.webauthn4j.data.extension.client.RegistrationExtensionClientOutput;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.verifier.attestation.statement.androidkey.AndroidKeyAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.statement.apple.AppleAnonymousAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.statement.none.NoneAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.statement.packed.PackedAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.statement.tpm.TPMAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.statement.u2f.FIDOU2FAttestationStatementVerifier;
import com.webauthn4j.verifier.attestation.trustworthiness.certpath.DefaultCertPathTrustworthinessVerifier;
import com.webauthn4j.verifier.attestation.trustworthiness.certpath.NullCertPathTrustworthinessVerifier;
import com.webauthn4j.verifier.attestation.trustworthiness.self.DefaultSelfAttestationTrustworthinessVerifier;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.TrustAnchor;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * The webauthn4j verification core of the WebAuthn ceremonies (Architecture 2.3, work package
 * S1), used by {@link DefaultWebAuthnCeremonyService} and by nothing else.
 *
 * <p>Since RF12 this class is package-private and has no start or finish path of its own: the
 * pending challenges live in the core's {@code WebAuthnCeremonyStore}, and the service consumes
 * a ceremony before it hands it here. A finish path outside the service would skip what only
 * the service applies - the key status (a key suspended for a counter regression stays out),
 * the admission and lockout of the sign-in path {@code SECURITY_KEY}, the credential-check
 * gate, the volume throttle, the counter persisted by compare-and-set and the suspension of a
 * key whose counter went back (Architecture 6.3, 6.6). {@code WebAuthnModuleBoundaryTest}
 * keeps it that way.</p>
 *
 * <p>What this class does: it writes the options JSON for the browser around a challenge drawn
 * by the ceremony store, and it verifies the client JSON of a consumed ceremony with
 * webauthn4j:</p>
 *
 * <ul>
 *   <li>origin exactly the origin of the ceremony's binding, which must be one of the configured
 *       origins (SC052), never a cross-origin frame (6.1);</li>
 *   <li>RP ID hash of the configured RP ID (6.1);</li>
 *   <li>user presence always, user verification when required, checked on the flags (6.2);</li>
 *   <li>signature counter: a counter that does not rise although the key counts is refused as
 *       a sign of a cloned key; a key that always reports {@code 0} does not count (6.3);</li>
 *   <li>attestation per {@link AcceptedKeyClass}: chain to a configured trust anchor and AAGUID
 *       on the allow list for {@link AcceptedKeyClass.AttestedHardware}, BE flag 0 for every
 *       class but {@link AcceptedKeyClass.AnyAuthenticator} (6.4);</li>
 *   <li>the challenge of the consumed ceremony; single use, expiry and the binding to session
 *       or transaction are the ceremony store's part (6.5).</li>
 * </ul>
 *
 * <p>Every refusal is a {@link CeremonyError}; no exception of webauthn4j leaves this class.
 * Nothing secret is logged.</p>
 *
 * <p>The keys themselves are neither found nor stored here: {@link #verifyRegistration} returns
 * the new {@link SecurityKeyCredential}, {@link #verifyAssertion} the key with its new
 * counter, and the service stores both.</p>
 *
 * <p>Thread-safe.</p>
 *
 * @since 00.86.00
 */
final class WebAuthnCeremonies implements HasLogger {

  /** Algorithms offered, in order of preference: ES256 (every FIDO2 key), EdDSA, RS256 (Windows Hello). */
  private static final List<PublicKeyCredentialParameters> ALGORITHMS = List.of(
      new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
      new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.EdDSA),
      new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256));

  /** Formats that carry a certificate chain and can therefore prove the model (Architecture 6.4). */
  private static final Set<String> CHAIN_FORMATS = Set.of("packed", "fido-u2f", "tpm");

  private static final String NONE_FORMAT = "none";
  private static final int AAGUID_LENGTH = 16;
  private static final int CREDENTIAL_ID_LENGTH_FIELD = 2;

  private final WebAuthnConfiguration configuration;
  private final Clock clock;
  private final SecureRandom random;
  private final ObjectConverter objectConverter;
  private final AttestedCredentialDataConverter attestedCredentialDataConverter;
  private final Set<TrustAnchor> trustAnchors;
  private final WebAuthnManager anyKeyManager;
  /** COSE form of a public key whose private half was discarded (Architecture 6.7). */
  private final byte[] dummyCoseKey;

  /**
   * The verification core with the system clock and a default {@link SecureRandom}.
   *
   * @param configuration the relying-party configuration
   */
  WebAuthnCeremonies(WebAuthnConfiguration configuration) {
    this(configuration, Clock.systemUTC(), new SecureRandom());
  }

  /**
   * The verification core with an explicit clock and source of randomness.
   *
   * @param configuration the relying-party configuration
   * @param clock         time source for the time stamps of registered and used keys
   * @param random        source of the dummy key and of the user handle of a dummy check
   */
  WebAuthnCeremonies(WebAuthnConfiguration configuration, Clock clock, SecureRandom random) {
    this.configuration = Objects.requireNonNull(configuration, "configuration must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
    this.objectConverter = new ObjectConverter();
    this.attestedCredentialDataConverter = new AttestedCredentialDataConverter(objectConverter);
    this.trustAnchors = configuration.attestationTrustAnchors().stream()
        .map(certificate -> new TrustAnchor(certificate, null))
        .collect(Collectors.toUnmodifiableSet());
    // Every statement format listed here is checked for consistency (signature over the
    // authenticator data, certificate rules of the format), none for trust: the key classes
    // AnyAuthenticator and DeviceBound accept any model and record what the attestation
    // proved. A format without a verifier here (android-safetynet, whose webauthn4j verifier
    // would need Google's deprecated SafetyNet service, or any unknown format) is refused
    // rather than accepted unchecked.
    this.anyKeyManager = new WebAuthnManager(
        List.of(new NoneAttestationStatementVerifier(),
            new PackedAttestationStatementVerifier(),
            new FIDOU2FAttestationStatementVerifier(),
            new TPMAttestationStatementVerifier(),
            new AndroidKeyAttestationStatementVerifier(),
            new AppleAnonymousAttestationStatementVerifier()),
        new NullCertPathTrustworthinessVerifier(),
        new DefaultSelfAttestationTrustworthinessVerifier(true),
        objectConverter);
    this.dummyCoseKey = dummyCoseKey(objectConverter, random);
  }

  /**
   * A P-256 public key in COSE form whose private key is thrown away at once: no assertion can
   * ever match it.
   */
  private static byte[] dummyCoseKey(ObjectConverter converter, SecureRandom random) {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), random);
      ECPublicKey publicKey = (ECPublicKey) generator.generateKeyPair().getPublic();
      return converter.getCborConverter().writeValueAsBytes(
          EC2COSEKey.create(publicKey, COSEAlgorithmIdentifier.ES256));
    } catch (GeneralSecurityException noEllipticCurves) {
      throw new IllegalStateException("EC P-256 unavailable", noEllipticCurves);
    }
  }

  /**
   * The options JSON of a registration with a challenge drawn elsewhere - by the ceremony
   * store of {@link DefaultWebAuthnCeremonyService} (S4b).
   *
   * @param challenge the challenge the ceremony store keeps
   * @param request   account, requirements and excluded keys
   * @return the {@code PublicKeyCredentialCreationOptions} as JSON
   */
  String creationOptionsJson(byte[] challenge, RegistrationStart request) {
    return objectConverter.getJsonMapper().writeValueAsString(creationOptions(challenge, request));
  }

  /**
   * The options JSON of a sign-in with a challenge drawn elsewhere - by the ceremony store of
   * {@link DefaultWebAuthnCeremonyService} (S4b).
   *
   * @param challenge        the challenge the ceremony store keeps
   * @param allowed          the allowed keys; empty for a passwordless sign-in
   * @param userVerification the UV requirement
   * @return the {@code PublicKeyCredentialRequestOptions} as JSON
   */
  String requestOptionsJson(byte[] challenge, List<SecurityKeyCredential> allowed,
                            UserVerification userVerification) {
    return objectConverter.getJsonMapper().writeValueAsString(
        requestOptions(challenge, allowed, userVerification));
  }

  private PublicKeyCredentialCreationOptions creationOptions(byte[] challenge, RegistrationStart request) {
    boolean attested = request.acceptedKeys() instanceof AcceptedKeyClass.AttestedHardware;
    AuthenticationExtensionsClientInputs<RegistrationExtensionClientInput> extensions =
        new AuthenticationExtensionsClientInputs.BuilderForRegistration().setCredProps(true).build();
    return new PublicKeyCredentialCreationOptions(
        new PublicKeyCredentialRpEntity(configuration.rpId(), configuration.rpName()),
        new PublicKeyCredentialUserEntity(request.userHandle().bytes(), request.userName(), request.displayName()),
        new DefaultChallenge(challenge),
        ALGORITHMS,
        configuration.challengeTtl().toMillis(),
        descriptors(request.existingCredentials()),
        new AuthenticatorSelectionCriteria(null,
            request.discoverable() ? ResidentKeyRequirement.REQUIRED : ResidentKeyRequirement.PREFERRED,
            requirement(request.userVerification())),
        null,
        attested ? AttestationConveyancePreference.DIRECT : AttestationConveyancePreference.NONE,
        null,
        extensions);
  }

  private PublicKeyCredentialRequestOptions requestOptions(byte[] challenge, List<SecurityKeyCredential> allowed,
                                                           UserVerification userVerification) {
    return new PublicKeyCredentialRequestOptions(
        new DefaultChallenge(challenge),
        configuration.challengeTtl().toMillis(),
        configuration.rpId(),
        descriptors(allowed),
        requirement(userVerification),
        null,
        null);
  }

  // ---------------------------------------------------------------------------------------
  // registration

  /**
   * Verifies a registration response against a ceremony that {@link DefaultWebAuthnCeremonyService}
   * has already taken out of its store.
   *
   * @param ceremony       the consumed ceremony
   * @param credentialJson the browser's response
   * @return the new key, or why it was refused
   */
  Result<SecurityKeyCredential, CeremonyError> verifyRegistration(PendingCeremony ceremony,
                                                                 String credentialJson) {
    WebAuthnManager manager = managerFor(ceremony.acceptedKeys());
    RegistrationData data;
    try {
      data = manager.parseRegistrationResponseJSON(credentialJson);
    } catch (RuntimeException malformed) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (data.getAttestationObject() == null || data.getCollectedClientData() == null) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (crossOrigin(data.getCollectedClientData())) {
      return Result.failure(new CeremonyError.OriginRejected());
    }
    RegistrationParameters parameters = new RegistrationParameters(serverProperty(ceremony), ALGORITHMS,
        ceremony.userVerification() == UserVerification.REQUIRED, true);
    try {
      manager.verify(data, parameters);
    } catch (RuntimeException failure) {
      return Result.failure(VerificationFailures.of(failure, null));
    }
    AttestationObject attestation = data.getAttestationObject();
    AuthenticatorData<?> authenticatorData = attestation.getAuthenticatorData();
    AttestedCredentialData attested = authenticatorData.getAttestedCredentialData();
    if (attested == null) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (ceremony.acceptedKeys().requiresDeviceBound() && authenticatorData.isFlagBE()) {
      return Result.failure(new CeremonyError.KeyClassRejected());
    }
    String format = attestation.getFormat();
    if (ceremony.acceptedKeys() instanceof AcceptedKeyClass.AttestedHardware && !CHAIN_FORMATS.contains(format)) {
      return Result.failure(new CeremonyError.AttestationRejected("format " + format));
    }
    CredentialId credentialId;
    try {
      credentialId = new CredentialId(attested.getCredentialId());
    } catch (IllegalArgumentException tooLong) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (ceremony.credentialIds().contains(credentialId)) {
      return Result.failure(new CeremonyError.DuplicateCredential());
    }
    UserHandle owner = ceremony.userHandle().orElseThrow();
    SecurityKeyCredential credential = new SecurityKeyCredential(
        configuration.rpId(),
        credentialId,
        owner,
        cosePublicKey(attested),
        authenticatorData.getSignCount(),
        aaguid(attested.getAaguid()),
        transports(data.getTransports()),
        format,
        trust(ceremony.acceptedKeys(), format, attestation.getAttestationStatement()),
        discoverable(data.getClientExtensions()),
        authenticatorData.isFlagUV(),
        authenticatorData.isFlagBE(),
        authenticatorData.isFlagBS(),
        clock.instant(),
        Optional.empty());
    logger().debug("webauthn: registration accepted, {} format {} trust {}", credential.credentialId(),
        format, credential.attestationTrust());
    return Result.success(credential);
  }

  private WebAuthnManager managerFor(AcceptedKeyClass acceptedKeys) {
    if (acceptedKeys instanceof AcceptedKeyClass.AttestedHardware(Set<UUID> allowList, boolean mds)) {
      return new WebAuthnManager(
          List.of(new PackedAttestationStatementVerifier(),
              new FIDOU2FAttestationStatementVerifier(),
              new TPMAttestationStatementVerifier()),
          new DefaultCertPathTrustworthinessVerifier(new AllowListTrustAnchorRepository(trustAnchors, allowList)),
          new DefaultSelfAttestationTrustworthinessVerifier(false),
          objectConverter);
    }
    return anyKeyManager;
  }

  private static AttestationTrust trust(AcceptedKeyClass acceptedKeys, String format, AttestationStatement statement) {
    if (NONE_FORMAT.equals(format)) {
      return AttestationTrust.NONE;
    }
    if (acceptedKeys instanceof AcceptedKeyClass.AttestedHardware) {
      return AttestationTrust.TRUSTED_ANCHOR;
    }
    if (statement instanceof CertificateBaseAttestationStatement withCertificates && withCertificates.getX5c() != null
        && !withCertificates.getX5c().isEmpty()) {
      return AttestationTrust.UNVERIFIED_CHAIN;
    }
    return AttestationTrust.SELF;
  }

  // ---------------------------------------------------------------------------------------
  // authentication

  /**
   * A parsed assertion response and the credential id it names. The webauthn4j type stays
   * inside the module.
   *
   * @param data         the parsed response
   * @param credentialId the key the authenticator used
   */
  record ParsedAssertion(AuthenticationData data, CredentialId credentialId) {

    /** @return the signature counter the authenticator reported */
    long signCount() {
      return data.getAuthenticatorData().getSignCount();
    }
  }

  /**
   * Parses an assertion response: well-formed, complete, not from a cross-origin frame.
   *
   * @param credentialJson the browser's response
   * @return the parsed response, or {@link CeremonyError.Malformed} /
   *         {@link CeremonyError.OriginRejected}
   */
  Result<ParsedAssertion, CeremonyError> parseAssertion(String credentialJson) {
    AuthenticationData data;
    try {
      data = anyKeyManager.parseAuthenticationResponseJSON(credentialJson);
    } catch (RuntimeException malformed) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (data.getCredentialId() == null || data.getCollectedClientData() == null
        || data.getAuthenticatorData() == null) {
      return Result.failure(new CeremonyError.Malformed());
    }
    if (crossOrigin(data.getCollectedClientData())) {
      return Result.failure(new CeremonyError.OriginRejected());
    }
    try {
      return Result.success(new ParsedAssertion(data, new CredentialId(data.getCredentialId())));
    } catch (IllegalArgumentException invalid) {
      return Result.failure(new CeremonyError.Malformed());
    }
  }

  /**
   * Verifies a parsed assertion against a consumed ceremony and the stored key it names:
   * owner, user handle, allowed keys, origin, RP ID, challenge, flags, signature and counter.
   * A second factor and a step-up ({@linkplain CeremonyKind#namesAccount() ceremonies that name
   * the account}) accept only the account's allowed keys.
   *
   * @param ceremony   the consumed ceremony; never a registration
   * @param assertion  the parsed response
   * @param credential the stored key the response names
   * @return the verified assertion with the updated key, or why it was refused
   */
  Result<VerifiedAssertion, CeremonyError> verifyAssertion(PendingCeremony ceremony, ParsedAssertion assertion,
                                                          SecurityKeyCredential credential) {
    AuthenticationData data = assertion.data();
    CredentialId credentialId = assertion.credentialId();
    if (ceremony.kind().isRegistration()) {
      return Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
    }
    if (ceremony.kind().namesAccount() && !ceremony.credentialIds().contains(credentialId)) {
      return Result.failure(new CeremonyError.CredentialUnknown());
    }
    if (!credential.rpId().equals(configuration.rpId()) || !credential.credentialId().equals(credentialId)) {
      return Result.failure(new CeremonyError.CredentialUnknown());
    }
    byte[] responseUserHandle = data.getUserHandle();
    if (ceremony.kind().namesAccount()) {
      // The key must belong to the account whose password was accepted; a user handle in the
      // response, optional for non-discoverable keys, must name the same account.
      if (!credential.userHandle().equals(ceremony.userHandle().orElseThrow())
          || (responseUserHandle != null && !credential.userHandle().matches(responseUserHandle))) {
        return Result.failure(new CeremonyError.CredentialUnknown());
      }
    } else if (!credential.userHandle().matches(responseUserHandle)) {
      // Passwordless: the authenticator names the account; it must be the key's owner.
      return Result.failure(new CeremonyError.CredentialUnknown());
    }
    List<byte[]> allowCredentials = ceremony.kind().namesAccount()
        ? ceremony.credentialIds().stream().map(CredentialId::bytes).toList()
        : null;
    CredentialRecordImpl record;
    try {
      record = credentialRecord(credential);
    } catch (RuntimeException corrupted) {
      // The stored public key is no COSE key webauthn4j can read: the key store holds damaged
      // data. Fail closed, like an unreachable store.
      logger().warn("webauthn: stored key {} cannot be read, ceremony refused: {}", credentialId,
          corrupted.getClass().getName());
      return Result.failure(new CeremonyError.Unavailable());
    }
    AuthenticationParameters parameters = new AuthenticationParameters(serverProperty(ceremony),
        record, allowCredentials, ceremony.userVerification() == UserVerification.REQUIRED, true);
    try {
      anyKeyManager.verify(data, parameters);
    } catch (RuntimeException failure) {
      CeremonyError error = VerificationFailures.of(failure, credentialId);
      if (error instanceof CeremonyError.SignCountRegressed) {
        logger().warn("webauthn: signature counter of {} did not rise ({} after {}), possible cloned key",
            credentialId, data.getAuthenticatorData().getSignCount(), credential.signCount());
      }
      return Result.failure(error);
    }
    AuthenticatorData<?> authenticatorData = data.getAuthenticatorData();
    Instant now = clock.instant();
    SecurityKeyCredential updated = credential.afterAssertion(authenticatorData.getSignCount(),
        authenticatorData.isFlagBS(), now);
    return Result.success(new VerifiedAssertion(ceremony.kind(), updated, authenticatorData.isFlagUV(), now));
  }

  /**
   * The check of an assertion whose credential id names no stored key (Architecture 6.7): the
   * same verification as for a stored key, against a dummy key with the presented credential
   * id and - when the response carries a valid one - its user handle, so that the signature
   * check runs as it would for a key that exists. The answer is always a refusal; the caller
   * discards it and refuses with {@link CeremonyError.CredentialUnknown}.
   *
   * @param ceremony  the consumed ceremony
   * @param assertion the parsed response
   * @return the refusal of the dummy check - with a well-formed response, a bad signature
   */
  Result<VerifiedAssertion, CeremonyError> verifyAgainstDummyKey(PendingCeremony ceremony,
                                                                ParsedAssertion assertion) {
    byte[] presented = assertion.data().getUserHandle();
    UserHandle handle = presented != null && presented.length > 0
        && presented.length <= UserHandle.MAX_LENGTH
        ? new UserHandle(presented)
        : UserHandle.random(random);
    SecurityKeyCredential dummy = new SecurityKeyCredential(configuration.rpId(),
        assertion.credentialId(), handle, dummyCoseKey, 0, Optional.empty(), Set.of(), "none",
        AttestationTrust.NONE, Optional.of(Boolean.TRUE), true, false, false, clock.instant(),
        Optional.empty());
    Result<VerifiedAssertion, CeremonyError> result = verifyAssertion(ceremony, assertion, dummy);
    if (result.isSuccess()) {
      // cannot happen: nobody holds the private key; never let it pass
      return Result.failure(new CeremonyError.CredentialUnknown());
    }
    return result;
  }

  /** Rebuilds the webauthn4j view of a stored key: attested credential data and flags. */
  private CredentialRecordImpl credentialRecord(SecurityKeyCredential credential) {
    byte[] credentialId = credential.credentialId().bytes();
    byte[] cose = credential.cosePublicKey();
    ByteBuffer buffer = ByteBuffer.allocate(AAGUID_LENGTH + CREDENTIAL_ID_LENGTH_FIELD + credentialId.length + cose.length);
    buffer.put(credential.aaguid().map(uuid -> new AAGUID(uuid).getBytes()).orElse(new byte[AAGUID_LENGTH]));
    buffer.putShort((short) credentialId.length);
    buffer.put(credentialId);
    buffer.put(cose);
    AttestedCredentialData attested = attestedCredentialDataConverter.convert(buffer.array());
    Set<AuthenticatorTransport> transports = credential.transports().stream()
        .map(transport -> AuthenticatorTransport.create(transport.webAuthnValue()))
        .collect(Collectors.toUnmodifiableSet());
    return new CredentialRecordImpl(null, credential.userVerifiedAtRegistration(), credential.backupEligible(),
        credential.backupState(), credential.signCount(), attested, null, null, null, transports);
  }

  // ---------------------------------------------------------------------------------------
  // shared

  /**
   * SC052 (CWE-346): webauthn4j accepts the origin of the ceremony's binding only, not the whole
   * configured set, so a response signed on another configured origin cannot finish the
   * ceremony; the service has checked that the binding's origin is a configured one.
   */
  private ServerProperty serverProperty(PendingCeremony ceremony) {
    return ServerProperty.builder()
        .origins(Set.of(new Origin(ceremony.origin())))
        .rpId(configuration.rpId())
        .challenge(new DefaultChallenge(ceremony.challenge()))
        .build();
  }

  /** {@code crossOrigin=true} or a {@code topOrigin}: the page was framed by another origin (6.1). */
  private static boolean crossOrigin(CollectedClientData clientData) {
    return Boolean.TRUE.equals(clientData.getCrossOrigin()) || clientData.getTopOrigin() != null;
  }

  private static List<PublicKeyCredentialDescriptor> descriptors(List<SecurityKeyCredential> keys) {
    return keys.stream()
        .map(key -> new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY,
            key.credentialId().bytes(),
            key.transports().stream()
                .map(transport -> AuthenticatorTransport.create(transport.webAuthnValue()))
                .collect(Collectors.toCollection(LinkedHashSet::new))))
        .toList();
  }

  private static UserVerificationRequirement requirement(UserVerification userVerification) {
    return switch (userVerification) {
      case REQUIRED -> UserVerificationRequirement.REQUIRED;
      case PREFERRED -> UserVerificationRequirement.PREFERRED;
      case DISCOURAGED -> UserVerificationRequirement.DISCOURAGED;
    };
  }

  private byte[] cosePublicKey(AttestedCredentialData attested) {
    byte[] all = attestedCredentialDataConverter.convert(attested);
    int offset = AAGUID_LENGTH + CREDENTIAL_ID_LENGTH_FIELD + attested.getCredentialId().length;
    byte[] cose = new byte[all.length - offset];
    System.arraycopy(all, offset, cose, 0, cose.length);
    return cose;
  }

  private static Optional<UUID> aaguid(AAGUID aaguid) {
    if (aaguid == null || aaguid.getValue() == null || AAGUID.ZERO.equals(aaguid)) {
      return Optional.empty();
    }
    return Optional.of(aaguid.getValue());
  }

  private static Set<KeyTransport> transports(Set<AuthenticatorTransport> reported) {
    if (reported == null) {
      return Set.of();
    }
    Set<KeyTransport> transports = EnumSet.noneOf(KeyTransport.class);
    for (AuthenticatorTransport transport : reported) {
      KeyTransport.fromWebAuthnValue(transport.getValue()).ifPresent(transports::add);
    }
    return new HashSet<>(transports);
  }

  private static Optional<Boolean> discoverable(
      AuthenticationExtensionsClientOutputs<RegistrationExtensionClientOutput> extensions) {
    if (extensions == null) {
      return Optional.empty();
    }
    CredentialPropertiesOutput credProps = extensions.getCredProps();
    return credProps == null ? Optional.empty() : Optional.ofNullable(credProps.getRk());
  }
}
