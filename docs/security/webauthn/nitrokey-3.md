# Nitrokey 3 as attested hardware key

Status: 00.86.00 (work package S1), sources retrieved 2026-12-13. Not yet
confirmed with a physical key: that is step 0 of the manual acceptance
(architecture of 00.86.00, section 9).

This page lists the identifiers a relying party needs to accept the Nitrokey 3
under the key class `AcceptedKeyClass.AttestedHardware` (package
`eu.jsentinel.jcustos.credential.webauthn.policy` of `jCustos-core` since S2a):
the AAGUIDs for the allow list and the certificates for the trust anchors.
Nothing here is written from memory; every value names its source, and
`NitrokeyThreeAttestationTest` in `jCustos-webauthn` checks the AAGUIDs and
fingerprints against the certificates Nitrokey publishes.

## Variants and AAGUIDs

The Nitrokey 3 exists on two hardware platforms. The AAGUID identifies the
platform, not the form factor; it is the same for every device of a variant
and therefore says nothing about the individual user.

| Variant | Hardware | AAGUID | FIDO MDS |
|---|---|---|---|
| NK3 xN | NXP LPC55S69 (Nitrokey 3A NFC, 3C NFC) | `ec99db19-cd1f-4c06-a2a9-940f17a6a30b` | not listed |
| NK3 AM | Nordic nRF52840 (Nitrokey 3A Mini) | `2cd2f727-f6ca-44da-8f48-5c2e5da000a2` | listed, `FIDO_CERTIFIED_L1` since 2024-06-13 ("Nitrokey 3A Mini") |

Sources:

- Nitrokey firmware repository `Nitrokey/nitrokey-3-firmware`,
  `docs/identifiers.md` (table "FIDO2 AAGUID") and `docs/hardware.md`
  (platform per variant); vendor metadata statements
  `utils/fido2-mds/metadata/v6/metadata-nk3xn-v6.json` and
  `metadata-nk3am-v6.json` (commit `1ad3df31`, 2026-12-08).
- The AAGUID extension (`1.3.6.1.4.1.45724.1.1.4`) of the published
  attestation certificates carries the same values.
- FIDO Metadata Service, BLOB no. 309 (`nextUpdate` 2027-01-01, 557 entries),
  downloaded from `https://mds3.fidoalliance.org/` on 2026-12-13: one Nitrokey
  entry, NK3 AM. The BLOB signature was not verified for this lookup; it only
  confirms the vendor data.
- Nitrokey support forum, "Do keys allow user identification?" (2026-02-03):
  the same AAGUIDs, and the statement that the AAGUID is shared by all devices
  of a model.

A key registered without attestation (`attestation=none`) reports an AAGUID of
zeros; that is normal and the reason why `AttestedHardware` asks for `direct`
attestation.

## Certificates and trust anchors

Nitrokey publishes the certificate hierarchy in the firmware repository under
`utils/certificates`:

| Certificate | Subject | SHA-256 (DER) |
|---|---|---|
| Root | `CN=Root 3, O=Nitrokey GmbH, C=DE` | `2dcfc36b68d3089d389f37b965c79fccad2693a53758de14163f3e5e9c59a6ff` |
| NK3 xN intermediate | `CN=FIDO CA 3` | `3932c1240a56553c73e800524c5829fb7efc3ec07f75e4b055f6215e63fe2469` |
| NK3 AM intermediate | `CN=FIDO CA 4` | `a7b409e665fd918d5c79cbe707ed56eedd387cbb8d14110cc479be25462cab01` |
| NK3 xN attestation, firmware 1.0.3 and later | `CN=Nitrokey FIDO Attestation, OU=Authenticator Attestation` | `aa1cb760c2879530e7d7fed3da75345d25774be9cfdbbcbd36fdee767025f34b` |
| NK3 AM attestation, all firmware | `CN=Nitrokey FIDO Attestation 2, OU=Authenticator Attestation` | `4c331d7af869fd1d8217198b917a33d1fa503e9778da7638504a64a438661ae0` |
| NK3 xN attestation, firmware before 1.0.3 | `CN=FIDO CA 3` (an older issue, CA certificate) | `ad8fd1d16f59104b9e06ef323cc03f777ed5303cd421a101c9cb00bb3fdf722d` |

The attestation fingerprints are the ones in the vendor's
`docs/identifiers.md`. The FIDO MDS entry of NK3 AM names "FIDO CA 4" as its
attestation root.

A key sends only its attestation certificate (x5c of length one). The trust
anchors are therefore the two intermediates:

- **FIDO CA 3** (`3932c124…`) for NK3 xN,
- **FIDO CA 4** (`a7b409e6…`) for NK3 AM.

Both chain to Root 3. Root 3 alone is not enough as an anchor for a path of
length one, because the intermediate is missing from the path.

### Firmware before 1.0.3 (NK3 xN)

Before firmware 1.0.3 an NK3 xN presented the older "FIDO CA 3" certificate
itself as attestation certificate. That certificate is a CA certificate
without the organisational unit `Authenticator Attestation`, so it does not
meet the requirements for a `packed` attestation certificate (WebAuthn,
§ 8.2.1), which webauthn4j enforces. Such a key is refused as attested
hardware (`webauthn/attestation-rejected`). Update the firmware before
registering the key; under `AnyAuthenticator` it can be registered without
attestation.

## Example configuration

The PEM files of the intermediates come from the firmware repository
(`utils/certificates/nk3/nk3xn/fido-ca.pem`, `…/nk3am/fido-ca.pem`); check
their fingerprints against the table above before use.

```java
X509Certificate fidoCa3 = pem("nitrokey/nk3xn-fido-ca.pem");  // 3932c124…
X509Certificate fidoCa4 = pem("nitrokey/nk3am-fido-ca.pem");  // a7b409e6…

WebAuthnConfiguration configuration = WebAuthnConfiguration
    .builder("publication.jsentinel.eu", "Publications")
    .origin("https://publication.jsentinel.eu")
    .attestationTrustAnchor(fidoCa3)
    .attestationTrustAnchor(fidoCa4)
    .build();

AcceptedKeyClass nitrokey3 = new AcceptedKeyClass.AttestedHardware(Set.of(
    UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b"),   // NK3 xN
    UUID.fromString("2cd2f727-f6ca-44da-8f48-5c2e5da000a2"))); // NK3 AM
```

The role rule `RoleSecurityKeyRule.required(role, aaguids)` builds the same key class
for a role with a hardware requirement. Asking for the FIDO Metadata Service
(`new AcceptedKeyClass.AttestedHardware(aaguids, true)`) is refused by the ceremonies
with `webauthn/mds-not-available` until that check exists.

With this configuration a registration is accepted only if the key is
device-bound (BE flag 0), the attestation is `packed` with a certificate that
chains to one of the two intermediates, and the AAGUID is one of the two
above. User verification is the key's PIN.

`AttestedHardware` also admits the chain format `tpm`, but never `fido-u2f`:
a U2F attestation carries no AAGUID, so the allow list cannot be applied to it
and the registration is refused (`webauthn/key-class-rejected`). The Nitrokey 3
registers through FIDO2 and attests with `packed`, so this does not affect it.

The trust anchors are not tied to AAGUIDs: every AAGUID on the allow list may
chain to every configured anchor. Configure only anchors of vendors whose
models are on the allow list.

## Still to be confirmed with a real key

Step 0 of the manual acceptance registers a Nitrokey 3 on `localhost` and
checks the format (`packed`), the AAGUID against this list and the sign-in
with PIN. Until then the values above are vendor data, cross-checked against
the published certificates and the FIDO Metadata Service, but not observed
from a device.

On `localhost` the origin `http://localhost:<port>` is accepted only with
`-Djcustos.dev=true`, the transport rule of `EndpointSecurity`; an
`https://localhost` origin needs no flag. The RP ID is then `localhost`.
