# Operating security keys, TOTP and emergency access

Since 00.86.00 jCustos offers security keys and passkeys (WebAuthn/FIDO2), one-time codes from an
authenticator app (TOTP), recovery codes and an emergency access for the last administrator. This
guide is for the operators who run such an application and for the developers who prepare it for
them. It covers what has to be configured, kept and watched outside the code: the relying-party
identity (RP ID and origins), the keys that seal the TOTP secrets, the emergency PUK, running on
several nodes, backups and the points of no return of the storage. How the features are wired in
code is described in `docs/dx/5-minute-setup-vaadin.md` and `docs/dx/5-minute-setup-rest.md`; the
enterprise authorisation server has a guide of its own in the enterprise repository
(`docs/operations/second-factors.md`).

Every type named here is experimental (`@ExperimentalJCustosApi`) in 00.86.00.

## Checklist before the first start

- The RP ID and the origins are set (`jcustos.webauthn.rp-id`, `jcustos.webauthn.origins`) and
  match the address the users type in the browser - see "RP ID and origins".
- The application starts in `STRICT` (or `PRODUCTION`) and the security-key findings of the
  bootstrap are clean - see "Start-up findings".
- The TOTP key directory exists, belongs to the service user and holds an active key - see "Keys
  that seal the TOTP secrets". The keys are backed up apart from the storage.
- The emergency PUK is set up, printed, sealed and stored offline, one for each instance - see
  "Emergency access and the PUK".
- Several nodes: every shared store is shared, and the load balancer keeps a session on its node -
  see "Several nodes and session affinity".
- A backup of every storage was taken **before** the first start with 00.86.00 - see "Storage,
  backup and the points of no return".

## RP ID and origins

A security key signs for exactly one relying party. The browser binds every credential to the
**RP ID** (a domain such as `login.example.org`) and writes the **origin** of the page
(`https://login.example.org`) into every answer. jCustos checks both against its configuration -
never against `Host` or `X-Forwarded-*` headers of the request (Architecture-WebAuthn 6.1).

| System property | Environment variable | Value |
|---|---|---|
| `jcustos.webauthn.rp-id` | `JCUSTOS_WEBAUTHN_RP_ID` | the RP ID: a lower-case domain name, `localhost` for development |
| `jcustos.webauthn.origins` | `JCUSTOS_WEBAUTHN_ORIGINS` | the exact origins `scheme://host[:port]`, separated by commas |
| `jcustos.webauthn.enrolment-grace-period` | `JCUSTOS_WEBAUTHN_ENROLMENT_GRACE_PERIOD` | ISO-8601 duration, default `P7D`: the period in which an account that received a role with a requirement registers its keys |
| `jcustos.webauthn.step-up-max-age` | `JCUSTOS_WEBAUTHN_STEP_UP_MAX_AGE` | ISO-8601 duration, default `PT5M`: how old a proof may be for a step-up |
| `jcustos.webauthn.recovery-code-count` | `JCUSTOS_WEBAUTHN_RECOVERY_CODE_COUNT` | 1 to 100, default 10 codes per generation |

The system property wins over the environment variable. The keys take effect only when the
application builds its `WebAuthnConfiguration` from `WebAuthnConfigurationKeys.rpId()` and
`origins()` and its policy through `WebAuthnConfigurationKeys.applyTo(policy)`; a key that is set
but not used is reported as `webauthn/config-keys-ignored`, an unreadable value as
`webauthn/config-key-invalid` (both name the key, never its value).

Rules:

- **Each origin's host is the RP ID or a subdomain of it.** `https://login.example.org` fits the
  RP ID `login.example.org` and `example.org`; `https://example.org` does not fit
  `login.example.org` (`webauthn/rp-id-origin-mismatch`).
- **HTTPS only.** A browser offers WebAuthn only in a secure context. Plain HTTP is accepted for a
  loopback host only, and only with `-Djcustos.dev=true` (`webauthn/insecure-origin`).
- **One RP ID per instance.** Two instances of an application (for example a publication site and
  an office site) get RP IDs of their own and no common parent domain: a key registered at one
  instance must not be usable at the other.
- **A reverse proxy changes nothing.** TLS terminated at a proxy does not change the origin the
  browser sees and signs; configure the public `https://` origin, not the internal address the
  application listens on (see `docs/security/deployment/reverse-proxy.md`).
- **The port is part of the origin.** `https://login.example.org:8443` is another origin than
  `https://login.example.org`.

**Changing the RP ID** is a migration, not a configuration change: every key registered under the
old RP ID stops working at once, because the browser offers it only to that RP ID. Plan it like a
key reset of every account - accounts with a hardware requirement need an enrolment link
(`SecurityKeyAdministration.issueEnrolmentLink`), other accounts sign in with the password (and
TOTP or a recovery code where their rule allows it) and register new keys. A change from a
subdomain to its parent domain (`login.example.org` → `example.org`) still invalidates the keys:
the RP ID hash in every signed answer changes.

**Adding or moving an origin** (a new host name, another port) needs no new keys as long as the RP
ID stays: add the new origin to `jcustos.webauthn.origins`, restart, move the users, then remove the
old origin.

## Attestation and trust anchors

Roles with a hardware requirement accept only keys whose attestation chains to a configured trust
anchor and whose AAGUID is on the allow list of the role (`AcceptedKeyClass.AttestedHardware`).
The certificates and AAGUIDs of the Nitrokey 3, with their sources, are in
`docs/security/webauthn/nitrokey-3.md`. A role with a hardware requirement but no allow list is
reported as `webauthn/required-role-without-allowlist`, attested hardware without any trust anchor
as `webauthn/attested-hardware-without-trust-anchor`.

The FIDO Metadata Service (MDS3) is **not available** in 00.86.00: a key class that asks for it
(`consultMetadataService`) is refused at registration (`webauthn/mds-not-available`). The finding
`webauthn/mds-stale` is prepared for a later release and reports a `metadataNextUpdate` in the past
when an application hands one to the bundle. Until then, keep the AAGUID allow list and the trust
anchors up to date by hand when a vendor publishes new models or revokes an attestation
certificate.

## Start-up findings

`.securityKeys(...)` checks the configuration when the application starts and refuses to start in
`STRICT` on every `ERROR` (codes in `SecurityKeyDiagnosticCodes`; `JCustosDiagnostics` reports
them again at run time):

| Code | STRICT | PRODUCTION | DEVELOPMENT | What to do |
|---|---|---|---|---|
| `webauthn/rp-id-origin-mismatch` | ERROR | ERROR | WARNING | Let every origin's host be the RP ID or a subdomain of it. |
| `webauthn/invalid-origin` | ERROR | ERROR | WARNING | Write origins as `scheme://host[:port]`, without path. |
| `webauthn/invalid-rp-id` | ERROR | ERROR | WARNING | Use a lower-case domain name. |
| `webauthn/policy-conflict`, `totp/policy-conflict` | ERROR | ERROR | WARNING | Two roles a person can hold together have rules that cannot be merged; change one of them. |
| `webauthn/attested-hardware-without-trust-anchor` | ERROR | ERROR | WARNING | Configure the vendor's attestation root (`WebAuthnConfiguration.Builder.attestationTrustAnchor`). |
| `webauthn/insecure-origin` | ERROR | ERROR | WARNING, INFO on loopback with `-Djcustos.dev=true` | Serve the application over HTTPS. |
| `webauthn/sign-in-gate-allow-all` | ERROR | WARNING | WARNING | Configure `SignInPathPolicies` with a `SubjectSignInGate` (for example `CredentialStatusSignInGate`); otherwise a locked or disabled account still signs in with its key. |
| `webauthn/required-role-without-allowlist` | ERROR | WARNING | WARNING | Name the AAGUIDs a role with a hardware requirement accepts. |
| `webauthn/no-version-store` | ERROR | WARNING | WARNING | Register a `JCustosVersionStore`; without it a role change does not end the sessions of the subject. |
| `webauthn/config-key-invalid` | ERROR | WARNING | WARNING | Correct the named configuration key. |
| `webauthn/config-keys-ignored` | ERROR | WARNING | WARNING | Build the configuration and the policy from `WebAuthnConfigurationKeys`, or remove the keys. |
| `webauthn/in-memory-store` | ERROR | WARNING | INFO | Keys, account states, TOTP credentials or recovery codes (the store named with `WebAuthnServices.Builder.recoveryCodes`) are kept in memory and lost with the process; use persistent stores. |
| `webauthn/mds-stale` | WARNING | WARNING | WARNING | See "Attestation and trust anchors". |
| `webauthn/requiring-role-implied` | WARNING | WARNING | WARNING | A role with a requirement is implied by another role; that role is withheld as well until the account meets the rule. Intended or not - check the hierarchy. |
| `webauthn/withholding-without-assurance` | WARNING | WARNING | WARNING | The role withholding has no source of the session's proofs, so roles with a requirement never apply; publish an assurance store. |
| `webauthn/assurance-cleanup-not-installed` | WARNING | WARNING | WARNING | Vaadin: call `VaadinAuthenticationAssurance.install(service)` in a `VaadinServiceInitListener`, so a destroyed session takes its proofs along. Without it the proofs of ended sessions occupy the bounded assurance store until they age out (RF02; INFO before). |
| `webauthn/requiring-role-without-notification-sender` | INFO | INFO | INFO | Accounts learn of a new key, a used recovery code or a suspended key only through the audit trail; configure a `JCustosNotificationSender` to tell them. |

`webauthn/withholding-not-in-effect` appears only in `JCustosDiagnostics`: the authorization
service was replaced after `install()` by one that does not withhold roles with a requirement.
Treat it as an incident - roles may be granted to sessions that never proved the factor.

## Keys that seal the TOTP secrets

The TOTP secret of an account is stored only sealed with AES-256-GCM (`AesGcmTotpSecretCipher`,
decision TOTP-3 a); the associated data bind it to tenant, account and enrolment. Whoever holds
the storage **and** the key can compute the account's codes; whoever holds only one of them
cannot. Keep them apart.

Whoever can only write the storage cannot compute the codes of an account, and since 00.87.00
(SC056) cannot slip a credential of their own under another account either: the check builds the
associated data from the account it checks, and the stores refuse a stored value that names
another account than its slot. Such a value - copied from one account to another, or brought in
with a manipulated backup - is logged as `totp/credential-identity-mismatch` without any account
or enrolment id; the check ends as unavailable, counts no failed attempt and grants nothing.
Treat the log line as an incident: find the slot, compare it with a trusted backup and clear it
with a TOTP reset of the account, which then enrols again.

**Provisioning.** One file per key in a key directory, named like the key id, holding the 32 key
bytes in Base64 - the rules of the pepper files (`SecretKeyFiles`):

```bash
install -d -m 0700 -o jcustos -g jcustos /etc/jcustos/totp-keys
umask 077
openssl rand -base64 32 > /etc/jcustos/totp-keys/totp-2026
chown jcustos:jcustos /etc/jcustos/totp-keys/totp-2026
chmod 0400 /etc/jcustos/totp-keys/totp-2026
```

The directory is no symbolic link and, on POSIX, writable only by its owner; each file is a regular
file and no symbolic link and, on POSIX, owned by the service user with mode `0400` or `0600`, with
a single name where the filesystem reports the link count; anything else refuses the start with
`totp/cipher-key-rejected`, naming the file, never its content. On a filesystem without POSIX
attributes (Windows) owner and permissions are not checked: the start logs a WARN line per
directory and file (JS-SEC-016) and loads the keys, and the operator restricts the ACLs to the
service account (SC179, see "Filesystems without POSIX attributes (Windows)" in
`docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`). The application loads the
keys with

```java
TotpSecretCipher cipher = AesGcmTotpSecretCipher.fromDirectory(Path.of("/etc/jcustos/totp-keys"))
    .activeKeyId("totp-2026")
    .load();
```

and logs `totp/cipher-keys-loaded` with the number of keys and the active key id. Environment
variables (`fromEnvironment(System::getenv).activeKey("totp-2026", "JCUSTOS_TOTP_KEY_2026")`) work
as well, but the value is readable by every process of the same user and inherited by child
processes, and it cannot be wiped; prefer the directory where it can be provisioned.

**Rotation.** Add a new key and make it the active one; keep the old one as retired:

```java
AesGcmTotpSecretCipher.fromDirectory(dir)
    .activeKeyId("totp-2027")
    .retiredKeyId("totp-2026")
    .load();
```

New enrolments are sealed with the active key. A secret sealed with a retired key still opens, and
it is sealed again with the active key the next time its holder signs in with a correct code
(`needsReseal`). Keep the retired key until every account has either signed in with TOTP since the
rotation or been reset. A secret whose key is gone cannot be opened again
(`totp/cipher-unknown-key`): its holder fails every code check and has to be reset
(`TotpAdministration.reset`) and enrol again. There is no listing of the accounts still sealed with
a retired key in 00.86.00; when in doubt, keep the retired key longer.

**Several nodes** need the same keys, and the new key reaches every node before any node makes it
the active one - otherwise a node without it cannot open the secrets the others re-sealed.

**Backup.** Back up the key directory, encrypted, to a place other than the storage backups - a
backup that holds both the storage and the key gives away every TOTP secret. Losing every copy of
the key ends every TOTP enrolment: all holders re-enrol.

**Compromise.** If the key leaked together with a copy of the storage, every TOTP secret sealed
with it is known. Rotate the key, then reset the TOTP of every account and let the holders enrol
again; re-sealing alone does not help, because the secret itself is known.

## Recovery codes

Recovery codes need no keys of their own: they are hashed with the password pipeline (salted KDF,
and the pepper when the pipeline is built with one - every factory defaults to no pepper, SC171),
labelled `RECOVERY_CODE`. Roles with a hardware requirement have none (decision WebAuthn-5);
for them the administrative reset and the emergency access remain. The number per generation is
`jcustos.webauthn.recovery-code-count`. A pepper rotation needs no action for the codes: like
passwords, they stay verifiable as long as the retired pepper key is kept.

The codes are kept in the single-use table of the purpose `RECOVERY_CODE`, not in the credential
store. Use `EclipseStoreJCustosStorage.recoveryCodeStore(codesPerGeneration)` with the configured
number of codes: the codes survive a restart, and the purpose holds the storage's bound
(`maxEntriesPerStore`, 100 000 by default) times `codesPerGeneration` codes - room for that many
accounts with a full generation each, whatever the codes' ten-year lifetime. A full table drops
used, retired and expired codes first; only then is a generation refused
(`RecoveryCodeError.Unavailable`, log `recovery-code/issue-refused` with
`credential/single-use-token-store-capacity-exceeded`). An account that holds codes can replace
them - its new generation retires the old one and takes its room - as long as two conditions
hold: no more accounts hold codes than `maxEntriesPerStore`, and `codesPerGeneration` is at least
the number of codes the service issues. Beyond that an account that has used some of its codes
can be refused as well: a full table purges the used codes, a further account takes the freed
room, and the full new generation no longer fits into what the old one leaves. Neither condition
is checked at start-up - the store cannot see the service's number of codes, the bootstrap not
the store's - so pass the same `policy.recoveryCodeCount()` to both, and raise
`maxEntriesPerStore` before the accounts that hold codes reach it. The generic
`singleUseTokenStore(RecoveryCodeRecord.class)` and the `InMemorySingleUseTokenStore` count codes
instead of accounts - with ten codes per generation they hold codes for a tenth of their bound -
and the in-memory store loses every code with the process; name the store in the bundle
(`WebAuthnServices.Builder.recoveryCodes`) and the bootstrap reports an in-memory one as
`webauthn/in-memory-store`.

**Sizing.** The codes are kept in the heap like every table of the storage, each with its KDF
envelope (about 160 bytes with the default PBKDF2 pipeline, more with Argon2 or a pepper key id).
Measured with the default envelope, a stored code takes about 1.5 to 1.8 KB of heap including the
table, and the storage files grow by 1 to 2 KB per code until the Eclipse-Store housekeeping
reclaims superseded blocks:

| `maxEntriesPerStore` | Codes at the bound (ten per generation) | Heap at the bound |
|---|---|---|
| 10 000 | 100 000 | about 150 to 180 MB |
| 100 000 (default) | 1 000 000 | about 1.5 to 1.8 GB |

Plan the heap for the whole bound, not for the accounts you expect. Since 00.87.00 (SC109)
`recoveryCodeStore(codesPerGeneration)` keeps one retired generation per account - a code of the
last retired generation is still refused as retired, older retired codes are removed with the
next generation - so an account holds at most two generations. A fresh second factor still
allows several generations within the five minutes the proof counts as fresh, each costing a KDF
run per code: wire `DefaultRecoveryCodeService.withAbuseDetection(abuseDetection)` with the
application's `AbuseDetectionService`; `AbuseLimitsPolicy.defaults()` allows three generations per
account and hour (`AbuseAttemptType.RECOVERY_CODE_GENERATION`: delay from the fourth, which the
service refuses like a block since 00.87.00, SC183; until then six), a refused one is answered
`RecoveryCodeError.Throttled` and leaves the open codes valid. If the heap cannot hold the bound,
lower `maxEntriesPerStore`; that also lowers the number of accounts that can hold codes.

## Emergency access and the PUK

If the last administrator of a role with a hardware requirement loses both keys, no other
administrator can reset them, and recovery codes do not exist for such roles. The host command
`jcustos-admin` (`JCustosAdminCli` in `jCustos-admin-cli`, decision WebAuthn-7 a) then issues a
single-use enrolment link valid for 30 minutes for exactly one named administrator. It needs two
things: an operating-system account on the host with access to the application's configuration and
data, **and** the PUK. It signs nobody in and opens no network port.

The application ships the command with its distribution and registers exactly one
`EmergencyAccessBackendFactory` in
`META-INF/services/eu.jsentinel.jcustos.admin.emergency.EmergencyAccessBackendFactory`; the factory
opens the same configuration and the same stores the application uses. The PUK and the attempt
counters live in an `EmergencyAccessStore`, in practice a `FileEmergencyAccessStore` in the
application's data directory (owner-only file, atomic replacement, refused when it belongs to
another user or grants anything to group or others). Since 00.87.00 (SC041) the directory is
judged as well: it must be a real directory, not a symbolic link, owned by the process user or
root, and writable by group or others only with the sticky bit (`0700`, `0750` or `0755`); the
temporary file of a write gets a random name and is created exclusively, and a file swapped while
it is read or written is refused.

**Several tenants** (SC011, since 00.87.00). The command acts in one tenant per run, the one
given with `--tenant` or else `EmergencyAccessBackend.defaultTenant()`, and audits every record in
the audit service `EmergencyAccessBackend.audit(TenantId)` returns for that tenant. The default
returns the one service of `audit()`, which suits an installation with a single tenant. An
application that binds its audit path per tenant - a `StoreBackedJCustosAuditService`, an
audit-to-bus bridge (`MultiFactorAuditBusBridge`) or an audit chain per tenant - overrides
`audit(TenantId)` and returns the service of the tenant named, never another tenant's. Every record
is also published inside the `AuditTenant` scope of that tenant (SC022, 00.87.00), so a shared
multi-tenant bridge (`MultiFactorAuditBusBridge.installResolving(...)`) puts it on the bus under the
right tenant, and a single-tenant bridge of another tenant refuses it; until
00.86.00 the emergency access of every tenant landed in the one service of `audit()`. The records
`EmergencyAccessIssued`, `EmergencyAccessRejected` and `EmergencyAccessRedeemed` carry the tenant
in their field `tenant`, so that a shared sink attributes them as well. The redemption in the
application does the same with `EnrolmentLinkRedemption.withTenantAudit(...)`. A service that
cannot be resolved for the tenant is logged as `emergency/audit-unresolved`; the alarm is raised
and the outcome of the command is unchanged.

```text
jcustos-admin emergency-puk-setup [--tenant ID] [--puk-output console|file --puk-file PATH]
jcustos-admin emergency-enrolment --account NAME [--tenant ID] [--puk-input terminal|stdin] [--puk-output console|file --puk-file PATH]
```

| Exit code | Meaning |
|---|---|
| `0` | Done. |
| `2` | Usage error (unknown option, missing `--account`, `--puk` on the command line); also when the PUK cannot be read without echo because standard output is redirected (`no terminal for a hidden prompt`). |
| `3` | Refused: wrong or malformed PUK, account not eligible, PUK already set up (`emergency/puk-rejected`, `emergency/puk-malformed`, `emergency/not-eligible`, `emergency/puk-already-set`, `emergency/no-puk`). |
| `4` | Attempt limit reached (`emergency/throttled`). |
| `5` | Backend or store unavailable (`emergency/unavailable`); also when the PUK was replaced but no link issued (`emergency/link-failed`), or when it is unknown whether it was replaced (`emergency/puk-uncertain`) - the new or candidate PUK is shown all the same; and when the stored PUK hash cannot be verified by the current password pipeline (`emergency/puk-unverifiable`) - not counted as a wrong PUK. |

**Setting up the PUK** (once per instance and tenant, right after the first deployment):

1. Run `jcustos-admin emergency-puk-setup` as the service user on the host. The PUK is shown once,
   as 8 groups of 4 characters. With `--puk-output file --puk-file PATH` it is written to a file
   readable only by its owner instead; print it and delete the file.
2. Write the PUK on paper or print it, check that it can be read without doubt (the check symbol
   catches a single misread character), seal it in an envelope, label it with the instance (not
   with the PUK's purpose in plain words), and store it offline - in a safe, not next to the server
   and never in the password manager that holds the host access. Each instance has a PUK of its
   own.
3. Record in the operations log when and by whom it was set up and where it is kept.

**Using the PUK** (the last administrator has lost all keys):

1. Tell the other people who receive the alarms: every issue and every refusal is audited as an
   alarm (`EmergencyAccessIssued`, `EmergencyAccessRejected`) and raises the `EmergencyAlarm`.
2. If the stores can be opened by one process only (an embedded Eclipse Store storage), stop the
   application first; the link then waits for the restart, within its 30 minutes.
3. Run `jcustos-admin emergency-enrolment --account <name>` on the host and type the PUK when asked
   (no echo; `--puk` on the command line is refused, so it never lands in the shell history).
   **Do not redirect standard output** (no `| tee`, no `> file`): the PUK is read without echo only
   while standard input and standard output are both the terminal. With a redirected standard
   output the command refuses with exit code `2` (`no terminal for a hidden prompt`) before it
   checks or counts anything (since 00.87.00; until then it read the PUK with the terminal's echo
   on, so it showed in the scrollback and in session recordings). Keep the new PUK with
   `--puk-output file --puk-file PATH` (an owner-only file) instead of a redirection; when the PUK
   is shown on a standard output that is no terminal, the command says so on standard error.
   `--puk-input stdin` reads a piped PUK and is meant only for automated runs: the input is not
   hidden, and the command says so before it reads.
4. The command shows the link (or its token) and **a new PUK** - the used one is no longer valid.
   Store the new PUK as in the set-up and destroy the old sheet.

   If the command ends with exit code `5` instead:

   - `emergency/link-failed`: the PUK was used and replaced, but no link was issued. The PUK shown
     is the new one; store it as in the set-up, destroy the old sheet, and run the command again
     with the new PUK once the cause is fixed.
   - `emergency/puk-uncertain`: the PUK was correct, but it is unknown whether the replacement was
     written; no link was issued. A candidate PUK is shown. **Keep the candidate beside the old PUK
     and destroy neither** - exactly one of the two is in effect. Check the data store (is the
     `FileEmergencyAccessStore` file readable, writable and owned by the service user, and can its
     directory be forced to the device?), then run
     the command again: first with the old PUK; if that is rejected (`emergency/puk-rejected`),
     with the candidate. Once one of them is accepted, destroy the other sheet. Each try counts
     against the attempt limit below.
   - `emergency/puk-unverifiable` (since 00.87.00): the stored PUK hash cannot be verified by the
     current password pipeline - typically the pepper key it was hashed with has been removed after
     a rotation, or the maximum parameters of the policy were lowered below those of the hash; the
     message names the reason and the pepper key. **Every PUK is refused, the right one included**;
     the attempt is not counted as a wrong PUK, so repeating it does not lock the host, but it
     changes nothing either. Restore the old pepper key or algorithm read-only, run the command
     again, and retire the key only after the PUK has been replaced; or follow "PUK lost" below.
5. Start the application again if it was stopped, and open the link within 30 minutes. Redeeming
   it retires the open recovery codes, revokes all keys, ends all sessions and tokens and removes
   the step-up assurances of the account (SC040, since 00.87.00), as the administrative reset
   does; the administrator registers two new hardware keys before the role takes effect again.
   The application's `EnrolmentLinkRedemption` needs `withEmergencyRevocation(...)`,
   `withChangeListener(...)`, `withStepUp(...)` and `withRecoveryCodes(...)` (or
   `withoutRecoveryCodes()`); without them every emergency link is refused as unavailable before
   it is consumed. Check `redeemsEmergencyLinks()` at start-up.

**Limits.** At most 3 attempts per hour and host; 5 wrong PUKs in a row lock the command for 24
hours (`EmergencyAttemptLimit.DEFAULT`). A wrong PUK costs one KDF run, like a password.

**PUK suspected to be known.** There is no separate rotation command: the PUK changes only when it
is used. Use it deliberately for one administrator - after warning the recipients of the alarm - and
let the link expire unused; the command shows the replacement PUK.

**Before a pepper key or an algorithm is retired.** The PUK is hashed by the application's password
pipeline but used only in an emergency, so it is never re-hashed on its own and never appears in an
audit evaluation of the verifications that still use the old key. Before a pepper key is removed or
retired, an algorithm is dropped from the policy or its maximum parameters are lowered, use the PUK
of every tenant once as described above, while the old key or algorithm can still be read; the
replacement PUK is hashed under the new configuration. Recovery codes are re-hashed only when they
are regenerated: let the holders regenerate them as well.

**PUK lost** - or unverifiable (`emergency/puk-unverifiable`) and the old pepper key or algorithm
cannot be restored. Only a repair of the data store remains (Architecture-WebAuthn 8.3): stop the
application, back up the data directory, and remove the lines `puk.<tenant>.*` of the tenant from
the `FileEmergencyAccessStore` file (tenant in base64url). The counter lines `counter.<tenant>.*`
may stay, unless the host is locked out (`emergency/throttled` with a lockout): a new PUK does not
reset the counters, so remove the counter lines of the tenant as well, or the lockout runs on until
it expires. Keep owner and mode `0600` of the file. Then run `emergency-puk-setup` again. This
step leaves no trace in the jCustos audit trail - record it, with the reason and the people
involved, in the operations log.

## Several nodes and session affinity

Registered keys, account states, TOTP credentials, recovery codes, enrolment links, the
emergency store and the sign-in counters must be shared by every node; the stores and what they
must guarantee are listed in `docs/security/deployment/cluster.md`. Eclipse Store is a store of
one process: its adapters make the data survive a restart, they do not share it.

Some state is volatile and kept **on the node** by default (open point 14 of the architecture,
decided: session affinity, no cluster store in 00.86.00):

| State | Where it lives | Lost when another node serves the next request |
|---|---|---|
| Pending ceremonies (challenges) | `WebAuthnCeremonyStore` over a `SingleUseTokenStore<CeremonyRecord>`, in memory, 2 minutes | the key answer is refused; the user starts again |
| Session assurance (proofs, withheld roles) | `AuthenticationAssuranceStore`, in memory | the session holds no proof: every role with a requirement is withheld and step-ups ask again (fail closed) |
| Pending Vaadin second factor | `PendingSecondFactor` in the Vaadin session | the user signs in again |
| REST interim token of the 2FA login and its failure count | `RestSecondFactorTokens.inMemory()` - token and failure count in the same `SingleUseTokenStore<BasicSingleUseToken>` (purposes `rest-second-factor` and `rest-second-factor-failure`) | the second factor is refused; the user signs in again. With a shared store (`RestSecondFactorTokens.builder().store(...)`) token and failure count move together: the five failures of a token are counted across all nodes and across a restart. Since 00.87.00 (SC016) a credential change retires the subject's open interim tokens and their failure counts when the change listener is built with `.pendingSignIns(interimTokens)`; with a store per node only the tokens of the node that handles the change are retired, while the token pair of a sign-in whose password step predates the change is refused on every node that shares the refresh-token store |
| REST enrolment session after a redeemed link | the bounded map of `WebAuthnRestHandler` (15 minutes) | the registration is refused; an administrator issues a new link |

Run several nodes with **session affinity**: Vaadin applications pin the HTTP session to its node
(Vaadin requires that anyway); REST applications pin the requests of a sign-in and of a bearer
session to one node, for example by a cookie of the load balancer or by hashing the client
address. A failover without affinity never grants anything - the missing state reads as "no
proof" - but it makes users prove a factor again. Applications that need seamless failover supply
shared implementations of `SingleUseTokenStore<CeremonyRecord>` and `AuthenticationAssuranceStore`
and test them with the contracts of `jCustos-persistence-testkit`.

The protection against ceremony floods (`WEBAUTHN_CEREMONY_START` and, since 00.87.00,
`WEBAUTHN_PASSWORDLESS_START` in the abuse detection) and the ceremony store's capacity budgets are
per node as well; see "Known limits".

## Storage, backup and the points of no return

00.86.00 adds tables to the Eclipse-Store storage and new password-hash envelope types. Opening a
00.85.00 storage with 00.86.00 is reversible; the first record written through a new store is not -
from then on 00.85.00 refuses to open the storage ("Missing runtime type"). The last row differs:
00.85.00 still starts, but cannot read the new envelopes:

| One-way step | Since |
|---|---|
| The first use of `singleUseTokenStore(...)` or `resetTokenStore()` (it moves open password-reset and e-mail-verification links out of the earlier tables) | ER07-B.3 |
| The first activated TOTP credential through `totpCredentialStore()` | T2 |
| The first key, account state or session assurance through `webAuthnCredentialStore()`, `securityKeyAccountStateStore()` or `authenticationAssuranceStore()` | S7 |
| The first recovery code (password-hash envelope `RECOVERY_CODE`, in the single-use table of the purpose `RECOVERY_CODE`, `recoveryCodeStore(...)`) or PUK (`EMERGENCY_PUK`, in the `FileEmergencyAccessStore` file, not in the Eclipse-Store storage) - after a rollback to 00.85.00 these envelopes are unreadable: recovery codes and the PUK stop working, passwords are not affected | S8, S12 |

**Back up every storage before the first start with 00.86.00** (`docs/operations/backup-and-restore.md`)
and keep that backup until the decision to stay on 00.86.00 is final. Do not serve one token
purpose through both wirings at the same time (the deprecated account-lifecycle stores and
`singleUseTokenStore(...)`). The details are in
`docs/security/credentials/playbooks/rollback-boundaries.md`.

Back up the emergency store file with the data directory, and the TOTP key directory apart from it
(see above).

**After a restore**, the state of the backup is back - including things that were deliberately
ended since:

- recovery codes used since the backup are valid again: generate a new generation for every
  account that used a code since then (audit `RecoveryCodeUsed`), or retire their codes;
- keys removed, suspended or reset since the backup are active again: remove or suspend them again
  (audit `SecurityKeyRemoved`, `SecurityKeySignCountRegressed`, `SecurityKeysReset`);
- TOTP credentials removed or reset since are back: reset them again (audit `TotpReset`);
- an emergency store from before the last use of the PUK holds the **used** PUK again: run a
  deliberate emergency enrolment to rotate it (see above);
- revocations and role changes: as described in `backup-and-restore.md`.

## What to watch

| Signal | Level | Meaning |
|---|---|---|
| Audit `SecurityKeySignCountRegressed` | alarm | A key reported a signature counter that went backwards; the key is suspended. A cloned key is possible - talk to the holder before an administrator releases it. |
| Audit `EmergencyAccessIssued`, `EmergencyAccessRedeemed`, `EmergencyAccessRejected` | alarm | The emergency access was used or tried. Every occurrence needs an explanation. Since 00.87.00 (SC066) every refusal of the host command names the host it ran on (`host`) and the account name the operator gave (`requestedAccount`) - also before the PUK check and for an account that does not exist. `requestedAccount` is the operator's claim, not a resolved account (`subject` names a resolved one only); a name that reads as a PUK is recorded as `<puk-shaped>`. Tie refusals to the attempt counter and lock-out of a node through `host`. |
| Audit `SecondFactorFailedAfterPassword` | warning | The password was right, the second factor was not: a guessed or stolen password is likely. |
| Audit `FederatedStepUpSubjectMismatch` | warning | A step-up at the identity provider came back with another person; the session was ended. |
| Audit `StepUpChallenged` without a later `StepUpSatisfied` (proof `FEDERATED`) | info | Vaadin: a step-up at the identity provider was cancelled or failed - since RF16 `AbstractOAuth2CallbackView` audits every completed federated step-up as `StepUpSatisfied` with the route and method of the challenge, so the two records pair by account, route and method; after such a failure no new step-up at the provider is begun in the session for one minute (`FederatedStepUp.RETRY_INTERVAL`), the user sees the step-up route instead. The record follows once the facts are recorded, also when the provider's `acr` still does not meet the route, which then challenges again. REST: no conclusion without more - `OAuth2CallbackHandler.validatingStepUp` audits `StepUpSatisfied` only when `FederatedSession.subjectId` names the account (otherwise it logs `oauth2/step-up-unaudited`), always with method `FEDERATED` instead of the challenge's method and with the scrubbed raw path of the `resumeTarget` as route; pair by account and time there. It also audits a same-subject sign-in that no `StepUpChallenged` preceded. |
| Audit `SecurityKeyRequirementUnmet` | warning | A role is withheld, or an account missed its enrolment period. |
| Audit `RecoveryCodeRejected`, `TotpRejected`, `SecurityKeySignInFailed` | warning | Failed second factors; a burst on one account is an attack on it. |
| Log `persistence/single-use-tokens-adopted` | info | Open links were moved into the new token tables once (ER07-B.3). |
| Log `credential/legacy-reset-store-not-atomic` | warning | A custom reset-token store still redeems in two steps; replace it. |
| Log `step-up/federated-standard-vocabulary` | warning | The federated step-up sends the jCustos `acr` values; a provider that does not know them ends every step-up. |
| Log `totp/cipher-keys-loaded` | info | Number of TOTP keys and the active key id at start-up. |
| Log `totp/credential-identity-mismatch` | alarm | A stored TOTP credential names another account than the one it is stored under (SC056); the check was refused. The TOTP storage was manipulated or a custom store returns wrong rows - see "Keys that seal the TOTP secrets". |

The audit events reach the event bus, SIEM and webhooks through `MultiFactorEvents`; link
selectors stay in the audit trail and are not forwarded.

### Counters of several tenants (SC008, since 00.87.00)

The counters of the paths beyond the password - security key, TOTP, recovery code, enrolment
link - are keyed on the **tenant**, the user name and the client address. A service that serves
several tenants with one `SignInPathPolicies` (for example Vaadin with a `SubjectIdResolver` whose
`tenantFor(...)` answers per user) keeps one budget of five failures per account and tenant: a
success of `alice` in one tenant does not clear the failures of `alice` in another, and failures
of `admin` in one tenant do not lock `admin` in another. The address counter is shared by all
tenants. The lockout view and the REST administration list each lockout under its tenant and lift
only the lockout of the tenant given; an address lockout is listed under `default`. Adapters that
ask whether the TOTP path is locked use `TotpVerificationService.lockout(tenant, attempt)`; the
variant without a tenant is deprecated. Installations with one tenant are unchanged.

## After an account takeover

A status change (`COMPROMISED`, `DISABLED`, `LOCKED`) and a password reset remove no second
factor. A passkey, a TOTP credential or recovery codes that an attacker enrolled with the stolen
password stay enrolled; a passkey signs the account in again without the password as soon as the
account is `ACTIVE` and its rule allows the passwordless mode (`PASSWORDLESS`, `EITHER`). Before the
account returns to `ACTIVE`, reset its security keys (`resetKeys`, which also retires the recovery
codes and issues an enrolment link for the owner) and its TOTP (`TotpAdministration.reset`), and
retire the recovery codes of an account with TOTP only (`RecoveryCodeService.retireAll`) - step 3a
of `docs/security/credentials/playbooks/account-takeover.md` (SC169).

## Known limits

- **Capacity of the ceremony store (S4b, closed by WA-CAP in 00.87.00; decisions S4b-D3,
  WA-CAP-D1 and WA-CAP-D2).** A node holds at most 10 000 pending ceremonies
  (`WebAuthnConfiguration.DEFAULT_MAX_PENDING_CEREMONIES`) in two budgets: 4 000 for the
  unauthenticated passwordless sign-in (`maxPendingPasswordlessCeremonies`) and 6 000 for the
  ceremonies of a known account - registration, second factor, step-up, enrolment
  (`maxPendingAccountCeremonies`) -, each with at most 8 per session or transaction. A full budget
  refuses new ceremonies of its kind and displaces none; a full passwordless budget no longer
  refuses the second factor or the step-up of a signed-in person. The passwordless start is
  throttled as `WEBAUTHN_PASSWORDLESS_START` (120 per client address and hour, block above 2 000
  per minute on the node), the starts of a known account as `WEBAUTHN_CEREMONY_START` (120 per
  client address and hour, block above 3 000 per minute); two minutes of either global limit fit
  into its budget, so the throttle refuses before the budget is full. Anonymous load can still
  make the passwordless sign-in unavailable on a node for a few minutes - a denial of service of
  that one path, nothing is granted. Mitigate by limiting the unauthenticated passwordless start
  (`/auth/webauthn/authentication/options` without an interim token, the passwordless button) at
  the reverse proxy. A node with more legitimate load raises
  `WebAuthnConfiguration.Builder.capacity(total, perBinding)` and `passwordlessCapacity(...)`
  together with the global limits of its `AbuseLimitsPolicy`. An own `AbuseLimitsPolicy` without
  limits for `WEBAUTHN_PASSWORDLESS_START` per client address and globally keeps counting the
  passwordless start as `WEBAUTHN_CEREMONY_START`, as before 00.87.00.
- **The password sign-in cannot be switched off yet.** The account state carries
  `passwordSignInDisabled`, but the password path does not honour it in 00.86.00
  (`disablePasswordSignIn` of the architecture is not implemented). An account with a passkey keeps
  its password.
- **Capacity of the assurance store (RF02).** The session assurance is bounded to 100 000 sessions
  per node (`CapacityBound.DEFAULT_MAX_ENTRIES`). Its entries leave the store at logout (Vaadin:
  `VaadinLogoutService`; REST: `RestAuthenticationAssurance.endSessionOf`, `logoutListener()`,
  `OidcLogoutHandler`), when a Vaadin session is destroyed (`VaadinAuthenticationAssurance.install`),
  when the REST filters refuse a revoked or expired session, and - for abandoned sessions - when
  the full store drops the assurances older than its maximum session lifetime (12 hours unless
  configured: `new InMemoryAuthenticationAssuranceStore(maxEntries, lifetime)`,
  `EclipseStoreJCustosStorage.authenticationAssuranceStore(lifetime)`). Only more live sessions
  within that lifetime than the bound make it refuse a sign-in (`503`, fail closed). Name the
  longest absolute lifetime your sessions may reach; a shorter one may drop the proofs of a live
  session, which then has to prove the factor again. With the Eclipse-Store-backed store obtain
  the view once and share it: each `authenticationAssuranceStore(...)` call returns a new view,
  and views with different lifetimes over the one table each drop by their own lifetime.
  jCustos schedules no periodic `purgeUpdatedBefore`: an abandoned session stays in the store
  until the store is full (memory, not security - an in-memory store may hold up to the bound of
  stale entries). An application that wants the heap back earlier calls
  `purgeUpdatedBefore(now - lifetime)` on a schedule of its own.
- **No FIDO Metadata Service** (see "Attestation and trust anchors").
- **Volatile state per node** (see "Several nodes and session affinity").
