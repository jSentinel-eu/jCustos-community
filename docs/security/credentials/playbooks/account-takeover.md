# Playbook — Account Takeover and Off-boarding

Status: V00.84.30, updated V00.87.00 (SC169: second factors)
CWE: CWE-613 (Insufficient Session Expiration), CWE-284 (Improper
Access Control), CWE-640 (Weak Password Recovery Mechanism)

## Trigger

One or more of:

- An account was taken over: a leaked password was used, the owner
  reports activity they did not start, audit shows sign-ins from an
  unexpected client. Since V00.84.30 (SB23) also: a `PasswordChanged`
  the owner did not make, or a series of
  `PasswordChangeRejected` with reason `CURRENT_PASSWORD_REJECTED` for
  one account - someone holding the session is guessing the current
  password.
- A member of staff leaves, possibly under irregular circumstances,
  and still holds a session, a remember-me cookie or a refresh token.
- A set of accounts is affected by the same incident (credential
  stuffing, a leaked export).

## Pre-conditions

- The deployment shuts accounts through
  `CredentialLifecycleService.transition(...)` (one account) or
  `MassCredentialStatusChange.forceAllToStatus(...)` (a set of
  accounts, with an `EmergencyPolicyOverride`).
- It issues at least one of the framework's access artefacts:
  sessions with a security version (`JCustosVersionStore`),
  remember-me tokens (`StoreBackedRememberMeService`), refresh tokens
  (`TokenService`, e.g. via `.refreshTokens(...)` in the DX
  bootstrap), API keys (`ApiKeyAuthenticationService` over an
  `ApiKeyStore`), password-reset links (`PasswordResetService`).
- Since 00.86.00 the account may also hold factors an attacker can
  enrol himself during the takeover - a password sign-in is a fresh
  enough proof (`FreshProofCheck`): security keys and passkeys
  (`WebAuthnCredentialStore`, administered through
  `SecurityKeyAdministration`), a TOTP credential
  (`TotpAdministration`) and recovery codes (`RecoveryCodeService`).
  **A status change and a password reset remove none of these**; step
  3a does.
- If it embeds the enterprise OAuth 2.1 authorisation server
  (`jCustos-oauth2-server`): its grants and refresh tokens, which MCP
  clients such as Claude and ChatGPT renew for up to 30 days. The
  community listener does not reach them; since 00.87.00 (SC023, SC025)
  the server brings its own adapter, see the table below.

## What a status change does — and what it does not do

Moving an account to `COMPROMISED`, `DISABLED` or `LOCKED` blocks the
next **password** sign-in. It does **not**, by itself, end what the
account already holds: sessions, remember-me tokens, refresh tokens and
API keys issued before the change stay valid until they expire - an API
key without an expiry for good. Audit shows
`CredentialStatusChanged` and the administration UI shows the account
as compromised or disabled either way, so the status alone gives a
false picture of the incident.

Since V00.84.30 (SB08, SB20) both services take the revocation as part
of the change when they are wired for it:

| Wiring | Effect after `COMPROMISED`, `DISABLED`, `LOCKED` |
|---|---|
| `withCredentialChangeListener(RevokingCredentialChangeListener)` | security version of the subject raised (every session that captured the older version is refused by the version check), `StoreBackedRememberMeService.revokeAll`, `TokenService.revokeAll`; since 00.87.00 (SC007) with `Builder.apiKeys(apiKeyStore)` every active API key of the subject revoked (by default only after `DISABLED`, `LOCKED`, `COMPROMISED`; `apiKeys(store, causes)` adds password changes and resets); since 00.87.00 with `Builder.sessions(new StoreBackedSubjectSessionRegistry(sessionStore))` the subject's session records marked `REVOKED` (SC047), with `Builder.stepUp(stepUpService)` its step-up assurances removed on every cause (SC046), and with `Builder.enrolmentLinks(enrolmentLinkStore)` its open enrolment links withdrawn after `DISABLED` and `COMPROMISED` (SC045; `LOCKED` keeps them) |
| `withResetTokenStore(resetTokenStore)` | open reset links retired after `DISABLED` and `COMPROMISED`, so that a link requested before the lock-out cannot be redeemed after the account is re-enabled; `LOCKED` keeps them. A link that a reset request stores while the status is being changed is retired by `PasswordResetService.issue` itself, which reads the status again after the save and refuses the request (RF05) |
| `TokenService` / `StoreBackedRememberMeService` `.withSignInGate(CredentialStatusSignInGate)` | renewal of a refresh or remember-me token refused for an account whose status blocks sign-in (SB08); while the credential store cannot be read the renewal is refused too, but nothing is revoked or audited as an inactive account (RF04) |
| Enterprise authorisation server: `CredentialChangeListener.composite(revokingListener, server.credentialChangeListener(personOf))` | since 00.87.00 (SC023): every grant of the person ends on every cause - also a password reset, a TOTP or security-key reset after which the account returns to `ACTIVE`, and the status changes above - with `GrantRevocationReason.CREDENTIAL_CHANGED`; a code or sign-in begun before the change creates no grant. A failure of the revocation fails the composite, and with it the fail-closed flows |
| Enterprise authorisation server: `Builder.personGate(PersonGate.fromSignInGate(new CredentialStatusSignInGate(store), tenant, subject))` | since 00.87.00 (SC025): a refresh or code exchange for an account whose status blocks sign-in revokes the grant (`PERSON_INACTIVE`, `invalid_grant`); an unreadable credential store answers `503` and revokes nothing (RF04) |
| `ApiKeyAuthenticationService.withSignInGate(CredentialStatusSignInGate)` | since 00.87.00 (SC007): a key of an account whose status blocks sign-in is denied (`ApiKeyDenied` reason `AccountInactive`), without revoking it - also while the account is `MUST_CHANGE` or `RESET_PENDING`, until it is active again; an unreadable credential store refuses the key without the audit (RF04). The DX bootstrap warns about `.apiKeys(service)` without a gate (`dx/api-keys-without-account-check`) |

**Second factors stay enrolled.** No row of the table removes a
security key, a passkey, a TOTP credential or a recovery code.
`SubjectSignInGate` refuses them only while the status blocks sign-in.
Once the account is `ACTIVE` again - step 4 returns it there when the
reset link is consumed - a passkey the attacker registered signs the
account in without any password wherever the account rule allows the
passwordless mode (`SecurityKeyMode.PASSWORDLESS`, or `EITHER`, the
default for optional roles and the recommendation for administrators;
over REST a request without `interimToken`). A TOTP credential the
attacker enrolled locks the owner out, because the account then asks
for a code only the attacker holds, and keeps the attacker ready for
the next leaked password; the shipped adapters accept TOTP codes and
recovery codes only after the password. An application that wires
`RecoveryCodeService.redeem` after the user name alone (the
passwordless mode of its contract) gives the attacker's recovery codes
a direct way back.

`MUST_CHANGE` and `RESET_PENDING` revoke nothing: the first still lets
the owner sign in to change the password, the second is set by an
anonymous reset request on a `COMPROMISED` account, whose artefacts
were already revoked when it was marked.

## Response

### 1. Shut the account

- Takeover: `lifecycle.transition(user, current, COMPROMISED,
  "<incident id>")`. The password counts as known to the attacker;
  the way out is a reset or a forced change, which write a new secret.
- Off-boarding: `lifecycle.transition(user, current, DISABLED,
  "<ticket id>")`.
- A set of accounts: `MassCredentialStatusChange.forceAllToStatus(
  users, COMPROMISED, override)` with the incident id in the override.
  The override must be in effect when the run starts, otherwise the
  run is refused with an `IllegalStateException` and nothing changes
  (since V00.87.00, SL037); the run ends with one
  `CredentialMassStatusChanged` that names the operator
  (`authorisedBy`) and the window.
  `Report.revocationFailures()` counts the accounts after which the
  listener or the reset-link retirement failed; the run continues with
  the next account.

### 2. Check the revocation

With the listener wired:

- The security version of the subject is one higher than before
  (`JCustosVersionStore.current(key)`); a request with an older
  session is answered with `401` and a `SessionStale` audit event.
- The remember-me and refresh-token stores hold no record of the
  subject any more; with `apiKeys(...)` every key of
  `ApiKeyStore.listBySubject(tenant, subject)` is revoked.
- Open reset links of the account have the status `EXPIRED` (with a
  reset store wired, after `DISABLED` and `COMPROMISED`).
- With the enterprise authorisation server: the product heard
  `grantRevoked(grant, CREDENTIAL_CHANGED)` for every grant of the
  person and the audit shows `GrantRevoked`; a refresh with a refresh
  token issued before the change is `invalid_grant`. The log line
  `oauth2-server/credential-change-without-person` means the mapping
  from user name to person id found no person.
- `Report.revocationFailures()` is `0`. A non-zero count names how
  many accounts still need step 3; the log carries
  `credential/mass-change-revocation-failed`,
  `credential/change-listener-failed` or
  `credential/status-change-reset-links-not-retired` with the scrubbed
  user name.
- `credential/change-revoked-nothing` in the log means that no
  remember-me token, refresh token or API key was found for the subject the listener
  derived from the user name. If the tokens are issued for a user id
  rather than the name, configure
  `RevokingCredentialChangeListener.Builder.subjectResolver(...)`.
- Tenant (since 00.87.00, SC002): the status services above know no
  tenant per call and raise the version in the tenant of the listener's
  builder (`Builder.tenant(...)`); a general token service revokes in
  its own tenant. The services of the second factors - TOTP reset and
  removal, the reset and removal of security keys, an emergency link -
  pass the tenant of the account, and the listener raises the version
  and revokes the tokens of that tenant. In an installation with several
  tenants, check the version under `(tenant of the account, subject)`;
  `credential/change-revocation-failed: step … has no service for
  tenant` names a tenant for which no token service is registered
  (`refreshTokens(tenant, …)`, `rememberMe(tenant, …)`).

### 3. Without the listener: revoke by hand

A deployment that has not wired the listener, or an account for which
step 2 reported a failure, revokes explicitly through its admin path:

- `JCustosVersionStore.increment(new JCustosVersionKey(tenant, subject))`
- `StoreBackedRememberMeService.revokeAll(subject)`
- `TokenService.revokeAll(subject)`
- for every record of `ApiKeyStore.listBySubject(tenant, subject)` that
  is not revoked: `ApiKeyStore.revoke(record.keyHash(), now)`
- `ResetTokenStore.retireOpenTokens(username)` (the stored spelling of
  the user name)
- with the enterprise authorisation server:
  `OAuth2AuthorizationServer.revokeGrantsOf(personId)`

Revoking twice is harmless; the security version then rises by two.

### 3a. Remove what the attacker enrolled

Always after `COMPROMISED`, and **before** the reset link of step 4 is
consumed - consuming it returns the account to `ACTIVE`. Recommended
after `DISABLED` (off-boarding) as well. The administration calls
below follow the four-eyes rule (an administrator never resets their
own account), need a fresh second-factor proof in the administrator's
session and a reason - give the incident id.

- **Security keys and passkeys:** document the incident with
  `SecurityKeyAdministration.overview(tenant, subject)`, then always
  `resetKeys(tenant, subject, action)` - through
  `AdministrationEndpoints` (REST) or `SecurityKeyAdministrationView`
  (Vaadin). Sorting out single "unknown" keys with `removeKey` is not
  reliable after a takeover: a key the attacker registered in the
  owner's session cannot be told from one of the owner's own.
  `resetKeys` removes every key, retires the recovery codes, revokes
  sessions, tokens and step-up assurances (RF01) and issues an
  enrolment link. The redemption of that link does not read the
  account status: hand it to the verified owner out of band only.
- **TOTP:** `TotpAdministration.reset(tenant, subject, action)` -
  through `TotpRestHandler` (`POST /admin/second-factors/totp/reset`)
  or `TotpAdministrationView`. `NotEnrolled` is an acceptable outcome;
  the sessions are revoked all the same. The service needs
  `withChangeListener(RevokingCredentialChangeListener)`, otherwise it
  answers `Unavailable` and changes nothing.
- **Recovery codes:** an account with security keys has them retired
  by `resetKeys`. `TotpAdministration.reset` leaves them alone; for an
  account with TOTP only call `RecoveryCodeService.retireAll(tenant,
  subject)` from the application's admin path - there is no
  administration endpoint for it. `remaining(tenant, subject)` is `0`
  afterwards.
- **API keys:** revoked by the listener with `Builder.apiKeys(...)`
  (step 2); otherwise by hand as in step 3 - `ApiKeyStore.revoke` for
  every active record of `ApiKeyStore.listBySubject(tenant, subject)`.
- **Grants of the enterprise authorisation server:** ended by the
  server's adapter in the composite listener (table above); otherwise
  `OAuth2AuthorizationServer.revokeGrantsOf(personId)` as in step 3.
- **Step-up assurances** of old sessions are orphaned once the security
  version rises and are cleaned up with `Builder.stepUp(...)` (SC046);
  they are housekeeping, not a way back.

### 4. Restore the account

Only after step 3a: consuming the reset link returns a `COMPROMISED`
account to `ACTIVE`, and from then on every factor still enrolled
signs it in.

- `COMPROMISED`: the owner or an operator requests a new reset link;
  consuming it writes a new secret and returns the account to
  `ACTIVE`. A link requested **after** the account was marked
  compromised is the designed way out and is not retired.
- `DISABLED`: re-enable with `transition(user, DISABLED, ACTIVE, ...)`
  or, safer, `DISABLED -> MUST_CHANGE`. Links requested before the
  account was disabled stay dead when a reset store is wired.
- Afterwards the owner enrols the security keys again through the
  enrolment link of `resetKeys`, sets up TOTP again and generates new
  recovery codes (`RecoveryCodeService.regenerate`).

## Rollback boundary

- The status change is reversible through the lifecycle state machine.
- The revocation is **not**: revoked tokens and drifted sessions stay
  invalid, the owner signs in again after the account is restored.
- Removed security keys and passkeys, reset TOTP credentials, retired
  recovery codes, revoked API keys and ended grants do not come back;
  the owner enrols or issues them again.

## Operator checklist

- [ ] Shut the account(s) with the incident or ticket id as reason.
- [ ] Confirm the security version rose and no remember-me or refresh
      record of the subject is left.
- [ ] Confirm no API key of the subject is active
      (`ApiKeyStore.listBySubject`), or revoke the keys by hand (step 3).
- [ ] `Report.revocationFailures()` is `0`, or the failed accounts were
      revoked by hand (step 3).
- [ ] Open reset links retired (`DISABLED`, `COMPROMISED`).
- [ ] Security keys and passkeys reset (`resetKeys`), enrolment link
      handed to the verified owner out of band (step 3a).
- [ ] TOTP reset (`TotpAdministration.reset`).
- [ ] Recovery codes retired (`resetKeys`, or `retireAll` for an
      account with TOTP only).
- [ ] API keys of the account revoked.
- [ ] Authorisation-server grants of the person revoked (enterprise).
- [ ] Account returned to `ACTIVE` only after these steps.
- [ ] Post-incident review with `audit-review-checklist.md`.

## What the framework does not do

- It does **not** call `transition` or `forceAllToStatus` itself; the
  application's incident or administration code does.
- It does **not** revoke anything on a status change unless the
  services are wired as described above.
- It does **not** end the grants of the enterprise authorisation server
  through `RevokingCredentialChangeListener` alone: the server's adapter
  has to be composed with it (see the table above). Access tokens the
  server's clients already hold end only when the product's
  `AccessTokenIssuer` drops them in `grantRevoked`.
- It does **not** remove security keys, passkeys, TOTP credentials or
  recovery codes on a status change or a password reset; an attacker
  who enrolled one during the takeover keeps it until step 3a. API keys
  and authorisation-server grants end only with the wiring of the
  table above, or by hand (step 3).
- It does **not** end sessions that are not version-checked; an
  adapter without the version check keeps such a session until it
  expires or is invalidated through the session store.
