# Audit Review Checklist

Status: draft — V00.71.00
CWE: CWE-778 (Insufficient Logging), CWE-693 (Protection
Mechanism Failure)

## Purpose

A reproducible review path for the credential audit stream.
Use it after every incident covered by the playbooks in this
directory; use it on a recurring schedule (weekly / monthly) for
hygiene.

## Audit events to review

The credential pipeline produces a fixed inventory of events
under `JCustosAuditService`. The review covers the table below.

**Since when (SB19):** `CredentialVerificationSucceeded`,
`CredentialVerificationFailed` (on the password path) and
`CredentialRehashed` are written since **00.84.30** - before, nothing in
jCustos constructed the `CredentialAuditPublisher`, so these rows were
always empty. They appear when the DX bootstrap runs with an audit
service - one built by `.audit(...)` or one registered through
`META-INF/services` or `JCustosServiceResolver.setJCustosAuditService(...)`
(the publisher is on unless `.credentialEvents(false)`) - and the login
code verifies through `ConstantCostCredentialCheck.verify(...,
publisher, username, clientAddress)`; an application with its own login
code must switch to that overload. Expect one credential event per login
attempt in addition to `LoginSucceeded` / `LoginFailed`; baselines are
not comparable across the upgrade. Plausibility check first: zero
`CredentialVerificationSucceeded` in 24 hours while `LoginSucceeded` is
non-zero means a broken audit path, not a quiet system. System-side
verification failures (damaged stored hash, unknown provider or pepper
key, provider error, KDF limiter rejection) are also logged at WARN as
`credential/verification-system-failure`, whether the events are on or
not. The line is throttled and carries `suppressedSinceLastLine`: a shed
verification and an unavailable pepper source at most once a second,
the failures that hang on a stored hash at most once a minute per type,
provider id, pepper key id and stored policy version (SC038, since
00.87.00). Count with the events, not with the lines.

**Field names (ER34, since 00.87.00):** in the `LoggingAuditSink` line the
account an event is about is always the first field and always named
`subject=` - also for `LoginSucceeded`, `LoginFailed`,
`BruteForceLimitReached`, the four `Credential*` events (formerly `user=`)
and `UserCreated`, `UserDeleted`, `BootstrapAdminCreated` (formerly
`username=`). For login and credential events it is the name the attempt
was made for, not a proven identity; tell them apart by `type=`. Saved
searches and SIEM rules that match `user=` or `username=` find nothing on
lines written by 00.87.00 or later; match `subject=` instead, and keep the
old keys only for older log archives. `AuditQuery.forSubject(...)` selects
exactly the events whose line names that `subject=`.

Since 00.87.00 every line also carries the time of its event as
`ts=<ISO-8601 UTC>` right before `corr=` (SL006): build the timeline from
`ts=`, not from the time the collector received the line. A value cut at 1024
characters ends with `~(len=<original length>)` (SL007); an `AccessDenied` with
such a route is a probe with an oversized request path. The WARN line
`audit/ring-buffer-evicting` means the in-memory view has dropped events
(SL008, `RingBufferAuditSink.evictedCount()`); read the durable channel
(audit log or store) for the full history.

| Event                              | Look for                                                |
|------------------------------------|---------------------------------------------------------|
| `CredentialVerificationSucceeded`  | Volume by algorithm + policy version; rehash trend.    |
| `CredentialVerificationFailed`     | Spike by `internalAuditEventType`; unknown user (`VERIFICATION_DUMMY_PATH`) vs malformed envelope (`VERIFICATION_FAILED_DECODE_ERROR`) vs limiter rejection (`VERIFICATION_REJECTED_KDF_LIMIT`). |
| `CredentialRehashed`               | Rehash reason distribution: `ALGORITHM_DEPRECATED`, `PARAMETERS_OUTDATED`, `POLICY_VERSION_OUTDATED`, `PEPPER_KEY_ROTATED`. Each event names one dominant reason, and `PEPPER_KEY_ROTATED` has the lowest priority: a rehash due for another reason as well is reported under that one. A count of `PEPPER_KEY_ROTATED` therefore understates the progress of a pepper rotation; measure that with `PepperKeyUsageScan` (`pepper-compromise.md`, step 4, SC178). No credential event carries a pepper key id. |
| `CredentialStatusChanged`          | Bulk transitions; presence of an incident id in `reason` field. |
| `CredentialMassStatusChanged`      | Since V00.87.00 (SL037): one summary per emergency mass status change. `authorisedBy=` names the operator who authorised the override (a value the caller declared, not an authenticated identity); `effectiveFrom=` / `effectiveTo=` its window, `ts=` the run - it lies inside the window, as runs outside it are refused. `changed=` must match the number of `CredentialStatusChanged` lines with the same `reason` prefix; `auditFailures=` greater than zero means per-account lines are missing. The line carries no `subject=`. |
| `PasswordResetRequested` / `PasswordResetCompleted` | Volume; per-user cardinality. |
| `PasswordResetRejected`            | Since V00.84.30 (SB23). Reason distribution; sum `refusals` instead of counting events (at most one event a second per reason, account and selector). `UNKNOWN_USER` across many names: user-name probing. `VERIFIER_MISMATCH` / `UNKNOWN_SELECTOR`: guessed links. `CAPACITY_EXCEEDED` (since V00.85.00, NB04-1): the reset-token store was full, so legitimate requests were refused; look for a request flood across many accounts. Empty `subjectId` and `selector`: the aggregate beyond 1024 keys per reason. Without `flushRefusalAudit()` on shutdown the last second's counts are lost. `RETIRED` (since V00.86.00, ER07-B): a displaced or retired link was presented - an intercepted older link or a user clicking an old mail. Since V00.86.00 the account-lifecycle reset service publishes this event too (`selector` then holds the token hash). |
| `EmailVerificationRejected`        | Since V00.86.00 (ER07-B). Same bounding as `PasswordResetRejected`; sum `refusals`. `UNKNOWN_TOKEN` in volume: guessed links. `RETIRED` / `ALREADY_USED`: old or replayed confirmation links. `THROTTLED` / `CAPACITY_EXCEEDED`: request flood against the "send again" endpoint. |
| `MultiFactorAuditEvent` group     | Since V00.86.00 (S2a; emitted once the services of 00.86.00 are wired). Alarms first: `SecurityKeySignCountRegressed` (cloned authenticator suspected, key suspended), every `EmergencyAccess*` record, `FederatedStepUpSubjectMismatch`. Since V00.87.00 (SC011) the `EmergencyAccess*` records carry `tenant=` as their last own field (only `ts=` and `corr=` follow on the line): check it against the tenant of the trail; a record of another tenant means the host command or the redemption is wired to the wrong audit service (`EmergencyAccessBackend.audit(TenantId)`, `withTenantAudit`). Since V00.87.00 (SC066) an `EmergencyAccessRejected` of the host command also carries `host=` and `requestedAccount=` (before `tenant=`): group PUK guesses by `host=` to tie them to that node's counter and lock-out, and by `requestedAccount=` to see which account they aimed at - a claim of the operator, not a resolved account; `<puk-shaped>` means a PUK was typed as the account name. `SecondFactorFailedAfterPassword` in volume for one account: the password is known to someone else — force a change. `*Rejected` / `*Failed` records carry `refusals`; sum them. `SecurityKeysReset` and `TotpReset` without a ticket in `reason`: unexplained administrator action. Keys appear only as `keyRef=kref-…`, sessions only as `sessionRef=`. |
| `PasswordChanged`                  | Since V00.84.30 (SB23). A change the owner did not make points to a taken-over session; correlate with the `LoginSucceeded` of that session. |
| `PasswordChangeRejected`           | Since V00.84.30 (SB23). A series of `CURRENT_PASSWORD_REJECTED` for one account: someone holding the session is guessing the current password. |
| `RateLimitExceeded`                | Scope distribution; sustained vs burst patterns. Since V00.84.00 the credential-check gate (scope `login:credential-check`) and `InMemoryRateLimitPolicy` for an already blocked key (and its aggregate scope `#throttled:untracked-keys`) publish at most one event a second per key; `eventsInWindow` is then the number of refusals the event stands for. Since V00.84.20 the same holds for every throttle of an `InMemoryRateLimitPolicy` without escalation, and for the delay / step-up / block decisions of `InMemoryAbuseDetectionService` (scopes `ATTEMPTTYPE/DIMENSION`, at most one event a second per counter and kind of decision; `limit` names the kind - the `delayAt`, `stepUpAt` or `blockAt` threshold of the dimension, so an event with `limit == blockAt` reports blocks, and the first block after delays is published at once (a counter beyond the bound is counted in the aggregate, still at most one event a second); alert on blocks by that comparison, not on `eventsInWindow >= limit`; the subject names the counter - canonical user name or client address, empty for `TENANT` and `GLOBAL` and for the aggregate of counters beyond the bound - not the user of one attempt). Sum `eventsInWindow` for these scopes instead of counting events, and do not compare event or per-subject counts across that upgrade. The trailing count of a burst appears with the next request the producer sees; an idle producer reports it only when `purgeOldEvents()` / `publishDueAudit()` (`InMemoryRateLimitPolicy`) or `publishDueAudit(Instant)` (`InMemoryAbuseDetectionService`) runs, so schedule one (since V00.84.20, RF10). The counts live in memory: without `flushAudit()` / `flushAudit(Instant)` on shutdown, the counts held back at that moment are lost - check that the product calls it. Since V00.84.20 (RF11) the events a sweep, a flush or the aggregate publishes carry no correlation id - they stand for refusals of other requests; do not attribute such an event to the request that was running when it was recorded. Since V00.84.20 (RF12) the sweep a request runs, and a clean-up a request triggers (`purgeOldEvents(int)`, `publishDueAudit(int)`, the clean-up of the enterprise authorisation server), publishes at most 256 events; with more held-back keys their trailing counts appear over the following seconds - a lag, not a loss. Since V00.87.00 (SL018) both login-attempt policies (`InMemoryLoginAttemptPolicy`, `StoreBackedLoginAttemptPolicy`) report the attempts they refuse without a password check: scope `login:lockout` for a refusal during an account or address lockout (subject: canonical user name, or the client address for an address lockout or a nameless attempt; `limit` and `window`: the failure threshold and window of the lockout), `login:capacity` for an attempt refused because the policy's table is full, and `login:failure-not-recorded` for a failure the full table could not record (the in-memory policy and `InMemoryLoginAttemptStore` with an audit service). They follow the same one-event-a-second-per-key rule: sum `eventsInWindow`, and call `flushRefusalAudit()` on shutdown. A burst of refused attempts against one account during its lockout used to leave no trace beyond the failures that caused it. |
| `LoginSucceeded` / `LoginFailed`   | Failure rate baseline shift; new client-address surfaces. Since V00.84.00 the login-attempt policy audits every rejected login exactly once (before, `StandaloneLoginFlow` audited it twice and the store-backed and Noop policies not at all) — do not compare a baseline across that upgrade. Since V00.87.00 the OAuth2/OIDC callbacks add a `LoginSucceeded` per federated login and a `LoginFailed` (user name empty, reason `oauth2/...`) per refused callback, throttled with `RateLimitExceeded` scope `oauth2:...` (SL183) - count them apart from the local logins; a rise of `oauth2/binding-mismatch` or `oauth2/issuer-mismatch` is a login-CSRF or mix-up attempt. |
| `BruteForceLimitReached`           | Affected accounts; lockout durations.                  |

## Review steps

1. **Time-bound the query.** Pick the smallest window that still
   covers the suspected event. Wider is not better — overlong
   queries blur the signal.
2. **Bucket by event type.** Counts only, no payload at this stage.
3. **Drill into outliers.** Inspect the payload of events that
   break the baseline. Verify no field carries a secret-shaped
   value (password material, token verifier, derived key) —
   if any does, the leak is in the consuming application, not
   in the framework.
4. **Correlate with abuse patterns.**
   Compare the distribution of `RateLimitExceeded` by scope
   (`LOGIN/...`, `RESET_REQUEST/USERNAME`,
   `RESET_REQUEST/CLIENT_ADDRESS`, `RESET_CONSUME/CLIENT_ADDRESS`)
   with the refusals the services audit - `LoginFailed`,
   `PasswordResetRejected` and `EmailVerificationRejected` with
   their reasons and summed `refusals`. Many `UNKNOWN_USER` or
   `INVALID_CREDENTIALS` refusals from few address buckets without a
   matching `RateLimitExceeded` point to limits that are too loose
   or a throttle that is not wired. No jCustos component publishes
   `AbusePatternSignal` as an audit event (V00.87.00, SC182, decision
   SC182-D1): the `AbusePatternMonitor` hands its signals only to the
   `signalSink` the integrator wired. Without that wiring, no signals
   mean "detector not wired", not "no pattern"; with it, compare the
   integrator's signal records with `RateLimitExceeded` in the same
   way.
5. **Verify rehash health.**
   Successful verifications with `rehashRequired=true` should
   produce a matching `CredentialRehashed` event soon after. A
   widening gap indicates a CAS-update problem in the store - or
   login code that does not call `publishRehash(...)` after the
   compare-and-swap. Both sides are empty before 00.84.30 (SB19).
6. **Verify status-change accountability.** Every
   `CredentialStatusChanged` must carry a non-empty `reason`. A
   blank reason indicates application code skipping the
   `EmergencyPolicyOverride` discipline. Since V00.87.00 (SL037)
   every bulk run under an override also leaves one
   `CredentialMassStatusChanged`: check that it names an operator in
   `authorisedBy`, that `ts` lies inside `[effectiveFrom, effectiveTo)`,
   that `changed` matches the per-account lines of the same incident,
   and that the second sign-off required by `rollback-boundaries.md`
   is in the incident record for that operator and run. Per-account
   lines with an incident `reason` but no summary come from code that
   wrote the statuses past the helper, or from a sink that refused the
   summary (`Report.auditFailures()`).

## Data minimisation invariants

The review must **not** rely on:

- raw passwords, derived keys, salt bytes, pepper key material;
- token verifiers (only digests are stored);
- secret-shaped fields in `toString()` output.

Any event whose `toString()` exposes such data is a defect in the
event record — file it as a bug against `jCustos-core` rather
than working around it in the review tooling.

## Reporting

A review produces an artefact-only summary:

- counts per event category;
- list of incidents identified (each with an `incidentId`);
- list of follow-ups (each with an owner and target date).

The summary is archived alongside the audit-store retention
record. It does **not** include raw event payloads.

## What this checklist does not cover

- Application-level audit events that the consuming application
  publishes through its own pipeline.
- HSM operator-action audit (key creation, key disable) — that is
  in the HSM's audit scope.
- OS-level access audit for the audit store itself — that is in
  the platform's scope.
