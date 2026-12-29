# Playbook — Password Reset Abuse

Status: draft — V00.71.00
CWE: CWE-307 (Improper Restriction of Repeated Authentication
Attempts), CWE-640 (Weak Password Recovery Mechanism),
CWE-203 (Observable Discrepancy), CWE-799 (Improper Control of
Interaction Frequency), CWE-645 (Overly Restrictive Account Lockout
Mechanism)

Revised for V00.84.00 (JS-SEC-121): the sections "Throttle" and
"What a reset request does to the account" describe the behaviour
from that version on. Revised for V00.87.00: the triggers rest on the
events jCustos publishes, the `AbusePatternMonitor` is a building
block the integrator wires (SC182), and a delay of the throttle
refuses the request in the services with `withAbuseDetection(...)`
(SC183).

## Trigger

- Audit shows an elevated rate of `PasswordResetRejected` events
  (since V00.84.30, SB23) - sum their `refusals` field, the events
  are bundled per reason, account and selector to at most one a
  second. `UNKNOWN_USER` across many names is a probe for valid user
  names; `THROTTLED` is a flood the throttle stopped;
  `UNKNOWN_SELECTOR`, `VERIFIER_MISMATCH`, `EXPIRED` and
  `NOT_ISSUED` are guessed, stale or replayed links. Up to V00.84.20
  none of these steps was published, so `PasswordResetRequested`
  alone saw only requests for existing, enabled accounts that had
  passed the throttle - not the attack.
- Audit shows `RateLimitExceeded` events with the scopes
  `RESET_REQUEST/USERNAME` (one account) or
  `RESET_REQUEST/CLIENT_ADDRESS` (one address bucket, a campaign
  across accounts) - see step 1 for the `limit` field.
- Audit shows an elevated rate of
  `PasswordResetRequested` events against a single account or a
  set of accounts.
- Operations / support sees an unusual rate of "I didn't request
  this" complaints.
- Only where the integrator wired it: `AbusePatternMonitor` raises a
  `RESET_ABUSE` signal. No jCustos component builds the monitor,
  feeds it with `observe(...)` or publishes its signals - neither the
  DX bootstraps nor `withAbuseDetection(...)` - and no `AuditEvent`
  type carries them (V00.87.00, SC182, decision SC182-D1). The
  signals reach only the `signalSink` the integrator passes to the
  constructor; without that wiring this trigger never fires, and no
  signal in the audit trail means "detector not wired", not "no
  pattern" (see "Pre-conditions"). Its
  `distinctTargets` field tells the two shapes apart (since
  V00.87.00, SL049): `1` is a burst of requests for one account
  (default: 5 per account and hour); a value above `1` is one client
  that asked for resets of that many different accounts (default:
  10 per client and hour) - a campaign across accounts. Until
  V00.87.00 the monitor only counted per account, and a client that
  asked once for each of many accounts raised no signal.
  Since V00.87.00 (SL027) the monitor raises at most one signal per
  detector and key a minute (`Config.signalCooldown()`); the next
  signal carries the observations held back in between in
  `suppressedSinceLast`, so add it to the signal itself when you
  measure the volume of an attack. The cool-down holds per key
  whatever the count does in between (decision SL027-D2): a key that
  falls below the threshold and reaches it again within the
  cool-down is counted, not signalled, and a count still held back
  when the key stays below the threshold or leaves its table is not
  reported - the key has raised its signal within the last cool-down
  already. A sink that throws does not
  reach the sign-in or reset path; the monitor logs
  `abuse/pattern-sink-failure` at most once a minute, with the
  class of the exception only - alert on that line, because the
  signals of that minute were not delivered (they are still
  returned by `observe`). Since V00.87.00 (SL028) the account of a
  signal is the tenant together with the canonical user name, so
  `alice`, `ALICE` and `ａｌｉｃｅ` count as one account: build
  the monitor with the `SubjectKeyCanonicalizer` your credential
  store and `InMemoryAbuseDetectionService` use. Since V00.87.00
  (SL029) the monitor keeps neither user names nor addresses in
  clear - only keyed tags, at most twice the threshold of targets
  per key - so `distinctTargets` is capped at twice the threshold,
  and `attempts` may include attempts from up to a 31st of the
  window before it.

## Pre-conditions

- The deployment uses
  `eu.jsentinel.jcustos.credential.reset.PasswordResetService` from
  `jCustos-core` (V00.71.00 selector/verifier model). The older
  `eu.jsentinel.jcustos.accountlifecycle.PasswordResetService` is
  deprecated since 00.86.00 (ER07-B-1) but still maintained; the
  steps of this playbook cover it in the same way.
- `AbuseDetectionService` is wired into the reset flow. Either the
  adapter admits the request through the throttle before it calls
  `PasswordResetService.issue`, or the service is given the throttle
  through `PasswordResetService.withAbuseDetection(...)` and admits
  it itself; in the second case the adapter must not record
  `RESET_REQUEST` outcomes a second time. Since V00.87.00 (SC183) a
  service with `withAbuseDetection(...)` refuses a delayed request
  like a blocked one (see step 2); an adapter that admits requests
  itself and wants the pause applies it before it calls `issue`.
- `AbusePatternMonitor` is optional and wired by the integrator
  (SC182): jCustos ships it as a library building block and calls it
  nowhere. To use it, build it next to the `AbuseDetectionService`,
  call `observe(context, outcome)` for every reset attempt - also for
  the attempts the throttle refuses, which are the burst - and pass a
  `signalSink` that writes the signals to your own audit trail or
  metrics. `credential.metrics.CredentialMetricEvent.AbuseSignal`
  exists as a record, but nothing publishes it either.
- Where the integrator wired it, `AbusePatternMonitor` is an
  in-memory detector per node (see
  `docs/security/deployment/cluster.md`). Call `purgeIdle(now)` from a
  regular retention sweep; the purge and the capacity bound act on the
  same structure, so a purged key leaves nothing behind (since
  V00.87.00, SL048 / SC035).
- Since V00.84.30 (SB02, CWE-367) an attempt is admitted with
  `admit`, which decides and counts in one step, and reported back
  exactly once with `complete(context, outcome)` - or with
  `abandon(context)` when it produced no outcome (for instance a
  step-up the caller cannot perform). `evaluate` is a read-only
  peek and reserves nothing: an adapter that still decides with
  `evaluate` and reports with `recordOutcome` keeps working, but a
  concurrent burst passes more requests than the limit (measured:
  24 to 33 instead of 6 for 50 parallel requests for one account).
  Move such adapters to `admit` / `complete` / `abandon`; a custom
  `AbuseDetectionService` should override `admit` with an atomic
  decision.

## Response

### 1. Confirm the signal

- Query the audit sink for `PasswordResetRequested`,
  `PasswordResetRejected` (since V00.84.30) and
  `RateLimitExceeded` events. A `PasswordResetRejected` with an
  empty `subjectId` and `selector` is the aggregate of keys beyond
  the bound of 1024 per reason - a spray across many names or
  links. For the scopes `RESET_REQUEST/USERNAME`
  and `RESET_REQUEST/CLIENT_ADDRESS` the `limit` field names the
  reaction (since V00.84.20): the delay threshold for delays, the
  block threshold for blocks. An event whose `limit` equals the
  block threshold marks a blocked account or address; nothing else
  records that block.
- A `RateLimitExceeded` with the scope
  `abuse/counters-capacity-exceeded` (since V00.84.30, SB03) means the
  counter table of `InMemoryAbuseDetectionService` was full of live
  blocks: requests for accounts and addresses it did not track were
  blocked from that moment on. It is published once per such phase,
  with `limit` = `maxEntries`, `eventsInWindow` = the number of
  tracked counters and an empty `subjectId`, and logged as a warning.
  It points to a spray across many names or addresses; legitimate
  users may have been refused during the phase.
- A `PasswordResetRejected` with the reason `CAPACITY_EXCEEDED`
  (since V00.85.00, NB04-1) means the reset-token store of
  `credential.reset.PasswordResetService` was full of other open links
  and refused a link to an account that held none; the caller received
  the same `Blocked` answer as for every other refusal. Until V00.85.00
  `issue` threw an `IllegalStateException` with the code
  `credential/reset-token-store-capacity-exceeded` instead, which
  adapters typically answered with a server error. A run of these
  events points to a flood of requests across many accounts; legitimate
  users are refused until open links expire or are consumed.
- Confirm the cardinality and time window. With
  `AbuseLimitsPolicy.defaults()` the throttle answers the 4th
  request for one account within an hour with a delay (`delayAt` 3)
  and the 7th with a block (`blockAt` 6); per client address the
  11th with a delay (`delayAt` 10) and the 31st with a block
  (`blockAt` 30) - see step 2 for what a delay does. Deployments may
  have tightened these limits; read them from the policy in use. The
  `LOGIN` limits are different and do not apply here.

### 2. Throttle

- For `RESET_REQUEST` the per-username and the per-client-address
  counter are *volume* counters: every request counts, whatever
  its outcome, and an accepted request does not reset the window.
  With `AbuseLimitsPolicy.defaults()` the fourth request for one
  account within an hour is answered with `AbuseDecision.Delay`
  and the seventh with `AbuseDecision.Block`; per client address
  the limits are 10 (delay) and 30 (block) per hour.
- A service built with `withAbuseDetection(...)` refuses a delayed
  request like a blocked one (since V00.87.00, SC183, decision
  SC183-D1): `credential.reset.PasswordResetService` answers
  `Blocked` and audits `PasswordResetRejected` with `THROTTLED`, the
  account-lifecycle services answer `TokenRequestRefusal.Throttled`.
  These services cannot pause, and their results cannot tell the
  adapter about a pause, so up to V00.86.00 they issued a delayed
  request at once: the delay was a dead step, and an account got six
  links and an address thirty per hour. Now the effective limits are
  three links per account and ten per client address and hour; the
  refused requests keep counting, so a client that goes on reaches
  the block. A deployment that wants the old limits sets `delayAt` to
  `0` in its own `AbuseLimitsPolicy`; one that wants a lower limit
  lowers `delayAt`.
- Per client address means per address bucket (since V00.87.00,
  SL033, CWE-799): an IPv6 address counts for its /64 prefix
  (`2001:db8:0:1::/64`), as the address counters of the login
  policies do since V00.84.00; an IPv4 address counts exactly. A
  host that picks a new source address from its /64 for every
  request no longer gets a fresh budget each time. The `subjectId`
  of a `RESET_REQUEST/CLIENT_ADDRESS` event is the bucket. Pass
  another prefix length to the five-argument constructor of
  `InMemoryAbuseDetectionService` - `128` counts every IPv6
  address exactly.
- The per-username counter is keyed on the account, not on the
  spelling: `InMemoryAbuseDetectionService` applies a
  `SubjectKeyCanonicalizer` (by default NFKC, lower case, trimmed),
  so `alice`, `ALICE` and ` Alice ` share one budget since V00.84.00.
  A deployment with case-sensitive user names passes
  `SubjectKeyCanonicalizer.exact()`, as it does to its credential
  store and login policy.
- The per-username counter is also kept per tenant (since V00.84.30,
  SB04, CWE-653): the tenant passed in `AbuseAttemptContext` is part
  of the key, so `alice` in tenant `acme` and `alice` in tenant
  `evil` are two accounts with two budgets, and failures or successes
  in one tenant never lock out or clear an account in another. The
  per-client-address counter deliberately spans tenants. A deployment
  with one user-name space for all tenants that nevertheless passes
  different tenants for one account gets one budget per tenant; it
  passes a fixed tenant to the abuse detection or limits the `TENANT`
  or `CLIENT_ADDRESS` dimension as well. The `subjectId` of the audit
  event remains the canonical user name, without the tenant.
- Before V00.84.00 the per-username counter was a failure counter.
  A request that was accepted for an existing account is a success,
  so it was never counted and cleared the window; the limit only
  ever applied to unknown usernames. Deployments that relied on it
  were not throttled per account.
- A service built with `withAbuseDetection(...)` refuses a blocked
  request with the same result it gives for a disabled account, for
  known and unknown usernames alike. A refused request issues no
  token and does **not** retire the link that was delivered last —
  repeating the request cannot keep every delivered link dead.
  Blocked requests are not counted, so the block ends when the
  window has moved past the counted ones; a request refused on a
  delay is counted (SC183), like every request the throttle
  admitted. Since V00.84.30 the
  limit also holds for concurrent requests: `admit` counts an
  accepted request the moment it is accepted, so a parallel burst
  is cut off at the limit as well (SB02).
- The counters of `InMemoryAbuseDetectionService` are bounded hard
  (`maxEntries`, default 100 000; since V00.84.30, SB03, CWE-770).
  Only the dimensions the policy has a limit for are counted. A
  counter expires once its latest request has left the window and its
  block has ended, and a blocked counter is protected from eviction
  only until its block ends - its count has fallen below the block
  threshold and, since V00.87.00 (SL026), at least `blockLen` has
  passed since the threshold was reached - by the clock, whether the
  account or address is asked about again or not. When the table is
  full of live blocks, a request for an account or address the table
  does not track is answered with `AbuseDecision.Block` until the first
  block ends: at most the longer of one window and the longest
  `blockLen` of the limits in use later. Where `blockLen` is longer
  than the window, such a capacity phase therefore lasts up to that
  `blockLen` - with the defaults `RESET_CONSUME` per client address
  blocks for 30 minutes against a window of 15; until V00.87.00 it
  lasted at most one window. Before V00.84.30 a counter that had
  once reached its block threshold stayed protected until the process
  ended; a flood of some 600 000 requests for made-up names could
  fill the table with such stale blocks, after which every request
  for any other account and from any address was accepted, without a
  trace in the audit, until a restart.
- The size of each counter key is bounded as well (since V00.85.00,
  RF06, the follow-up of SB06, CWE-770): the user name is the
  canonicaliser's output passed through
  `SubjectKeyCanonicalizer.boundedKey` (at most 256 code units), the
  client address `AddressBucket.boundedText` (trimmed, lower-cased,
  at most 80) and the tenant is bounded at 256; a longer text becomes
  its `overlong-sha256:` digest key, so two different over-long texts
  keep two counters. A key is at most 547 code units, the key text of
  a full table of 100 000 counters at most some 104 MiB. Before, a
  canonicaliser of the application's own that does not bound its
  result, or a client address or tenant taken from request headers,
  let each request with a 64-KiB name keep a key of that size. Since
  V00.85.00 addresses that differ only in case or surrounding
  whitespace share one counter.
- An accepted request still retires the older open links of the
  account (only the newest link works). An attacker can therefore
  invalidate at most as many links per hour as the per-username
  limit lets through; the link of the last accepted request stays
  usable until it expires. Since V00.85.00 (NB04, CWE-362) the
  retirement and the storing of the new link are one store
  operation, `ResetTokenStore.replaceOpenTokens(record)`: accepted
  requests that overlap leave exactly one open link. Before, two of
  them could each keep their link open, so an intercepted older link
  stayed redeemable. A custom `ResetTokenStore` should override the
  method atomically and pass `ResetTokenStoreContract` from
  `jCustos-persistence-testkit`; the default stores first and
  retires afterwards, which leaves at most one link open.
  Since V00.86.00 (ER07-B) redeeming a link is one store operation
  as well, `ResetTokenStore.consumeRetiringOpenTokens(selector)`: the
  link is consumed and every other open link of the account retired
  in the same step, and a displaced link presented later is audited
  as `RETIRED`. A custom store should override this method
  atomically as well and pass the redemption cases of
  `ResetTokenStoreContract` (overlapping redemptions of two links of
  one account consume exactly one; the default claims first and
  retires afterwards, so both can be claimed).
  `ResetTokenStores.isAtomic(store)` tells whether a custom store
  still relies on a non-atomic default; such a store is reported once
  as `credential/legacy-reset-store-not-atomic`. A presented link with
  a wrong verifier is audited as `VERIFIER_MISMATCH` whatever its
  state, and still runs the JS-SEC-121 lapse check.
- The block is timed (`retryAfter`). Since V00.87.00 (SL026) it
  lasts until the count has fallen below the block threshold and at
  least `blockLen` from the moment the threshold was reached;
  `retryAfter` is the exact time until then. With the defaults a
  client that guesses 30 reset links within 15 minutes is refused
  for 30 minutes (until V00.87.00 for at most 15); since V00.87.00
  (SC183) its links are refused from the 11th on already, when the
  delay threshold is reached. The framework does not
  surface this to end users beyond a generic message — that is
  the consuming application's responsibility. **Do not** add a
  detail field that confirms "your account is rate-limited" —
  it would be a user-enumeration channel (CWE-203).

### 2a. The account-lifecycle services (since V00.84.30, SB17)

- `accountlifecycle.PasswordResetService` and
  `accountlifecycle.EmailVerificationService` take a resolved
  `SubjectId`, do not check that the account exists and retire the
  subject's open link on every accepted request. Before V00.84.30
  they had no throttle seam: an adapter that exposed them without a
  throttle of its own let anybody who knew a subject id keep that
  subject's delivered links dead and flood its mailbox, and invented
  subject ids filled the bounded token store, after which every
  subject without an open link was refused with an
  `IllegalStateException`.
- Both services now offer `withAbuseDetection(...)` and an overload
  `request(..., clientAddress)` that returns
  `Result<IssuedToken, TokenRequestRefusal>`. The reset service admits
  requests as `RESET_REQUEST`, the verification service as the new
  `VERIFICATION_REQUEST`, which has a budget of its own (same default
  limits: 3 / 6 per account and 10 / 30 per client address and hour).
  Both refuse a delayed request like a blocked one (since V00.87.00,
  SC183), so the effective limit is three links per account and ten
  per client address and hour; up to V00.86.00 a delay let the
  request pass and six and thirty went out.
  A refused request (`TokenRequestRefusal.Throttled`) changes nothing:
  no token, no notification, and the open link stays valid. Since
  V00.86.00 (ER07-B) the refusal is audited (`PasswordResetRejected`
  or `EmailVerificationRejected` with the reason `THROTTLED`).
- The token stores replace a subject's link atomically
  (`replaceForSubject`): a store full of other open links answers
  `TokenRequestRefusal.CapacityExceeded` for a subject without a link
  and lets a subject with one replace it; a refusal never costs a
  subject its link. Custom stores inherit a non-atomic default and
  should override it.
- What the adapter owes: resolve the subject id from an existing
  account first (an unknown account gets the same public answer and
  never reaches the service), configure the throttle or throttle per
  subject and per client address itself, and answer the client the
  same way for every outcome (CWE-203). For the e-mail verification
  it also owes the address binding (SC039, since 00.87.00): call
  `revokeAll(subject)` on every change of the account's address - a
  throttled or refused request for the new address leaves the link for
  the old one open - and consume with
  `consume(token, (subject, address) -> …)`, which refuses a link whose
  address is no longer the account's (audited as `ADDRESS_CHANGED`, the
  link stays open). Never mark the current address as verified from a
  consumed record without comparing the two. For "forgot password" over a
  credential store, `credential.reset.PasswordResetService` remains
  the preferred service.
- Since V00.86.00 (ER07-B) both services keep their links on the
  single-use token core: over a `SingleUseTokenStore` (for example
  `InMemorySingleUseTokenStore`) issuing and redeeming are each one
  atomic store step that retires the subject's other open links, and
  a displaced link stays stored as retired, so it is refused and
  audited as `RETIRED`. Every refused redemption is audited
  (`PasswordResetRejected` / `EmailVerificationRejected`), bounded to
  one event per reason, subject and token a second; schedule
  `publishDueRefusalAudit()` and call `flushRefusalAudit()` on
  shutdown. The account-lifecycle reset service is deprecated in
  favour of `credential.reset.PasswordResetService` (no removal
  scheduled). The earlier store interfaces `PasswordResetTokenStore`
  and `EmailVerificationTokenStore` were removed in 00.86.00
  (RF08-D3): they could not bind a claim to the verified record.
- Persistent stores (since V00.86.00, ER07-B.3):
  `EclipseStoreJCustosStorage.singleUseTokenStore(BasicSingleUseToken.class)`
  for the account-lifecycle reset and
  `singleUseTokenStore(EmailVerificationToken.class)` for the
  verification keep the links across a restart, one table per
  purpose, atomic like the in-memory store.
  `EclipseStoreJCustosStorage.resetTokenStore()` is the first
  persistent store for `credential.reset.PasswordResetService`; it is
  atomic (`ResetTokenStores.isAtomic` is `true`) and keeps the status
  before a reset next to the links. The open, unexpired links of the
  old account-lifecycle tables are moved - not copied - into the new
  tables when a new store first works on their purpose, and again
  after a deprecated store issued one (`persistence/single-use-tokens-adopted`
  names the numbers, with the links withdrawn for want of room or
  because they cannot be represented); consumed and expired links stay
  behind. A link is therefore never open in both stores, and while the
  deprecated Eclipse-Store stores are still in use, a link they
  supersede, delete or consume is closed in the new table as well, so
  switching the wiring back and forth cannot revive a used or
  displaced link. An application that keeps the deprecated stores and
  never uses the new ones is not affected at all.

### 3. What a reset request does to the account

- Nothing the owner would notice. A reset request is
  unauthenticated, so since V00.84.00 it leaves the status of a
  usable credential untouched: the password login keeps working
  while a link is open, and the password is only replaced when a
  link is consumed. Before, the request moved the credential to
  `RESET_PENDING`, which closed the password login until a link was
  consumed — anyone who knew a username could lock its owner out.
- Accounts that an earlier version left in `RESET_PENDING` stay
  there until a reset is completed for them; request a link for the
  affected user and have it consumed, or move the credential back
  with the lifecycle service after checking the account.
- The exception is a credential marked `COMPROMISED`: a reset
  request moves it to `RESET_PENDING` and it stays blocked until
  the link is consumed. When the last open link lapses unused it
  returns to `COMPROMISED`; adapters trigger that check with
  `PasswordResetService.releaseLapsedReset(username)`.
- Since V00.84.30 (SB22, CWE-620) a reset cannot write the stored
  password again: a consume whose new password verifies against the
  stored hash fails before the link is claimed, so a `COMPROMISED`
  credential leaves `RESET_PENDING` only with a new secret and its
  rotation proof stays set until then. The link stays usable for
  another password; after five such refusals it is retired like an
  expired link (log `credential/reset-link-retired-same-secret`), and
  the credential returns to `COMPROMISED`. Each refusal is logged as
  `credential/reset-same-secret-refused`; repeated refusals for one
  user mean the owner keeps typing the old password, or someone
  holding the link is probing it.

### 4. Invalidate outstanding tokens

If the abuse pattern suggests credential-stuffing of reset
tokens themselves:

- The reset token table uses the selector / verifier split. The
  selector is the only part visible to the client; the verifier
  is a SHA-256 digest stored at rest.
- Operators can retire the open links of one user with
  `ResetTokenStore.retireOpenTokens(username)` through the
  consuming application's admin path. A successful password change
  does the same when `PasswordChangeService` was given the reset
  store (`withResetTokenStore(...)`). The framework does not expose
  an invalidation across all users — it is intentional scope
  reduction.

### 5. Decide on credential rotation

- A high-confidence reset-abuse signal does **not** imply the
  account is compromised. Do not auto-rotate.
- If account-level compromise is suspected, run the per-account
  `MUST_CHANGE` transition via the lifecycle service. For
  service-wide concerns, see `pepper-compromise.md` or
  `algorithm-compromise.md`.
- `MUST_CHANGE` does not end what the account already holds. If the
  account may already be taken over, mark it `COMPROMISED` and revoke
  its sessions, remember-me and refresh tokens and open reset links
  as described in `account-takeover.md`; a status change does that
  itself only when the lifecycle service is wired with
  `RevokingCredentialChangeListener` and the reset store (since
  V00.84.30).

## Rollback boundary

- A throttle decision is automatically reversible — the next
  window expiry restores normal behaviour.
- A `MUST_CHANGE` transition is **not** automatically reversible.

## Operator checklist

- [ ] Confirm the signal from audit: `PasswordResetRejected`
      (reasons, summed `refusals`), `RateLimitExceeded` with the
      `RESET_REQUEST` scopes and the rate of
      `PasswordResetRequested`. An `AbusePatternMonitor` signal
      exists only where the integrator wired the monitor and its
      sink (SC182).
- [ ] Confirm throttling is active for the affected scope.
- [ ] Decide whether token bulk-invalidation is warranted.
- [ ] Avoid distinct user-facing messages that reveal throttle
      state (CWE-203, CWE-209).
- [ ] Post-incident review.

## What the framework does not do

- It does **not** notify end users that they were targeted.
- It does **not** silently extend the throttle window.
- It does **not** close the password login of an account because a
  reset was requested for it.
- It does **not** auto-rotate credentials.
- It does **not** publish abuse-pattern signals at all: the
  `AbusePatternMonitor` hands them to the integrator's `signalSink`
  only (SC182). A signal carries aggregates only - no user name and
  no client address; whether the integrator's sink records addresses
  next to it is the sink's decision.
