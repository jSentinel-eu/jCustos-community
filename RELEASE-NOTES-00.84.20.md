# jCustos V00.84.20 — refresh-token history, bounded audit volume, translatable sign-in texts

**Theme:** the companion release to the hardened enterprise authorisation server. The community edition tightens
the refresh-token family contract, stops throttles and abuse decisions from writing one audit event per request,
and lets the library's sign-in and logout views speak the application's language.

Community and enterprise are released together as 00.84.20. The release appears on `repo.jsentinel.eu` on the day
it is made and reaches Maven Central with a later monthly deploy.

## A family store no longer calls an aged-out token "never issued" (SB50, CWE-841)

`RefreshTokenFamilyStore.classify` answered `UNKNOWN` for a hash that had been rotated out of the bounded history.
A caller could not tell that apart from a secret nobody ever issued, so a thief who rotated a stolen token more
than `ISSUED_HASH_HISTORY` (16) times made the victim's copy look made up. `InMemoryRefreshTokenFamilyStore` now
answers `UNDETERMINED` for a hash outside the history once a family's ring has overflowed, and `UNKNOWN` only while
the history is complete. The `RefreshTokenFamilyStore` Javadoc states the rule, and
`RefreshTokenFamilyStoreContract` in `jCustos-persistence-testkit` tests it at 15, 16, 17 and 40 rotations, also
after a restart. The release notes of 00.84.10 said an earlier token revokes the family; that held only within the
history. **Consumers:** a persistent family store that overrides `classify` answers `UNDETERMINED`, never
`UNKNOWN`, for a hash outside the history once the family has outgrown it, and runs the updated contract.

## Throttles and abuse decisions no longer write one audit event per request (3b182100, follow-up of RF11, CWE-779)

`InMemoryRateLimitPolicy` without an escalation published one `RateLimitExceeded` for every throttled request, and
`InMemoryAbuseDetectionService` one for every delay, step-up and block decision, so a flood turned into an equal
flood of audit entries.

- `RefusalAuditThrottle` moves to `eu.jsentinel.jcustos.audit` and becomes public (experimental, `@since 00.84.20`,
  generic in its key). It publishes at most one `RateLimitExceeded` per key and second; the event carries the
  number of refusals it stands for. The number of tracked keys is bounded and refusals beyond the bound go to an
  aggregate; no count is dropped while the throttle lives, but one may be published late. `flushAll(Instant)`
  publishes every count whether due or not (exit review RF10).
- `InMemoryRateLimitPolicy` audits its throttles through it, as it already did for blocked keys; with an escalation
  each throttle still publishes one event. The first request at least one second after the previous sweep, for any
  key, publishes the counts that are due. An idle policy reports held-back counts only when `purgeOldEvents()` or
  the new `publishDueAudit()` runs, so schedule one of them (exit review RF10).
- `InMemoryAbuseDetectionService` audits its decisions at most once a second per counter and kind of decision, and
  every event names its counter: the canonical user name for `USERNAME`, the client address for `CLIENT_ADDRESS`,
  empty for `TENANT` and `GLOBAL`. Before, an event named the user of whichever attempt published it, who could be
  credited with hundreds of blocks a flood from the same address had caused. The audit throttles honour the
  configured `maxEntries` bound (JS-SEC-030).
- Its events name the kind of decision in `limit` (exit review RF09, CWE-778): the dimension's `delayAt` for
  delays, `stepUpAt` for step-ups and `blockAt` for blocks. Until 00.84.10 `limit` was always the block threshold
  and `eventsInWindow >= limit`, with `eventsInWindow` the counter's count, marked a block. Now that
  `eventsInWindow` is a number of decisions, `limit` takes over that role, so a block - for `RESET_REQUEST`
  recorded nowhere else - can still be told from a delay. A decision
  stronger than the counter's latest event, such as the first block after delays, is published at once instead of
  being held back for up to a second. This never lifts the bound of the audit volume: a counter beyond the bound of
  tracked counters is counted in the aggregate event, which stays at one event a second. A dimension configured with a step-up threshold only now publishes its
  step-ups. `RefusalAuditThrottle` gains `refused(key, now, immediately)` and `lastEventAt(key)` for this.
- Held-back counts can be published without further traffic, and are no longer lost at shutdown if the product
  flushes them (exit review RF10). The counts live in memory only, so without a flush a quiet system published a
  trailing burst only with its next request or evaluation - possibly hours later - and lost it on shutdown.
  `InMemoryRateLimitPolicy` gains `publishDueAudit()` (what is due, without purging the store) and `flushAudit()`
  (everything, due or not); `InMemoryAbuseDetectionService` gains `publishDueAudit(Instant)` and
  `flushAudit(Instant)`, the instant from the clock of its attempts. All four are experimental, `@since 00.84.20`,
  and return the number of events published. Schedule `publishDueAudit` (or `purgeOldEvents()`), for instance once
  a minute, and call `flushAudit` when the product shuts down.
- Held-back and aggregate events no longer carry the correlation id of a request they do not belong to (exit review
  RF11 of 00.84.20). The sweep run by the first request after a second, the aggregate of keys beyond the bound and the
  flushes were published on the thread of whichever request happened to trigger them, so a user's sign-in could be
  recorded - and in an enterprise audit chain bound for good - as the request of another subject's flood. Only the
  event a refusal or decision publishes for its own key keeps the id of its request; every other one carries none, as
  if a background thread published it. The new `AuditCorrelation.withoutCorrelation(Supplier)` (`@since 00.84.20`)
  runs work of that kind with no correlation id and restores the request's id afterwards.
- The sweep run by a request publishes at most 256 events (exit review RF12 of 00.84.20). It handed the request that
  happened to trigger it the audit work of every held-back key - up to 10 001 synchronous publications, with a
  persistent or chained audit store each one a write - before that request's own decision returned.
  `RefusalAuditThrottle` gains `flushDue(Instant, int maxEvents)` and the constant
  `MAX_EVENTS_PER_SWEEP` (256): the keys with the oldest event go first, the aggregate keeps its place within the
  bound, and the rest stays counted for the next sweep or the key's next refusal. `InMemoryRateLimitPolicy` sweeps
  with this bound; `InMemoryAbuseDetectionService` shares it across all its audit throttles and starts each sweep at
  the next throttle, so that a backlog in one cannot starve the others. Nothing is lost or doubled, but with more
  than 256 held-back keys a trailing count may appear some seconds later - for 10 000 keys up to about 40. A purge
  or publication that a request rather than a schedule triggers is bounded the same way through the new overloads
  `InMemoryRateLimitPolicy.purgeOldEvents(int maxAuditEvents)` and `publishDueAudit(int maxEvents)` (experimental,
  `@since 00.84.20`); the enterprise authorisation server uses them for the clean-up its requests trigger.
  `purgeOldEvents()`, `publishDueAudit()` and `flushAudit()` without a bound, and `publishDueAudit(Instant)` and
  `flushAudit(Instant)` of `InMemoryAbuseDetectionService`, still publish everything before they return: call them
  on a thread of their own, never from a request.

**Consumers:** for these producers `RateLimitExceeded.eventsInWindow` is the number of refusals or decisions an
event stands for; sum it instead of counting events. `subjectId` of abuse-detection events names the counter, and
`limit` the kind of decision: alert on blocks with `limit == blockAt` of the scope's dimension, not with
`eventsInWindow >= limit`. Do not compare event counts or per-subject counts across this upgrade. Call `flushAudit`
on shutdown, or the counts held back at that moment are lost. Do not expect every `RateLimitExceeded` of these
producers to carry a correlation id: the swept, flushed and aggregate ones carry none. Schedule `publishDueAudit`
on a thread of its own where a trailing count must appear promptly even under a flood of many keys: the request
sweep publishes at most 256 events a second. Code that purges or publishes on a request thread calls
`purgeOldEvents(RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP)` or `publishDueAudit(MAX_EVENTS_PER_SWEEP)` instead of
the unbounded variants.

## The library sign-in and OIDC logout views are translatable (1e1172c2, follow-up of F29)

`LoginView` and the confirmation of `AbstractOidcLogoutView` showed fixed English texts. They now take their texts
from the application's Vaadin `I18NProvider`:

- `LoginView` uses the keys `jcustos.login.title`, `.username.label`, `.username.placeholder`, `.password.label`,
  `.password.placeholder`, `.remember-me`, `.sign-in` and `.clear` (constants `LoginView.KEY_*`) and translates
  again on `UI.setLocale`.
- `AbstractOidcLogoutView` looks up `jcustos.logout.confirmation.message` and `jcustos.logout.confirmation.button`;
  an override of `confirmationMessage()` or `confirmationButtonText()` still wins.
- The helper `VaadinTranslations.tr(component, key, fallback, params...)` (experimental, `@since 00.84.20`) returns
  the English fallback whenever a translation is missing, blank or fails.

The key contract is in `docs/dx/5-minute-setup-vaadin.md` and `FEATURES.md`. **Consumers:** without translation
files every text stays as in 00.84.10. A server whose default locale is not English should ship an English bundle
(an empty one is enough); otherwise `ResourceBundle` serves the default locale's texts to English visitors.

## Release gates

**Standards pass.** The community sources of this window needed no change: logging goes through HasLogger, and the
sign-in and logout views take their texts through `VaadinTranslations` with key constants and English fallbacks.

**Exit review.** Three reviewers read this window's delta of both editions; a second reviewer tried to refute each
finding. Of 16 findings, 12 were confirmed and 4 refuted. The four community findings (RF09 to RF12: decision kind in
abuse audit events, flushing held-back counts, no foreign correlation id on swept events, at most 256 events per
request-triggered sweep) are fixed in this release and described above. Checked and found in order: the history
rule of `InMemoryRefreshTokenFamilyStore` at 15, 16 and 17 rotations, the bound of the audit-throttle state, the
tenant-level abuse events and the fallback behaviour of `VaadinTranslations`.

## Mutation coverage

Measured with pitest-maven 1.25.5 (JUnit 5 plugin 1.2.3, default mutators) on the modules this window changed.

| Module | 00.84.00 | 00.84.20 (killed/generated) | Line coverage | Against 00.84.00 |
|---|---:|---:|---:|---|
| `jCustos-core` | 83 % | 83 % (4266/5115) | 90 % | flat |
| `jCustos-oauth2` | 79 % | 80 % (207/258) | 91 % | +1 pp |
| `jCustos-vaadin` | 84 % | 85 % (670/791) | 89 % | +1 pp |

No module fell more than 3 pp under its baseline.

## Tests

The community reactor runs 5820 tests in 51 modules, 41 of them skipped; the enterprise
reactor runs 793 tests in 12 modules. None fails. Counted as `<testcase>` elements of the
Surefire reports.

## Upgrading

Raise the jCustos modules to 00.84.20. Authors of a persistent refresh-token family store check `classify` against
the updated contract. Dashboards and alerts that count `RateLimitExceeded` events sum `eventsInWindow` instead;
alerts on abuse-detection blocks compare `limit` with the dimension's `blockAt`.
