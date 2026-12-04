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
  aggregate; no count is dropped, but one may be published late.
- `InMemoryRateLimitPolicy` audits its throttles through it, as it already did for blocked keys; with an escalation
  each throttle still publishes one event. The first request at least one second after the previous sweep, for any
  key, publishes the counts that are due. An idle policy reports held-back counts only when `purgeOldEvents()`
  runs, so schedule it.
- `InMemoryAbuseDetectionService` audits its decisions at most once a second per counter, and every event names its
  counter: the canonical user name for `USERNAME`, the client address for `CLIENT_ADDRESS`, empty for `TENANT` and
  `GLOBAL`. Before, an event named the user of whichever attempt published it, who could be credited with hundreds
  of blocks a flood from the same address had caused. The audit throttles honour the configured `maxEntries`
  bound (JS-SEC-030).

**Consumers:** for these producers `RateLimitExceeded.eventsInWindow` is the number of refusals or decisions an
event stands for; sum it instead of counting events. `subjectId` of abuse-detection events names the counter. Do
not compare event counts or per-subject counts across this upgrade.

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

## Tests

The community reactor runs 5794 tests in 51 modules, 41 of them skipped; the enterprise
reactor runs 753 tests in 12 modules. None fails. Counted as `<testcase>` elements of the Surefire
reports.

## Upgrading

Raise the jCustos modules to 00.84.20. Authors of a persistent refresh-token family store check `classify` against
the updated contract. Dashboards and alerts that count `RateLimitExceeded` events sum `eventsInWindow` instead.
