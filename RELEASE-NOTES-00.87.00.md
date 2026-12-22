# jCustos V00.87.00 — Identity and sessions

> **Draft.** This file collects the entries of the items delivered in the 00.87.00 window. Theme,
> headline change, test counts, mutation coverage and the results of the release gates (standards
> pass, exit review, PIT) are filled in by the closing phase. Sections marked *to be completed* are
> placeholders.

**Theme:** *to be completed.*

Community and enterprise are released together as 00.87.00. The release appears on
`repo.jsentinel.eu` on the day it is made and reaches Maven Central only with a later monthly
deploy.

## What's new in detail

### Policy combinators pass the child's decision on (ER39, decisions ER39-D1 and ER39-D2)

| Area | Change |
|---|---|
| `JCustosPolicies.allOf` (CWE-684) | The combined policy no longer reduces every child decision other than `Allowed` to `Denied("not all child policies passed")`. The first `Denied` of a child is answered unchanged, with the child's reason; without one, the first `StepUpRequired` is answered unchanged - method, reason and `requirement()` - so `@RequiresPolicy`, `JCustosEnforcer.requirePolicy` and the REST filter start the step-up (`401` with `WWW-Authenticate: StepUp method="..."`) instead of refusing with `403`. A `Denied` takes precedence over a `StepUpRequired` regardless of the order of the children (ER39-D1, option b), as a deny rule does over a step-up rule inside one policy. |
| `JCustosPolicies.anyOf` | The first `Allowed` still wins. Without one, the first `StepUpRequired` of a child is answered unchanged, since the step-up can still satisfy the combination (ER39-D2, option b); only when every child denies is the answer `Denied("no child policy passed")`, as before. |
| Both combinators | Each child is evaluated at most once per evaluation; `allOf` stops at the first `Denied`. A `null` child is refused when the policy is built (`NullPointerException`) instead of failing at the first evaluation. `JCustosPolicies.anonymous(...)` opens a combined policy as before; the flags of its children are still not consulted. The implementation is the package-private `CompositePolicy`; `Policy` stays sealed. |

### Login-attempt counters expire on every store (ER55, decision ER55-D1)

| Area | Change |
|---|---|
| `LoginAttemptStore` SPI defaults (CWE-684) | The default `completeFailure` now applies the window of `AttemptLimits`, as `InMemoryLoginAttemptStore` and the Eclipse-Store adapter have done since 00.84.00: a counter whose last failure lies a full `window` back and that holds no live lockout is reset before the failure is counted. Until now a store that implements only `recordFailure`, `failureCount`, `lastFailureAt` and `reset` never forgot a counter: failures added up over months, and once a key had been locked, every further single failure locked it again. A lockout longer than the window is not cut short. |
| Window semantics, documented once (ER55-D1, option b) | On the store path the window is an inactivity window anchored at the last failure; failures closer together add up however long the chain grows, and a lockout does not restart the count - with a `window` longer than `initialLockout`, one further failure after a lockout locks the key again, the flat lockout's stand-in for progressive backoff. `InMemoryLoginAttemptPolicy` keeps its fixed window from the first failure and restarts the count at every lockout. `LoginAttemptConfiguration`, `LoginAttemptLimits.AddressLimit`, `LoginAttemptStore.AttemptLimits`, `StoreBackedLoginAttemptPolicy`, `InMemoryLoginAttemptStore` and `docs/security/deployment/cluster.md` now state this consistently; they previously described a "rolling window" that neither policy implemented. |
| `LoginAttemptStoreContract` (testkit) | Seven `ER55` tests hold every store, the SPI defaults included, to the window: an outdated counter is forgotten by the next failure, also once a lockout and the window are over, a slow chain closer than the window still locks, a lockout within the window keeps the count, a lockout longer than the window holds, the ER55 acceptance through the store-backed policy (defaults 5/15 min/15 min: five failures at T0, one at T0+16 min, the account stays open), and failures from one address spaced beyond the address window never lock it. |

### Password minimum length counts Unicode code points (PWLEN, decisions PWLEN-D1 and PWLEN-D2)

| Area | Change |
|---|---|
| `MinimumLengthPasswordPolicy` (CWE-521) | The minimum length is now counted in Unicode code points (`Character.codePointCount`), as NIST SP 800-63B-4 §3.1.1.2 requires, instead of in UTF-16 code units (`char[].length`). A character outside the Basic Multilingual Plane, such as the emoji U+1F600, counts once instead of twice; an unpaired surrogate counts once. Until now a password of eight such emoji (16 code units) met a minimum of 15, also during the set-up of the first administrator (`InitialAdminBootstrapService`). The violation message and `minLength()` are unchanged. |
| `PasswordInputValidator` (CWE-521, PWLEN-D1, option a) | The same correction for password change (`PasswordChangeService`), password reset (`PasswordResetService`) and `ContextAwarePasswordValidator`: `PasswordInputPolicy.minLengthChars` is compared with the number of code points, so four emoji no longer meet the default minimum of 8. `maxLengthChars` stays counted in UTF-16 code units; it bounds the work of normalisation and key derivation (CWE-400), and in code units it is the stricter bound. |
| `PasswordPolicy.minLength()` | The Javadoc states that the hint is a number of code points, and that client-side checks counting UTF-16 code units (HTML `minlength`, Vaadin `PasswordField.setMinLength`) may accept a password the server rejects. |
| Unicode normalisation (PWLEN-D2, option a) | Not part of this change: passwords are still counted and hashed as entered, on the bootstrap path as on change and reset. Normalising them (NFC/NFKC) before counting and hashing would change the input of existing hashes and is left to a separate item. |

### `SecuredProxy.requireAllowed` no longer guesses between overloads (ER41)

| Area | Change |
|---|---|
| `SecuredProxy.requireAllowed(Class, String)` (CWE-863) | The method name must identify exactly one method declared by the class; bridge and synthetic methods are left out. A name with several overloads is now refused with `IllegalArgumentException` ("Ambiguous method name ... pass the parameter types") and nothing is enforced. Until now the first method in the unspecified order of `Class.getDeclaredMethods()` was checked, so when only one overload carried `@RequiresPermission` or `@RequiresRole`, whether the guard applied depended on the JVM: the call could pass for any subject. |
| `SecuredProxy.requireAllowed(Class, String, Class<?>...)` (new, experimental) | Resolves the method by name and parameter types with `Class.getDeclaredMethod` and enforces it as the two-argument variant does; an unknown signature or a bridge method is refused with `IllegalArgumentException` naming the signature. For the overload without parameters, pass `new Class<?>[0]`. |

## Decisions

Implemented with the recommended option; the decision items are in the tracker and await the
maintainer's confirmation:

| Item | Question | Implemented option |
|---|---|---|
| ER39-D1 (`9526832c`) | Which decision does `allOf` answer when one child asks for a step-up and another denies? | (b) `Denied` takes precedence over `StepUpRequired` |
| ER39-D2 (`aabe6a61`) | Does `anyOf` answer a child's `StepUpRequired` when no child allows? | (b) Yes, the first one, unchanged |
| ER55-D1 (`280db2eb`) | Which window semantics does the store path (`StoreBackedLoginAttemptPolicy`) follow? | (b) Inactivity window on every store, SPI defaults included; the re-lock within the window stays |
| PWLEN-D1 (`5f564321`) | Does `PasswordInputValidator` count the minimum length in code points as well? | (a) Yes, within PWLEN; the maximum stays counted in UTF-16 code units |
| PWLEN-D2 (`a7820d4d`) | Is Unicode normalisation before counting and hashing handled as a separate topic? | (a) Yes, a separate item; PWLEN counts without normalising |

## Upgrading

Raise the jCustos modules to 00.87.00 and resolve from `repo.jsentinel.eu/releases` first. Before
deploying, check:

- **Policy combinators (ER39), behaviour change.** A policy built with `JCustosPolicies.allOf` or
  `anyOf` whose children ask for a step-up (`requireMfa`, `requireStepUp`, `requireFreshProof`,
  `stepUpRequiredIf`) now answers `StepUpRequired` where it answered `Denied` before: REST clients
  receive `401` with a `StepUp` challenge instead of `403`, `@SecureRoute(policy = ...)` leads to the
  step-up instead of refusing the navigation, `PolicyVisibility` shows a component whose combined
  policy carries a fresh-proof requirement and asks for the step-up on click, and
  `JCustosEnforcer.requirePolicy` throws with `requires step-up: method=...` instead of
  `denied: ...`. Access is still granted only when every child of `allOf`
  (or one child of `anyOf`) allows. The `Denied` reason of `allOf` is now the reason of the
  denying child; code, tests or log analyses that match the text `not all child policies passed`
  must match the child's reason instead. `anyOf` keeps `no child policy passed`. A `null` among the
  children now fails when `allOf`/`anyOf` is called. The public signatures are unchanged.
- **Login-attempt stores on the SPI defaults (ER55), behaviour change.** A custom
  `LoginAttemptStore` that does not override `completeFailure` now forgets a counter once its last
  failure lies a full `window` back and no lockout is in force, instead of keeping it for good. A
  key that such a store has locked once is therefore no longer locked again by a single failure
  weeks later. Nothing changes for `InMemoryLoginAttemptStore`, the Eclipse-Store adapter or a
  store that overrides the atomic operations; the stored format is unchanged. A store that wants
  the old, never-expiring counters has to override `completeFailure` - not recommended. The public
  signatures are unchanged.
- **Password minimum length in code points (PWLEN), behaviour change.** `MinimumLengthPasswordPolicy`
  and `PasswordInputValidator` count the minimum length in Unicode code points instead of UTF-16
  code units. A new password that contains characters outside the Basic Multilingual Plane (emoji,
  many CJK extension characters, historic scripts) now counts as shorter and may be refused where
  it was accepted before; passwords made only of BMP characters are counted as before. Only the
  acceptance of a password when it is set changes: stored hashes, logins with existing passwords
  and the maximum length (`PasswordInputPolicy.maxLengthChars`, still UTF-16 code units) are not
  affected. Client-side pre-checks that count UTF-16 code units, such as the HTML `minlength`
  attribute, remain more lenient than the server; show the server's violation to the user. Code
  or tests that relied on a supplementary-character password passing at fewer code points than the
  minimum must use a longer password. The public signatures are unchanged.
- **`SecuredProxy.requireAllowed` with an overloaded name (ER41), behaviour change.**
  `requireAllowed(Class, methodName)` now throws `IllegalArgumentException` when the class declares
  more than one method of that name, instead of checking whichever came first. Callers whose name
  is unique see no change. For an overloaded name, call
  `requireAllowed(Class, methodName, parameterTypes...)` with the parameter types of the method to
  guard, for example `requireAllowed(MyOps.class, "rename", String.class)`; for the overload without
  parameters, pass `new Class<?>[0]`. The two-argument signature is unchanged.
