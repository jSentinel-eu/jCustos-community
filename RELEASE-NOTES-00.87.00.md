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

## Decisions

Implemented with the recommended option; the decision items are in the tracker and await the
maintainer's confirmation:

| Item | Question | Implemented option |
|---|---|---|
| ER39-D1 (`9526832c`) | Which decision does `allOf` answer when one child asks for a step-up and another denies? | (b) `Denied` takes precedence over `StepUpRequired` |
| ER39-D2 (`aabe6a61`) | Does `anyOf` answer a child's `StepUpRequired` when no child allows? | (b) Yes, the first one, unchanged |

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
