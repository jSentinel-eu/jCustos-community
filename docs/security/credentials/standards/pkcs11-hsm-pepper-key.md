# PKCS#11 / HSM as Pepper Key Source

Status: current — V00.85.00 (HMAC on the token since V00.85.00, F26;
decisions F26-1, F26-2, F26-3, RF05-1, RF05-2 of 11 December 2026)
CWE: CWE-320 (Key Management Errors), CWE-522 (Insufficiently
Protected Credentials)

## Why this matters

A pepper is a server-side secret mixed into every stored password hash
(HMAC-SHA-256 over the KDF output, see `PepperApplicator`). Whoever
holds the password database but not the pepper cannot test guesses
offline. The pepper therefore has to live somewhere else than the
database and its backups — see `../playbooks/pepper-compromise.md`.

## The SPI

`PepperService` (jCustos-core) has three methods, all abstract:

- `activeKeyId()` — the key id new hashes are peppered with;
- `containsKey(keyId)` — whether the source holds a usable key under
  that id;
- `mac(keyId, input)` — the tag `HMAC-SHA-256(key, input)` as
  `Result<byte[], PepperMacFailure>`, computed where the key is kept.

No method hands out key bytes (decision F26-1, option c). The hashing
pipeline asks `containsKey` before the KDF (an unknown key id takes the
dummy path, as before) and hands the provider a `PepperReference(keyId,
mac)` that holds no key; `PepperApplicator` lets the source compute the
tag. A source that keeps its keys on the heap computes the HMAC there; a
custom source that obtains key bytes elsewhere (a secret manager, say)
loads them into an `InMemoryPepperService` and delegates both methods to
it.

A successful tag must be exactly 32 bytes long
(`PepperApplicator.TAG_BYTES`, the output length of HMAC-SHA-256). Since
the pipeline no longer computes the HMAC itself, it checks the length of
what a source answers (RF09): a shorter or longer tag is zeroed and refused like a key the HMAC engine rejects — `hash(..)` throws
`IllegalStateException` and writes no hash, `verify(..)` answers
`INVALID_CREDENTIALS` with `VERIFICATION_FAILED_PROVIDER_ERROR`, never a
match. Without the check a source that answered with one byte of the
digest made one wrong password in 256 verify. The shipped sources always
answer with 32 bytes; a source that answers with a constant 32-byte value
is not detected by the check.

Until 00.84.x the interface had `resolve(keyId)`, which returned a copy
of the key, and the HMAC was always computed inside the JVM;
`PepperReference` was `(keyId, byte[] key)` with `copyKey()`. Both were
removed in 00.85.00 — see the migration note in `RELEASE-NOTES-00.85.00.md`.

## Key sources shipped since 00.84.00

| Source | Use | Notes |
|---|---|---|
| `KeyStorePepperService.fromPkcs12(path, password)` | a PKCS12 file | Secret-key entries, key id = alias (compared exactly; PKCS12 stores aliases in lower case). The file must be a regular file and not a symbolic link; on a filesystem with POSIX attributes it must also belong to the process user and carry no group or other permissions, and where the filesystem reports the link count it must have a single name (see "Filesystems without POSIX attributes (Windows)", SC179). |
| `KeyStorePepperService.fromKeyStore(keyStore, entryPassword)` | a key store the application loaded, e.g. a PKCS#11 token through `SunPKCS11` | Store mode (the default since 00.85.00, decision F26-2): a key that never leaves the token is not read; the token computes `CKM_SHA256_HMAC`. Needs `.confirmKeyLength(256)`; a key the store releases is measured as in copy mode (RF08). See "PKCS#11 with a non-extractable key". |
| `KeyStorePepperService.fromKeyStore(keyStore, entryPassword)…copyKeys()` | the same, as until 00.84 | Copy mode: the key must be **extractable** (`CKA_SENSITIVE=false`, `CKA_EXTRACTABLE=true`); a key that never leaves the token is refused at `load()` with "not extractable". |
| `FilePepperService.fromDirectory(dir)` | one Base64 file per key id, e.g. `/run/secrets` | Same file checks as the PKCS12 source, plus the key-directory rules below. Kubernetes secret volumes (symbolic links, root-owned, group-readable) are refused; see "Key files in containers". |
| `InMemoryPepperService` | tests, or keys the application obtained itself | Heap only. |

`fromPkcs12` stays in copy mode: the JDK's PKCS12 key store holds its
keys on the heap anyway, so store mode would bring nothing.

All sources load only the key ids that are named (one active, any
number retired), refuse keys shorter than 32 bytes (store mode, which
cannot see the key, instead requires the operator's confirmation), fail
closed at `load()` and never put key material, file content or a password
into a message, a log line or `toString()`.

## Key files in containers

`FilePepperService` checks, before it reads anything:

- **each key file:** not a symbolic link and a regular file; on a
  filesystem with POSIX attributes also owned by the process user, with
  no permissions for group or others (0400 or 0600); where the
  filesystem reports the link count (the `unix` attribute view) exactly
  one hard link;
- **the key directory:** not a symbolic link and a directory; on a
  filesystem with POSIX attributes also owned by the process user or by
  root, not writable by group or others unless its sticky bit is set.
  The directories above it are not checked.

Any violation of a rule that is checked stops `load()`; the application
does not start without its pepper. Extended ACLs (macOS, NFSv4 ACLs) are
not evaluated on POSIX systems either: a file with mode 0600 and an ACL
entry for another account passes the check, so do not grant such
entries on the key directory or its files.

### Filesystems without POSIX attributes (Windows)

On a filesystem whose provider offers no `posix` attribute view -
Windows NTFS, ReFS and FAT, and some mounted volumes - owner and
permissions of the key directory and of every key file are **not**
checked (JS-SEC-016, V00.87.00 SC179). `load()` writes one WARN line per
directory and per file, `pepper/key-file-rejected: owner and permissions
of ... cannot be checked on a filesystem without POSIX attributes ...
(JS-SEC-016)`, and loads the key. Without the `unix` view (Windows) the
hard-link check is skipped as well. What remains checked: no symbolic
link (directory and file), the directory is a directory, the file is a
regular file, the size limit, and that the file opened has the size of
the file checked. A provider that cannot open the file the way the
check requires (without following links) fails `load()` with
`pepper/key-file-rejected: ... cannot be read (...)`.

The operator therefore restricts the ACLs of the key directory and its
files to the service account: inheritance off, read for the service
account, full control for the administrators, for example

```text
icacls C:\jcustos\keys /inheritance:r /grant:r "<service account>:(OI)(CI)R" "Administrators:(OI)(CI)F"
```

and documents the WARN lines with `JS-SEC-016` in the start log as
expected messages. The same applies to a PKCS12 file of
`KeyStorePepperService.fromPkcs12(...)` and to the key files read through
`SecretKeyFiles` (TOTP cipher keys, see `docs/operations/second-factors.md`).

**Docker Swarm.** Declare the secret with the process `uid` and
`mode: 0400`; `/run/secrets` belongs to root and is not writable by
others, so `FilePepperService.fromDirectory(Path.of("/run/secrets"))`
accepts it.

**Kubernetes.** The entries of a secret volume are symbolic links into
`..data/`, owned by root and, with `fsGroup`, readable by the group. They
are refused, and an `emptyDir` itself (mode 0777 without sticky bit) is
refused as key directory as well. Copy the key in an init container
that runs as the application's user into an owner-only sub-directory of
an in-memory `emptyDir`:

```yaml
spec:
  securityContext:
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001            # lets the init container read the secret
  volumes:
    - name: pepper-secret
      secret:
        secretName: jcustos-pepper
        defaultMode: 0440
    - name: pepper
      emptyDir:
        medium: Memory        # the key never reaches the node's disk
  initContainers:
    - name: copy-pepper
      image: busybox:1.36
      command: ["sh", "-c", "umask 077 && rm -rf /pepper/keys && mkdir /pepper/keys && cp /secret/pepper-2026 /pepper/keys/ && chmod 0400 /pepper/keys/pepper-2026"]
      volumeMounts:
        - { name: pepper-secret, mountPath: /secret, readOnly: true }
        - { name: pepper, mountPath: /pepper }
  containers:
    - name: app
      volumeMounts:
        - { name: pepper, mountPath: /pepper, readOnly: true }
```

The application then loads
`FilePepperService.fromDirectory(Path.of("/pepper/keys")).activeKeyId("pepper-2026").load()`.
`/pepper/keys` belongs to the process user and carries mode 0700, the key
file mode 0400 with one link; `cp` follows the secret's symbolic link and
writes a plain file. Do not mount the secret volume into the application
container. The recipe follows from the documented layout of secret volumes
and from the checks above; a test reproduces the directory layout, but it
has not been run on a cluster. A PKCS12 file from a secret volume is
refused for the same reasons; copy it the same way and use
`KeyStorePepperService.fromPkcs12(...)`.

## PKCS#11 with an extractable key

```java
Provider p11 = Security.getProvider("SunPKCS11")
    .configure("name=corp-hsm\nlibrary=/usr/lib/softhsm/libsofthsm2.so\nslot=0");
KeyStore token = KeyStore.getInstance("PKCS11", p11);
token.load(null, pin);
PepperService pepper = KeyStorePepperService.fromKeyStore(token, null)
    .activeAlias("pepper-2026")
    .copyKeys()                           // copy mode; store mode is the default
    .load();
```

This protects the key at rest (it is stored on the token, not in a file
next to the application) but not in use: the bytes are read once at
start and held in memory, as with every other source.

## PKCS#11 with a non-extractable key (since 00.85.00)

```java
Provider p11 = Security.getProvider("SunPKCS11")
    .configure("name=corp-hsm\nlibrary=/usr/lib/softhsm/libsofthsm2.so\nslot=0");
KeyStore token = KeyStore.getInstance("PKCS11", p11);
token.load(null, pin);
PepperService pepper = KeyStorePepperService.fromKeyStore(token, null)
    .activeAlias("pepper-2026")
    .retiredAlias("pepper-2025")          // optional, rotation as below
    .confirmKeyLength(256)                // required in store mode (F26-3)
    .requireStoreComputation()            // optional: no fallback to the JVM (RF05-1)
    .load();
```

Store mode is the default of `fromKeyStore` since 00.85.00;
`.computeInStore()` names it explicitly. In store mode the service keeps the key handles and never
calls `getEncoded()` on them. Only to check the length of a key the store releases (RF08, see "Key
length") does `load()` fetch a second key object of the entry, call `getEncoded()` on that one once and
drop it; a sensitive token key answers with nothing and is never read. Every tag is computed by the key store's own
provider when it offers `HmacSHA256` — `SunPKCS11` does for a token that
supports `CKM_SHA256_HMAC` — and otherwise through the JCA's provider
selection. The JDK's software providers cannot read a key marked
`CKA_SENSITIVE=true`, so with such a key the load fails rather than
extract it. When the token computes the tag, the key protects the hashes
at rest **and** in use: an attacker with the heap of the process has no
key, only the ability to ask the token for tags while the process runs.

**Fallback to the JVM.** This protection holds only when the token
computes the tag. If the PKCS#11 module does not support
`CKM_SHA256_HMAC` and the key was provisioned extractable or not
sensitive, a software provider of the JVM (for example `SunJCE`)
computes the tag and reads the key value from the store for every tag:
the key leaves the store and is on the heap while a tag is computed,
and a heap dump can reveal it. The same holds for store mode
over a software key store — PKCS12, JCEKS, BCFKS, BKS or UBER — even
when the store's own provider offers `HmacSHA256` (as `SunJCE` does for
JCEKS): such a store keeps its keys on the heap, and its provider reads
the key value for every tag. `load()` therefore counts a tag as
computed in the store only for a key store of type `PKCS11` whose own
provider is the JDK's `SunPKCS11` (its class from the module
`jdk.crypto.cryptoki`, not merely a provider of that name) and computed
the trial HMAC with every named key, or for a key store whose own
provider the operator trusted with `trustTokenProvider(name)` (see
below), and reports everything else truthfully:

- it logs `pepper/keystore-hmac-in-jvm` at WARN, naming the providers
  that computed the tag and the reason (the key store's provider offers
  no `HmacSHA256`, or the store is a software key store), and the
  `pepper/keys-loaded` line says "computed in the JVM by …" instead of
  "computed in the store";
- `KeyStorePepperService.computesInStore()` answers `false`;
  `toString()` shows `computedInStore` and `hmacProvider` (in the order
  of the aliases).

The provider that computed a key's trial HMAC is pinned and computes
every later tag with that key, so the report cannot drift from the
runtime when the JVM's provider list changes after the load.

**Vendor providers** (decision RF05-2, option c). An HSM vendor's own JCA
provider with its own key store type is reported as computing in the JVM
unless the operator declares it a token provider:
`.trustTokenProvider("LunaProvider")` (the exact `Provider.getName()`;
may be called more than once). A key store whose own provider has that
name and computed every trial HMAC then counts as computing in the store,
and the `pepper/keys-loaded` line adds "(a provider trusted by the
operator)". jCustos cannot verify where a vendor's provider computes; the
statement rests with the operator.

**Refusing the fallback** (decision RF05-1, option b). By default the
fallback is not refused: the load succeeds with the WARN line, and the
hashes are the same. With `.requireStoreComputation()` the load fails
closed instead (`pepper/keystore-rejected: requireStoreComputation() is
set, but the pepper HMAC … would be computed in the JVM by …`).
Together with `copyKeys()` it fails as well. Without the switch, monitor
the WARN line or `computesInStore()` when the key must not leave the
token, and provision it as below; a key provisioned that way makes the
fallback impossible, because the software provider cannot read it and
the load fails closed.

Provision the key on the token with `CKA_TOKEN=true`,
`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, of type
`CKK_GENERIC_SECRET` (or `CKK_SHA256_HMAC`) with at least 256 bits, and
with the label used as alias. When the value must also exist outside the
token — to migrate hashes from a PKCS12 file or a key file — import it
with these attributes, for example through `SunPKCS11` with

```
attributes(import, CKO_SECRET_KEY, *) = {
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
}
```

in the provider configuration and `KeyStore.setEntry(alias, new
SecretKeyEntry(new SecretKeySpec(bytes, "HmacSHA256")), null)`. The tag
is the same HMAC as in the JVM: hashes made in copy mode verify in store
mode and the other way round.

`load()` computes one trial HMAC with every named key and fails closed
when the token cannot.

**Key length** (decision F26-3, option c). Store mode cannot check the
length of a key that never leaves the token (`CKA_SENSITIVE=true` or
`CKA_EXTRACTABLE=false`), and the JCA offers no portable way to ask a
token for it. The operator therefore confirms it:
`.confirmKeyLength(256)` states that every named key has at least that
many bits (values below 256 are refused). Without the confirmation
`load()` fails in store mode, before the store is read:
`pepper/keystore-rejected: store mode cannot check the length of a key
that never leaves its token; confirm … with confirmKeyLength(256), or
copy the keys into the JVM with copyKeys()`. The confirmation is not
verified against the token; the `pepper/keys-loaded` line records it
("key length of at least 256 bits confirmed by the operator, not
checked").

The confirmation stands in only where the length cannot be read (RF08).
A key the store releases — every key of a software key store (PKCS12,
JCEKS, BCFKS, BKS), an extractable PKCS#11 key — is read once at
`load()`, refused with `pepper/keystore-rejected: the key '…' in … has
16 bytes; a pepper key needs at least 32` when it is shorter than
32 bytes, whatever length was confirmed, and the copy is zeroed at once.
The `pepper/keys-loaded` line then reads "key length read once at load
and checked". Copy mode checks the length itself and ignores the value.

The value is read from a second key object fetched for the check, never
from the handle the service keeps. `SunPKCS11` hands out a new key object
for every lookup and caches an extractable key's `CKA_VALUE` in the
object whose `getEncoded()` was called, for that object's whole life;
measuring the kept handle would leave the key value on the heap until
shutdown, although the token computes every tag (CWE-316). The dropped
object's cache cannot be zeroed by jCustos and stays on the heap until
the garbage collector reclaims it — the same exposure copy mode accepts
at every load. A key provisioned as recommended (`CKA_SENSITIVE=true`,
`CKA_EXTRACTABLE=false`) releases nothing and is not affected.

**Token unreachable.** When the token cannot compute a tag at runtime —
removed, network HSM unreachable, session lost, user logged out — the
source reports `PepperMacFailure.UNAVAILABLE`. Nothing was evaluated, so
jCustos fails closed without counting a failed attempt:

- `verify(...)` answers `TEMPORARILY_UNAVAILABLE` with the internal event
  `VERIFICATION_FAILED_PEPPER_UNAVAILABLE`, for a right and a wrong
  password alike; `CredentialVerificationUnavailableException` and the
  login flows treat it like a shed verification ("try again later");
- `hash(...)` throws `PepperUnavailableException`; no hash without the
  pepper is ever written; `PasswordChangeService` answers
  `VerificationUnavailable`;
- the pipeline logs `credential/verification-system-failure` at WARN at
  most once per second, the source `pepper/keystore-rejected` at most once
  per ten seconds, with the key id and the exception class only. (A key
  id the source does not hold, `UNKNOWN_PEPPER_KEY`, is a lasting state of
  the stored hash; its line appears at most once a minute per key id,
  SC038.)

The pipeline records the failure itself, so the outcome holds even for a
third-party `PasswordHashProvider` that folds the exception into a
provider error.

**The answer does not reveal the account (SC006, since 00.87.00).** With an
active pepper key the dummy path asks the token for a tag as well: an
unknown user name (`verifyAgainstNothing`, `ConstantCostCredentialCheck`
without a stored hash), a damaged stored hash, a stored hash whose pepper
key the source does not hold and a stored hash written without a pepper
(decision SC006-D1) all answer `TEMPORARILY_UNAVAILABLE` /
`VERIFICATION_FAILED_PEPPER_UNAVAILABLE` during an outage, exactly as an
existing account does. Until 00.86.00 an unknown name answered
`INVALID_CREDENTIALS`, so every login attempt during an outage told
whether the name existed, and only the attempts against unknown names
were counted. Consequences for planning the token:

- every login attempt - also for an unknown name - costs one tag
  computation on the token; the `KdfExecutionLimiter`, which already
  covers the dummy run, bounds the concurrent ones;
- the calibrated `VerificationCostFloor` includes the round trip of the
  token (the calibration computes `1 + CALIBRATION_RUNS` tags at start-up
  per accepted provider); a token not reachable at start-up is calibrated
  without it and reported as `credential/verification-floor-pepper-uncalibrated`
  at WARN - restart once the token is back, or set the floor with
  `VerificationCostFloor.of(Duration)`;
- accounts whose hash was written before the pepper was introduced cannot
  sign in during an outage either, like every peppered account.

Whether the outage ends by itself depends on its cause:

- **Transient** — a network HSM that is briefly unreachable, a dropped
  connection, a busy token. The key handles stay valid; once the token
  answers again, verification resumes without a restart.
- **Permanent until reload** — the token was removed and plugged in
  again, the token was re-initialised, or the PKCS#11 provider was
  re-initialised (for example after a `CKR_DEVICE_REMOVED` or a provider
  reset). Store mode takes its key handles once, in `load()`. With
  `SunPKCS11` such a handle stays bound to the token object it came from;
  a sensitive key cannot be converted to the new one, so every tag keeps
  failing with `UNAVAILABLE`. "Try again later" does not help here, and
  neither does the transient treatment in `PasswordHistoryCheck`: the
  pepper service has to be loaded again, which today means **restarting
  the application** (or rebuilding the hashing service with a freshly
  loaded `KeyStorePepperService`). Monitor the
  `credential/verification-system-failure` WARN line with
  `type=VERIFICATION_FAILED_PEPPER_UNAVAILABLE`: if it persists after the
  token is back, restart.

**Acceptance status.** The logic is covered by tests against a software
key store whose keys only the JDK's HMAC engine may read
(`KeyStorePepperServiceStoreModeTest`). The run against a real token,
`SoftHsmPkcs11PepperTest`, passed against SoftHSM 2.7.0 on 11 December
2026: store mode by default, the length confirmation,
`requireStoreComputation()` with `SunPKCS11`, copy mode refusing the
non-extractable key, and `TEMPORARILY_UNAVAILABLE` after a logout. Since
RF08 it also imports an extractable key through a second `SunPKCS11`
instance: a 16-byte key is refused despite `confirmKeyLength(256)`, and
the handle kept for a 32-byte key caches no key value after the load and
a tag. Since 00.86.00 (PIT85.1) the test needs no configuration where
SoftHSM 2 is installed (`brew install softhsm`, `apt install softhsm2`,
`dnf install softhsm`): it creates its own token in a temporary directory,
with its own `softhsm2.conf` and a random PIN, and points `SOFTHSM2_CONF`
at it, so it runs in every build and in the mutation run, where it
covers the PKCS#11 path of `KeyStorePepperService`. A token of your own
is used instead when `-Djcustos.test.pkcs11.library=…` and
`-Djcustos.test.pkcs11.pin=…` name it; without SoftHSM, or with
`-Djcustos.test.pkcs11.provision=false`, the test is skipped.

## What 00.85.00 does **not** offer

- Vendor-specific HSM adapters; a vendor JCA provider is wired the same
  way as `SunPKCS11` above, and declared with `trustTokenProvider(...)`.
- A key length check for keys that never leave the token; the operator
  confirms the length instead (`confirmKeyLength`). Keys the store
  releases are measured at `load()` in store mode as well (RF08).
- A reload of the key handles at runtime. After a token was removed and
  re-inserted, or the provider was re-initialised, the application must
  be restarted (see "Token unreachable" above).
- Key generation. Generate the key with the token's tools or, for
  PKCS12, with
  `keytool -genseckey -storetype PKCS12 -keystore pepper.p12 -alias pepper-2026 -keyalg HmacSHA256 -keysize 256`.
- FIPS-mode bridging — see `fips-profile.md`.

## Rotation

Load the new key as active and the old one as retired
(`.activeAlias("pepper-2027").retiredAlias("pepper-2026")`) and restart.
Hashes peppered with the old key keep verifying; `needsRehash` reports
`RehashReason.PEPPER_KEY_ROTATED`, and they are re-encoded under the new
key at the next successful login. Retire a key only after the
population has been rehashed or reset: scan the credential store with
`PepperKeyUsageScan` (since 00.87.00) for envelopes that still carry the
old key id, as in step 4 of `../playbooks/pepper-compromise.md`, rather
than waiting for the audit stream, which never shows dormant accounts
and names no key id. Here "retire" means removing
the key from the token; a key loaded with `retiredAlias(...)` still
verifies. Store mode rotates the same way; both keys stay on the token.

## What the framework guarantees

- Key bytes are never logged, persisted by the framework, included in
  `toString()` or accepted as input to `AuditEvent` types.
- Since 00.85.00 no pepper source hands out key bytes (`PepperService`
  has no such method); a source in store mode never reads them.
- An unknown key id in a stored envelope is answered like a wrong
  password, after a dummy KDF run at real cost.
