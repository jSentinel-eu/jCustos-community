# Backup and restore of the Eclipse-Store storages

Since 00.85.00 every Eclipse-Store storage of jCustos can be backed up while it runs, and a
backup is restored by opening it. This guide is for operators and for the developers who wire
the backup into an application. It covers the community storages; the enterprise event and
audit-chain storages work the same way and are described in the enterprise guide
`docs/operations/backup-and-restore.md` of the enterprise repository.

## What there is to back up

| Storage | Opened with | Holds |
|---|---|---|
| Framework storage | `EclipseStoreJCustosStorage.openAt(dir)` | sessions, role assignments, login attempts, remember-me / password-reset / email-verification / refresh tokens, API keys, rate limits, security versions, audit events |
| Storage pair | `JCustosStorageFactory.openAt(parent[, layout])` | the framework storage below `jcustos-store/` and the application storage below `app-store/` (default layout) |
| User directory of the persistence skills | inside the application storage of the pair | users, password hashes, the id high-water mark |
| User directory in a storage of its own (projects generated before 00.74.20, `demo-jcustos-vaadin-hardening`) | `EmbeddedStorage.start(dir)` by the application, for instance `{{STORAGE_DIR}}/users` | users, password hashes, the id high-water mark - **not covered by any `backupTo`** |
| Enterprise event storage | `EclipseStoreEventStorage.openAt(dir)` | replay markers, sequence numbers, envelopes, dead letters |
| Enterprise audit chain | `EclipseStoreAuditChainStorage.openAt(dir)` | the tamper-evident hash chain and its signed checkpoints |

Since 00.86.00 two files outside the storages belong to a complete backup when the application
uses second factors: the emergency store of the host command (`FileEmergencyAccessStore`, with the
data directory - restore it with its owner and a directory mode of `0700`, `0750` or `0755`, which
the store checks since 00.87.00, SC041) and the directory of the keys that seal the TOTP secrets - the latter **apart from**
the storage backups, because a backup that holds both gives every TOTP secret away. What a restore
takes back for keys, recovery codes, TOTP and the PUK, and the points of no return of the new
tables, are described in `docs/operations/second-factors.md`.

The user directory that the current `jcustos-*-persistence` skills generate
(`EclipseStoreUserDirectoryPersistence` constructed with `JCustosStorageProvider.app()`) does
not have a storage of its own: it keeps its root in the application half of the storage pair
(`pair.app()`, below `{{STORAGE_DIR}}/app-store`). Back the pair up, not only the framework
half, or the users are missing after a restore.

### A user directory in a storage of its own

Not every application keeps its users in the pair. Projects generated with the persistence skills
before 00.74.20, and the community demo `demo-jcustos-vaadin-hardening`
(`UserDirectoryProvider.USERS_STORAGE_DIR` = `./data/jcustos-vaadin-persistence/users`), start
the user directory in an `EmbeddedStorageManager` of its own (`EmbeddedStorage.start(dir)`).
Neither `pair.backupTo` nor any other `backupTo` of jCustos knows that storage: **an operator who
backs up only the pair loses every user on restore.** Find out which case applies - look for
`EmbeddedStorage.start` or a `users` directory next to the pair - and back such a storage up on
its own:

- **Offline:** copy its directory together with the pair while the application is stopped
  (see *Offline backup* below).
- **Online:** export it with the manager that has it open, into its own owner-only target
  outside every storage directory. `StorageBackup.fullBackup` applies the same target checks as
  `backupTo`:

  ```java
  // the target must lie outside the user storage and outside the pair
  Path users = StorageBackup.fullBackup(usersManager, List.of(usersDirectory, pairParent),
      backupRoot.resolve("users"), "myapp/backup-permissions",
      "the backup holds the users and their password hashes");
  ```

  Restore it like any storage: stop the application, put the backup in place of the user
  directory with owner and modes preserved, and start again. The user storage and the pair are
  then two backups taken one after the other; the remark on the two halves of a pair below
  applies to them as well. Moving the user directory into the application half of the pair
  (`new EclipseStoreUserDirectoryPersistence(JCustosStorageProvider.app())`, as the current
  skills generate it) removes the separate step.

An application that keeps further files next to the storage - the bootstrap token file, a pepper
file, configuration - backs those up on its own; they are not part of any Eclipse-Store backup.

## Online backup: `backupTo`

```java
// one storage
Path written = storage.backupTo(Path.of("/var/backups/myapp/2026-12-11T0200"));

// a storage pair: framework and application half, in the layout of the pair
Path written = pair.backupTo(Path.of("/var/backups/myapp/2026-12-11T0200"));
```

`backupTo` is Eclipse Store's full backup: a consistent copy of every channel data file, the
transaction logs and the type dictionary, taken while the application keeps serving. Reads go on
during the export; writes wait until it has finished (it holds the read lock of the storage).
The method returns the real path the backup was written to - the path to open it at.

The target directory is checked like a storage directory, because the backup holds the same
secrets as the live store:

- **It must lie outside the storage.** A target inside the storage directory - or the storage
  directory itself, or a directory that contains it - is refused with
  `IllegalStateException` `persistence/backup-target-in-storage` before anything is created.
  For a pair this applies to both of its directories. A symbolic link that leads into the storage
  is followed for this check.
- **It must be absent or empty.** A missing target is created owner-only (`0700`). A target that
  already holds an entry fails with Eclipse Store's `StorageExceptionBackupFullBackupTargetNotEmpty`
  and is left exactly as it is. Use a new directory per backup, for instance one named after the
  time.
- **It must belong to the process user (POSIX).** A symbolic link, a file, or a directory of
  another user is refused with `persistence/backup-permissions` (enterprise:
  `events-persistence/backup-permissions`, `audit-integrity-persistence/backup-permissions`).
  An empty target is restricted to `0700` before the export, every exported file loses the rights
  of group and others, and the target is verified to be still owner-only afterwards.
- Put the targets below a directory that only the process user can write. A directory above the
  target that someone else can write lets that user swap the target; jCustos reports such an
  ancestor with a warning.

On a filesystem without POSIX attributes (Windows, exFAT, FAT, some CIFS mounts) the modes cannot
be set (JS-SEC-016). Since 00.87.00 (SL202) the target is still refused when it is a symbolic link,
a file or, where the filesystem reports an owner, a directory of another account; a new target
gets an ACL with one entry for its owner where the filesystem offers ACLs; and a target whose
access cannot be limited to its owner is reported once with the WARN line
`persistence/backup-permissions-unenforced`. Choose a target whose ACL admits only the service
account. With `-Djcustos.persistence.storage.strictPermissions=true` such a target is refused
instead of reported.

The two halves of a pair are each consistent in themselves but are taken one after the other: a
change that touches both at the same moment - a user created in the application storage and given
a role in the framework storage - may be in one half of the backup and not yet in the other. Take
the backup at a quiet time, or use the offline backup, when the halves have to agree to the last
write.

**A failed pair backup is incomplete - discard it.** The halves are written into one target one
after the other. Once the target holds anything of the backup, every failure - of the first half
as of the second: an I/O error such as a full disk, a refused sub-directory, the pair closed
meanwhile - leaves what was written in the target: it is no longer empty, and it would open as a
pair with one half missing or only partly written - a fresh, empty framework storage (no roles,
no revocations, no bootstrap state) next to the users, for instance. `backupTo` then throws
`IllegalStateException` `persistence/storage-pair-backup-incomplete` with the cause and logs the
same code at ERROR. A failure before anything was written - a target that is refused or not empty,
a closed pair - is thrown as it is, and the target is left as it was. jCustos deletes nothing on
your behalf: remove that target and repeat the backup into a new directory. Never restore a target
whose backup call did not return normally.

**The marker of an unfinished backup.** While a pair backup runs, its target carries the
owner-only file `.jcustos-backup-in-progress`. It is removed only after both halves were written
and the target was verified to be still owner-only. A target that keeps it is an unfinished
backup: `JCustosStorageFactory.openAt` refuses it, and so does every jCustos storage opened at a
directory holding it, with `persistence/storage-pair-backup-incomplete` - before anything is
created in it. A scheduled job that logs the failure and carries on therefore cannot leave a
directory behind that a later restore opens as a pair. With the default layout the marker is
written before the first half. With a layout that places a half at the target itself (`"."`, for
instance the V00.70 layout `new StorageLayout(".", "users")`), Eclipse Store needs the target
empty for that half, so the marker follows it - right after it, or after its failure once it has
written something. Only a process that ends abruptly during that first half leaves such a target
without the marker. Do not remove the marker to make a target open; discard the target.

**Do not close the pair while a backup runs.** The pair is checked to be open before the first
half and again before the second. The framework half runs under the lock of the framework
storage; the application half is exported by Eclipse Store directly, without a jCustos lock. A
`close()` that races with that export makes Eclipse Store refuse the export of a shut-down
manager - the storages are not damaged, the backup fails as an incomplete one. Let a running
backup finish before the application shuts down.

### Scheduling

jCustos does not schedule backups. Call `backupTo` from the application - a scheduled executor, an
administrative endpoint behind `admin:*` permissions, a shutdown hook - and rotate old backup
directories yourself. Copy the finished backup to another machine or medium: a backup on the same
disk is lost with it. Encrypt it on the way if it leaves the host; the backup holds session
handles, token hashes and password hashes.

## Offline backup: copy while stopped

When the application is stopped, the storage directories are plain directories:

1. Stop the application. The storage releases the lock of its directory (`.jcustos.lock`) on
   close. Never copy a running storage with a file copy - the copy may catch a half-written
   transaction; use `backupTo` for that.
2. Copy the whole parent directory of the pair (or each storage directory, a user directory in a
   storage of its own included), preserving owner and modes, for instance
   `cp -a /var/lib/myapp /var/backups/myapp-2026-12-11` or
   `tar --preserve-permissions -cf ...` as the service user.
3. Start the application again.

The copy may include the lock file `.jcustos.lock`; it carries no state and is taken over by the
next open. Do not copy hard links into the backup (`cp -l`, `rsync --link-dest` against the live
directory): a storage file with a second name is refused when the storage is opened (SB84).

## Restore

A backup is a complete storage directory. Restoring it means opening it:

```java
// in place of the live directory, after the application was stopped and the backup copied there
try (var storage = EclipseStoreJCustosStorage.openAt(liveDirectory)) { ... }

// or directly at the backup - for a check, or to run on it
try (var pair = JCustosStorageFactory.openAt(backupDirectory, layout)) { ... }
```

1. Stop the application.
2. Move the damaged storage aside (do not delete it before the restore has been checked).
3. Copy the backup to the storage path as the service user, owner and modes preserved, or point
   the configuration at the backup directory.
4. Start the application. Every open checks the directory and the storage files: owner-only,
   owned by the process user, no symbolic links, one link per file (SB84). A backup written by
   `backupTo` of the same user passes these checks; a copy that was made by another user, or with
   open modes in a directory others can write, is refused - restore it with the right owner and
   modes instead of loosening anything. With a pair layout that puts one half at the parent
   itself (`new StorageLayout(".", "users")` or `new StorageLayout("fw", ".")`), the parent is
   that storage directory and is checked as one (RF01): restore it owner-only as well.
5. Check the restored state, then remove the damaged copy.

The storage files are written owner-only from their first byte, including the data files Eclipse
Store adds while it runs (SL201, since 00.87.00). A copy or an archive of a storage made with
another tool keeps that only when it preserves the modes: use `cp -p`, `rsync -p` or `tar -p`.

A backup can be opened while the storage it was taken from keeps running: each storage takes the
lock of its own directory. This is the way to check a backup without touching production.

Use a backup with the release that wrote it or a later one. Opening a backup with a newer release
may move it to that release's layout (for instance the storage layout of 00.84.00); releases
before that cannot read it afterwards. The enterprise event storage changed its layout in 00.87.00
(SC027): its first open by 00.87.00 moves the data into the new layout, and 00.86 and earlier
cannot open it afterwards. Take a `backupTo` of every storage before such an upgrade - it is the
only way back to the earlier release.

### What a restore takes back

A restored storage is the state of the moment of the backup. Everything written later is gone:
sessions and tokens issued since are unknown (users sign in again), revocations made since are
undone - **a token revoked after the backup is valid again** until it expires - and role changes
made since are reverted. After a restore, revoke what was revoked since the backup again, and end
the sessions of the subjects concerned (logout of all sessions) before the application is opened
to users again.

## Checklist

- Back up the pair, not only the framework half - the user directory of the current skills
  lives in the application half.
- If the users live in a storage of their own (`EmbeddedStorage.start`, a `users` directory next
  to the pair - projects generated before 00.74.20, `demo-jcustos-vaadin-hardening`), back that
  storage up as well; no `backupTo` covers it.
- A pair backup that threw (`persistence/storage-pair-backup-incomplete` or any other exception)
  is incomplete: discard the target and repeat into a new directory. A target that still holds
  `.jcustos-backup-in-progress` is an unfinished backup; `openAt` refuses it.
- Targets: outside the storage, new and empty, owned by the service user, below a directory only
  it can write.
- Keep backups on another machine or medium, encrypted when they leave the host.
- Check a backup now and then by opening it beside the running application.
- After a restore, re-apply revocations made since the backup.
