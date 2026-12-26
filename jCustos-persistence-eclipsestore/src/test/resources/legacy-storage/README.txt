Storage directories in the layouts of earlier releases (before JS-SEC-125 in 00.84.00, before SB85 in 00.85.00)
=============================================================================================================

LegacyStorageCompatibilityTest copies these directories to a temporary directory and opens them
with the current code. They prove that a security store written by an earlier release still opens,
keeps every record and works afterwards.

  written-by-00.83.00/
      written with the released artefacts eu.jsentinel:jCustos-core:00.83.00 and
      eu.jsentinel:jCustos-persistence-eclipsestore:00.83.00 (Eclipse Store 4.1.0)

  written-by-00.84.00-before-js-sec-125/
      written with the classes of commit f3af8000 - 00.84.00-SNAPSHOT after JS-SEC-122 and
      JS-SEC-129 (root field refreshTokenInvalidBefore), before the stored layout changed;
      run with the argument "with-revoke-all", so it also carries an "invalid before" mark

  written-by-00.84.00-before-remember-me-marks/
      written with the classes of commit 4ad59859 - 00.84.00-SNAPSHOT in the layout of JS-SEC-125,
      before the table of remember-me "invalid before" marks (JS-SEC-129, exit review XR07) was
      added to EclipseStoreJCustosRoot.Tables; run with the argument "with-revoke-all".
      Opened by RememberMeMarkLayoutCompatibilityTest.

  written-by-00.84.30-rate-limit-lists/
      written with the released artefacts eu.jsentinel:jCustos-core:00.84.30 and
      eu.jsentinel:jCustos-persistence-eclipsestore:00.84.30 (Eclipse Store 4.1.0) by
      RateLimitListFixtureWriter (source next to this file, as .txt): rate-limit buckets whose
      events are one list - the layout of 00.84.00 to 00.84.30, before SB85 stored them in chunks.
      Four keys: 200 admissions under a limit of 200 an hour, three admissions with a block, three
      recorded events (two at one instant), and a block without events.
      Opened by RateLimitChunkLayoutCompatibilityTest. Run like LegacyStorageFixtureWriter below,
      without an argument.

  written-by-00.86.00-remember-me-trail/
      written with the released artefacts eu.jsentinel:jCustos-core:00.86.00 and
      eu.jsentinel:jCustos-persistence-eclipsestore:00.86.00 (Eclipse Store 4.1.0) by
      RememberMeTrailFixtureWriter (source next to this file, as .txt): the trail of a rotated
      remember-me token in the layout before SL020 (00.87.00), whose RotatedToken had two
      components and named no successor; alice's rotated laptop token and its successor, a second
      token of alice and one of bob. The plain tokens are fixed ("fixture-alice-laptop" ...).
      Opened by RememberMeTrailLayoutCompatibilityTest. Run like LegacyStorageFixtureWriter below,
      without an argument.

These were produced by LegacyStorageFixtureWriter (source next to this file, kept as .txt so that it
is not compiled with the tests; it uses the public API only). Synthetic data only.

  javac -cp <core>:<persistence-eclipsestore>:<eclipse-store 4.1.0 jars>:<slf4j> \
        -d out LegacyStorageFixtureWriter.java
  java --add-exports java.base/jdk.internal.misc=ALL-UNNAMED -cp out:<same class path> \
        LegacyStorageFixtureWriter <empty directory> [with-revoke-all]

Do not regenerate these directories with current code: their value is that older code wrote them.
The files are binary; a patch that carries them has to be made with "git diff --binary".

  written-by-00.83.00-credential-records/
      not a security store: an application root - a java.util.ArrayList - holding three
      CredentialRecord rows in the six-component shape before JS-SEC-161, written with
      eu.jsentinel:jCustos-core:00.83.00 by LegacyCredentialRecordFixtureWriter (source next to
      this file, as .txt). It stands for an application that keeps credential rows in its own
      Eclipse-Store root. Opened by LegacyCredentialRecordCompatibilityTest.
