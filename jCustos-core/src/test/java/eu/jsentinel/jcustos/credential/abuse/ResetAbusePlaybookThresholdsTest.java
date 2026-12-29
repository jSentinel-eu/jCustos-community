/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC183 (CWE-799, CWE-1059): the reset-abuse playbook names the thresholds of
 * {@link AbuseLimitsPolicy#defaults()} and what a delay does. Until 00.87.00 its triage named "a
 * burst of 5 requests for the same account within 60 minutes" as the default threshold - the
 * number of the {@code LOGIN} limit - and did not say that the services with
 * {@code withAbuseDetection(...)} let a delay pass. The thresholds are read from the policy, so
 * the test follows a change of the defaults.
 */
@DisplayName("SC183 - the reset-abuse playbook names the shipped thresholds")
class ResetAbusePlaybookThresholdsTest {

  private static final Path PLAYBOOK =
      Path.of("../docs/security/credentials/playbooks/reset-abuse.md");

  private static String playbook() throws IOException {
    // one line per paragraph is not guaranteed: compare with single spaces
    return Files.readString(PLAYBOOK, StandardCharsets.UTF_8).replaceAll("\\s+", " ");
  }

  private static String section(String text, String heading) {
    int start = text.indexOf(heading);
    assertTrue(start >= 0, "the playbook has the section " + heading);
    int end = text.indexOf(" ### ", start + heading.length());
    return end < 0 ? text.substring(start) : text.substring(start, end);
  }

  private static AbuseLimitsPolicy.Limit limit(AbuseDimension dimension) {
    return AbuseLimitsPolicy.defaults().limit(AbuseAttemptType.RESET_REQUEST, dimension)
        .orElseThrow();
  }

  private static String ordinal(int n) {
    int lastTwo = n % 100;
    String suffix = lastTwo >= 11 && lastTwo <= 13 ? "th" : switch (n % 10) {
      case 1 -> "st";
      case 2 -> "nd";
      case 3 -> "rd";
      default -> "th";
    };
    return n + suffix;
  }

  @Test
  @DisplayName("the triage no longer names five requests as the default threshold")
  void noLoginThresholdInTheTriage() throws IOException {
    assertFalse(playbook().contains("A burst of 5 requests"));
  }

  @Test
  @DisplayName("step 1 names the request at which the throttle delays and blocks, per account and per address")
  void triageNamesTheOrdinals() throws IOException {
    String confirm = section(playbook(), "### 1. Confirm the signal");
    for (AbuseDimension dimension
        : new AbuseDimension[] {AbuseDimension.USERNAME, AbuseDimension.CLIENT_ADDRESS}) {
      AbuseLimitsPolicy.Limit limit = limit(dimension);
      for (int threshold : new int[] {limit.delayAt(), limit.blockAt()}) {
        assertTrue(confirm.contains(ordinal(threshold + 1)) && confirm.contains(
            "` " + threshold + ")"), dimension + ": " + ordinal(threshold + 1) + " / "
            + threshold);
      }
    }
  }

  @Test
  @DisplayName("steps 2 and 2a name the pairs of thresholds and say that a delay refuses (SC183)")
  void throttleSectionsNameTheDelayRefusal() throws IOException {
    String text = playbook();
    AbuseLimitsPolicy.Limit user = limit(AbuseDimension.USERNAME);
    AbuseLimitsPolicy.Limit address = limit(AbuseDimension.CLIENT_ADDRESS);
    String throttle = section(text, "### 2. Throttle");
    String lifecycle = section(text, "### 2a. The account-lifecycle services");
    assertTrue(lifecycle.contains(user.delayAt() + " / " + user.blockAt() + " per account"));
    assertTrue(lifecycle.contains(address.delayAt() + " / " + address.blockAt()
        + " per client address"));
    for (String section : new String[] {throttle, lifecycle}) {
      assertTrue(section.contains("SC183"), section);
      assertTrue(section.contains("refuse"), section);
    }
    assertTrue(throttle.contains("refuses a delayed request like a blocked one"));
  }
}
