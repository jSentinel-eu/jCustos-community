/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import org.slf4j.Marker;
import org.slf4j.event.Level;
import org.slf4j.helpers.AbstractLogger;
import org.slf4j.helpers.MessageFormatter;

import java.util.ArrayList;
import java.util.List;

/**
 * Hand-written SLF4J {@link org.slf4j.Logger} test double (no mock framework)
 * that records the final, placeholder-substituted message of every logging
 * call. A copy of the {@code jCustos-core} test double (test classes are not
 * shared between modules); here it asserts the throttled capacity WARN lines of
 * {@link InMemorySessionRegistry} (SC074).
 *
 * <p>Extends {@link AbstractLogger}, which routes every level overload through
 * {@link #handleNormalizedLoggingCall}, so only that one method plus the
 * level predicates need an implementation.
 *
 * <p>SB67: {@link #infoEnabled} switches the {@code INFO} level (and with it
 * {@code DEBUG} and {@code TRACE}) at run time, the way a Logback {@code scan}
 * or a JMX call does; {@link AbstractLogger} then drops {@code info(...)} calls
 * exactly like a real backend. {@code WARN} and {@code ERROR} stay enabled.
 */
class RecordingSlf4jLogger extends AbstractLogger {

  public final List<String> messages = new ArrayList<>();
  public final List<Level> levels = new ArrayList<>();
  /** ER33: the throwable handed to each call, {@code null} where none was. */
  public final List<Throwable> throwables = new ArrayList<>();

  /** SB67: whether {@code INFO} (and the finer levels) are enabled. */
  public volatile boolean infoEnabled = true;

  RecordingSlf4jLogger() {
    this("recording");
  }

  RecordingSlf4jLogger(String name) {
    this.name = name;
  }

  @Override
  protected String getFullyQualifiedCallerName() {
    return RecordingSlf4jLogger.class.getName();
  }

  @Override
  protected void handleNormalizedLoggingCall(Level level, Marker marker,
      String messagePattern, Object[] arguments, Throwable throwable) {
    levels.add(level);
    throwables.add(throwable);
    messages.add(arguments == null || arguments.length == 0
        ? messagePattern
        : MessageFormatter.basicArrayFormat(messagePattern, arguments));
  }

  /** @return the single recorded message, asserting exactly one was logged. */
  public String firstMessage() {
    if (messages.size() != 1) {
      throw new AssertionError("expected exactly one log line, got: " + messages);
    }
    return messages.get(0);
  }

  @Override public boolean isTraceEnabled() { return infoEnabled; }
  @Override public boolean isTraceEnabled(Marker marker) { return infoEnabled; }
  @Override public boolean isDebugEnabled() { return infoEnabled; }
  @Override public boolean isDebugEnabled(Marker marker) { return infoEnabled; }
  @Override public boolean isInfoEnabled() { return infoEnabled; }
  @Override public boolean isInfoEnabled(Marker marker) { return infoEnabled; }
  @Override public boolean isWarnEnabled() { return true; }
  @Override public boolean isWarnEnabled(Marker marker) { return true; }
  @Override public boolean isErrorEnabled() { return true; }
  @Override public boolean isErrorEnabled(Marker marker) { return true; }
}
