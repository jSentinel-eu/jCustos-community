/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;

import java.util.List;

/**
 * A real extension for the discovery tests, registered only through a
 * temporary {@code META-INF/services} directory: it reports the mode it saw and
 * refuses {@code PRODUCTION}, the way stage 2 of a licence check would without
 * a licence.
 */
public final class ModeEchoBootstrapExtension implements JCustosBootstrapExtension {

  static final String SAW_PREFIX = "test/extension-saw-";
  static final String REFUSES_CODE = "test/extension-refuses-production";

  @Override
  public Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>> onInstall(
      Context context) {
    if (context.mode() == JCustosBootstrapMode.PRODUCTION) {
      return Result.failure(List.of(new JCustosBootstrapWarning(
          Severity.ERROR, REFUSES_CODE, "refused", "none")));
    }
    return Result.success(List.of(new JCustosBootstrapWarning(
        Severity.INFO, SAW_PREFIX + context.mode(),
        "saw " + context.findings().size() + " findings", "none")));
  }
}
