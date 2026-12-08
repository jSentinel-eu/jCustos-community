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
package eu.jsentinel.jcustos.dx.diagnostics.fixture;

import com.svenruppert.proxybuilder.annotations.GeneratedByProxyBuilder;

/**
 * Test fixture (SB44): the wrapper of {@link FixtureNamedSource} under a {@code @ProxyName}
 * - a valid marker, so the {@code <Source>Secured} naming convention does not apply.
 */
@GeneratedByProxyBuilder(
    processor = "eu.jsentinel.jcustos.processor.SecuredAnnotationProcessor",
    sourceClass = "eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureNamedSource")
public final class FixtureNamedGuard extends FixtureNamedSource {

  @Override
  public void run() {
    super.run();
  }
}
