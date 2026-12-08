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
 * Test fixture (SB44): a stale generated wrapper of {@link FixtureStaleSource} - it carries
 * the marker of jCustos-processor but declares only {@code read()}, while the index row lists
 * {@code read} and {@code wipe}.
 */
@GeneratedByProxyBuilder(
    processor = "eu.jsentinel.jcustos.processor.SecuredAnnotationProcessor",
    sourceClass = "eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureStaleSource")
public final class FixtureStaleSourceSecured extends FixtureStaleSource {

  @Override
  public String read() {
    return super.read();
  }
}
