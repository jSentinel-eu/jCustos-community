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
 * Test fixture: matching "Secured" wrapper of {@link FixtureSourceType}. Since 00.84.30
 * (SB44) it carries the marker of jCustos-processor and declares the guarded method, as a
 * generated wrapper does.
 */
@GeneratedByProxyBuilder(
    processor = "eu.jsentinel.jcustos.processor.SecuredAnnotationProcessor",
    sourceClass = "eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureSourceType")
public final class FixtureSourceTypeSecured extends FixtureSourceType {

  @Override
  public void doWork() {
    super.doWork();
  }
}
