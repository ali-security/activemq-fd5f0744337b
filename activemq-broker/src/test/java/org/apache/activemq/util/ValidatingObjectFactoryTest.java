/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.activemq.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.transport.vm.VMTransportFactory;
import org.apache.activemq.util.FactoryFinderPathTraversalTest.TraversalTarget;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Verifies that the {@link ValidatingObjectFactory} the broker installs keeps
 * the keys of every (activemq-client) {@link FactoryFinder} inside of their
 * service directory (CVE-2026-33227).
 *
 * META-INF/services/org/apache/activemq/test/traversal-target is a test
 * resource outside of every service directory naming {@link TraversalTarget},
 * so a successful traversal would instantiate it.
 */
public class ValidatingObjectFactoryTest {

    private static final String TRANSPORT_PATH = "META-INF/services/org/apache/activemq/transport/";
    private static final String TRAVERSAL_KEY = "../test/traversal-target";
    private static final String SEPARATORS_MESSAGE = "Provided key may not contain path separators";
    private static final String ESCAPES_MESSAGE = "Provided key escapes the FactoryFinder configured directory";

    private FactoryFinder.ObjectFactory originalObjectFactory;
    private FactoryFinder.ObjectFactory defaultObjectFactory;
    private int instances;

    @Before
    public void setUp() throws Exception {
        originalObjectFactory = FactoryFinder.getObjectFactory();
        defaultObjectFactory = originalObjectFactory;
        if (defaultObjectFactory instanceof ValidatingObjectFactory) {
            defaultObjectFactory = ((ValidatingObjectFactory) defaultObjectFactory).getDelegate();
        }
        assertEquals(ValidatingObjectFactory.DEFAULT_OBJECT_FACTORY_CLASS, defaultObjectFactory.getClass().getName());

        // Make sure the unvalidated lookup of path + key really resolves the
        // test resource, otherwise the traversal tests would pass without a fix
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        if (loader == null) {
            loader = getClass().getClassLoader();
        }
        assertNotNull("traversal target should be reachable through " + TRANSPORT_PATH + TRAVERSAL_KEY,
                loader.getResource(TRANSPORT_PATH + TRAVERSAL_KEY));
        instances = TraversalTarget.INSTANCES.get();
    }

    @After
    public void tearDown() throws Exception {
        FactoryFinder.setObjectFactory(originalObjectFactory);
        assertEquals("traversal target must never be instantiated", instances, TraversalTarget.INSTANCES.get());
    }

    @Test
    public void testTraversalPathRejected() throws Exception {
        RecordingObjectFactory recording = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(recording);

        assertRejected(factory, TRANSPORT_PATH + TRAVERSAL_KEY, ESCAPES_MESSAGE);
        assertRejected(factory, TRANSPORT_PATH + "..", ESCAPES_MESSAGE);
        assertRejected(factory, TRANSPORT_PATH + "../../tcp", ESCAPES_MESSAGE);
        assertRejected(factory, TRANSPORT_PATH + "..\\test\\traversal-target", SEPARATORS_MESSAGE);
        assertRejected(factory, TRANSPORT_PATH + "tcp\\x", SEPARATORS_MESSAGE);

        // nothing reached the wrapped factory
        assertTrue(recording.paths.isEmpty());
    }

    @Test
    public void testValidPathDelegated() throws Exception {
        RecordingObjectFactory recording = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(recording);
        assertSame(recording, factory.getDelegate());

        factory.create(TRANSPORT_PATH + "vm");
        // a key may contain dots as long as it does not walk up the directory
        factory.create(TRANSPORT_PATH + "..vm");
        assertEquals(2, recording.paths.size());
        assertEquals(TRANSPORT_PATH + "vm", recording.paths.get(0));
        assertEquals(TRANSPORT_PATH + "..vm", recording.paths.get(1));

        // the default factory still creates the real service
        factory = new ValidatingObjectFactory(defaultObjectFactory);
        assertTrue(factory.create(TRANSPORT_PATH + "vm") instanceof VMTransportFactory);
    }

    @Test
    public void testInstallWrapsDefaultOnce() throws Exception {
        FactoryFinder.setObjectFactory(defaultObjectFactory);

        ValidatingObjectFactory.install();
        FactoryFinder.ObjectFactory installed = FactoryFinder.getObjectFactory();
        assertTrue(installed instanceof ValidatingObjectFactory);
        assertSame(defaultObjectFactory, ((ValidatingObjectFactory) installed).getDelegate());

        // idempotent, no double wrapping
        ValidatingObjectFactory.install();
        assertSame(installed, FactoryFinder.getObjectFactory());
    }

    @Test
    public void testInstallKeepsCustomFactory() throws Exception {
        RecordingObjectFactory custom = new RecordingObjectFactory();
        FactoryFinder.setObjectFactory(custom);

        ValidatingObjectFactory.install();
        assertSame(custom, FactoryFinder.getObjectFactory());
    }

    @Test
    public void testBrokerServiceInstalls() throws Exception {
        BrokerService brokerService = new BrokerService();
        brokerService.setPersistent(false);
        brokerService.setUseJmx(false);
        brokerService.setAdvisorySupport(false);
        FactoryFinder.setObjectFactory(defaultObjectFactory);
        try {
            brokerService.start();
            brokerService.waitUntilStarted();
            FactoryFinder.ObjectFactory installed = FactoryFinder.getObjectFactory();
            assertTrue(installed instanceof ValidatingObjectFactory);
            assertSame(defaultObjectFactory, ((ValidatingObjectFactory) installed).getDelegate());
        } finally {
            brokerService.stop();
            brokerService.waitUntilStopped();
        }
    }

    // The lookups of the stock activemq-client FactoryFinder go through the
    // installed object factory, so their keys can not escape the directory
    @Test
    public void testFactoryFinderPathTraversal() throws Exception {
        FactoryFinder.setObjectFactory(defaultObjectFactory);
        ValidatingObjectFactory.install();
        FactoryFinder finder = new FactoryFinder(TRANSPORT_PATH);

        try {
            finder.newInstance(TRAVERSAL_KEY);
            fail("should have failed");
        } catch (InstantiationException e) {
            assertEquals(ESCAPES_MESSAGE, e.getMessage());
        }
        try {
            finder.newInstance("..\\test\\traversal-target");
            fail("should have failed");
        } catch (InstantiationException e) {
            assertEquals(SEPARATORS_MESSAGE, e.getMessage());
        }

        // keys that stay inside of the directory still work
        assertTrue(finder.newInstance("vm") instanceof VMTransportFactory);
    }

    private static void assertRejected(ValidatingObjectFactory factory, String path, String message) throws Exception {
        try {
            factory.create(path);
            fail("should have failed for " + path);
        } catch (InstantiationException e) {
            assertEquals(message, e.getMessage());
        }
    }

    private static class RecordingObjectFactory implements FactoryFinder.ObjectFactory {
        final List<String> paths = new ArrayList<String>();

        @Override
        public Object create(String path) throws IllegalAccessException, InstantiationException, IOException, ClassNotFoundException {
            paths.add(path);
            return new Object();
        }
    }
}
