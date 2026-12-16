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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.apache.activemq.broker.BrokerFactoryHandler;
import org.apache.activemq.broker.region.group.MessageGroupMapFactory;
import org.apache.activemq.transport.LogWriter;
import org.apache.activemq.transport.TransportFactory;
import org.apache.activemq.transport.discovery.DiscoveryAgentFactory;
import org.apache.activemq.util.FactoryFinderPathTraversalTest.TraversalTarget;
import org.apache.activemq.wireformat.WireFormatFactory;
import org.junit.Test;

public class FactoryFinderSupportTest {

    private static final String TRANSPORT_FACTORY_PATH = "META-INF/services/org/apache/activemq/transport/";
    private static final String WIREFORMAT_FACTORY_PATH = "META-INF/services/org/apache/activemq/wireformat/";

    // Test path traversal attempts will throw an error
    @Test
    public void testPathTraversal() throws Exception {
        try {
            FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "../../tcp");
            fail("should have failed instantiation");
        } catch (InstantiationException e) {
            assertEquals("Provided key may not contain path separators",
                    e.getMessage());
        }
    }

    // Test path traversal attempts will throw an error
    @Test
    public void testPathTraversal2() throws Exception {
        try {
            FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "..");
            fail("should have failed instantiation");
        } catch (InstantiationException e) {
            assertEquals("Provided key escapes the FactoryFinder configured directory",
                    e.getMessage());
        }
    }

    @Test
    public void testPathTraversal3() throws Exception {
        // test backslashes as well
        try {
            FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "..\\..\\tcp");
            fail("should have failed instantiation");
        } catch (InstantiationException e) {
            assertEquals("Provided key may not contain path separators",
                    e.getMessage());
        }
    }

    @Test
    public void testAbsolutePath() throws Exception {
        try {
            FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "/etc/passwd");
            fail("should have failed instantiation");
        } catch (InstantiationException e) {
            assertEquals("Provided key may not contain path separators",
                    e.getMessage());
        }
    }

    @Test
    public void testValidKeys() throws Exception {
        FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "tcp");
        FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "nio+ssl");
        FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "auto+nio+ssl");
        FactoryFinderSupport.validateKey("META-INF/services/org/apache/activemq/groups/", "cached");
        FactoryFinderSupport.validateKey("META-INF/services/org/apache/activemq/broker/", "xbean");
        // a key may contain dots as long as it does not walk up the directory
        FactoryFinderSupport.validateKey(TRANSPORT_FACTORY_PATH, "..tcp");
    }

    @Test
    public void testBackslashBasePath() throws Exception {
        // Forward slashes are usually used but this test uses backslashes to
        // test that a valid key is still accepted
        String backslashPath = TRANSPORT_FACTORY_PATH.replace("/", "\\");
        FactoryFinderSupport.validateKey(backslashPath, "tcp");
    }

    @Test
    public void testContainsPathSeparators() {
        assertTrue(FactoryFinderSupport.containsPathSeparators("a/b"));
        assertTrue(FactoryFinderSupport.containsPathSeparators("a\\b"));
        assertFalse(FactoryFinderSupport.containsPathSeparators("tcp"));
        assertFalse(FactoryFinderSupport.containsPathSeparators(".."));
    }

    // A service file inside of the directory that names a class of the wrong
    // type is rejected before the class is instantiated
    @Test
    public void testValidateClassWrongTypeRejected() throws Exception {
        final int instances = TraversalTarget.INSTANCES.get();

        assertWrongType(TRANSPORT_FACTORY_PATH, "test-not-a-factory", TransportFactory.class);
        assertWrongType(WIREFORMAT_FACTORY_PATH, "test-not-a-wireformat", WireFormatFactory.class);
        assertWrongType(TRANSPORT_FACTORY_PATH + "discoveryagent/", "test-not-an-agent", DiscoveryAgentFactory.class);
        assertWrongType(TRANSPORT_FACTORY_PATH + "logwriters/", "test-invalid", LogWriter.class);

        assertEquals(instances, TraversalTarget.INSTANCES.get());
    }

    @Test
    public void testValidateClassInvalidKeyRejected() throws Exception {
        final int instances = TraversalTarget.INSTANCES.get();
        try {
            FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH, "../test/traversal-target", TransportFactory.class);
            fail("should have failed");
        } catch (InstantiationException e) {
            assertEquals("Provided key may not contain path separators", e.getMessage());
        }
        try {
            FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH, "..", TransportFactory.class);
            fail("should have failed");
        } catch (InstantiationException e) {
            assertEquals("Provided key escapes the FactoryFinder configured directory", e.getMessage());
        }
        assertEquals(instances, TraversalTarget.INSTANCES.get());
    }

    @Test
    public void testValidateClassValid() throws Exception {
        FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH, "tcp", TransportFactory.class);
        FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH, "vm", TransportFactory.class);
        FactoryFinderSupport.validateClass(WIREFORMAT_FACTORY_PATH, "default", WireFormatFactory.class);
        FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH + "logwriters/", "default", LogWriter.class);
        FactoryFinderSupport.validateClass("META-INF/services/org/apache/activemq/groups/", "cached",
                MessageGroupMapFactory.class);
        FactoryFinderSupport.validateClass("META-INF/services/org/apache/activemq/broker/", "broker",
                BrokerFactoryHandler.class);
    }

    // When the service file can not be located the normal lookup reports it
    @Test
    public void testValidateClassMissingService() throws Exception {
        FactoryFinderSupport.validateClass(TRANSPORT_FACTORY_PATH, "does-not-exist", TransportFactory.class);
    }

    private static void assertWrongType(String path, String key, Class<?> requiredType) throws Exception {
        try {
            FactoryFinderSupport.validateClass(path, key, requiredType);
            fail("should have failed for " + path + key);
        } catch (InstantiationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains(TraversalTarget.class.getName()
                    + " is not assignable to " + requiredType));
        }
    }
}
