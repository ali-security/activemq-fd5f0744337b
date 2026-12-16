/**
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

import java.io.IOException;

/**
 * A {@link FactoryFinder.ObjectFactory} that validates the service path before
 * handing it to the wrapped object factory.
 *
 * Every {@link FactoryFinder} appends the requested key to its service
 * directory and passes the result to the object factory, which loads the
 * properties file found there and instantiates the class it names. A key
 * containing relative ".." sections or backslashes could therefore select a
 * properties file outside of the service directory. This factory rejects such
 * paths, so the lookups done through any FactoryFinder in this JVM (transport,
 * wire format and discovery agent factories, ...) can not escape their
 * service directory.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-33227">CVE-2026-33227</a>
 */
public class ValidatingObjectFactory implements FactoryFinder.ObjectFactory {

    // compared by name, the default factory is a protected class of activemq-client
    static final String DEFAULT_OBJECT_FACTORY_CLASS = "org.apache.activemq.util.FactoryFinder$StandaloneObjectFactory";

    private final FactoryFinder.ObjectFactory delegate;

    public ValidatingObjectFactory(FactoryFinder.ObjectFactory delegate) {
        if (delegate == null) {
            throw new IllegalArgumentException("delegate may not be null");
        }
        this.delegate = delegate;
    }

    /**
     * Wraps the FactoryFinder object factory when it is still the default one.
     * Calling this again does not wrap it twice, and a custom object factory
     * (for example the OSGi Activator) is left in place.
     */
    public static synchronized void install() {
        FactoryFinder.ObjectFactory current = FactoryFinder.getObjectFactory();
        if (current != null && DEFAULT_OBJECT_FACTORY_CLASS.equals(current.getClass().getName())) {
            FactoryFinder.setObjectFactory(new ValidatingObjectFactory(current));
        }
    }

    @Override
    public Object create(String path) throws IllegalAccessException, InstantiationException, IOException, ClassNotFoundException {
        validatePath(path);
        return delegate.create(path);
    }

    public FactoryFinder.ObjectFactory getDelegate() {
        return delegate;
    }

    /**
     * Rejects service paths containing backslashes or relative ".." sections,
     * which would allow a FactoryFinder key to escape its service directory.
     */
    static void validatePath(String path) throws InstantiationException {
        if (path == null) {
            return;
        }
        if (path.indexOf('\\') >= 0) {
            throw new InstantiationException("Provided key may not contain path separators");
        }
        for (String segment : path.split("/")) {
            if ("..".equals(segment)) {
                throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
            }
        }
    }
}
