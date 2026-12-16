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
import java.io.InputStream;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * Validation of the keys used to look up service implementations in a
 * {@link FactoryFinder} (or {@link LogWriterFinder}) directory.
 *
 * The finders append the key to their configured directory, load the
 * properties file found there and instantiate the class it names. A key
 * containing path separators or relative ".." sections could therefore load
 * and instantiate a class named by any properties file on the classpath, so
 * keys are validated before they are used.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-33227">CVE-2026-33227</a>
 */
public final class FactoryFinderSupport {

    private FactoryFinderSupport() {
    }

    /**
     * Validates that the given key only selects a service file inside the
     * given directory.
     *
     * @param path the directory the finder searches for implementations
     * @param key the key that is appended to the directory
     * @throws InstantiationException if the key contains path separators or
     *         escapes the configured directory
     */
    public static void validateKey(final String path, final String key) throws InstantiationException {
        // Validate the key has no path separators
        if (containsPathSeparators(key)) {
            throw new InstantiationException("Provided key may not contain path separators");
        }

        // Normalize the base path with the given key. This
        // will resolve/remove any relative ".." sections of the path.
        // Example: "/dir1/dir2/dir3/../file" becomes "/dir1/dir2/file"
        final Path resolvedPath;
        try {
            resolvedPath = Paths.get(path).resolve(key).normalize();
        } catch (InvalidPathException e) {
            throw new InstantiationException("Provided key is not a valid path: " + e.getMessage());
        }

        // Validate the resolved path is still within the original defined
        // root path and throw an error of it is not.
        if (!resolvedPath.startsWith(path)) {
            throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
        }
    }

    public static boolean containsPathSeparators(String str) {
        // Check for forward and backslash
        return str.contains("/") || str.contains("\\");
    }

    /**
     * Validates the key, then checks that the class named by the service file
     * the key selects is of the required type. The class is loaded without
     * being initialized, so this runs before the finder instantiates it and a
     * service file naming an unrelated class never gets that class created.
     *
     * When the service file or the class can not be located here, this
     * returns and leaves the normal lookup to report the failure.
     *
     * @param path the directory the finder searches for implementations
     * @param key the key that is appended to the directory
     * @param requiredType the type the instantiated class must have
     * @throws InstantiationException if the key is invalid or the class is not
     *         assignable to the required type
     * @throws IOException if the service file can not be read
     */
    public static void validateClass(final String path, final String key, final Class<?> requiredType)
            throws InstantiationException, IOException {
        validateKey(path, key);

        final String resource = path + key;
        Properties properties = loadProperties(Thread.currentThread().getContextClassLoader(), resource);
        if (properties == null) {
            properties = loadProperties(FactoryFinder.class.getClassLoader(), resource);
        }
        if (properties == null) {
            // not found here; the lookup reports the missing factory
            return;
        }
        String className = properties.getProperty("class");
        if (className == null) {
            throw new IOException("Expected property is missing: class");
        }
        className = className.trim();

        // same class loader order as the FactoryFinder lookup
        Class<?> clazz = loadClass(Thread.currentThread().getContextClassLoader(), className);
        if (clazz == null) {
            clazz = loadClass(FactoryFinder.class.getClassLoader(), className);
        }
        if (clazz != null && !requiredType.isAssignableFrom(clazz)) {
            throw new InstantiationException("Class " + clazz + " is not assignable to " + requiredType);
        }
    }

    private static Class<?> loadClass(final ClassLoader loader, final String className) {
        if (loader == null) {
            return null;
        }
        try {
            return Class.forName(className, false, loader);
        } catch (ClassNotFoundException | LinkageError e) {
            // not loadable here; the lookup reports the failure
            return null;
        }
    }

    private static Properties loadProperties(final ClassLoader loader, final String resource) throws IOException {
        if (loader == null) {
            return null;
        }
        InputStream in = loader.getResourceAsStream(resource);
        if (in == null) {
            return null;
        }
        try {
            Properties properties = new Properties();
            properties.load(in);
            return properties;
        } finally {
            in.close();
        }
    }
}
