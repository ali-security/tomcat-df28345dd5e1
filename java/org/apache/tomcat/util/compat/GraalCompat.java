/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.compat;

import java.io.IOException;

class GraalCompat extends JreCompat {

    private static final boolean GRAAL;

    static {
        boolean result = false;
        try {
            Class<?> nativeImageClazz = Class.forName("org.graalvm.nativeimage.ImageInfo");
            result = Boolean.TRUE.equals(nativeImageClazz.getMethod("inImageCode").invoke(null));
        } catch (ClassNotFoundException e) {
            // Must be Graal
        } catch (ReflectiveOperationException | IllegalArgumentException e) {
            // Should never happen
        }
        GRAAL = result;
    }


    static boolean isSupported() {
        // This property does not exist for a native image
        return GRAAL;
    }


    @Override
    public void disableCachingForJarUrlConnections() throws IOException {
    }


    /*
     * Seal: whether the canonical file name cache exists, and how it is
     * disabled, depends on the Java version the native image was built with,
     * not on Graal. Upstream selects JreCompat by Java version only (it has no
     * GraalCompat from 9.0.42), so a native image built on Java 21 or later
     * reports the cache as removed. Delegate to the class for the Java version
     * so that a writable DirResourceSet is treated as upstream treats it.
     */
    @Override
    public boolean isCanonCachesDisabled() {
        return CanonCachesCompatHolder.INSTANCE.isCanonCachesDisabled();
    }


    @Override
    public boolean disableCanonCaches() {
        return CanonCachesCompatHolder.INSTANCE.disableCanonCaches();
    }


    private static class CanonCachesCompatHolder {
        private static final JreCompat INSTANCE = Jre12Compat.isSupported() ? new Jre12Compat() : new JreCompat();
    }


}
