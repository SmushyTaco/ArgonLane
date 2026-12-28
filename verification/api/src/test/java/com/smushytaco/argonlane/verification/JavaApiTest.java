/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.smushytaco.argonlane.verification;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.io.StringWriter;
import java.lang.classfile.ClassFile;
import java.lang.module.ModuleDescriptor;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Ensures public qualifier changes are visible even when descriptors are unchanged. */
@NullMarked
class JavaApiTest {
    @NullMarked
    @SuppressWarnings({"unused", "java:S6665"})
    interface Fixture {
        List<@Nullable String> read(String key, @Nullable String fallback);
        private @Nullable String hidden() { return null; }
    }

    @Test
    void distinguishesTypeArgumentsAndParameterPositionsWithoutPrivateLeaks() throws Exception {
        var entries = new TreeSet<String>();
        try (var bytes = Objects.requireNonNull(Fixture.class.getResourceAsStream("JavaApiTest$Fixture.class"))) {
            JavaApi.contracts(entries, "Fixture", ClassFile.of().parse(bytes.readAllBytes()));
        }
        assertTrue(entries.contains("nullness Fixture @NullMarked"));
        assertTrue(entries.stream().anyMatch(s -> s.endsWith("METHOD_FORMAL_PARAMETER:1 @Nullable")));
        assertTrue(entries.stream().anyMatch(s -> s.endsWith("METHOD_RETURN/TYPE_ARGUMENT:0 @Nullable")));
        assertEquals(3, entries.size(), entries::toString);
    }

    @Test
    void moduleContractIncludesServicesAndSortedQualifiedDirectives() {
        var descriptor = ModuleDescriptor.newModule("test.module")
                .opens("test.boot", Set.of("spring.core", "spring.beans"))
                .exports("test.internal", Set.of("test.second", "test.first"))
                .opens("test.publicapi").uses("test.spi.Service").build();
        var output = new StringWriter();
        JavaApi.moduleContracts(descriptor, output);
        assertEquals("""
                opens test.boot to spring.beans,spring.core
                opens test.publicapi
                uses test.spi.Service
                exports test.internal to test.first,test.second
                """, output.toString());
    }
}
