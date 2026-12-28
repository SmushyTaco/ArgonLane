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

package com.smushytaco.argonlane.memory;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.invoke.MethodType;
import java.lang.reflect.Modifier;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Guards the shared public surface while keeping mutation explicit and snapshots immutable. */
@NullMarked
class MemoryApiParityTest {
    @Test
    void sizeApisDifferOnlyInValueSemanticsAndInPlaceOperations() {
        var immutable = members(MemorySize.class);
        var mutable = members(MutableMemorySize.class);

        // Constants must become factories for mutable finite sizes.
        assertTrue(immutable.remove("field ZERO:MemorySize"));
        assertTrue(immutable.remove("field MAX:MemorySize"));
        assertTrue(mutable.remove("static zero()Self"));
        assertTrue(mutable.remove("static max()Self"));

        // Only immutable values define equality, hashing and natural ordering.
        assertTrue(immutable.remove("equals(Object)boolean"));
        assertTrue(immutable.remove("hashCode()int"));
        assertTrue(immutable.remove("compareTo(MemorySize)int"));
        assertTrue(mutable.remove("clear()Self"));
        assertTrue(mutable.remove("set(MemoryAmount)Self"));
        assertTrue(mutable.remove("set(long,MemoryUnit)Self"));
        assertTrue(mutable.remove("setBytes(long)Self"));

        assertEquals(immutable, mutable);
    }

    @Test
    void settingInterfacesHaveMatchingOperations() {
        assertEquals(members(MemoryBudget.class), members(MutableMemoryBudget.class));
        assertEquals(members(MemoryLockAllowance.class), members(MutableMemoryLockAllowance.class));
        assertEquals(members(MemoryBudgetSetting.class), members(MutableMemoryBudgetSetting.class));
    }

    /** Compares inherited methods as well as factories, without compiler bridges or Object defaults. */
    private static Set<String> members(Class<?> type) {
        var result = new TreeSet<String>();
        for (var field : type.getFields()) {
            result.add("field " + field.getName() + ":" + field.getType().getSimpleName());
        }
        for (var method : type.getMethods()) {
            if (method.isSynthetic() || method.getDeclaringClass() == Object.class) continue;
            var name = method.getName();
            var signature = MethodType.methodType(method.getReturnType(), method.getParameterTypes());
            // Conversions always promise the exact same destination type on both APIs.
            if (method.getReturnType() == type && !name.equals("toImmutable") && !name.equals("toMutable")) {
                signature = signature.changeReturnType(Self.class);
            }
            if (type == MutableMemorySize.class) {
                name = switch (name) {
                    case "add" -> "plus";
                    case "subtract" -> "minus";
                    case "multiply" -> "multipliedBy";
                    case "divide" -> "dividedBy";
                    default -> name;
                };
            }
            var prefix = Modifier.isStatic(method.getModifiers()) ? "static " : "";
            assertTrue(result.add(prefix + name + signature), method::toString);
        }
        return result;
    }

    /** Represents the receiving type in a factory or arithmetic signature. */
    @SuppressWarnings("java:S6665")
    private interface Self {}
}
