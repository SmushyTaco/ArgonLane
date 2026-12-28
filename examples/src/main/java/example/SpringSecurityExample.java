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

package example;

import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Objects;

/** Uses a delegating Spring Security encoder without starting Spring Boot. */
public final class SpringSecurityExample {
    private SpringSecurityExample() {}

    /** Checks prefixed and bare Argon2 hashes and rejects an incorrect password. */
    @SuppressWarnings({"java:S1192", "java:S6437"})
    static void main() {
        var encoder = encoder();
        var stored = Objects.requireNonNull(encoder.encode("example"));
        var prefix = "{argonlane}";
        if (!stored.startsWith(prefix) || !encoder.matches("example", stored)) {
            throw new AssertionError("Expected a matching ArgonLane credential");
        }
        if (!encoder.matches("example", stored.substring(prefix.length()))) {
            throw new AssertionError("Expected a matching bare Argon2 hash");
        }
        if (encoder.matches("incorrect", stored)) throw new AssertionError("Accepted an incorrect password");
    }

    /**
     * Use as a PasswordEncoder bean for mixed legacy and prefixed hashes.
     *
     * @return delegating password encoder
     */
    public static PasswordEncoder encoder() {
        return ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.defaults())
                .springArgon2Aliases()
                .acceptBareArgon2()
                .build();
    }
}
