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

import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Starts an opt-in application and verifies the packaged Spring Boot starter. */
@SpringBootConfiguration(proxyBeanMethods = false)
@EnableAutoConfiguration
public class BootExample {
    /** Creates the application configuration. */
    public BootExample() {}

    /**
     * Loads the engine from the nested core JAR and performs a password round trip.
     */
    static void main() {
        try (var ctx =
                SpringApplication.run(
                        BootExample.class,
                        "--argonlane.enabled=true",
                        "--argonlane.runtime.worker-threads=automatic",
                        "--argonlane.runtime.workspace-pooling=automatic",
                        "--argonlane.runtime.max-cached-workspaces=automatic",
                        "--argonlane.runtime.workspace-memory-budget=automatic",
                        "--argonlane.runtime.memory-lock-allowance=automatic",
                        "--argonlane.password-encoder.mode=direct",
                        "--spring.main.banner-mode=off")) {
            var encoder = ctx.getBean(PasswordEncoder.class);
            if (!encoder.matches("example", encoder.encode("example"))) throw new AssertionError();
        }
    }
}
