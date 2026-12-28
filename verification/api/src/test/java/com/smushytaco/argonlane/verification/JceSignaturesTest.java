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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Exercises the release tool in a child JVM with disposable local trust anchors only. */
@NullMarked
class JceSignaturesTest {
    private static final String PASSWORD = "disposable-fixture";

    private static ProcessBuilder tool(Path dir, String name, String... arguments) {
        var suffix = System.getProperty("os.name").startsWith("Windows") ? ".exe" : "";
        var command = new ArrayList<String>();
        command.add(Path.of(System.getProperty("java.home"), "bin", name + suffix).toString());
        command.addAll(List.of(arguments));
        var process = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true);
        process.environment().put("ARGONLANE_JCE_PASSWORD", PASSWORD);
        return process;
    }

    private static void run(ProcessBuilder builder, boolean success) throws Exception {
        var process = builder.start();
        process.getOutputStream().close();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(success, process.waitFor() == 0, output);
    }

    private static void keytool(Path dir, String... arguments) throws Exception {
        var builder = tool(dir, "keytool", arguments);
        builder.command().addAll(List.of("-keystore", "fixture.p12", "-storetype", "PKCS12",
                "-storepass:env", "ARGONLANE_JCE_PASSWORD", "-noprompt"));
        run(builder, true);
    }

    private static void createStore(Path dir) throws Exception {
        for (String alias : List.of("anchor", "unrelated")) {
            keytool(dir, "-genkeypair", "-alias", alias, "-keyalg", "EC", "-dname", "CN=" + alias,
                    "-ext", "bc:c", "-ext", "ku=keyCertSign", "-validity", "365");
            keytool(dir, "-exportcert", "-alias", alias, "-file", "root.cer");
            keytool(dir, "-importcert", "-alias", alias + "-ca", "-file", "root.cer");
        }
        for (String alias : List.of("expected", "other")) {
            keytool(dir, "-genkeypair", "-alias", alias, "-keyalg", "EC", "-dname", "CN=" + alias);
            keytool(dir, "-certreq", "-alias", alias, "-file", "leaf.csr");
            keytool(dir, "-gencert", "-alias", "anchor", "-infile", "leaf.csr", "-outfile", "leaf.cer",
                    "-ext", "ku=digitalSignature", "-ext", "eku=codeSigning", "-validity", "240");
            keytool(dir, "-importcert", "-alias", alias, "-file", "leaf.cer");
        }
    }

    private static void check(Path dir, String action, String alias, String trust, boolean success) throws Exception {
        var classes = Path.of(JceSignatures.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var builder = tool(dir, "java", "-cp", classes.toString(), JceSignatures.class.getName(), action, "provider.jar");
        builder.environment().put("ARGONLANE_JCE_KEYSTORE", dir.resolve("fixture.p12").toString());
        builder.environment().put("ARGONLANE_JCE_ALIAS", alias);
        builder.environment().put("ARGONLANE_JCE_CA_ALIAS", trust);
        run(builder, success);
    }

    @Test
    void acceptsOnlyFullySignedPayloadsFromTheConfiguredIdentityAndRoot(@TempDir Path dir) throws Exception {
        createStore(dir);
        try (var out = new JarOutputStream(Files.newOutputStream(dir.resolve("provider.jar")))) {
            out.putNextEntry(new JarEntry("com/smushytaco/argonlane/jca/ArgonLaneProvider.class"));
            out.write(1);
            out.closeEntry();
        }
        check(dir, "verify", "expected", "anchor-ca", false);
        check(dir, "sign", "expected", "anchor-ca", true);
        check(dir, "verify", "expected", "anchor-ca", true);
        check(dir, "verify", "other", "anchor-ca", false);
        check(dir, "verify", "expected", "unrelated-ca", false);
        Files.writeString(dir.resolve("unsigned.txt"), "added after signing");
        run(tool(dir, "jar", "--update", "--file", "provider.jar", "unsigned.txt"), true);
        check(dir, "verify", "expected", "anchor-ca", false);
    }
}
