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

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSigner;
import java.security.KeyStore;
import java.security.cert.*;
import java.util.*;
import java.util.jar.JarFile;

/** Release-only provider signing and verification against a separately trusted CA entry. */
@NullMarked
final class JceSignatures {
    private JceSignatures() {}

    /**
     * Signs if requested, then checks the JAR and its signer. Credentials stay in the environment.
     *
     * @param args action (sign or verify) and provider JAR path
     * @throws Exception if configuration, signing, trust or integrity checks fail
     */
    @SuppressWarnings("java:S1126")
    static void main(String[] args) throws Exception {
        if (args.length != 2 || !Set.of("sign", "verify").contains(args[0]))
            throw new IllegalArgumentException("Expected sign or verify and a provider JAR");
        Path jar = Path.of(args[1]);
        var file = Path.of(required("ARGONLANE_JCE_KEYSTORE"));
        var alias = required("ARGONLANE_JCE_ALIAS");
        var ca = System.getenv().getOrDefault("ARGONLANE_JCE_CA_ALIAS", "jce-ca");
        var password = required("ARGONLANE_JCE_PASSWORD").toCharArray();
        var store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(file)) {
            store.load(input, password);
        } finally {
            Arrays.fill(password, '\0');
        }
        if (!store.isKeyEntry(alias) || !(store.getCertificate(alias) instanceof X509Certificate leaf)
                || !store.isCertificateEntry(ca) || !(store.getCertificate(ca) instanceof X509Certificate root)
                || root.getBasicConstraints() < 0 || leaf.getBasicConstraints() >= 0)
            throw new SecurityException("Expected a signing key and a separate trusted CA certificate");
        root.checkValidity();
        leaf.checkValidity();
        if (args[0].equals("sign")) jarsigner(file, alias, jar, false);
        jarsigner(file, alias, jar, true);
        verify(jar, leaf, root);
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Set " + name);
        return value;
    }

    private static void jarsigner(Path store, String alias, Path jar, boolean verify) throws Exception {
        String tool = System.getProperty("os.name").startsWith("Windows") ? "jarsigner.exe" : "jarsigner";
        var command = new ArrayList<String>();
        command.add(Path.of(System.getProperty("java.home"), "bin", tool).toString());
        if (verify) command.addAll(List.of("-verify", "-strict"));
        command.addAll(List.of("-keystore", store.toString(), "-storetype", "PKCS12",
                "-storepass:env", "ARGONLANE_JCE_PASSWORD", jar.toString(), alias));
        var process = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.INHERIT)
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        process.getOutputStream().close();
        if (process.waitFor() != 0) throw new SecurityException("JCE provider " + (verify ? "verification" : "signing") + " failed");
    }

    /** Requires every payload entry to have exactly the intended signer and trusted certificate path. */
    private static void verify(Path path, X509Certificate expected, X509Certificate root) throws Exception {
        var checked = new HashSet<CodeSigner>();
        try (var jar = new JarFile(path.toFile(), true)) {
            if (jar.getEntry("com/smushytaco/argonlane/jca/ArgonLaneProvider.class") == null)
                throw new SecurityException("JCE provider missing");
            for (var entry : jar.stream().toList()) {
                if (entry.isDirectory() || entry.getName().matches("(?i)META-INF/(MANIFEST[.]MF|[^/]+[.](SF|RSA|DSA|EC))"))
                    continue;
                try (var in = jar.getInputStream(entry)) {
                    in.transferTo(OutputStream.nullOutputStream());
                }
                var signers = entry.getCodeSigners();
                if (signers == null || signers.length != 1) throw new SecurityException("Unexpected JCE signer count");
                if (!checked.add(signers[0])) continue;
                var chain = new ArrayList<>(signers[0].getSignerCertPath().getCertificates());
                if (!expected.equals(chain.getFirst())) throw new SecurityException("Unexpected JCE signing identity");
                if (root.equals(chain.getLast())) chain.removeLast();
                var trust = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
                // Offline packaging validates the chain and validity dates. Revocation requires a separate online check.
                trust.setRevocationEnabled(false);
                var certificates = CertificateFactory.getInstance("X.509").generateCertPath(chain);
                CertPathValidator.getInstance("PKIX").validate(certificates, trust);
            }
        }
    }
}
