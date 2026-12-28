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

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.jca.Argon2KeySpec;
import com.smushytaco.argonlane.jca.ArgonLaneProvider;
import com.smushytaco.argonlane.password.PasswordBuffers;

import javax.crypto.KDF;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/** Derives an AES key using an explicit JCA provider. */
public final class JcaExample {
    private JcaExample() {}

    /**
     * Generates a fresh salt and checks the derived key type and size.
     *
     * @throws GeneralSecurityException if key derivation fails
     */
    static void main() throws GeneralSecurityException {
        var salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        var password = "example".toCharArray();
        try {
            var derived = key(password, salt);
            var encoded = derived.getEncoded();
            if (encoded == null) throw new AssertionError("Expected an encodable key");
            try {
                if (!"AES".equals(derived.getAlgorithm()) || encoded.length != 32) {
                    throw new AssertionError("Expected an AES-256 key");
                }
            } finally {
                PasswordBuffers.wipe(encoded);
            }
        } finally {
            PasswordBuffers.wipe(password);
        }
    }

    /**
     * Derives an AES key from caller inputs. Store the salt and cost parameters with ciphertext.
     *
     * @param password caller-owned password
     * @param salt random salt
     * @return derived key
     * @throws GeneralSecurityException if the provider cannot derive the key
     */
    public static SecretKey key(char[] password, byte[] salt) throws GeneralSecurityException {
        try (var spec = Argon2KeySpec.of(password, salt, Argon2Parameters.rfc9106LowMemory(), 32)) {
            return KDF.getInstance("Argon2id", new ArgonLaneProvider()).deriveKey("AES", spec);
        }
    }
}
