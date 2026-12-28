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

package com.smushytaco.argonlane.jca;

import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.exception.Argon2Exception;
import org.jspecify.annotations.Nullable;

import javax.crypto.KDFParameters;
import javax.crypto.KDFSpi;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactorySpi;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Optional provider. Pass directly to JCA to avoid changing global provider order.
 * {@link #getVersionStr()} returns the ArgonLane release version, independent of the
 * Argon2 revision selected for a derivation.
 */
public final class ArgonLaneProvider extends Provider {
    /** Registers Argon2d, Argon2i and Argon2id for both supported services. */
    public ArgonLaneProvider() {
        super("ArgonLane", ProviderVersion.VALUE, "Argon2 password-based key derivation");
        for (var a : Algorithm.values()) {
            putService(new Entry(this, "KDF", a));
            putService(new Entry(this, "SecretKeyFactory", a));
        }
    }

    /** Returns the canonical name shared by both services and their generated keys. */
    private static String serviceName(Algorithm algorithm) {
        return "Argon2" + algorithm.phcName().substring("argon2".length());
    }

    private static final class Entry extends Service {
        private final Algorithm algorithm;

        Entry(Provider provider, String type, Algorithm algorithm) {
            super(
                    provider,
                    type,
                    serviceName(algorithm),
                    type.equals("KDF") ? Derivation.class.getName() : Factory.class.getName(),
                    List.of(),
                    Map.of());
            this.algorithm = algorithm;
        }

        @Override
        public Object newInstance(@Nullable Object params) throws NoSuchAlgorithmException {
            if (params != null)
                throw new NoSuchAlgorithmException("Pass Argon2KeySpec during derivation");
            try {
                return getType().equals("KDF") ? new Derivation(algorithm) : new Factory(algorithm);
            } catch (InvalidAlgorithmParameterException e) {
                throw new NoSuchAlgorithmException(e);
            }
        }
    }

    private static final class Derivation extends KDFSpi {
        private final Algorithm algorithm;

        Derivation(Algorithm algorithm) throws InvalidAlgorithmParameterException {
            super(null);
            this.algorithm = algorithm;
        }

        @Override
        protected @Nullable KDFParameters engineGetParameters() {
            return null;
        }

        private Argon2KeySpec spec(AlgorithmParameterSpec spec)
                throws InvalidAlgorithmParameterException {
            if (!(spec instanceof Argon2KeySpec input) || input.algorithm() != algorithm)
                throw new InvalidAlgorithmParameterException("Expected matching Argon2KeySpec");
            return input;
        }

        @Override
        protected byte[] engineDeriveData(AlgorithmParameterSpec spec)
                throws InvalidAlgorithmParameterException {
            return derive(spec, Argon2KeySpec::derive);
        }

        @Override
        protected SecretKey engineDeriveKey(String name, AlgorithmParameterSpec spec)
                throws InvalidAlgorithmParameterException, NoSuchAlgorithmException {
            if (name.isBlank()) throw new NoSuchAlgorithmException("Blank key algorithm");
            return derive(spec, input -> input.derive(name));
        }

        private <T> T derive(AlgorithmParameterSpec parameters,
                Function<Argon2KeySpec, T> operation)
                throws InvalidAlgorithmParameterException {
            try {
                return operation.apply(spec(parameters));
            } catch (IllegalArgumentException | IllegalStateException invalid) {
                throw new InvalidAlgorithmParameterException("Invalid Argon2 derivation parameters", invalid);
            } catch (Argon2Exception failure) {
                throw new ProviderException("Argon2 execution failed", failure);
            }
        }
    }

    private static final class Factory extends SecretKeyFactorySpi {
        private final Algorithm algorithm;

        Factory(Algorithm algorithm) {
            this.algorithm = algorithm;
        }

        @Override
        protected SecretKey engineGenerateSecret(KeySpec spec) throws InvalidKeySpecException {
            if (!(spec instanceof Argon2KeySpec input) || input.algorithm() != algorithm)
                throw new InvalidKeySpecException("Expected matching Argon2KeySpec");
            try {
                return input.derive(serviceName(algorithm));
            } catch (IllegalArgumentException | IllegalStateException invalid) {
                throw new InvalidKeySpecException("Invalid Argon2 specification", invalid);
            } catch (Argon2Exception failure) {
                throw new ProviderException("Argon2 execution failed", failure);
            }
        }

        @Override
        protected KeySpec engineGetKeySpec(SecretKey key, Class<?> type)
                throws InvalidKeySpecException {
            throw new InvalidKeySpecException("Passwords cannot be reconstructed");
        }

        @Override
        protected SecretKey engineTranslateKey(SecretKey key) throws InvalidKeyException {
            throw new InvalidKeyException("Translation unsupported");
        }
    }
}
