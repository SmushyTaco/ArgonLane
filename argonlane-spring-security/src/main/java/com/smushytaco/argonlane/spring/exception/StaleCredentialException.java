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

package com.smushytaco.argonlane.spring.exception;

import org.springframework.security.authentication.AccountStatusException;

import java.io.Serial;

/**
 * The verified account or credential changed before the conditional migration committed.
 * Spring's provider manager treats this as terminal, so another provider cannot accept
 * the stale attempt. Prompt for a fresh login without exposing the reason to the user.
 */
public final class StaleCredentialException extends AccountStatusException {
    @Serial private static final long serialVersionUID = 1L;

    /** Creates a terminal rejection without user identifiers or credential material. */
    public StaleCredentialException() {
        super("Credentials changed during authentication");
    }
}
