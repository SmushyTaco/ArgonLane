#!/usr/bin/env bash
# Negative checks never execute a publishing task or require a release certificate.
set -euo pipefail
check_refusal() {
    local expected=$1
    shift
    local output
    if output=$(bash ./gradlew --no-configuration-cache --dry-run "$@" 2>&1); then
        echo "Unexpectedly accepted $*" >&2
        exit 1
    fi
    grep -Fq "$expected" <<< "$output" || { echo "$output" >&2; exit 1; }
}
check_refusal 'Choose -PsignJce' -Puniversal publishAggregationToCentralPortal
check_refusal 'Choose only one JCE release mode' -PsignJce -PunsignedJce checkJceReleaseMode
check_refusal 'Use -PsignJce without a value' -PsignJce=false checkJceReleaseMode
bash ./gradlew -PunsignedJce checkJceReleaseMode
bash ./gradlew -PsignJce checkJceReleaseMode
bash ./gradlew -PsignJce --dry-run :argonlane-jca:verifySignedJceProvider
