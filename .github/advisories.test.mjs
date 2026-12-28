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

import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import assert from 'node:assert/strict';

test('release attestation requires a successful advisory scan from this workflow', () => {
    const workflow = readFileSync('.github/workflows/build.yml', 'utf8');
    assert.match(workflow, /  advisories:\s+uses: \.\/\.github\/workflows\/advisories\.yml/);
    const job = workflow.split('  attest:')[1].split(/\n  \S/)[0];
    assert.match(job, /needs: \[[^\]]*\badvisories\b/);
    assert.match(job, /if: needs\.advisories\.result == 'success' &&/);
    const scanner = readFileSync('.github/workflows/advisories.yml', 'utf8');
    assert.match(scanner, /\n  workflow_call:/);
    assert.match(scanner, /\n  schedule:/);
    assert.match(scanner, /run: node \.github\/advisories\.mjs/);
});

function scan(scenario) {
    // Run in a fresh process so a failed scan cannot affect the next test's exit status.
    const source = `
        import fs from 'node:fs';
        import {syncBuiltinESMExports} from 'node:module';
        const mode = process.argv[1];
        const read = fs.readFileSync;
        fs.readFileSync = (path, ...args) => {
            if (mode === 'versions' && path === 'build/advisories/maven.txt')
                return read(path, ...args).trimEnd() + '\\nexample:fixture:1\\nexample:fixture:2\\n';
            if (path === 'build/advisories/maven.txt') {
                if (mode === 'missing') throw new Error('Missing console graph');
                if (mode === 'empty') return '';
                if (mode === 'truncated') return 'test:partial:1';
            }
            const data = read(path, ...args);
            if (path !== 'build/advisories/manifest.json') return data;
            const manifest = JSON.parse(data);
            if (mode === 'versions') {
                manifest.inventories.find(it => it.path === 'build/advisories/maven.txt').count += 2;
                manifest.jars['fixture-1.jar'] = 'example:fixture:1';
                manifest.jars['fixture-2.jar'] = 'example:fixture:2';
            }
            if (mode === 'unscanned') manifest.jars['extra.jar'] = 'example:untracked:1';
            if (mode === 'partialManifest') manifest.inventories = manifest.inventories.slice(0, 1);
            return JSON.stringify(manifest);
        };
        syncBuiltinESMExports();
        let hasConsole = false;
        globalThis.fetch = async (_, request) => {
            const {queries} = JSON.parse(request.body);
            const results = queries.map(() => ({}));
            hasConsole ||= queries.some(q => q.package.name === 'org.junit.platform:junit-platform-console');
            if (mode === 'malformed') results[0] = [];
            if (mode === 'null') results[0] = null;
            if (mode === 'string') results[0] = 'ok';
            if (mode === 'invalidList') results[0].vulns = {};
            if (mode === 'invalidAdvisory') results[0].vulns = [{}];
            if (mode === 'unknown') results[0] = {error: 'unexpected'};
            if (process.argv[1] === "short") results.pop();
            if (process.argv[1] === "vulnerable") results[0].vulns = [{id: "TEST-ONLY"}];
            if (process.argv[1] === "partial") results[0].next_page_token = "more";
            return {ok: process.argv[1] !== "offline", status: 503, json: async () => ({results})};
        };
        await import("./.github/advisories.mjs");
        if (!hasConsole) throw new Error("Console omitted from advisory requests");
    `;
    return spawnSync(process.execPath, ['--input-type=module', '-e', source, scenario], {encoding: 'utf8'});
}

test('two scanned versions of one staged dependency cannot share the platform classpath', () => {
    const result = scan('versions');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Conflicting platform test versions for example:fixture/);
});

test('clean inventories pass and unresolved or vulnerable scans fail', () => {
    const clean = scan('clean');
    assert.equal(clean.status, 0, clean.stderr);
    for (const scenario of ['short', 'partial', 'offline', 'vulnerable', 'malformed', 'null', 'string',
            'invalidList', 'invalidAdvisory', 'unknown', 'missing', 'empty', 'truncated', 'unscanned', 'partialManifest']) {
        const result = scan(scenario);
        assert.equal(result.status, 1, scenario);
        if (scenario === 'vulnerable') assert.match(result.stderr, /TEST-ONLY/);
    }
});
