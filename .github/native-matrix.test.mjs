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

import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {test} from 'node:test';

const targets = ['windows', 'linux', 'linux-musl', 'macos', 'freebsd']
    .flatMap(os => ['x64', 'arm64'].map(cpu => os + '-' + cpu));

test('every published native target has a build job and a packaged JVM test', () => {
    const workflow = readFileSync('.github/workflows/build.yml', 'utf8');
    const section = (start, end) => workflow.split('\n  ' + start + ':')[1].split('\n  ' + end + ':')[0];
    for (const jobs of [section('native', 'assemble'), section('jvm', 'native-image')]) {
        const actual = Array.from(jobs.matchAll(/target: ([\w-]+)/g), m => m[1]);
        assert.deepEqual(actual.sort(), targets.toSorted());
    }
});

test('manifest requires matching libraries and reports for both Linux ABIs', t => {
    const cwd = mkdtempSync(join(tmpdir(), 'argonlane-targets-'));
    t.after(() => rmSync(cwd, {recursive: true, force: true}));
    const bundle = join(cwd, 'native-bundle');
    const tool = resolve('argonlane-native/tools/native_build.mjs');
    const run = mode => execFileSync(process.execPath, [tool, mode], {cwd, stdio: 'pipe'});
    for (const id of targets) {
        const path = join(bundle, id);
        const name = id.startsWith('windows-') ? 'argonlane.dll' :
            id.startsWith('macos-') ? 'libargonlane.dylib' : 'libargonlane.so';
        mkdirSync(path, {recursive: true});
        writeFileSync(join(path, name), id);
        writeFileSync(join(path, 'rustc.txt'), id);
    }
    run('manifest');
    run('verify');
    writeFileSync(join(bundle, 'linux-musl-arm64', 'libargonlane.so'), 'changed');
    assert.throws(() => run('verify'));
    renameSync(join(bundle, 'linux-musl-x64'), join(bundle, 'unknown-x64'));
    assert.throws(() => run('manifest'));
});
