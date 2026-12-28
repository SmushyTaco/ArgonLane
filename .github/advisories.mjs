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

const coordinates = new Map();
function include(ecosystem, name, version) {
    if (!name || !version) throw new Error("Incomplete dependency coordinate");
    coordinates.set(`${ecosystem}:${name}:${version}`, {package: {ecosystem, name}, version});
}

const {inventories, jars} = JSON.parse(readFileSync('build/advisories/manifest.json', 'utf8'));
if (!Array.isArray(inventories) || !inventories.length || !jars || typeof jars !== 'object' ||
        Array.isArray(jars) || !Object.keys(jars).length) throw new Error('Invalid advisory manifest');
const seen = new Set();
const modules = new Set();
let consoleGraph = false;
for (const {path, graphs, count} of inventories) {
    if (!/^(?:[\w-]+\/)*build\/advisories\/maven\.txt$/.test(path) || seen.has(path) ||
            !Array.isArray(graphs) || !graphs.length || !Number.isSafeInteger(count) || count < 1)
        throw new Error('Invalid inventory declaration: ' + path);
    seen.add(path);
    if (path === 'build/advisories/maven.txt' && graphs.includes('testConsole')) consoleGraph = true;
    const lines = readFileSync(path, 'utf8').split(/\r?\n/).filter(Boolean);
    if (new Set(lines).size !== count || lines.length !== count)
        throw new Error('Incomplete inventory: ' + path);
    for (const line of lines) {
        if (!/^[^:\s]+:[^:\s]+:[^:\s]+$/.test(line)) throw new Error('Invalid Maven coordinate in ' + path);
        const [group, artifact, version] = line.split(':');
        modules.add(line);
        include('Maven', group + ':' + artifact, version);
    }
}
if (!consoleGraph || seen.size < 2) throw new Error('Both console and project inventories are required');
const staged = new Map();
for (const [file, coordinate] of Object.entries(jars)) {
    if (!file.endsWith('.jar') || !modules.has(coordinate)) throw new Error('Unscanned artifact: ' + file);
    const module = coordinate.slice(0, coordinate.lastIndexOf(':'));
    if (staged.has(module) && staged.get(module) !== coordinate)
        throw new Error('Conflicting platform test versions for ' + module);
    staged.set(module, coordinate);
}
const maven = coordinates.size;
for (const file of ['build/cargo-metadata.json', 'build/sdk-cargo-metadata.json']) {
    const metadata = JSON.parse(readFileSync(file, 'utf8'));
    let dependencies = 0;
    for (const pkg of metadata.packages) {
        if (pkg.source === null && pkg.id === metadata.resolve.root) continue;
        if (!pkg.source?.startsWith('registry+') || !pkg.source.includes('crates.io'))
            throw new Error('Unknown Rust registry for ' + pkg.name);
        include('crates.io', pkg.name, pkg.version);
        dependencies++;
    }
    if (!dependencies) throw new Error('Missing Rust dependencies in ' + file);
}
if (!maven || coordinates.size === maven) throw new Error('Both dependency inventories are required');
console.info(`Checking ${maven} Maven and ${coordinates.size - maven} Rust versions`);
const entries = [...coordinates.entries()];
for (let i = 0; i < entries.length; i += 500) {
    const batch = entries.slice(i, i + 500);
    const response = await fetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({queries: batch.map(([, query]) => query)}),
        signal: AbortSignal.timeout(60000)
    });
    if (!response.ok) throw new Error('OSV request failed with HTTP ' + response.status);
    const {results} = await response.json();
    if (!Array.isArray(results) || results.length !== batch.length) throw new Error('Incomplete OSV response');
    results.forEach((result, index) => {
        if (!result || typeof result !== 'object' || Array.isArray(result) ||
                ('vulns' in result && !Array.isArray(result.vulns)) ||
                ('next_page_token' in result && typeof result.next_page_token !== 'string') ||
                Object.keys(result).some(key => key !== 'vulns' && key !== 'next_page_token'))
            throw new Error('Malformed OSV result for ' + batch[index][0]);
        for (const advisory of result.vulns ?? []) {
            if (typeof advisory?.id !== 'string' || !advisory.id.trim()) throw new Error('Missing advisory ID');
            console.error(batch[index][0], 'https://osv.dev/vulnerability/' + advisory.id);
            process.exitCode = 1;
        }
        if (result.next_page_token) throw new Error('Additional advisories require review for ' + batch[index][0]);
    });
}
