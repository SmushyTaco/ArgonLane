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
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

// The guides use inline links and ATX headings. Ignore sample code in both.
function parseMarkdown(text) {
    const headings = new Set();
    const links = [];
    let fence;
    for (const [index, line] of text.split(/\r?\n/).entries()) {
        const marker = line.match(/^\s*(`{3,}|~{3,})/);
        if (fence) {
            if (line.trim().startsWith(fence) && /^(`+|~+)$/.test(line.trim())) fence = undefined;
            continue;
        }
        if (marker) {
            fence = marker[1];
            continue;
        }
        const heading = line.match(/^#{1,6}\s+(.+)/);
        if (heading) {
            const slug = heading[1].trim().toLowerCase().replace(/[^\p{L}\p{N}_ -]/gu, '').replaceAll(' ', '-');
            let id = slug;
            for (let i = 1; headings.has(id); i++) id = slug + '-' + i;
            headings.add(id);
        }
        const prose = line.replace(/`[^`]*`/g, '');
        for (const match of prose.matchAll(/\]\(([^)\s]+)\)/g)) {
            if (!/^(?:[a-z][\w+.-]*:|\/\/)/i.test(match[1])) {
                links.push({ url: match[1], line: index + 1 });
            }
        }
    }
    return { headings, links, fence };
}

test('Markdown parsing ignores code and external URLs and numbers duplicate headings', () => {
    const sample = [
        '## Argon2 v1.0', '## Argon2 v1.0', '~~~java', '[skip](missing.md)', '~~~',
        '`[skip](example.md)` [API](docs/API.md#quick-start) [web](https://example.com)',
    ];
    const { headings, links } = parseMarkdown(sample.join('\n'));
    assert.deepEqual([...headings], ['argon2-v10', 'argon2-v10-1']);
    assert.deepEqual(links, [{ url: 'docs/API.md#quick-start', line: 6 }]);
});

test('all local documentation links and fragments resolve', () => {
    const pages = new Map();
    for (const dir of ['', 'docs', 'examples', ...readdirSync(root, { withFileTypes: true })
        .filter(entry => entry.isDirectory() && /^argonlane(?:-|$)/.test(entry.name)).map(entry => entry.name)]) {
        for (const name of readdirSync(join(root, dir)).filter(name => name.endsWith('.md'))) {
            const path = join(root, dir, name);
            pages.set(path, parseMarkdown(readFileSync(path, 'utf8')));
        }
    }
    const errors = [];
    for (const [file, { links, fence }] of pages) {
        const source = relative(root, file);
        if (fence) errors.push(source + ' has an unclosed code fence');
        for (const { url, line } of links) {
            const [path, fragment] = url.split('#');
            const target = path ? resolve(dirname(file), decodeURIComponent(path)) : file;
            if (!existsSync(target) || (fragment && target.endsWith('.md')
                    && !pages.get(target)?.headings.has(decodeURIComponent(fragment)))) {
                errors.push(source + ':' + line + ' -> ' + url);
            }
        }
    }
    assert.deepEqual(errors, []);
});

test('the API index links to every guide', () => {
    const docs = join(root, 'docs');
    const { links } = parseMarkdown(readFileSync(join(docs, 'API.md'), 'utf8'));
    for (const name of readdirSync(docs).filter(name => name.endsWith('.md') && name !== 'API.md')) {
        assert.ok(links.some(({ url }) => url === name), 'Missing guide: ' + name);
    }
});

test('the examples guide links to every Java and Kotlin example', () => {
    const examples = join(root, 'examples');
    const { links } = parseMarkdown(readFileSync(join(examples, 'README.md'), 'utf8'));
    for (const language of ['java', 'kotlin']) {
        const directory = 'src/main/' + language + '/example';
        for (const file of readdirSync(join(examples, directory)).filter(name => /Example\.(java|kt)$/.test(name))) {
            assert.ok(links.some(({ url }) => url === directory + '/' + file), 'Missing example: ' + file);
        }
    }
});
