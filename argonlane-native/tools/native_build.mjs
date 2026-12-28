// CI bootstrap. Use Node's filesystem and digest APIs on all runner operating systems.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {copyFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {strict as assert} from 'node:assert';

const mode = process.argv[2];
const bundle = 'native-bundle';
if (mode === 'manifest' || mode === 'verify') {
    const lines = [];
    for (const directory of readdirSync(bundle).sort()) {
        if (directory === 'SHA256SUMS') continue;
        for (const file of readdirSync(join(bundle, directory)).sort()) {
            const digest = createHash('sha256').update(readFileSync(join(bundle, directory, file))).digest('hex');
            lines.push(digest + '  ' + directory + '/' + file + '\n');
        }
    }
    const expected = [];
    for (const os of ['windows', 'macos', 'linux', 'linux-musl', 'freebsd']) {
        const binary = os === 'windows' ? 'argonlane.dll' : os === 'macos' ? 'libargonlane.dylib' : 'libargonlane.so';
        for (const arch of ['x64', 'arm64']) {
            for (const name of [binary, 'rustc.txt']) expected.push(os + '-' + arch + '/' + name);
        }
    }
    assert.deepEqual(lines.map(line => line.slice(66).trimEnd()).sort(), expected.sort());
    const path = join(bundle, 'SHA256SUMS');
    if (mode === 'manifest') writeFileSync(path, lines.join(''));
    else assert.equal(readFileSync(path, 'utf8'), lines.join(''));
} else {
    const win = process.platform === 'win32';
    const mac = process.platform === 'darwin';
    const symbol = win ? 'windows' : mac ? 'macos' : 'linux';
    const suffix = win ? '.exe' : '';
    const run = (file, ...args) => execFileSync(file, args, {stdio: 'inherit'});
    const channel = readFileSync('gradle/libs.versions.toml', 'utf8').match(/^rust = "([^"]+)"/m)[1];
    run('rustup', 'toolchain', 'install', channel, '--profile', 'minimal');
    process.env.RUSTUP_TOOLCHAIN = channel;
    const version = execFileSync('rustc', ['-vV'], {encoding: 'utf8'});
    const arch = version.match(/^host: (aarch64|x86_64)-/m)?.[1];
    assert.ok(arch);
    const system = symbol === 'linux' && /^host: .*-linux-musl$/m.test(version) ? 'linux-musl' : symbol;
    assert.equal(mode, system + '-' + (arch === 'aarch64' ? 'arm64' : 'x64'));
    if (win) assert.match(version, /-pc-windows-msvc\s/);
    process.chdir('argonlane-native');
    process.env.CARGO_TARGET_DIR = 'target';
    mkdirSync('target', {recursive: true});
    run('clang', '--version');
    run(win ? 'lld-link' : mac ? 'ld64.lld' : 'ld.lld', '--version');
    const flags = win ? ['-Clinker=lld-link', '-Clink-arg=/Brepro'] : ['-Clinker=clang', '-Clink-arg=-fuse-ld=lld'];
    const compile = (out, ...args) => run('rustc', '--edition=2024', ...flags, ...args, 'tools/native_build.rs', '-o', out);
    const tests = join('target', 'helper-tests' + suffix);
    const tool = join('target', 'native_build' + suffix);
    compile(tests, '--test');
    run(tests);
    compile(tool);
    for (const action of ['test-sdk', 'debug-test', 'test', 'build', 'reproduce']) run(tool, action);
    if (mac) {
        const other = arch === 'aarch64' ? 'x86_64' : 'aarch64';
        run('rustup', 'target', 'add', other + '-apple-darwin');
        run(tool, 'build', other + '-apple-darwin');
    }
    const file = win ? 'argonlane.dll' : mac ? 'libargonlane.dylib' : 'libargonlane.so';
    const out = join('..', bundle, mode);
    mkdirSync(out, {recursive: true});
    writeFileSync(join(out, 'rustc.txt'), version);
    copyFileSync(join('target', 'remapped', 'release', file), join(out, file));
}
