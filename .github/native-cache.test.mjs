import {strict as assert} from 'node:assert';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';

// Exercise the real Gradle task, Cargo and packaged binary, including configuration reuse.
function build(level) {
    const env = {...process.env};
    if (level === undefined) delete env.CARGO_PROFILE_RELEASE_OPT_LEVEL;
    else env.CARGO_PROFILE_RELEASE_OPT_LEVEL = level;
    const args = ['--configuration-cache', '--console=plain', ':argonlane-native:packageNatives'];
    if (env.CARGO_NET_OFFLINE === 'true') args.unshift('--offline');
    const win = process.platform === 'win32';
    const output = execFileSync(win ? 'cmd.exe' : 'bash',
        [...(win ? ['/d', '/c', 'gradlew.bat'] : ['./gradlew']), ...args], {env, encoding: 'utf8'});
    const base = 'argonlane-native/build/bundle/META-INF/argonlane/';
    const [path, expected] = readFileSync(base + 'digests', 'utf8').trim().split('=');
    const digest = createHash('sha256').update(readFileSync(base + path)).digest('hex');
    assert.equal(digest, expected);
    assert.deepEqual(readFileSync(base + path), readFileSync('argonlane-native/build/cargo/remapped/release/' + path.split('/').at(-1)));
    return {digest, output};
}

test('Cargo sees changed, repeated and removed profile settings on cached builds', () => {
    const first = build('1');
    const changed = build('2');
    assert.notEqual(changed.digest, first.digest);
    const repeated = build('2');
    assert.match(repeated.output, /Configuration cache entry reused/);
    assert.equal(repeated.digest, changed.digest);
    assert.notEqual(build().digest, changed.digest);
});

test('remapped builds follow mapping and helper changes even with a warm Cargo cache', t => {
    const root = mkdtempSync(join(tmpdir(), 'argonlane remap '));
    t.after(() => rmSync(root, {recursive: true, force: true}));
    const cwd = join(root, 'fixture');
    mkdirSync(join(cwd, 'src'), {recursive: true});
    // A dependency-free crate embeds an absolute file!() marker independently of
    // optimizer decisions in RustCrypto or paths in the installed standard library.
    writeFileSync(join(cwd, 'Cargo.toml'), `[package]
name = "argonlane"
version = "0.0.0"
edition = "2024"
[lib]
crate-type = ["cdylib"]
`);
    writeFileSync(join(cwd, 'src/lib.rs'), 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/origin.rs"));');
    writeFileSync(join(cwd, 'src/origin.rs'), '#[unsafe(no_mangle)] pub extern "C" fn origin() -> *const u8 { file!().as_ptr() }');
    execFileSync('cargo', ['generate-lockfile', '--offline'], {cwd});

    const tool = join(root, 'native_build.rs');
    const driver = join(root, process.platform === 'win32' ? 'driver.exe' : 'driver');
    const source = readFileSync('argonlane-native/tools/native_build.rs', 'utf8');
    writeFileSync(join(root, 'apple_sdk.rs'), readFileSync('argonlane-native/tools/apple_sdk.rs'));
    writeFileSync(join(root, 'llvm.rs'), readFileSync('argonlane-native/tools/llvm.rs'));
    function compile(code) {
        writeFileSync(tool, code);
        const llvm = process.platform === 'win32' ? ['-Clinker=lld-link', '-Clink-arg=/Brepro']
            : ['-Clinker=clang', '-Clink-arg=-fuse-ld=lld'];
        execFileSync('rustc', ['--edition=2024', ...llvm, tool, '-o', driver]);
    }
    const library = process.platform === 'win32' ? 'argonlane.dll'
        : process.platform === 'darwin' ? 'libargonlane.dylib' : 'libargonlane.so';
    const shared = join(root, 'shared');
    const initial = join(root, 'cargo-home');
    mkdirSync(initial);
    function run(home, expected, target = shared) {
        const env = {...process.env, CARGO_HOME: home, CARGO_TARGET_DIR: target, CARGO_NET_OFFLINE: 'true'};
        execFileSync(driver, ['build'], {cwd, env});
        const bytes = readFileSync(join(target, 'remapped', 'release', library));
        const image = bytes.toString('latin1').replaceAll('\\', '/');
        assert.ok(image.includes('/__argonlane/' + expected + '/src/origin.rs'), 'Unexpected remapping for ' + expected);
        return createHash('sha256').update(bytes).digest('hex');
    }

    compile(source);
    const original = run(initial, 'source/fixture');
    assert.equal(run(initial, 'source/fixture'), original);
    const remapped = run(cwd, 'cargo');
    assert.notEqual(remapped, original);
    assert.equal(run(initial, 'source/fixture'), original);
    compile(source.replaceAll('/__argonlane/cargo', '/__argonlane/revised'));
    assert.notEqual(run(cwd, 'revised'), remapped);
    assert.equal(run(cwd, 'revised'), run(cwd, 'revised', join(root, 'fresh')));
});
