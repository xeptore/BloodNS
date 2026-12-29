import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = realpathSync(fileURLToPath(new URL('..', import.meta.url)));
const publicPath = join(root, 'release-key.txt');
const curve = 'brainpoolP512r1';

function publicCoordinates(key) {
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== curve) {
        throw new Error('Expected a brainpoolP512r1 key.');
    }
    // SPKI ends in the uncompressed EC point, 0x04 followed by 64-byte X and Y.
    const spki = key.export({ type: 'spki', format: 'der' });
    if (spki.at(-129) !== 4) throw new Error('Expected an uncompressed public key.');
    return spki.subarray(-128).toString('base64');
}

function generate(path) {
    const privatePath = join(realpathSync(dirname(path)), basename(path));
    const location = relative(root, privatePath);
    if (!location.startsWith('..' + sep) && !isAbsolute(location)) {
        throw new Error('Choose a private key location outside the repository.');
    }
    if (existsSync(publicPath)) throw new Error('release-key.txt already exists.');
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
    const coordinates = publicCoordinates(publicKey);
    const secret = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    writeFileSync(privatePath, secret, { flag: 'wx', mode: 0o600 });
    writeFileSync(publicPath, coordinates, { flag: 'wx' });
}

function signRelease(version) {
    const parts = version.split('.');
    if (parts.length !== 3 || parts.some(p => !/^(0|[1-9]\d{0,4})$/.test(p) || Number(p) > 65535)) {
        throw new Error('Invalid release version.');
    }
    const dist = join(root, 'dist');
    const exe = readFileSync(join(dist, 'BloodNS.exe'));
    if (!exe.length || exe.length > 64 * 1024 * 1024) throw new Error('Invalid executable size.');
    const digest = createHash('sha512').update(exe).digest('hex');
    const manifest = Buffer.from(version + '\n' + digest + '\n', 'ascii');
    const key = createPrivateKey({
        key: Buffer.from(process.env.BLOODNS_SIGNING_KEY, 'base64'),
        type: 'pkcs8',
        format: 'der'
    });
    if (publicCoordinates(createPublicKey(key)) !== readFileSync(publicPath, 'utf8').trim()) {
        throw new Error('Signing key does not match release-key.txt.');
    }
    const signature = sign('sha512', manifest, { key, dsaEncoding: 'ieee-p1363' });
    if (signature.length !== 128) throw new Error('Expected a 128-byte ECDSA signature.');
    writeFileSync(join(dist, 'manifest.txt'), manifest);
    writeFileSync(join(dist, 'manifest.sig'), signature);
}

const [action, value] = process.argv.slice(2);
if (action === 'generate' && value) generate(value);
else if (action === 'sign' && value) signRelease(value);
else throw new Error('Expected generate <private-path> or sign <version>.');
