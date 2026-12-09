// Published for review from BrainsResult 0.9.6 (app commit 2a8864a).
// Source of truth: src/main/services/vault/ in the (private) app repository. Do not edit here.
// Vault cryptography (plan 33, step 34.2; 33a sections 4 and 13): fixed vectors
// keep the format stable across versions, and every way of moving or changing
// a ciphertext must fail to open instead of showing the wrong secret.
import { getCiphers, getHashes, randomBytes } from 'node:crypto'
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import * as v from './crypto'

const hex = (h: string): Buffer => Buffer.from(h, 'hex')
const KDF: v.KdfParams = { alg: 'scrypt', log2n: 17, r: 8, p: 1, salt: hex('000102030405060708090a0b0c0d0e0f').toString('base64') }
const COLLECTION = { collectionUid: 'aa'.repeat(16), keyVersion: 1 }
const ITEM = { ...COLLECTION, itemUid: 'bb'.repeat(16) }
const OWNER = { installationId: 'inst-1', userId: 7 }
const ck = hex('22'.repeat(32))

// Frozen 2026-12-07. Changing any of these breaks every existing vault: add a new format version instead.
const VECTORS = {
  masterKey: '1b2946da71f41179e83b99dc33842d15741b87c4121c8c7f3781c1df864fb58b',
  wrapKey: '7e3eff75d9715e80aa93fb1dec98cd2583c62ec7d72aa14aaadb93552c517232',
  localKey: 'cb6b028bc55c1361b66facab267a394b628e91a66c623ed3ea2e1d339519363e',
  publicKey: 'MCowBQYDK2VuAyEAe06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM=',
  fingerprint: '3362 SCV8 EV7B PAQC BA4Z MP0T',
  envelope: 'AURERERERERERERERFj0qP6lJvkK1e7QS8UdJwiW5yq7ABgZnchkMQ==',
  wrapped: 'OKtmS9hvd9fma92a4HkpE6lP2LM6EmACfktGwfSITGcBZmZmZmZmZmZmZmZmYylOdoTNx23AGWm46Z3x/0HavXI8AlTpX9lBS81oqeeWKp4uh0wURDY/lRsJ2Tza',
  itemKey: '226055e269163dc547d4e3a9eeb6d6c6421fa523449ddb3b4db52a254595cff0',
  nameKey: '7a0a80815dcdd957a15f12320dbed77fe71ca75f4460c5b12520f0b71e96d5cd',
  fileKey: 'fb4d07138fc6995322d569a82c26f71edf322115414bcf7fa83522c53640800c',
  recovery: 'BRV-008J-4CT4-ANK7-F24S-NAXW-SQFE-ZY7J'
}

// Frozen 2026-12-09 (plan 35, step 36.2): key files and collection settings.
const KEY_FILE_SECRET = hex('99'.repeat(32))
const KEY_FILE_VECTORS = {
  id: '8HFD-HNZN-F08H-J251-GCRR-P83Q',
  text: 'BrainsResult vault key file\nversion: 1\nid: 8HFD-HNZN-F08H-J251-GCRR-P83Q\nkey: mZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZk=\ncheck: 5d76d3c8\n',
  wrapKey: '49b56407e33539bebf49e7faab56cbec5c66ad01dced0c8a69ad6b63bf9ed7b7',
  privateKey: 'AXd3d3d3d3d3d3d3dxe2b3voNM3bXZiybqrMYb1JJb+/sA5bZCMnbDTosDZF3pn0PJy7cDpzx1/a9uUGc33V+Wxx0IUdR2DSTqHp26w=',
  settingsKey: '5615891d37943f60fb95c6f0a7c2a814010cbb48b0641d75c0ddf0a9e4930a77'
}
const WITH_FILE: v.KdfParams = { ...KDF, factors: [{ kind: 'keyfile', id: KEY_FILE_VECTORS.id }] }

describe('fixed vectors', () => {
  it('derives the master key and its subkeys', async () => {
    const mk = await v.deriveMasterKey('correct horse battery staple', KDF)
    expect(mk.toString('hex')).toBe(VECTORS.masterKey)
    const { wrapKey, localKey } = v.masterSubkeys(mk)
    expect(wrapKey.toString('hex')).toBe(VECTORS.wrapKey)
    expect(localKey.toString('hex')).toBe(VECTORS.localKey)
    // The password is normalized (NFC): a composed and a decomposed "é" give the same key.
    expect((await v.deriveMasterKey('café password', KDF)).equals(await v.deriveMasterKey('café password', KDF))).toBe(true)
  })

  it('matches the X25519 vector of RFC 7748', () => {
    const alice = v.personKeysFromRaw(hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'))
    expect(Buffer.from(alice.publicKey, 'base64').subarray(12).toString('hex')).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
  })

  it('keeps keys, envelopes, wraps and codes stable', () => {
    const alice = v.personKeysFromRaw(hex('11'.repeat(32)))
    expect(alice.publicKey).toBe(VECTORS.publicKey)
    expect(v.publicKeyOf(alice.privateKey)).toBe(VECTORS.publicKey)
    expect(v.fingerprint(alice.publicKey)).toBe(VECTORS.fingerprint)
    const env = v.sealWithNonce(hex('33'.repeat(32)), Buffer.from('hello vault'), 'BRV1|test', hex('44'.repeat(12)))
    expect(env.toString('base64')).toBe(VECTORS.envelope)
    expect(v.open(hex('33'.repeat(32)), env, 'BRV1|test').toString()).toBe('hello vault')
    const wrapped = v.wrapCollectionKeyWith(ck, alice.publicKey, COLLECTION, 7, hex('55'.repeat(32)), hex('66'.repeat(12)))
    expect(wrapped).toBe(VECTORS.wrapped)
    expect(v.unwrapCollectionKey(VECTORS.wrapped, alice.privateKey, COLLECTION, 7).equals(ck)).toBe(true)
    expect(v.itemKey(ck, ITEM.itemUid).toString('hex')).toBe(VECTORS.itemKey)
    expect(v.nameKey(ck).toString('hex')).toBe(VECTORS.nameKey)
    expect(v.fileKey(ck, ITEM.itemUid).toString('hex')).toBe(VECTORS.fileKey)
    expect(v.formatRecoveryCode(hex('00112233445566778899aabbccddeeff'))).toBe(VECTORS.recovery)
  })

  it('keeps the key file format, the combined wrap key and its private key envelope stable (36.2)', async () => {
    expect(v.keyFileId(KEY_FILE_SECRET)).toBe(KEY_FILE_VECTORS.id)
    expect(v.formatKeyFile(KEY_FILE_SECRET)).toBe(KEY_FILE_VECTORS.text)
    const mk = await v.deriveMasterKey('correct horse battery staple', KDF)
    const { wrapKey, localKey } = v.masterSubkeys(mk, KEY_FILE_SECRET)
    expect(wrapKey.toString('hex')).toBe(KEY_FILE_VECTORS.wrapKey)
    // The local key doesn't depend on the key file; without one, the wrap key is the 0.9.5 one.
    expect(localKey.toString('hex')).toBe(VECTORS.localKey)
    expect(v.masterSubkeys(mk).wrapKey.toString('hex')).toBe(VECTORS.wrapKey)
    expect((await v.deriveWrapKey('correct horse battery staple', KDF, null)).toString('hex')).toBe(VECTORS.wrapKey)
    expect((await v.deriveWrapKey('correct horse battery staple', WITH_FILE, KEY_FILE_SECRET)).toString('hex')).toBe(KEY_FILE_VECTORS.wrapKey)
    expect(v.aadFor.privateKey(OWNER)).toBe('BRV1|private|inst-1|7')
    expect(v.aadFor.privateKey(OWNER, WITH_FILE.factors)).toBe('BRV1|private|inst-1|7|keyfile')
    const alice = v.personKeysFromRaw(hex('11'.repeat(32)))
    const env = v.sealWithNonce(wrapKey, alice.privateKey, v.aadFor.privateKey(OWNER, WITH_FILE.factors), hex('77'.repeat(12)))
    expect(env.toString('base64')).toBe(KEY_FILE_VECTORS.privateKey)
    expect(v.openPrivateKey(KEY_FILE_VECTORS.privateKey, wrapKey, OWNER, WITH_FILE.factors).equals(alice.privateKey)).toBe(true)
    expect(v.settingsKey(ck).toString('hex')).toBe(KEY_FILE_VECTORS.settingsKey)
  })
})

describe('key files (36.2)', () => {
  it('makes, reads and forgives Windows line ends, a BOM and trailing spaces', () => {
    const made = v.newKeyFile()
    expect(made.secret).toHaveLength(32)
    expect(made.id).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){5}$/)
    expect(made.text).not.toContain(made.secret.toString('hex'))
    const read = v.parseKeyFile(Buffer.from(made.text))
    expect(read.secret.equals(made.secret)).toBe(true)
    expect(read.id).toBe(made.id)
    const notepad = '\uFEFF' + made.text.replace(/\n/g, '  \r\n') + '\r\n'
    expect(v.parseKeyFile(notepad).id).toBe(made.id)
    // A lower-case id or check (typed again by hand) still reads.
    expect(v.parseKeyFile(KEY_FILE_VECTORS.text.replace(KEY_FILE_VECTORS.id, KEY_FILE_VECTORS.id.toLowerCase()).replace('5d76d3c8', '5D76D3C8')).id).toBe(KEY_FILE_VECTORS.id)
  })

  it('refuses other files, damaged ones and newer versions without showing key material', () => {
    const reason = (content: string | Buffer): string => {
      try {
        v.parseKeyFile(content)
        return 'read'
      } catch (e) {
        expect(e).toBeInstanceOf(v.KeyFileError)
        expect((e as Error).message).not.toContain('mZmZ')
        return (e as v.KeyFileError).reason
      }
    }
    const good = KEY_FILE_VECTORS.text
    expect(reason('')).toBe('not-key-file')
    expect(reason(randomBytes(64))).toBe('not-key-file')
    expect(reason(Buffer.alloc(v.KEY_FILE_MAX_BYTES + 1, 0x41))).toBe('not-key-file')
    expect(reason(good.replace('version: 1', 'version: 2'))).toBe('newer')
    expect(reason(good.replace('version: 1', 'version: x'))).toBe('damaged')
    expect(reason(good.replace('check: 5d76d3c8', 'check: 5d76d3c9'))).toBe('damaged')
    expect(reason(good.replace('mZmZmZmZ', 'mZmZmZmY'))).toBe('damaged')
    expect(reason(good.replace(KEY_FILE_VECTORS.id, '8HFD-HNZN-F08H-J251-GCRR-P83R'))).toBe('damaged')
    expect(reason(good.replace('key: mZmZ', 'key: AAAA'))).toBe('damaged')
    expect(reason(good + 'extra: 1\n')).toBe('damaged')
    expect(reason(good.split('\n').slice(0, 4).join('\n'))).toBe('damaged')
    expect(reason(good.replace('id: ', 'id:'))).toBe('damaged')
  })

  it('needs the key file the settings name, and refuses others before running scrypt', async () => {
    await expect(v.deriveWrapKey('correct horse battery staple', WITH_FILE, null)).rejects.toMatchObject({ reason: 'needed' })
    const other = v.newKeyFile()
    const started = Date.now()
    await expect(v.deriveWrapKey('correct horse battery staple', WITH_FILE, other.secret)).rejects.toMatchObject({ reason: 'wrong' })
    expect(Date.now() - started).toBeLessThan(100)
    // A key file the settings don't ask for changes nothing.
    expect((await v.deriveWrapKey('correct horse battery staple', KDF, other.secret)).toString('hex')).toBe(VECTORS.wrapKey)
  })

  it('fails closed: removing the factor from the settings, or using only the password, opens nothing', async () => {
    const person = v.generatePersonKeys()
    const file = v.newKeyFile()
    const kdf = v.newKdfParams(17, [{ kind: 'keyfile', id: file.id }])
    const wrapKey = await v.deriveWrapKey('a long master password', kdf, file.secret)
    const sealed = v.sealPrivateKey(person.privateKey, wrapKey, OWNER, v.factorsOf(kdf))
    expect(v.openPrivateKey(sealed, wrapKey, OWNER, v.factorsOf(kdf)).equals(person.privateKey)).toBe(true)
    // Someone deletes `factors` from vault_keys.kdf: the app derives without the file.
    const stripped = v.checkKdfParams({ ...kdf, factors: undefined })
    const passwordOnly = await v.deriveWrapKey('a long master password', stripped, null)
    expect(() => v.openPrivateKey(sealed, passwordOnly, OWNER, v.factorsOf(stripped))).toThrow(expect.objectContaining({ kind: 'auth' }))
    // Even with the right wrap key, the envelope names its factor.
    expect(() => v.openPrivateKey(sealed, wrapKey, OWNER)).toThrow(expect.objectContaining({ kind: 'auth' }))
    // Right file, wrong password.
    const wrongPassword = await v.deriveWrapKey('a wrong master password', kdf, file.secret)
    expect(() => v.openPrivateKey(sealed, wrongPassword, OWNER, v.factorsOf(kdf))).toThrow(expect.objectContaining({ kind: 'auth' }))
  })

  it('reads factors strictly: unknown kinds and malformed ids are refused, never skipped', () => {
    expect(v.checkKdfParams(WITH_FILE).factors).toEqual(WITH_FILE.factors)
    expect(v.checkKdfParams({ ...KDF, factors: [] })).not.toHaveProperty('factors')
    expect(v.checkKdfParams(KDF)).not.toHaveProperty('factors')
    expect(() => v.checkKdfParams({ ...KDF, factors: [{ kind: 'hardware', id: 'x' }] })).toThrow(/newer version/)
    for (const factors of [{}, 'keyfile', [null], [{ kind: 'keyfile' }], [{ kind: 'keyfile', id: 'short' }], [WITH_FILE.factors![0], WITH_FILE.factors![0]]]) {
      expect(() => v.checkKdfParams({ ...KDF, factors })).toThrow(v.VaultCryptoError)
    }
    expect(() => v.aadFor.privateKey(OWNER, [{ kind: 'keyfile', id: 'bad' }])).toThrow(v.VaultCryptoError)
  })
})

describe('key strength (36.2)', () => {
  it('offers Standard to Maximum for new seals and still reads older settings', async () => {
    expect(v.KDF_STRENGTHS).toEqual([17, 18, 19, 20])
    for (const log2n of v.KDF_STRENGTHS) expect(v.newKdfParams(log2n)).toMatchObject({ alg: 'scrypt', log2n, r: 8, p: 1 })
    for (const log2n of [15, 16, 21]) expect(() => v.newKdfParams(log2n)).toThrow(v.VaultCryptoError)
    expect(v.checkKdfParams({ ...KDF, log2n: 15 }).log2n).toBe(15)
    const strong = v.newKdfParams(18)
    const person = v.generatePersonKeys()
    const wrapKey = await v.deriveWrapKey('a long master password', strong, null)
    const sealed = v.sealPrivateKey(person.privateKey, wrapKey, OWNER)
    expect(v.openPrivateKey(sealed, await v.deriveWrapKey('a long master password', strong, null), OWNER).equals(person.privateKey)).toBe(true)
    // A different strength is a different key.
    expect((await v.deriveWrapKey('a long master password', { ...strong, log2n: 17 }, null)).equals(wrapKey)).toBe(false)
  })

  it('keeps export files free of factors', async () => {
    await expect(v.deriveExportKey('export password', WITH_FILE)).rejects.toThrow(v.VaultCryptoError)
  })
})

describe('collection settings (36.5)', () => {
  it('round-trip and refuse another collection, key version or a change', () => {
    const sealed = v.encryptCollectionSettings(ck, COLLECTION, { requireFingerprint: true })
    expect(v.decryptCollectionSettings(ck, COLLECTION, sealed)).toEqual({ requireFingerprint: true })
    expect(() => v.decryptCollectionSettings(ck, { ...COLLECTION, keyVersion: 2 }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptCollectionSettings(ck, { ...COLLECTION, collectionUid: 'cc'.repeat(16) }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptCollectionSettings(hex('23'.repeat(32)), COLLECTION, sealed)).toThrow(v.VaultCryptoError)
    // Sealed with the name key, it doesn't open as settings (separate keys).
    expect(() => v.decryptCollectionSettings(ck, COLLECTION, v.encryptName(ck, COLLECTION, 'x'))).toThrow(v.VaultCryptoError)
  })
})

describe('round trips', () => {
  it('seals and opens the private key with the master password and with the recovery code', async () => {
    const { wrapKey } = v.masterSubkeys(await v.deriveMasterKey('a long master password', KDF))
    const person = v.generatePersonKeys()
    const sealed = v.sealPrivateKey(person.privateKey, wrapKey, OWNER)
    expect(v.openPrivateKey(sealed, wrapKey, OWNER).equals(person.privateKey)).toBe(true)

    const code = v.newRecoveryCode()
    expect(code.text).toMatch(/^BRV(-[0-9A-HJKMNP-TV-Z]{4}){7}$/)
    const rec = v.sealWithRecovery(person.privateKey, code.bytes, OWNER)
    // Typed sloppily: lower case, spaces instead of dashes, no prefix.
    const typed = code.text.slice(4).toLowerCase().replace(/-/g, ' ')
    expect(v.openWithRecovery(rec, v.parseRecoveryCode(typed), OWNER).equals(person.privateKey)).toBe(true)
  })

  it('shares a collection key with several members, each opening only their own wrap', () => {
    const a = v.generatePersonKeys()
    const b = v.generatePersonKeys()
    const key = v.newCollectionKey()
    const ref = { collectionUid: v.newUid(), keyVersion: 3 }
    const forA = v.wrapCollectionKey(key, a.publicKey, ref, 1)
    const forB = v.wrapCollectionKey(key, b.publicKey, ref, 2)
    expect(forA).not.toBe(v.wrapCollectionKey(key, a.publicKey, ref, 1)) // fresh ephemeral key every time
    expect(v.unwrapCollectionKey(forA, a.privateKey, ref, 1).equals(key)).toBe(true)
    expect(v.unwrapCollectionKey(forB, b.privateKey, ref, 2).equals(key)).toBe(true)
    expect(() => v.unwrapCollectionKey(forA, b.privateKey, ref, 1)).toThrow(v.VaultCryptoError)
  })

  it('encrypts items and names, padded to 256 bytes', () => {
    const content = { title: 'Bank', fields: [{ name: 'password', value: 'p@ss🔑' }], notes: 'é' }
    const sealed = v.encryptItem(ck, ITEM, content)
    expect(v.decryptItem(ck, ITEM, sealed)).toEqual(content)
    // Short and slightly longer secrets have the same ciphertext length.
    const len = (s: string) => Buffer.from(v.encryptItem(ck, ITEM, { s }), 'base64').length
    expect(len('a')).toBe(len('a'.repeat(200)))
    expect(len('a'.repeat(300))).toBeGreaterThan(len('a'))
    expect(v.decryptName(ck, COLLECTION, v.encryptName(ck, COLLECTION, 'Servers'))).toBe('Servers')
    for (const n of [0, 1, 251, 252, 253, 1000]) {
      const data = Buffer.alloc(n, 7)
      const padded = v.pad(data)
      expect(padded.length % 256).toBe(0)
      expect(v.unpad(padded).equals(data)).toBe(true)
    }
  })
})

describe('refusals', () => {
  it('refuses a wrong master password', async () => {
    const person = v.generatePersonKeys()
    const right = v.masterSubkeys(await v.deriveMasterKey('right password 1', KDF)).wrapKey
    const wrong = v.masterSubkeys(await v.deriveMasterKey('wrong password 1', KDF)).wrapKey
    const sealed = v.sealPrivateKey(person.privateKey, right, OWNER)
    expect(() => v.openPrivateKey(sealed, wrong, OWNER)).toThrow(expect.objectContaining({ kind: 'auth' }))
    // Sealed for another user or another connection.
    expect(() => v.openPrivateKey(sealed, right, { ...OWNER, userId: 8 })).toThrow(v.VaultCryptoError)
    expect(() => v.openPrivateKey(sealed, right, { ...OWNER, installationId: 'inst-2' })).toThrow(v.VaultCryptoError)
  })

  it('refuses mistyped and wrong recovery codes', () => {
    const person = v.generatePersonKeys()
    const code = v.newRecoveryCode()
    const rec = v.sealWithRecovery(person.privateKey, code.bytes, OWNER)
    // One character changed: caught by the check before trying.
    const chars = code.text.split('')
    const i = 6
    chars[i] = chars[i] === 'A' ? 'B' : 'A'
    expect(() => v.parseRecoveryCode(chars.join(''))).toThrow(v.RecoveryCodeError)
    expect(() => v.parseRecoveryCode(code.text.slice(0, -1))).toThrow(v.RecoveryCodeError)
    expect(() => v.parseRecoveryCode(code.text + 'A')).toThrow(v.RecoveryCodeError)
    expect(() => v.parseRecoveryCode('BRV-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU')).toThrow(v.RecoveryCodeError)
    // A well-formed code of someone else.
    expect(() => v.openWithRecovery(rec, v.newRecoveryCode().bytes, OWNER)).toThrow(expect.objectContaining({ kind: 'auth' }))
    // The O / I / L look-alikes are read as 0 / 1.
    const lookAlike = code.text.replace(/0/g, 'O').replace(/1/g, 'l')
    expect(v.parseRecoveryCode(lookAlike).equals(code.bytes)).toBe(true)
  })

  it('refuses an item moved to another item, collection or key version, or changed', () => {
    const sealed = v.encryptItem(ck, ITEM, { s: 'secret' })
    const other = 'cc'.repeat(16)
    expect(() => v.decryptItem(ck, { ...ITEM, itemUid: other }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(ck, { ...ITEM, collectionUid: other }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(ck, { ...ITEM, keyVersion: 2 }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(ck, { ...ITEM, version: 1 }, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(hex('23'.repeat(32)), ITEM, sealed)).toThrow(v.VaultCryptoError)
    // A history entry opens only as that version.
    const old = v.encryptItem(ck, { ...ITEM, version: 2 }, { s: 'old' })
    expect(v.decryptItem(ck, { ...ITEM, version: 2 }, old)).toEqual({ s: 'old' })
    expect(() => v.decryptItem(ck, { ...ITEM, version: 3 }, old)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(ck, ITEM, old)).toThrow(v.VaultCryptoError)
    // Every byte flipped somewhere: version, nonce, body and tag.
    const bytes = Buffer.from(sealed, 'base64')
    for (const at of [0, 1, 13, bytes.length - 17, bytes.length - 1]) {
      const bad = Buffer.from(bytes)
      bad[at] ^= 1
      expect(() => v.decryptItem(ck, ITEM, bad.toString('base64'))).toThrow(v.VaultCryptoError)
    }
    expect(() => v.decryptItem(ck, ITEM, sealed.slice(0, 20))).toThrow(v.VaultCryptoError)
    expect(() => v.decryptItem(ck, ITEM, 'not base64!')).toThrow(v.VaultCryptoError)
    // A collection name can't be passed off as an item, or the other way round.
    const name = v.encryptName(ck, COLLECTION, 'Servers')
    expect(() => v.decryptItem(ck, ITEM, name)).toThrow(v.VaultCryptoError)
    expect(() => v.decryptName(ck, COLLECTION, sealed)).toThrow(v.VaultCryptoError)
  })

  it('refuses a wrap for another user, collection or key version', () => {
    const a = v.generatePersonKeys()
    const ref = { collectionUid: v.newUid(), keyVersion: 1 }
    const wrapped = v.wrapCollectionKey(ck, a.publicKey, ref, 1)
    expect(() => v.unwrapCollectionKey(wrapped, a.privateKey, ref, 2)).toThrow(v.VaultCryptoError)
    expect(() => v.unwrapCollectionKey(wrapped, a.privateKey, { ...ref, keyVersion: 2 }, 1)).toThrow(v.VaultCryptoError)
    expect(() => v.unwrapCollectionKey(wrapped, a.privateKey, { ...ref, collectionUid: v.newUid() }, 1)).toThrow(v.VaultCryptoError)
    // The ephemeral key swapped for another one.
    const bytes = Buffer.from(wrapped, 'base64')
    bytes[0] ^= 1
    expect(() => v.unwrapCollectionKey(bytes.toString('base64'), a.privateKey, ref, 1)).toThrow(v.VaultCryptoError)
  })

  it('refuses invalid identifiers, keys and key settings', () => {
    expect(() => v.encryptItem(ck, { ...ITEM, itemUid: '1' }, {})).toThrow(v.VaultCryptoError)
    expect(() => v.aadFor.privateKey({ installationId: 'a|b', userId: 1 })).toThrow(v.VaultCryptoError)
    expect(() => v.aadFor.privateKey({ installationId: 'a', userId: -1 })).toThrow(v.VaultCryptoError)
    expect(() => v.seal(Buffer.alloc(16), Buffer.alloc(1), 'x')).toThrow(v.VaultCryptoError)
    expect(() => v.fingerprint(Buffer.alloc(44).toString('base64'))).toThrow(v.VaultCryptoError)
    for (const bad of [null, { ...KDF, alg: 'argon2id' }, { ...KDF, log2n: 30 }, { ...KDF, log2n: 10 }, { ...KDF, r: 1 }, { ...KDF, salt: 'AAAA' }]) {
      expect(() => v.checkKdfParams(bad)).toThrow(v.VaultCryptoError)
    }
    expect(v.newKdfParams()).toMatchObject({ alg: 'scrypt', log2n: 17, r: 8, p: 1 })
  })

  it('wipes buffers', () => {
    const b = Buffer.from('secret')
    v.wipe(b, null, undefined)
    expect(b.every((x) => x === 0)).toBe(true)
  })
})

describe('algorithms (33a section 2)', () => {
  // Checked in Electron 44 on 2026-12-06: BoringSSL has these, but no Argon2 and no ChaCha20-Poly1305.
  const ELECTRON_44 = new Set(['scrypt', 'sha256', 'aes-256-gcm', 'x25519'])

  it('uses only primitives Electron 44 provides', () => {
    for (const alg of v.VAULT_ALGORITHMS) expect(ELECTRON_44.has(alg)).toBe(true)
    expect(getCiphers()).toContain('aes-256-gcm')
    expect(getHashes()).toContain('sha256')
    const source = readFileSync(resolve(__dirname, 'crypto.ts'), 'utf8')
    // Algorithm names appear only as strings in code; the header comment may name the missing ones.
    expect(source).not.toMatch(/['"`](argon2|chacha)/i)
    expect(source).not.toMatch(/create(De)?cipheriv\((?!'aes-256-gcm')/i)
  })
})

describe('files (34.9a)', () => {
  const FILE = 'cc'.repeat(16)
  const OTHER = 'dd'.repeat(16)
  let dir = ''
  const at = (name: string): string => join(dir, name)
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'br-vault-file-'))
  })
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('round-trips empty, exact-chunk and longer files', async () => {
    const key = v.newFileKey()
    for (const size of [0, 1024 * 1024, 2.5 * 1024 * 1024]) {
      const data = randomBytes(size)
      await writeFile(at('plain'), data)
      expect(await v.encryptFileTo(at('plain'), at('sealed'), key, FILE)).toBe(size)
      expect(await v.decryptFileTo(at('sealed'), at('back'), key, FILE)).toBe(size)
      expect(await readFile(at('back'))).toEqual(data)
    }
  })

  it('refuses another file id, a wrong key, cut-off or swapped chunks, and removes the output', async () => {
    const key = v.newFileKey()
    await writeFile(at('plain'), randomBytes(2.5 * 1024 * 1024))
    await v.encryptFileTo(at('plain'), at('sealed'), key, FILE)
    const sealed = await readFile(at('sealed'))
    const fails = async (bytes: Buffer, k = key, uid = FILE): Promise<void> => {
      await writeFile(at('bad'), bytes)
      await expect(v.decryptFileTo(at('bad'), at('out'), k, uid)).rejects.toBeInstanceOf(v.VaultCryptoError)
      await expect(stat(at('out'))).rejects.toThrow()
    }
    await fails(sealed, key, OTHER)
    await fails(sealed, v.newFileKey())
    // Chunk boundaries: magic (8) + length (4) + envelope.
    const first = 8 + 4 + sealed.readUInt32BE(8)
    const second = first + 4 + sealed.readUInt32BE(first)
    await fails(sealed.subarray(0, second)) // the last chunk dropped
    await fails(Buffer.concat([sealed.subarray(0, 8), sealed.subarray(first, second), sealed.subarray(8, first), sealed.subarray(second)])) // reordered
  })

  it('binds a file key and name to its item, file and collection key version', () => {
    const key = v.newFileKey()
    const sealed = v.sealFileMeta(ck, ITEM, FILE, { key, name: 'id-card.png', type: 'png' })
    expect(v.openFileMeta(ck, ITEM, FILE, sealed)).toEqual({ key, name: 'id-card.png', type: 'png' })
    expect(() => v.openFileMeta(ck, ITEM, OTHER, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.openFileMeta(ck, { ...ITEM, itemUid: OTHER }, FILE, sealed)).toThrow(v.VaultCryptoError)
    expect(() => v.openFileMeta(ck, { ...ITEM, keyVersion: ITEM.keyVersion + 1 }, FILE, sealed)).toThrow(v.VaultCryptoError)
  })
})

describe('who vouches for a wrapped key (34.10)', () => {
  it('only the wrapper and the member can make it, and it covers the whole row', () => {
    const ana = v.generatePersonKeys()
    const budi = v.generatePersonKeys()
    const eve = v.generatePersonKeys()
    const ref = { collectionUid: 'ab'.repeat(16), keyVersion: 2, userId: 4, kind: 'shared' }
    const wrapped = v.wrapCollectionKey(v.newCollectionKey(), budi.publicKey, ref, 4)
    const auth = v.authorizeMember(ana.privateKey, budi.publicKey, ref, wrapped)
    expect(v.memberWrapper(auth)).toBe(ana.publicKey)
    expect(v.verifyMember(budi.privateKey, auth, ref, wrapped)).toBe(true)
    // Another row, another member, another kind or version, another wrapped key: refused.
    expect(v.verifyMember(budi.privateKey, auth, { ...ref, userId: 5 }, wrapped)).toBe(false)
    expect(v.verifyMember(budi.privateKey, auth, { ...ref, kind: 'personal' }, wrapped)).toBe(false)
    expect(v.verifyMember(budi.privateKey, auth, { ...ref, keyVersion: 3 }, wrapped)).toBe(false)
    expect(v.verifyMember(budi.privateKey, auth, ref, v.wrapCollectionKey(v.newCollectionKey(), budi.publicKey, ref, 4))).toBe(false)
    expect(v.verifyMember(eve.privateKey, auth, ref, wrapped)).toBe(false)
    // Eve can't claim to be Ana: her MAC doesn't verify under Ana's key.
    const forged = `${ana.publicKey}.${v.authorizeMember(eve.privateKey, budi.publicKey, ref, wrapped).split('.')[1]}`
    expect(v.verifyMember(budi.privateKey, forged, ref, wrapped)).toBe(false)
    // Vouching for oneself.
    const own = v.authorizeMember(budi.privateKey, budi.publicKey, ref, wrapped)
    expect(v.verifyMember(budi.privateKey, own, ref, wrapped)).toBe(true)
    for (const bad of [null, '', 'x', `${ana.publicKey}.`, `${ana.publicKey}.AAAA`]) expect(v.verifyMember(budi.privateKey, bad, ref, wrapped)).toBe(false)
    v.wipe(ana.privateKey, budi.privateKey, eve.privateKey)
  })
})
