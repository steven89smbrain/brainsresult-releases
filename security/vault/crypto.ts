// Published for review from BrainsResult 0.9.5 (app commit 17a2b0e).
// Source of truth: src/main/services/vault/ in the (private) app repository. Do not edit here.
// Cryptographic core of the secret vault (plan 33, step 34.2; design in
// BrainsResult-Project/Planning/33a-Rancangan-Teknis-Brankas.md, section 4).
// Only primitives that Electron 44 (BoringSSL) provides are used: scrypt,
// HKDF-SHA256, AES-256-GCM, X25519 and SHA-256. Argon2 and ChaCha20 are not
// available there (33a section 2); `VAULT_ALGORITHMS` lists what is used and a
// test keeps it that way.
//
//   envelope   version (1) · nonce (12) · ciphertext · tag (16), stored as base64;
//              the version byte is part of the authenticated data
//   wrapped    ephemeral X25519 public key (32) · envelope bytes, base64
//   padding    length (4, big endian) · data · zeros, to a multiple of 256 bytes
//
// Every key has one purpose: separate keys are derived with HKDF for unlocking
// the private key, local data, each item, collection names and files, and
// every envelope carries associated data naming what it belongs to, so a
// ciphertext moved to another item, collection, user or key version fails to
// open instead of showing the wrong secret.
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, scrypt, timingSafeEqual, type CipherGCM, type DecipherGCM, type KeyObject } from 'node:crypto'
import { open as openFile, rm } from 'node:fs/promises'

/** Primitives this module uses; all present in Electron 44 (33a section 2). */
export const VAULT_ALGORITHMS = ['scrypt', 'sha256', 'aes-256-gcm', 'x25519'] as const

const ENVELOPE_VERSION = 1
const NONCE = 12
const TAG = 16
const KEY = 32
const PAD_BLOCK = 256

/** A decryption or format failure. The message never contains secret material. */
export class VaultCryptoError extends Error {
  constructor(readonly kind: 'format' | 'auth', message = kind === 'auth' ? 'The data could not be opened with this key.' : 'The vault data is damaged.') {
    super(message)
    this.name = 'VaultCryptoError'
  }
}

/** Overwrites key material with zeros (vault lock, end of a call). */
export function wipe(...buffers: (Buffer | null | undefined)[]): void {
  for (const b of buffers) b?.fill(0)
}

/** A new random identifier (16 bytes, hex) for an item or collection, made before encrypting. */
export const newUid = (): string => randomBytes(16).toString('hex')

/** A new random collection key. */
export const newCollectionKey = (): Buffer => randomBytes(KEY)

// ----- Associated data ---------------------------------------------------

const UID = /^[0-9a-f]{32}$/

function uid(value: string): string {
  if (!UID.test(value)) throw new VaultCryptoError('format', 'Invalid vault identifier.')
  return value
}

function count(value: number, min: number): string {
  if (!Number.isSafeInteger(value) || value < min) throw new VaultCryptoError('format', 'Invalid vault number.')
  return String(value)
}

function plain(value: string): string {
  if (!value || /[|\n\r]/.test(value)) throw new VaultCryptoError('format', 'Invalid vault identifier.')
  return value
}

/** Who a person's private key belongs to: their user id in one connection (0 = no sign-in). */
export type KeyOwner = { installationId: string; userId: number }
/** A collection key at one version. */
export type CollectionRef = { collectionUid: string; keyVersion: number }
/** An item in a collection; `version` is set for an entry in the item's history. */
export type ItemRef = CollectionRef & { itemUid: string; version?: number }

const aad = (...parts: string[]): string => ['BRV1', ...parts].join('|')

export const aadFor = {
  privateKey: (o: KeyOwner) => aad('private', plain(o.installationId), count(o.userId, 0)),
  recovery: (o: KeyOwner) => aad('recovery', plain(o.installationId), count(o.userId, 0)),
  wrap: (c: CollectionRef, userId: number) => aad('wrap', uid(c.collectionUid), count(c.keyVersion, 1), count(userId, 0)),
  name: (c: CollectionRef) => aad('name', uid(c.collectionUid), count(c.keyVersion, 1)),
  item: (i: ItemRef) => {
    const base = aad('item', uid(i.collectionUid), uid(i.itemUid), count(i.keyVersion, 1))
    return i.version === undefined ? base : `${base}|${count(i.version, 1)}`
  },
  local: (purpose: string) => aad('local', plain(purpose)),
  /** The contents of a .brvault export file (step 34.8). */
  exported: (format: string) => aad('export', plain(format)),
  /** A file's key and name (34.9a). */
  fileMeta: (i: ItemRef, fileUid: string) => aad('file', uid(i.collectionUid), uid(i.itemUid), uid(fileUid), count(i.keyVersion, 1)),
  /** One chunk of a file's content. */
  fileChunk: (fileUid: string, index: number, last: boolean) => aad('chunk', uid(fileUid), count(index, 0), last ? 'last' : 'more')
}

// ----- Envelope ----------------------------------------------------------

function checkKey(key: Buffer): void {
  if (key.length !== KEY) throw new VaultCryptoError('format', 'Invalid key length.')
}

/** Encrypts with a fresh random nonce. `aad` names what the data belongs to. */
export function seal(key: Buffer, data: Buffer, aadText: string): Buffer {
  return sealWithNonce(key, data, aadText, randomBytes(NONCE))
}

/** `seal` with a given nonce. Only for fixed test vectors: never reuse a nonce. */
export function sealWithNonce(key: Buffer, data: Buffer, aadText: string, nonce: Buffer): Buffer {
  checkKey(key)
  if (nonce.length !== NONCE) throw new VaultCryptoError('format', 'Invalid nonce length.')
  const version = Buffer.from([ENVELOPE_VERSION])
  const cipher = createCipheriv('aes-256-gcm', key, nonce) as CipherGCM
  cipher.setAAD(Buffer.concat([version, Buffer.from(aadText, 'utf8')]))
  const body = Buffer.concat([cipher.update(data), cipher.final()])
  return Buffer.concat([version, nonce, body, cipher.getAuthTag()])
}

/** Opens an envelope from `seal`. Throws `VaultCryptoError` when the key, data or `aad` don't match. */
export function open(key: Buffer, envelope: Buffer, aadText: string): Buffer {
  checkKey(key)
  if (envelope.length < 1 + NONCE + TAG || envelope[0] !== ENVELOPE_VERSION) throw new VaultCryptoError('format')
  const nonce = envelope.subarray(1, 1 + NONCE)
  const body = envelope.subarray(1 + NONCE, envelope.length - TAG)
  const decipher = createDecipheriv('aes-256-gcm', key, nonce) as DecipherGCM
  decipher.setAAD(Buffer.concat([envelope.subarray(0, 1), Buffer.from(aadText, 'utf8')]))
  decipher.setAuthTag(envelope.subarray(envelope.length - TAG))
  try {
    return Buffer.concat([decipher.update(body), decipher.final()])
  } catch {
    throw new VaultCryptoError('auth')
  }
}

const toB64 = (b: Buffer): string => b.toString('base64')

function fromB64(text: string): Buffer {
  if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) throw new VaultCryptoError('format')
  return Buffer.from(text, 'base64')
}

// ----- Padding -----------------------------------------------------------

/** Pads to a multiple of 256 bytes so ciphertext length says little about the secret's length. */
export function pad(data: Buffer): Buffer {
  const size = Math.ceil((4 + data.length) / PAD_BLOCK) * PAD_BLOCK
  const out = Buffer.alloc(size)
  out.writeUInt32BE(data.length, 0)
  data.copy(out, 4)
  return out
}

export function unpad(padded: Buffer): Buffer {
  if (padded.length < 4 || padded.length % PAD_BLOCK !== 0) throw new VaultCryptoError('format')
  const length = padded.readUInt32BE(0)
  if (length > padded.length - 4) throw new VaultCryptoError('format')
  return padded.subarray(4, 4 + length)
}

// ----- Master password ---------------------------------------------------

/** How a master key was derived; stored as JSON in `vault_keys.kdf`. */
export type KdfParams = { alg: 'scrypt'; log2n: number; r: number; p: number; salt: string }

/** Cost for new vaults: N = 2^17, r = 8, p = 1 (about 0.5 s and 128 MiB, 33a section 4.1). */
export const KDF_DEFAULT = { log2n: 17, r: 8, p: 1 } as const

export const newKdfParams = (): KdfParams => ({ alg: 'scrypt', ...KDF_DEFAULT, salt: toB64(randomBytes(16)) })

/** Refuses parameters outside a sane range, so a tampered `kdf` can't hang or weaken unlocking. */
export function checkKdfParams(value: unknown): KdfParams {
  const v = value as Partial<KdfParams> | null
  const ok =
    !!v && v.alg === 'scrypt' && Number.isInteger(v.log2n) && v.log2n! >= 15 && v.log2n! <= 20 && v.r === 8 && v.p === 1 && typeof v.salt === 'string'
  if (!ok) throw new VaultCryptoError('format', 'Unsupported vault key settings.')
  const salt = fromB64(v.salt!)
  if (salt.length !== 16) throw new VaultCryptoError('format', 'Unsupported vault key settings.')
  return { alg: 'scrypt', log2n: v.log2n!, r: 8, p: 1, salt: v.salt! }
}

/** The master key from the master password (Unicode NFC). Runs scrypt off the main thread's loop. */
export function deriveMasterKey(password: string, params: KdfParams): Promise<Buffer> {
  const p = checkKdfParams(params)
  const N = 2 ** p.log2n
  return new Promise((resolve, reject) =>
    scrypt(password.normalize('NFC'), fromB64(p.salt), KEY, { N, r: p.r, p: p.p, maxmem: 256 * N * p.r }, (err, key) => (err ? reject(err) : resolve(key)))
  )
}

function hkdf(ikm: Buffer, info: string, salt: Buffer = Buffer.alloc(0)): Buffer {
  return Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), KEY))
}

/** Keys with one purpose each, derived from the master key. */
export function masterSubkeys(masterKey: Buffer): { wrapKey: Buffer; localKey: Buffer } {
  checkKey(masterKey)
  return { wrapKey: hkdf(masterKey, 'BRV1 wrap key'), localKey: hkdf(masterKey, 'BRV1 local key') }
}

/** The key of a .brvault export, from that file's own password (step 34.8). */
export async function deriveExportKey(password: string, params: KdfParams): Promise<Buffer> {
  const master = await deriveMasterKey(password, params)
  try {
    return hkdf(master, 'BRV1 export key')
  } finally {
    wipe(master)
  }
}

// ----- Person keys -------------------------------------------------------

// DER prefixes of X25519 keys, so raw 32-byte keys can be imported and exported.
const SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex')
const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex')

/** A person's key pair: public key as SPKI DER base64, private key as PKCS#8 DER (keep it in a Buffer, wipe it). */
export type PersonKeys = { publicKey: string; privateKey: Buffer }

export function generatePersonKeys(): PersonKeys {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  return { publicKey: toB64(publicKey.export({ type: 'spki', format: 'der' })), privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }) }
}

/** A key pair from a raw 32-byte private key. Only for fixed test vectors. */
export function personKeysFromRaw(raw: Buffer): PersonKeys {
  if (raw.length !== KEY) throw new VaultCryptoError('format')
  const privateKey = Buffer.concat([PKCS8_PREFIX, raw])
  const publicKey = createPublicKey(createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' })).export({ type: 'spki', format: 'der' })
  return { publicKey: toB64(publicKey), privateKey }
}

function publicKeyObject(spkiB64: string): { key: KeyObject; raw: Buffer } {
  const der = fromB64(spkiB64)
  if (der.length !== SPKI_PREFIX.length + KEY || !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) throw new VaultCryptoError('format', 'Invalid vault public key.')
  return { key: createPublicKey({ key: der, format: 'der', type: 'spki' }), raw: der.subarray(SPKI_PREFIX.length) }
}

function privateKeyObject(pkcs8: Buffer): KeyObject {
  if (pkcs8.length !== PKCS8_PREFIX.length + KEY || !pkcs8.subarray(0, PKCS8_PREFIX.length).equals(PKCS8_PREFIX)) throw new VaultCryptoError('format', 'Invalid vault private key.')
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })
}

/** The SPKI base64 public key that belongs to a private key. */
export function publicKeyOf(privateKey: Buffer): string {
  return toB64(createPublicKey(privateKeyObject(privateKey)).export({ type: 'spki', format: 'der' }))
}

/** `private_enc`: the private key sealed with `wrapKey`. */
export const sealPrivateKey = (privateKey: Buffer, wrapKey: Buffer, owner: KeyOwner): string => toB64(seal(wrapKey, privateKey, aadFor.privateKey(owner)))

/** Opens `private_enc`; a wrong master password ends here as `VaultCryptoError('auth')`. */
export function openPrivateKey(sealed: string, wrapKey: Buffer, owner: KeyOwner): Buffer {
  const key = open(wrapKey, fromB64(sealed), aadFor.privateKey(owner))
  privateKeyObject(key)
  return key
}

/**
 * A short, comparable fingerprint of a public key (3.3): SHA-256 of the SPKI,
 * first 15 bytes as 24 Crockford base32 characters in groups of 4.
 */
export function fingerprint(publicKey: string): string {
  publicKeyObject(publicKey)
  const hash = createHash('sha256').update(fromB64(publicKey)).digest().subarray(0, 15)
  return base32(hash).match(/.{4}/g)!.join(' ')
}

// ----- Recovery code -----------------------------------------------------

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

function base32(bytes: Buffer): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
    value &= (1 << bits) - 1
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 31]
  return out
}

const RECOVERY_BYTES = 16
const RECOVERY_CHARS = 28 // 128 bits of code + 12 bits of check = 140 bits = 28 characters

/** Why a typed recovery code was refused before trying it. */
export class RecoveryCodeError extends Error {
  constructor() {
    super('This recovery code is not complete or has a typing mistake.')
    this.name = 'RecoveryCodeError'
  }
}

function checkBits(bytes: Buffer): number {
  const h = createHash('sha256').update('BRV1 recovery check').update(bytes).digest()
  return (h[0] << 4) | (h[1] >> 4)
}

/** Shows 16 code bytes as `BRV-XXXX-…` (28 characters in groups of 4, the last 12 bits a check). */
export function formatRecoveryCode(bytes: Buffer): string {
  if (bytes.length !== RECOVERY_BYTES) throw new VaultCryptoError('format')
  const check = checkBits(bytes)
  const all = Buffer.concat([bytes, Buffer.from([check >> 4, (check & 15) << 4])])
  return `BRV-${base32(all).slice(0, RECOVERY_CHARS).match(/.{4}/g)!.join('-')}`
}

/** A new recovery code: the bytes (wipe them) and how they are shown once. */
export function newRecoveryCode(): { bytes: Buffer; text: string } {
  const bytes = randomBytes(RECOVERY_BYTES)
  return { bytes, text: formatRecoveryCode(bytes) }
}

/** Reads a typed recovery code: case, spaces, dashes, the `BRV` prefix and O / I / L look-alikes are forgiven. */
export function parseRecoveryCode(text: string): Buffer {
  let s = text.toUpperCase().replace(/[\s-]/g, '')
  if (s.startsWith('BRV')) s = s.slice(3)
  s = s.replace(/O/g, '0').replace(/[IL]/g, '1')
  if (s.length !== RECOVERY_CHARS || /[^0-9A-HJKMNP-TV-Z]/.test(s)) throw new RecoveryCodeError()
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const ch of s) {
    value = (value << 5) | CROCKFORD.indexOf(ch)
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
    value &= (1 << bits) - 1
  }
  // 140 bits: 17 whole bytes + 4 bits left over.
  const bytes = Buffer.from(out.slice(0, RECOVERY_BYTES))
  const check = (out[16] << 4) | value
  if (bits !== 4 || check !== checkBits(bytes)) {
    wipe(bytes)
    throw new RecoveryCodeError()
  }
  return bytes
}

const recoveryKey = (code: Buffer): Buffer => hkdf(code, 'BRV1 recovery')

/** `recovery_enc`: the private key sealed with a key from the recovery code. */
export function sealWithRecovery(privateKey: Buffer, code: Buffer, owner: KeyOwner): string {
  const key = recoveryKey(code)
  try {
    return toB64(seal(key, privateKey, aadFor.recovery(owner)))
  } finally {
    wipe(key)
  }
}

/** Opens `recovery_enc`; a wrong (but well-formed) code ends as `VaultCryptoError('auth')`. */
export function openWithRecovery(sealed: string, code: Buffer, owner: KeyOwner): Buffer {
  const key = recoveryKey(code)
  try {
    const privateKey = open(key, fromB64(sealed), aadFor.recovery(owner))
    privateKeyObject(privateKey)
    return privateKey
  } finally {
    wipe(key)
  }
}

// ----- Collection keys ---------------------------------------------------

function wrapKek(shared: Buffer, ephemeralRaw: Buffer, memberRaw: Buffer, ref: CollectionRef, userId: number): Buffer {
  return hkdf(shared, `BRV1 wrap|${uid(ref.collectionUid)}|${count(ref.keyVersion, 1)}|${count(userId, 0)}`, Buffer.concat([ephemeralRaw, memberRaw]))
}

/** Wraps a collection key for one member (sealed-box style: a fresh X25519 key pair per wrap). */
export function wrapCollectionKey(collectionKey: Buffer, memberPublicKey: string, ref: CollectionRef, userId: number): string {
  return wrapWithEphemeral(collectionKey, memberPublicKey, ref, userId, generateKeyPairSync('x25519').privateKey, randomBytes(NONCE))
}

/** `wrapCollectionKey` with a given ephemeral key and nonce. Only for fixed test vectors. */
export function wrapCollectionKeyWith(collectionKey: Buffer, memberPublicKey: string, ref: CollectionRef, userId: number, ephemeralRaw: Buffer, nonce: Buffer): string {
  return wrapWithEphemeral(collectionKey, memberPublicKey, ref, userId, privateKeyObject(Buffer.concat([PKCS8_PREFIX, ephemeralRaw])), nonce)
}

function wrapWithEphemeral(collectionKey: Buffer, memberPublicKey: string, ref: CollectionRef, userId: number, ephemeral: KeyObject, nonce: Buffer): string {
  checkKey(collectionKey)
  const member = publicKeyObject(memberPublicKey)
  const ephemeralRaw = createPublicKey(ephemeral).export({ type: 'spki', format: 'der' }).subarray(SPKI_PREFIX.length)
  const shared = diffieHellman({ privateKey: ephemeral, publicKey: member.key })
  const kek = wrapKek(shared, ephemeralRaw, member.raw, ref, userId)
  try {
    return toB64(Buffer.concat([ephemeralRaw, sealWithNonce(kek, collectionKey, aadFor.wrap(ref, userId), nonce)]))
  } finally {
    wipe(shared, kek)
  }
}

/** Opens a wrapped collection key with the member's private key. */
export function unwrapCollectionKey(wrapped: string, privateKey: Buffer, ref: CollectionRef, userId: number): Buffer {
  const bytes = fromB64(wrapped)
  if (bytes.length < KEY + 1 + NONCE + TAG) throw new VaultCryptoError('format')
  const ephemeralRaw = bytes.subarray(0, KEY)
  const ephemeral = publicKeyObject(toB64(Buffer.concat([SPKI_PREFIX, ephemeralRaw])))
  const mine = privateKeyObject(privateKey)
  const memberRaw = createPublicKey(mine).export({ type: 'spki', format: 'der' }).subarray(SPKI_PREFIX.length)
  let shared: Buffer
  try {
    shared = diffieHellman({ privateKey: mine, publicKey: ephemeral.key })
  } catch {
    throw new VaultCryptoError('auth')
  }
  const kek = wrapKek(shared, ephemeralRaw, memberRaw, ref, userId)
  try {
    const key = open(kek, bytes.subarray(KEY), aadFor.wrap(ref, userId))
    checkKey(key)
    return key
  } finally {
    wipe(shared, kek)
  }
}

// ----- Who vouches for a wrapped key (step 34.10) ------------------------
//
// A wrapped collection key alone proves nothing about who made it: anyone can
// wrap a key they know for a member's public key, and anyone able to write the
// workspace database (every computer of a server connection has its own
// database login) could slip a collection of theirs into someone's vault. So
// every member row also carries `wrap_auth` = the wrapper's public key and an
// HMAC that only the wrapper and that member can compute (X25519 of one's
// private key with the other's public key), over the collection, key version,
// member, collection kind and the wrapped key. A member checks it before using
// the key; a wrapper they don't trust, or a "personal" collection that someone
// else wrapped, is refused.

/** What a member row's authentication covers. */
export type MemberRef = CollectionRef & { userId: number; kind: string }

function memberMac(shared: Buffer, wrapperRaw: Buffer, memberRaw: Buffer, ref: MemberRef, wrapped: string): Buffer {
  const key = hkdf(shared, 'BRV1 member auth', Buffer.concat([wrapperRaw, memberRaw]))
  try {
    return createHmac('sha256', key)
      .update(aad('member', uid(ref.collectionUid), count(ref.keyVersion, 1), count(ref.userId, 0), plain(ref.kind)))
      .update('|')
      .update(createHash('sha256').update(wrapped, 'utf8').digest())
      .digest()
  } finally {
    wipe(key)
  }
}

/** `wrap_auth` for a member row: made with the wrapper's private key and the member's public key. */
export function authorizeMember(wrapperPrivate: Buffer, memberPublicKey: string, ref: MemberRef, wrapped: string): string {
  const mine = privateKeyObject(wrapperPrivate)
  const wrapperDer = createPublicKey(mine).export({ type: 'spki', format: 'der' })
  const member = publicKeyObject(memberPublicKey)
  const shared = diffieHellman({ privateKey: mine, publicKey: member.key })
  try {
    return `${toB64(wrapperDer)}.${toB64(memberMac(shared, wrapperDer.subarray(SPKI_PREFIX.length), member.raw, ref, wrapped))}`
  } finally {
    wipe(shared)
  }
}

/** The public key (SPKI base64) of whoever made a `wrap_auth`, or null when it is missing or malformed. */
export function memberWrapper(auth: string | null | undefined): string | null {
  if (typeof auth !== 'string') return null
  const [key, mac] = auth.split('.')
  if (!key || !mac) return null
  try {
    publicKeyObject(key)
    return fromB64(mac).length === 32 ? key : null
  } catch {
    return null
  }
}

/** Checks a `wrap_auth` with the member's private key: true only when the wrapper made it for exactly this row. */
export function verifyMember(memberPrivate: Buffer, auth: string | null | undefined, ref: MemberRef, wrapped: string): boolean {
  const wrapperKey = memberWrapper(auth)
  if (!wrapperKey) return false
  try {
    const mine = privateKeyObject(memberPrivate)
    const memberRaw = createPublicKey(mine).export({ type: 'spki', format: 'der' }).subarray(SPKI_PREFIX.length)
    const wrapper = publicKeyObject(wrapperKey)
    const shared = diffieHellman({ privateKey: mine, publicKey: wrapper.key })
    try {
      const expected = memberMac(shared, wrapper.raw, memberRaw, ref, wrapped)
      const given = fromB64(auth!.split('.')[1])
      return given.length === expected.length && timingSafeEqual(given, expected)
    } finally {
      wipe(shared)
    }
  } catch {
    return false
  }
}

// ----- Items, names, files ----------------------------------------------

/** The key of one item, derived from its collection key. */
export const itemKey = (collectionKey: Buffer, itemUid: string): Buffer => hkdf(collectionKey, `BRV1 item|${uid(itemUid)}`)
/** The key for a collection's name. */
export const nameKey = (collectionKey: Buffer): Buffer => hkdf(collectionKey, 'BRV1 name')
/** The key that seals one file's own key and name (`uid` = the file's uid; step 34.9a, 33a section 13h). */
export const fileKey = (collectionKey: Buffer, fileUid: string): Buffer => hkdf(collectionKey, `BRV1 file|${uid(fileUid)}`)

/** Encrypts an item's content (any JSON value), padded. */
export function encryptItem(collectionKey: Buffer, ref: ItemRef, content: unknown): string {
  const key = itemKey(collectionKey, ref.itemUid)
  const json = Buffer.from(JSON.stringify(content), 'utf8')
  const padded = pad(json)
  try {
    return toB64(seal(key, padded, aadFor.item(ref)))
  } finally {
    wipe(key, json, padded)
  }
}

/** Opens an item's content. Throws `VaultCryptoError` when it belongs elsewhere or was changed. */
export function decryptItem<T = unknown>(collectionKey: Buffer, ref: ItemRef, sealed: string): T {
  const key = itemKey(collectionKey, ref.itemUid)
  let padded: Buffer | undefined
  try {
    padded = open(key, fromB64(sealed), aadFor.item(ref))
    try {
      return JSON.parse(unpad(padded).toString('utf8')) as T
    } catch (e) {
      if (e instanceof VaultCryptoError) throw e
      throw new VaultCryptoError('format')
    }
  } finally {
    wipe(key, padded)
  }
}

export function encryptName(collectionKey: Buffer, ref: CollectionRef, name: string): string {
  const key = nameKey(collectionKey)
  try {
    return toB64(seal(key, pad(Buffer.from(name, 'utf8')), aadFor.name(ref)))
  } finally {
    wipe(key)
  }
}

export function decryptName(collectionKey: Buffer, ref: CollectionRef, sealed: string): string {
  const key = nameKey(collectionKey)
  try {
    return unpad(open(key, fromB64(sealed), aadFor.name(ref))).toString('utf8')
  } finally {
    wipe(key)
  }
}

// ----- Files (step 34.9a) -------------------------------------------------
//
//   stored file   "BRVFILE1" · chunks
//   chunk         length (4, big endian) · envelope of up to 1 MiB of content
//
// Each file has a random key of its own. Every chunk names the file, its number
// and whether it is the last one, so chunks can't be swapped between files,
// reordered, dropped or cut off without opening failing. The file's key, name
// and type are sealed together (`sealFileMeta`) with a key derived from the
// collection key; a new collection key only seals that small part again.

const FILE_MAGIC = Buffer.from('BRVFILE1')
const FILE_CHUNK = 1024 * 1024

/** A new random key for one file. */
export const newFileKey = (): Buffer => randomBytes(KEY)

/** What `vault_files.meta_enc` holds once opened. */
export type FileMeta = { key: Buffer; name: string; type: string }

export function sealFileMeta(collectionKey: Buffer, ref: ItemRef, fileUid: string, meta: FileMeta): string {
  checkKey(meta.key)
  const k = fileKey(collectionKey, fileUid)
  const json = Buffer.from(JSON.stringify({ k: toB64(meta.key), n: meta.name, t: meta.type }), 'utf8')
  const padded = pad(json)
  try {
    return toB64(seal(k, padded, aadFor.fileMeta(ref, fileUid)))
  } finally {
    wipe(k, json, padded)
  }
}

export function openFileMeta(collectionKey: Buffer, ref: ItemRef, fileUid: string, sealed: string): FileMeta {
  const k = fileKey(collectionKey, fileUid)
  let padded: Buffer | undefined
  try {
    padded = open(k, fromB64(sealed), aadFor.fileMeta(ref, fileUid))
    let raw: { k?: unknown; n?: unknown; t?: unknown }
    try {
      raw = JSON.parse(unpad(padded).toString('utf8')) as typeof raw
    } catch {
      throw new VaultCryptoError('format')
    }
    const key = fromB64(String(raw.k ?? ''))
    checkKey(key)
    return { key, name: String(raw.n ?? ''), type: String(raw.t ?? '') }
  } finally {
    wipe(k, padded)
  }
}

/** Encrypts the file at `source` into `target` (overwritten) with the file's key; returns the content size. */
export async function encryptFileTo(source: string, target: string, key: Buffer, fileUid: string): Promise<number> {
  checkKey(key)
  uid(fileUid)
  const input = await openFile(source, 'r')
  const output = await openFile(target, 'w').catch(async (e: unknown) => {
    await input.close()
    throw e
  })
  const buf = Buffer.alloc(FILE_CHUNK)
  try {
    const total = (await input.stat()).size
    await output.write(FILE_MAGIC)
    let offset = 0
    // Always at least one (possibly empty) chunk; the last one is marked.
    for (let index = 0; ; index++) {
      const { bytesRead } = await input.read(buf, 0, FILE_CHUNK, offset)
      offset += bytesRead
      const last = bytesRead < FILE_CHUNK || offset >= total
      const envelope = seal(key, buf.subarray(0, bytesRead), aadFor.fileChunk(fileUid, index, last))
      const len = Buffer.alloc(4)
      len.writeUInt32BE(envelope.length, 0)
      await output.write(Buffer.concat([len, envelope]))
      if (last) return offset
    }
  } finally {
    wipe(buf)
    await input.close()
    await output.close()
  }
}

/**
 * Decrypts a stored file into `target`. Throws `VaultCryptoError` when it was
 * changed, cut off or belongs to another file; `target` is removed then, so no
 * partial content is left behind.
 */
export async function decryptFileTo(source: string, target: string, key: Buffer, fileUid: string): Promise<number> {
  checkKey(key)
  uid(fileUid)
  const input = await openFile(source, 'r')
  const output = await openFile(target, 'w').catch(async (e: unknown) => {
    await input.close()
    throw e
  })
  let ok = false
  try {
    const total = (await input.stat()).size
    const head = Buffer.alloc(FILE_MAGIC.length)
    if ((await input.read(head, 0, head.length, 0)).bytesRead !== head.length || !head.equals(FILE_MAGIC)) throw new VaultCryptoError('format')
    let offset = FILE_MAGIC.length
    let size = 0
    for (let index = 0; ; index++) {
      const len = Buffer.alloc(4)
      if ((await input.read(len, 0, 4, offset)).bytesRead !== 4) throw new VaultCryptoError('format')
      const n = len.readUInt32BE(0)
      if (n < 1 + NONCE + TAG || n > 1 + NONCE + FILE_CHUNK + TAG) throw new VaultCryptoError('format')
      const envelope = Buffer.alloc(n)
      if ((await input.read(envelope, 0, n, offset + 4)).bytesRead !== n) throw new VaultCryptoError('format')
      offset += 4 + n
      const last = offset >= total
      const plainChunk = open(key, envelope, aadFor.fileChunk(fileUid, index, last))
      await output.write(plainChunk)
      size += plainChunk.length
      wipe(plainChunk)
      if (last) {
        ok = true
        return size
      }
    }
  } finally {
    await input.close()
    await output.close()
    if (!ok) await rm(target, { force: true })
  }
}
