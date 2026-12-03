/* Browser-side crypto. The passcode never leaves this page. */
const Keys = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = (buf) => { let s = ''; new Uint8Array(buf).forEach((c) => { s += String.fromCharCode(c); }); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const ITER = 600000;

  async function passKey(pass, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base,
      { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  /** New RSA key pair. Returns the public key and the private key locked with the passcode. Both go to the server. */
  async function create(pass) {
    const kp = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true, ['encrypt', 'decrypt']);
    const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const pk8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await passKey(pass, salt), pk8);
    return {
      pub: { n: pub.n, e: pub.e },
      file: { v: 1, kdf: 'PBKDF2-SHA256-' + ITER, salt: b64(salt), iv: b64(iv), key: b64(ct) }
    };
  }

  /** Opens the locked private key with the passcode. Throws if the passcode is wrong. */
  async function unlock(file, pass) {
    try {
      const pk8 = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(file.iv) }, await passKey(pass, unb64(file.salt)), unb64(file.key));
      return await crypto.subtle.importKey('pkcs8', pk8, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    } catch (e) { throw new Error('Wrong passcode.'); }
  }

  async function decryptB64(priv, s) {
    return dec.decode(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, priv, unb64(s)));
  }

  /** Fetches the locked private key from the server and opens it with the passcode. */
  async function unlockFromServer(api, pass) {
    const r = await api({ action: 'getKey' });
    if (!r.ok) throw new Error(r.error);
    return unlock(r.wrapped, pass);
  }

  /** Answers the server's challenge to prove we hold the private key. */
  async function proof(api, priv) {
    const ch = await api({ action: 'challenge' });
    if (!ch.ok) throw new Error(ch.error);
    return { id: ch.id, nonce: await decryptB64(priv, ch.c) };
  }

  return { create, unlock, unlockFromServer, decryptB64, proof };
})();
