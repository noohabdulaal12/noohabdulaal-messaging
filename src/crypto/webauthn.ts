import {
  base64UrlToBytes,
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  randomBytes,
  sha256Bytes,
  toArrayBuffer,
  utf8ToBytes,
} from './encoding';

export interface PasskeyBindingRecord {
  credentialIdBase64Url: string;
  publicKeySpkiBase64?: string;
  algorithm?: number; // -7 (ES256) or -257 (RS256)
  createdAt: number;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    !!navigator.credentials
  );
}

export async function isPlatformAuthenticatorAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false;
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

/**
 * Registers a local WebAuthn / Passkey credential bound to this browser origin & device authenticator.
 */
export async function registerLocalPasskey(
  accountId: string,
  displayName: string,
  handle: string
): Promise<PasskeyBindingRecord> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser context.');
  }

  const challenge = randomBytes(32);
  const userId = utf8ToBytes(accountId);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rp: {
        name: 'Messaging (messaging.noohabdulaal.com)',
        id: window.location.hostname || 'localhost',
      },
      user: {
        id: toArrayBuffer(userId),
        name: `${handle} (${accountId.slice(0, 6)})`,
        displayName,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256 (ECDSA P-256)
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: 'preferred',
        residentKey: 'discouraged',
      },
      timeout: 60_000,
      attestation: 'none',
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Passkey registration was cancelled.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  let publicKeySpkiBase64: string | undefined;
  let algorithm: number | undefined;

  if (typeof response.getPublicKey === 'function') {
    const spkiBuf = response.getPublicKey();
    if (spkiBuf) {
      publicKeySpkiBase64 = bytesToBase64(new Uint8Array(spkiBuf));
    }
  }
  if (typeof response.getPublicKeyAlgorithm === 'function') {
    algorithm = response.getPublicKeyAlgorithm();
  }

  return {
    credentialIdBase64Url: bytesToBase64Url(new Uint8Array(credential.rawId)),
    publicKeySpkiBase64,
    algorithm,
    createdAt: Date.now(),
  };
}

/**
 * Converts an ASN.1 DER-encoded ECDSA signature into raw 64-byte IEEE P1363 (r || s) format
 * expected by Web Crypto's ECDSA P-256 verify().
 */
function derToP1363EcdsaSignature(der: Uint8Array, componentLength = 32): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('Invalid DER ECDSA signature header');
  }
  let offset = 2;
  if (der[1] & 0x80) {
    offset = 2 + (der[1] & 0x7f);
  }

  if (der[offset] !== 0x02) throw new Error('Expected INTEGER for r');
  const rLen = der[offset + 1];
  const rBytes = der.subarray(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;

  if (der[offset] !== 0x02) throw new Error('Expected INTEGER for s');
  const sLen = der[offset + 1];
  const sBytes = der.subarray(offset + 2, offset + 2 + sLen);

  const out = new Uint8Array(componentLength * 2);

  const copyNormalized = (src: Uint8Array, targetOffset: number) => {
    let trimmed = src;
    while (trimmed.length > componentLength && trimmed[0] === 0x00) {
      trimmed = trimmed.subarray(1);
    }
    if (trimmed.length > componentLength) {
      throw new Error('ECDSA integer component exceeds curve size');
    }
    out.set(trimmed, targetOffset + (componentLength - trimmed.length));
  };

  copyNormalized(rBytes, 0);
  copyNormalized(sBytes, componentLength);
  return out;
}

/**
 * Authenticates an account's WebAuthn Passkey locally and verifies the cryptographic signature
 * via Web Crypto API when SPKI public key material is available.
 */
export async function authenticateLocalPasskey(
  binding: PasskeyBindingRecord
): Promise<boolean> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser.');
  }

  const challenge = randomBytes(32);
  const expectedChallengeB64Url = bytesToBase64Url(challenge);
  const credIdBytes = base64UrlToBytes(binding.credentialIdBase64Url);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rpId: window.location.hostname || 'localhost',
      allowCredentials: [
        {
          type: 'public-key',
          id: toArrayBuffer(credIdBytes),
        },
      ],
      userVerification: 'preferred',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Passkey verification was cancelled.');
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  const clientDataBytes = new Uint8Array(response.clientDataJSON);
  const clientData = JSON.parse(bytesToUtf8(clientDataBytes)) as {
    type?: string;
    challenge?: string;
  };

  if (
    clientData.type !== 'webauthn.get' ||
    clientData.challenge !== expectedChallengeB64Url
  ) {
    throw new Error('WebAuthn challenge verification failed.');
  }

  // Cryptographically verify authenticator signature with Web Crypto API if SPKI was captured
  if (binding.publicKeySpkiBase64) {
    const spkiBytes = base64ToBytes(binding.publicKeySpkiBase64);
    const authDataBytes = new Uint8Array(response.authenticatorData);
    const clientDataHash = await sha256Bytes(clientDataBytes);

    const signedData = new Uint8Array(authDataBytes.length + clientDataHash.length);
    signedData.set(authDataBytes, 0);
    signedData.set(clientDataHash, authDataBytes.length);

    const rawSignature = new Uint8Array(response.signature);

    if (binding.algorithm === -257) {
      const rsaKey = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      const valid = await crypto.subtle.verify(
        'RSASSA-PKCS1-v1_5',
        rsaKey,
        toArrayBuffer(rawSignature),
        toArrayBuffer(signedData)
      );
      if (!valid) throw new Error('Passkey RSA signature verification failed.');
    } else {
      // Default ES256 (-7)
      const ecKey = await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(spkiBytes),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const p1363Sig = derToP1363EcdsaSignature(rawSignature, 32);
      const valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        ecKey,
        toArrayBuffer(p1363Sig),
        toArrayBuffer(signedData)
      );
      if (!valid) throw new Error('Passkey ECDSA signature verification failed.');
    }
  }

  return true;
}
