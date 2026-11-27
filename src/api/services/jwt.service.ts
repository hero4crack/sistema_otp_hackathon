import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';

export interface SessionTokenPayload {
  sub: string;
  iss: string;
  mfa: true;
  method: 'totp' | 'backup_code';
  biometricValid?: boolean;
  nfcValid?: boolean;
  jti: string;
  iat: number;
  exp: number;
}

export interface SignSessionInput {
  userId: string;
  method: 'totp' | 'backup_code';
  biometricValid?: boolean;
  nfcValid?: boolean;
  ttlSeconds?: number;
}

export interface JwtVerifyResult {
  valid: boolean;
  payload?: SessionTokenPayload;
  reason?:
    | 'INVALID_FORMAT'
    | 'INVALID_ALGORITHM'
    | 'INVALID_SIGNATURE'
    | 'TOKEN_EXPIRED'
    | 'INVALID_ISSUER'
    | 'INVALID_CLAIMS';
}

export interface PublicKeyInfo {
  algorithm: 'Ed25519';
  alg: 'EdDSA';
  keyId: string;
  publicKeyPem: string;
  jwk: JsonWebKey;
}

/**
 * Servicio soberano de emisión y verificación de JWT asimétricos locales (Ed25519 / EdDSA)
 * implementado íntegramente sobre `node:crypto` sin dependencias externas.
 */
export class JwtService {
  private static readonly DEFAULT_TTL_SECONDS = 900; // 15 minutos
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly publicKeyPem: string;
  private readonly jwk: JsonWebKey;
  private readonly keyId: string;
  private readonly issuer: string;

  constructor(options?: { privateKeyPem?: string; publicKeyPem?: string; issuer?: string }) {
    this.issuer = options?.issuer || process.env.APP_ISSUER || 'Soberania2FA';

    const envPriv = (options?.privateKeyPem || process.env.JWT_PRIVATE_KEY_PEM)?.trim();
    const envPub = (options?.publicKeyPem || process.env.JWT_PUBLIC_KEY_PEM)?.trim();
    const isTestEnv = process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';
    const allowEphemeral = process.env.ALLOW_EPHEMERAL_JWT_KEYS === 'true';

    if (envPriv && envPub) {
      this.privateKey = createPrivateKey(envPriv.replace(/\\n/g, '\n'));
      this.publicKey = createPublicKey(envPub.replace(/\\n/g, '\n'));
    } else if (isTestEnv || allowEphemeral) {
      const pair = generateKeyPairSync('ed25519');
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
    } else {
      throw new Error(
        'JWT_PRIVATE_KEY_PEM y JWT_PUBLIC_KEY_PEM son obligatorias fuera de entorno de test (o defina ALLOW_EPHEMERAL_JWT_KEYS=true)'
      );
    }

    this.publicKeyPem = this.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const exportedJwk = this.publicKey.export({ format: 'jwk' }) as JsonWebKey;
    this.keyId = createHash('sha256').update(this.publicKeyPem).digest('hex').slice(0, 16);
    this.jwk = {
      ...exportedJwk,
      kid: this.keyId,
      use: 'sig',
      alg: 'EdDSA',
    };
  }

  private static base64UrlEncodeJson(obj: unknown): string {
    return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  }

  private static decodeBase64UrlJson<T>(segment: string): T | null {
    try {
      const decoded = Buffer.from(segment, 'base64url').toString('utf8');
      const parsed = JSON.parse(decoded);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return null;
      }
      return parsed as T;
    } catch {
      return null;
    }
  }

  /**
   * Emite un JWT firmado localmente con Ed25519 certificando la superación del desafío 2FA.
   */
  signSessionToken(input: SignSessionInput): {
    token: string;
    expiresIn: number;
    payload: SessionTokenPayload;
  } {
    const ttlSeconds =
      input.ttlSeconds !== undefined && input.ttlSeconds >= 0
        ? Math.floor(input.ttlSeconds)
        : JwtService.DEFAULT_TTL_SECONDS;
    const now = Math.floor(Date.now() / 1000);

    const header = {
      alg: 'EdDSA',
      typ: 'JWT',
      kid: this.keyId,
    };

    const payload: SessionTokenPayload = {
      sub: input.userId,
      iss: this.issuer,
      mfa: true,
      method: input.method,
      ...(input.biometricValid !== undefined ? { biometricValid: input.biometricValid } : {}),
      ...(input.nfcValid !== undefined ? { nfcValid: input.nfcValid } : {}),
      jti: randomBytes(12).toString('hex'),
      iat: now,
      exp: now + ttlSeconds,
    };

    const encodedHeader = JwtService.base64UrlEncodeJson(header);
    const encodedPayload = JwtService.base64UrlEncodeJson(payload);
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const signature = cryptoSign(null, Buffer.from(signingInput, 'utf8'), this.privateKey);
    const token = `${signingInput}.${signature.toString('base64url')}`;

    return {
      token,
      expiresIn: ttlSeconds,
      payload,
    };
  }

  /**
   * Verifica la firma Ed25519, el algoritmo y la vigencia temporal de un token JWT.
   */
  verifySessionToken(token: string): JwtVerifyResult {
    if (typeof token !== 'string' || !token.trim()) {
      return { valid: false, reason: 'INVALID_FORMAT' };
    }

    const parts = token.trim().split('.');
    if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
      return { valid: false, reason: 'INVALID_FORMAT' };
    }

    const [encodedHeader, encodedPayload, encodedSig] = parts;
    const header = JwtService.decodeBase64UrlJson<{ alg?: unknown; typ?: unknown }>(encodedHeader);
    const payload = JwtService.decodeBase64UrlJson<SessionTokenPayload>(encodedPayload);

    if (!header || !payload) {
      return { valid: false, reason: 'INVALID_FORMAT' };
    }

    // Mitigación estricta de algorithm confusion / alg:none
    if (header.alg !== 'EdDSA' || header.typ !== 'JWT') {
      return { valid: false, reason: 'INVALID_ALGORITHM' };
    }

    const signingInput = `${encodedHeader}.${encodedPayload}`;
    let sigBuf: Buffer;
    try {
      sigBuf = Buffer.from(encodedSig, 'base64url');
    } catch {
      return { valid: false, reason: 'INVALID_FORMAT' };
    }

    const isSignatureValid = cryptoVerify(
      null,
      Buffer.from(signingInput, 'utf8'),
      this.publicKey,
      sigBuf
    );

    if (!isSignatureValid) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || now >= payload.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED' };
    }

    if (payload.iss !== this.issuer) {
      return { valid: false, reason: 'INVALID_ISSUER' };
    }

    if (
      typeof payload.sub !== 'string' ||
      payload.sub.trim().length === 0 ||
      typeof payload.jti !== 'string' ||
      payload.jti.trim().length === 0 ||
      payload.mfa !== true
    ) {
      return { valid: false, reason: 'INVALID_CLAIMS' };
    }

    return {
      valid: true,
      payload,
    };
  }

  /**
   * Expone la clave pública Ed25519 en formato PEM y JWK para verificación externa soberana.
   */
  getPublicKeyInfo(): PublicKeyInfo {
    return {
      algorithm: 'Ed25519',
      alg: 'EdDSA',
      keyId: this.keyId,
      publicKeyPem: this.publicKeyPem,
      jwk: this.jwk,
    };
  }
}
