import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { TotpEngine } from '../../motor-totp/totp-engine.js';
import { NfcKeyManager } from '../../motor-totp/nfc-key-manager.js';

describe('Motor TOTP - Validación Estricta de Biometría, Llaves NFC y Primera Pantalla', () => {
  describe('Protección Biométrica Obligatoria (Sin mocks ni aprobaciones falsas)', () => {
    it('debe RECHAZAR la verificación TOTP cuando requireBiometrics es true y no hay prueba biométrica', () => {
      const engine = new TotpEngine({ issuer: 'DemoINNOVA', requireBiometrics: true });
      const secret = TotpEngine.generateSecret();
      const token = engine.generate(secret);

      const res = engine.verify(token, secret, null, { userId: 'alice@empresa.com' });
      expect(res.valid).toBe(false);
      expect(res.reason).toBe('BIOMETRICS_REQUIRED');
      expect(res.biometricValid).toBe(false);
    });

    it('debe RECHAZAR credenciales biométricas no registradas o firmas falsas', () => {
      const engine = new TotpEngine({ issuer: 'DemoINNOVA', requireBiometrics: true });
      const userId = 'alice@empresa.com';
      const secret = TotpEngine.generateSecret();
      const token = engine.generate(secret);

      // 1. Credencial no registrada con firma falsa
      const ch1 = engine.createBiometricChallenge(userId);
      const unregistered = engine.verify(token, secret, null, {
        userId,
        biometricProof: {
          challengeId: ch1.challengeId,
          userId,
          credentialId: 'cred_falsa',
          signature: 'firma_simulada_invalida',
          type: 'fingerprint',
        },
      });
      expect(unregistered.valid).toBe(false);
      expect(unregistered.reason).toBe('CREDENTIAL_NOT_REGISTERED');

      // 2. Credencial registrada con firma manipulada/falsa
      const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      engine.registerBiometricCredential({
        userId,
        credentialId: 'cred_bio_alice',
        publicKeyPem,
        type: 'fingerprint',
      });

      const ch2 = engine.createBiometricChallenge(userId);
      const badSig = engine.verify(token, secret, null, {
        userId,
        biometricProof: {
          challengeId: ch2.challengeId,
          userId,
          credentialId: 'cred_bio_alice',
          signature: Buffer.from('firma_falsa').toString('base64url'),
          type: 'fingerprint',
        },
      });
      expect(badSig.valid).toBe(false);
      expect(badSig.reason).toBe('INVALID_BIOMETRIC_PROOF');
    });

    it('debe aprobar la verificación TOTP tras completar el reto biométrico con firma ECDSA real e impedir reuso del reto', () => {
      const engine = new TotpEngine({ issuer: 'DemoINNOVA', requireBiometrics: true });
      const userId = 'alice@empresa.com';
      const secret = TotpEngine.generateSecret();
      const token = engine.generate(secret);

      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

      engine.registerBiometricCredential({
        userId,
        credentialId: 'cred_bio_alice',
        publicKeyPem,
        type: 'fingerprint',
      });

      const challenge = engine.createBiometricChallenge(userId);
      expect(challenge.userVerification).toBe('required');

      const payload = Buffer.from(`${challenge.challengeId}:${userId}:${challenge.nonce}`, 'utf8');
      const signature = cryptoSign('sha256', payload, privateKey).toString('base64url');

      const res = engine.verify(token, secret, null, {
        userId,
        biometricProof: {
          challengeId: challenge.challengeId,
          userId,
          credentialId: 'cred_bio_alice',
          signature,
          type: 'fingerprint',
        },
      });

      expect(res.valid).toBe(true);
      expect(res.biometricValid).toBe(true);

      // Reintentar con el mismo challengeId debe fallar (anti-replay del reto biométrico)
      const token2 = engine.generate(secret);
      const replayBio = engine.verify(token2, secret, null, {
        userId,
        biometricProof: {
          challengeId: challenge.challengeId,
          userId,
          credentialId: 'cred_bio_alice',
          signature,
          type: 'fingerprint',
        },
      });
      expect(replayBio.valid).toBe(false);
      expect(replayBio.reason).toBe('CHALLENGE_NOT_FOUND');
    });
  });

  describe('Soporte Estricto para Llaves Físicas NFC y Prevención Anti-Clonación', () => {
    it('debe rechazar registro de llave NFC sin clave pública PEM real o con UID inválido', () => {
      const engine = new TotpEngine();
      const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

      expect(() =>
        engine.registerNfcKey({
          userId: 'bob@empresa.com',
          name: 'Llave sin PEM',
          nfcUid: '04:A2:3F:8B',
          publicKeyPem: '',
        })
      ).toThrow();

      expect(() =>
        engine.registerNfcKey({
          userId: 'bob@empresa.com',
          name: 'Llave UID invalido',
          nfcUid: 'NO-ES-HEX',
          publicKeyPem,
        })
      ).toThrow();
    });

    it('debe registrar una llave NFC, validar firma real con contador monotónico y bloquear clones y firmas falsas', () => {
      const engine = new TotpEngine({
        issuer: 'DemoINNOVA',
        requireBiometrics: true,
        requireNfcKey: true,
      });
      const userId = 'bob@empresa.com';
      const secret = TotpEngine.generateSecret();
      const token = engine.generate(secret);

      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

      const key = engine.registerNfcKey({
        userId,
        name: 'YubiKey 5 NFC',
        nfcUid: '04-a2-3f-8b-c1-12-90',
        publicKeyPem,
        initialCounter: 5,
      });

      expect(key.nfcUid).toBe('04:A2:3F:8B:C1:12:90');
      expect(key.transports).toContain('nfc');

      // Firma falsa debe ser rechazada
      const badChallenge = engine.createNfcChallenge(userId);
      const badVerify = engine.verifyNfcAssertion(userId, {
        challengeId: badChallenge.challengeId,
        keyId: key.id,
        nfcUid: key.nfcUid,
        signature: Buffer.from('firma_falsa').toString('base64url'),
        counter: 6,
      });
      expect(badVerify.valid).toBe(false);
      expect(badVerify.reason).toBe('NFC_INVALID_SIGNATURE');

      // Primer toque NFC válido (counter = 6 > 5)
      const nfcChallenge1 = engine.createNfcChallenge(userId);
      const sig1 = cryptoSign(
        'sha256',
        Buffer.from(`${nfcChallenge1.challengeId}:${nfcChallenge1.nonce}:6`, 'utf8'),
        privateKey
      ).toString('base64url');

      const verifyOk = engine.verify(token, secret, null, {
        userId,
        biometricVerified: true,
        nfcAssertion: {
          challengeId: nfcChallenge1.challengeId,
          keyId: key.id,
          nfcUid: '04:A2:3F:8B:C1:12:90',
          signature: sig1,
          counter: 6,
        },
      });

      expect(verifyOk.valid).toBe(true);
      expect(verifyOk.biometricValid).toBe(true);
      expect(verifyOk.nfcValid).toBe(true);

      // Segundo toque con contador <= 6 debe ser detectado como CLON
      const nfcChallenge2 = engine.createNfcChallenge(userId);
      const sigClone = cryptoSign(
        'sha256',
        Buffer.from(`${nfcChallenge2.challengeId}:${nfcChallenge2.nonce}:6`, 'utf8'),
        privateKey
      ).toString('base64url');

      const cloneCheck = engine.verifyNfcAssertion(userId, {
        challengeId: nfcChallenge2.challengeId,
        keyId: key.id,
        signature: sigClone,
        counter: 6,
      });

      expect(cloneCheck.valid).toBe(false);
      expect(cloneCheck.reason).toBe('NFC_CLONE_DETECTED');
    });

    it('debe parsear una URI otpauth:// leída desde un payload NDEF NFC', () => {
      const parsed = NfcKeyManager.parseNdefOtpUri(
        'otpauth://totp/YubiKey:luis@empresa.com?secret=JBSWY3DPEHPK3PXP&issuer=YubiKey'
      );
      expect(parsed.account).toBe('luis@empresa.com');
      expect(parsed.issuer).toBe('YubiKey');
      expect(parsed.secret).toBe('JBSWY3DPEHPK3PXP');
    });
  });

  describe('Modelo de Primera Pantalla: Agregado de Claves del Autenticador 2FA', () => {
    it('debe entregar todos los datos requeridos en la primera pantalla (QR/URI, clave manual, biometría obligatoria y NFC)', () => {
      const engine = new TotpEngine({
        issuer: 'DemoINNOVA',
        requireBiometrics: true,
        requireNfcKey: false,
      });

      const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

      const userId = 'equipo5@innova.com';
      engine.registerNfcKey({
        userId,
        name: 'Titan Security Key NFC',
        nfcUid: '04:11:22:33',
        publicKeyPem,
      });

      const view = engine.getFirstScreenView({
        userId,
        biometricVerified: false,
        backupCodesGenerated: true,
      });

      expect(view.userId).toBe(userId);
      expect(view.manualEntryKey.length).toBeGreaterThanOrEqual(16);
      expect(view.otpauthUrl).toContain('otpauth://totp/DemoINNOVA:equipo5%40innova.com');
      expect(view.parsedUri.secret).toBe(view.manualEntryKey);
      expect(view.countdown.period).toBe(30);
      expect(view.securityPolicies.biometricMandatory).toBe(true);
      expect(view.securityPolicies.biometricStatus).toBe('PENDING');
      expect(view.securityPolicies.nfcSupported).toBe(true);
      expect(view.securityPolicies.nfcKeysCount).toBe(1);
      expect(view.checklist).toHaveLength(4);
      expect(view.checklist.find((c) => c.id === 'biometric_protection')?.required).toBe(true);
      expect(view.checklist.find((c) => c.id === 'nfc_physical_key')?.completed).toBe(true);
    });
  });
});
