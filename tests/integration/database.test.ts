import { describe, it, expect, beforeAll } from 'vitest';
import { initializeDatabase } from '../../src/db/client.js';
import { TotpAlreadyEnabledError, TotpRepository } from '../../src/db/totp.repository.js';
import type { UserTotpRecord, BackupCodeRecord } from '../../src/types/auth.types.js';

describe('TotpRepository - Integración libSQL / Turso', () => {
  let repository: TotpRepository;

  beforeAll(async () => {
    await initializeDatabase();
    repository = new TotpRepository();
  });

  it('debe guardar, consultar, habilitar y deshabilitar un registro de usuario', async () => {
    const testUserId = `test_user_${Date.now()}`;
    const record: UserTotpRecord = {
      userId: testUserId,
      encryptedSecret: 'ivB64:tagB64:ciphertextB64',
      isEnabled: false,
      lastUsedStep: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    await repository.saveUserTotp(record);

    const fetched = await repository.getUserTotp(testUserId);
    expect(fetched).not.toBeNull();
    expect(fetched?.userId).toBe(testUserId);
    expect(fetched?.isEnabled).toBe(false);
    expect(fetched?.lastUsedStep).toBeNull();

    // Habilitar
    const enabled = await repository.enableTotp(testUserId);
    expect(enabled).toBe(true);

    const afterEnable = await repository.getUserTotp(testUserId);
    expect(afterEnable?.isEnabled).toBe(true);

    // Actualizar paso de tiempo usado
    await repository.updateLastUsedStep(testUserId, 555555);
    const afterStep = await repository.getUserTotp(testUserId);
    expect(afterStep?.lastUsedStep).toBe(555555);

    // Deshabilitar
    const disabled = await repository.disableTotp(testUserId);
    expect(disabled).toBe(true);
    const afterDisable = await repository.getUserTotp(testUserId);
    expect(afterDisable?.isEnabled).toBe(false);
  });

  it('debe gestionar códigos de respaldo y consumirlos de forma única', async () => {
    const testUserId = `test_backup_user_${Date.now()}`;
    // Crear primero el usuario para satisfacer la clave foránea en backup_codes
    await repository.saveUserTotp({
      userId: testUserId,
      encryptedSecret: 'iv:tag:cipher',
      isEnabled: true,
      lastUsedStep: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    const codeHash1 = 'hash_code_1_abc';
    const codeHash2 = 'hash_code_2_xyz';

    const codes: BackupCodeRecord[] = [
      { id: `bc_${Date.now()}_1`, userId: testUserId, codeHash: codeHash1, usedAt: null },
      { id: `bc_${Date.now()}_2`, userId: testUserId, codeHash: codeHash2, usedAt: null },
    ];

    await repository.saveBackupCodes(codes);

    const allCodes = await repository.getBackupCodes(testUserId);
    expect(allCodes.length).toBe(2);

    // Consumir el primer código
    const consumedFirst = await repository.consumeBackupCode(testUserId, codeHash1);
    expect(consumedFirst).toBe(true);

    // Intentar consumir de nuevo el mismo código -> debe fallar
    const consumedAgain = await repository.consumeBackupCode(testUserId, codeHash1);
    expect(consumedAgain).toBe(false);

    // El segundo código aún no se ha consumido
    const consumedSecond = await repository.consumeBackupCode(testUserId, codeHash2);
    expect(consumedSecond).toBe(true);
  });

  it('debe ejecutar saveTotpSetupTransactional de forma atómica con rollback completo ante fallos', async () => {
    const txUserId = `test_tx_user_${Date.now()}`;
    const t0 = new Date().toISOString();

    await repository.saveTotpSetupTransactional(
      {
        userId: txUserId,
        encryptedSecret: 'iv1:tag1:cipher1',
        isEnabled: false,
        lastUsedStep: null,
        createdAt: t0,
        updatedAt: t0,
      },
      [
        { id: `bc_${txUserId}_a`, userId: txUserId, codeHash: 'hash_a', usedAt: null },
        { id: `bc_${txUserId}_b`, userId: txUserId, codeHash: 'hash_b', usedAt: null },
      ]
    );

    const dupId = `bc_${txUserId}_dup`;
    // Provocar fallo en medio de la transacción (PK duplicada en segundo código de respaldo)
    await expect(
      repository.saveTotpSetupTransactional(
        {
          userId: txUserId,
          encryptedSecret: 'iv2:tag2:cipher2',
          isEnabled: false,
          lastUsedStep: null,
          createdAt: t0,
          updatedAt: new Date(Date.now() + 1000).toISOString(),
        },
        [
          { id: dupId, userId: txUserId, codeHash: 'hash_new_1', usedAt: null },
          { id: dupId, userId: txUserId, codeHash: 'hash_new_2', usedAt: null },
        ]
      )
    ).rejects.toThrow();

    // El rollback debe mantener el secreto original y los 2 backup codes previos intactos
    const storedTotp = await repository.getUserTotp(txUserId);
    expect(storedTotp?.encryptedSecret).toBe('iv1:tag1:cipher1');
    const storedCodes = await repository.getBackupCodes(txUserId);
    expect(storedCodes.map((c) => c.codeHash).sort()).toEqual(['hash_a', 'hash_b']);
  });

  it('debe persistir credenciales biométricas y contadores NFC atómicos en SQLite', async () => {
    const hwUser = `test_hw_user_${Date.now()}`;
    const nowIso = new Date().toISOString();

    await repository.saveBiometricCredential({
      userId: hwUser,
      credentialId: 'cred_persist_1',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----',
      type: 'fingerprint',
      createdAt: nowIso,
    });
    expect(await repository.getBiometricCredentials(hwUser)).toHaveLength(1);

    await repository.saveBiometricChallenge({
      challengeId: `bio_ch_${Date.now()}`,
      userId: hwUser,
      nonce: 'nonce_123',
      rpId: 'localhost',
      userVerification: 'required',
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    });
    const bioChList = await repository.getBiometricCredentials(hwUser);
    expect(bioChList[0].credentialId).toBe('cred_persist_1');

    const keyId = `nfc_key_${Date.now()}`;
    await repository.saveNfcKey({
      id: keyId,
      userId: hwUser,
      name: 'Llave SQLite',
      nfcUid: '04:AA:BB:CC:DD:EE:FF',
      credentialId: 'cred_nfc_1',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nNFC\n-----END PUBLIC KEY-----',
      counter: 1,
      transports: ['nfc'],
      createdAt: nowIso,
    });

    expect(await repository.advanceNfcKeyCounter(hwUser, keyId, 2, nowIso)).toBe(true);
    // Contador igual o menor debe ser rechazado atómicamente (anti-clonación)
    expect(await repository.advanceNfcKeyCounter(hwUser, keyId, 2, nowIso)).toBe(false);
    expect(await repository.advanceNfcKeyCounter(hwUser, keyId, 1, nowIso)).toBe(false);

    const keys = await repository.getNfcKeys(hwUser);
    expect(keys).toHaveLength(1);
    expect(keys[0].counter).toBe(2);
  });

  it('debe impedir sobrescritura de usuario activo y carreras concurrentes anti-replay en SQLite', async () => {
    const raceUser = `test_race_user_${Date.now()}`;
    const t0 = new Date().toISOString();

    await repository.saveTotpSetupTransactional(
      {
        userId: raceUser,
        encryptedSecret: 'iv:tag:cipher_initial',
        isEnabled: false,
        lastUsedStep: null,
        createdAt: t0,
        updatedAt: t0,
      },
      [{ id: `bc_${raceUser}_1`, userId: raceUser, codeHash: 'hash_init', usedAt: null }]
    );

    // Dos activaciones concurrentes con el mismo paso: solo una debe ganar
    const [act1, act2] = await Promise.all([
      repository.activateTotpWithStep(raceUser, 100),
      repository.activateTotpWithStep(raceUser, 100),
    ]);
    expect([act1, act2].filter(Boolean)).toHaveLength(1);

    // saveTotpSetupTransactional debe rechazar sobrescritura atómica si ya está activo
    await expect(
      repository.saveTotpSetupTransactional(
        {
          userId: raceUser,
          encryptedSecret: 'iv:tag:cipher_hijack',
          isEnabled: false,
          lastUsedStep: null,
          createdAt: t0,
          updatedAt: t0,
        },
        [{ id: `bc_${raceUser}_2`, userId: raceUser, codeHash: 'hash_hijack', usedAt: null }]
      )
    ).rejects.toBeInstanceOf(TotpAlreadyEnabledError);

    expect((await repository.getUserTotp(raceUser))?.encryptedSecret).toBe('iv:tag:cipher_initial');

    // Dos avances concurrentes con el mismo step 101: solo uno debe ganar
    const [adv1, adv2] = await Promise.all([
      repository.advanceLastUsedStep(raceUser, 101),
      repository.advanceLastUsedStep(raceUser, 101),
    ]);
    expect([adv1, adv2].filter(Boolean)).toHaveLength(1);
    expect((await repository.getUserTotp(raceUser))?.lastUsedStep).toBe(101);
  });
});
