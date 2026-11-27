import { describe, it, expect, beforeAll } from 'vitest';
import { initializeDatabase } from '../../src/db/client.js';
import { TotpRepository } from '../../src/db/totp.repository.js';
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
});
