import { describe, it, expect } from 'vitest';
import QRCode from 'qrcode';
import { PNG } from 'pngjs';
import { TotpEngine } from '../../motor-totp/totp-engine.js';

describe('Motor TOTP - Escáner Real de QR y OCR (jsQR + pngjs + Tesseract.js)', () => {
  it('debe decodificar una imagen PNG real de código QR y extraer la URI otpauth:// parseada', async () => {
    const engine = new TotpEngine({ issuer: 'DemoINNOVA' });
    const setup = engine.setupTotp('hector@innova.com');

    // Generar una imagen PNG real del código QR
    const qrDataUrl = await QRCode.toDataURL(setup.otpauthUrl, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 300,
    });

    const scanResult = TotpEngine.scanQrCode(qrDataUrl);

    expect(scanResult.found).toBe(true);
    expect(scanResult.isOtpUri).toBe(true);
    expect(scanResult.rawData).toBe(setup.otpauthUrl);
    expect(scanResult.parsedUri).toBeDefined();
    expect(scanResult.parsedUri!.account).toBe('hector@innova.com');
    expect(scanResult.parsedUri!.issuer).toBe('DemoINNOVA');
    expect(scanResult.parsedUri!.secret).toBe(setup.secret);

    // Verificar que el secreto extraído del QR genera tokens válidos
    const token = TotpEngine.generateToken(scanResult.parsedUri!.secret);
    const verify = TotpEngine.verifyToken(token, setup.secret);
    expect(verify.valid).toBe(true);
  });

  it('debe devolver found: false cuando la imagen no contiene ningún código QR válido', () => {
    const blank = new PNG({ width: 100, height: 100 });
    blank.data.fill(255); // Imagen completamente blanca
    const pngBuffer = PNG.sync.write(blank);

    const scanResult = TotpEngine.scanQrCode(pngBuffer);
    expect(scanResult.found).toBe(false);
    expect(scanResult.reason).toBe('QR_NOT_FOUND');
  });

  it('debe devolver INVALID_IMAGE ante bytes corruptos o imagen vacía', () => {
    const res = TotpEngine.scanQrCode(Buffer.from('no-es-un-png'));
    expect(res.found).toBe(false);
    expect(res.reason).toBe('INVALID_IMAGE');
  });

  it('debe extraer secretos Base32, URIs otpauth:// y códigos de respaldo desde texto OCR con corrección de ambigüedades', () => {
    const ocrRawText = `
      Configuración de Autenticación 2FA - GitHub
      Cuenta: hector@empresa.com
      Clave manual: JBSW Y3DP EHPK 3PXP
      URI: otpauth://totp/GitHub:hector%40empresa.com?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub
      Códigos de respaldo de emergencia:
      A1B2-C3D4   9F8E-7D6C
      Código actual: 482 910
    `;

    const ocrResult = TotpEngine.extractFromOcrText(ocrRawText);

    expect(ocrResult.found).toBe(true);
    expect(ocrResult.otpUris).toHaveLength(1);
    expect(ocrResult.otpUris[0].issuer).toBe('GitHub');
    expect(ocrResult.base32Secrets).toContain('JBSWY3DPEHPK3PXP');
    expect(ocrResult.base32Secrets).toContain('GEZDGNBVGY3TQOJQ');
    expect(ocrResult.backupCodes).toEqual(['A1B2-C3D4', '9F8E-7D6C']);
    expect(ocrResult.totpCodes).toContain('482910');
  });

  it('debe devolver found: false si el texto OCR no contiene datos 2FA válidos', () => {
    const emptyOcr = TotpEngine.extractFromOcrText('Hola mundo, este texto no tiene claves ni códigos.');
    expect(emptyOcr.found).toBe(false);
    expect(emptyOcr.base32Secrets).toHaveLength(0);
    expect(emptyOcr.backupCodes).toHaveLength(0);
    expect(emptyOcr.otpUris).toHaveLength(0);
  });
});
