import { describe, it, expect } from 'vitest';
import {
  parseOtpUri,
  createOtpUri,
  isValidOtpUri,
  OtpUriError,
} from '../../motor-totp/uri-parser.js';

describe('PARSER URI & Creador URI ("PARCE URY")', () => {
  const validSecret = 'JBSWY3DPEHPK3PXP'; // Base32 válido

  it('debe parsear correctamente una URI otpauth:// estándar con label y parámetros completos', () => {
    const uri = `otpauth://totp/MiEmpresa:juan.perez%40empresa.com?secret=${validSecret}&issuer=MiEmpresa&algorithm=SHA256&digits=8&period=60`;

    const parsed = parseOtpUri(uri);

    expect(parsed.type).toBe('totp');
    expect(parsed.issuer).toBe('MiEmpresa');
    expect(parsed.account).toBe('juan.perez@empresa.com');
    expect(parsed.secret).toBe(validSecret);
    expect(parsed.algorithm).toBe('SHA256');
    expect(parsed.digits).toBe(8);
    expect(parsed.period).toBe(60);
    expect(parsed.counter).toBeUndefined();
  });

  it('debe parsear URI sin prefijo de emisor en el label usando el parámetro issuer', () => {
    const uri = `otpauth://totp/usuario_seguro?secret=${validSecret}&issuer=Google`;

    const parsed = parseOtpUri(uri);

    expect(parsed.type).toBe('totp');
    expect(parsed.issuer).toBe('Google');
    expect(parsed.account).toBe('usuario_seguro');
    expect(parsed.secret).toBe(validSecret);
    expect(parsed.digits).toBe(6); // Valor por defecto
    expect(parsed.period).toBe(30); // Valor por defecto
    expect(parsed.algorithm).toBe('SHA1'); // Valor por defecto
  });

  it('debe parsear URI de tipo HOTP con parámetro counter obligatorio', () => {
    const uri = `otpauth://hotp/Banco:cliente123?secret=${validSecret}&counter=15`;

    const parsed = parseOtpUri(uri);

    expect(parsed.type).toBe('hotp');
    expect(parsed.issuer).toBe('Banco');
    expect(parsed.account).toBe('cliente123');
    expect(parsed.counter).toBe(15);
  });

  it('debe crear una URI válida con createOtpUri y permitir re-parsearla con fidelidad (Round-trip)', () => {
    const options = {
      type: 'totp' as const,
      account: 'contacto@dominio.org',
      issuer: 'InnovaLab',
      secret: validSecret,
      algorithm: 'SHA1' as const,
      digits: 6,
      period: 30,
    };

    const uri = createOtpUri(options);
    expect(uri).toContain('otpauth://totp/InnovaLab:contacto%40dominio.org');
    expect(uri).toContain(`secret=${validSecret}`);
    expect(uri).toContain('issuer=InnovaLab');

    const parsed = parseOtpUri(uri);
    expect(parsed.account).toBe(options.account);
    expect(parsed.issuer).toBe(options.issuer);
    expect(parsed.secret).toBe(options.secret);
    expect(parsed.algorithm).toBe(options.algorithm);
    expect(parsed.digits).toBe(options.digits);
    expect(parsed.period).toBe(options.period);
  });

  it('debe validar URIs con isValidOtpUri de forma segura', () => {
    expect(isValidOtpUri(`otpauth://totp/App:user?secret=${validSecret}`)).toBe(true);
    expect(isValidOtpUri('https://google.com')).toBe(false);
    expect(isValidOtpUri('otpauth://invalid/user?secret=123')).toBe(false);
    expect(isValidOtpUri('')).toBe(false);
  });

  it('debe lanzar OtpUriError descriptivo ante errores de formato o parámetros faltantes', () => {
    // Falta secret
    expect(() => parseOtpUri('otpauth://totp/App:user')).toThrow(OtpUriError);

    // Protocolo incorrecto
    expect(() => parseOtpUri('http://totp/App:user?secret=JBSWY3DPEHPK3PXP')).toThrow(OtpUriError);

    // Tipo no soportado
    expect(() => parseOtpUri('otpauth://unknown/App:user?secret=JBSWY3DPEHPK3PXP')).toThrow(OtpUriError);

    // Algoritmo no soportado
    expect(() => parseOtpUri(`otpauth://totp/App:user?secret=${validSecret}&algorithm=MD5`)).toThrow(OtpUriError);

    // HOTP sin counter
    expect(() => parseOtpUri(`otpauth://hotp/App:user?secret=${validSecret}`)).toThrow(OtpUriError);
  });
});
