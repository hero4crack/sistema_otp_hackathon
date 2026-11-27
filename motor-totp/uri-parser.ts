/**
 * Parser y Generador de URIs otpauth:// ("PARCE URY" / PARSE URI)
 * Compatible con Google Authenticator, Authy, 1Password y Bitwarden
 */

import { isValidBase32 } from './base32.js';
import type { ParsedOtpUri, CreateOtpUriOptions, OtpAlgorithm, OtpType } from './types.js';

export class OtpUriError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OtpUriError';
  }
}

/**
 * Valida de forma segura si una cadena es una URI otpauth:// válida sin lanzar excepciones
 */
export function isValidOtpUri(uriString: string): boolean {
  try {
    parseOtpUri(uriString);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parsea una URI con esquema otpauth:// y extrae todos sus parámetros estructurados
 */
export function parseOtpUri(uriString: string): ParsedOtpUri {
  if (!uriString || typeof uriString !== 'string') {
    throw new OtpUriError('La URI no puede estar vacía o nula.');
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(uriString.trim());
  } catch {
    throw new OtpUriError(`Formato de URL inválido: ${uriString}`);
  }

  if (parsedUrl.protocol.toLowerCase() !== 'otpauth:') {
    throw new OtpUriError(`Protocolo inválido '${parsedUrl.protocol}'. Se requiere 'otpauth:'`);
  }

  const typeStr = parsedUrl.host.toLowerCase();
  if (typeStr !== 'totp' && typeStr !== 'hotp') {
    throw new OtpUriError(`Tipo OTP inválido '${typeStr}'. Se requiere 'totp' o 'hotp'.`);
  }
  const type: OtpType = typeStr;

  // Extraer label desde pathname
  let rawPath = parsedUrl.pathname;
  if (rawPath.startsWith('/')) {
    rawPath = rawPath.slice(1);
  }
  const fullLabel = decodeURIComponent(rawPath).trim();
  if (!fullLabel) {
    throw new OtpUriError('La URI debe contener una etiqueta de cuenta válida en el path.');
  }

  // Parsear query parameters
  const rawParams: Record<string, string> = {};
  for (const [key, value] of parsedUrl.searchParams.entries()) {
    rawParams[key.toLowerCase()] = value;
  }

  // Validar parámetro 'secret'
  const rawSecret = rawParams['secret'];
  if (!rawSecret) {
    throw new OtpUriError("Parámetro obligatorio 'secret' no encontrado en la URI.");
  }
  const secret = rawSecret.toUpperCase().replace(/[\s=-]/g, '');
  if (!isValidBase32(secret)) {
    throw new OtpUriError(`El secreto provisto '${rawSecret}' no es un Base32 válido.`);
  }

  // Separar Issuer y Account del label si contiene ":"
  let labelIssuer = '';
  let account = fullLabel;
  const colonIndex = fullLabel.indexOf(':');
  if (colonIndex !== -1) {
    labelIssuer = fullLabel.slice(0, colonIndex).trim();
    account = fullLabel.slice(colonIndex + 1).trim();
  }

  const queryIssuer = (rawParams['issuer'] || '').trim();
  const issuer = queryIssuer || labelIssuer || 'DefaultIssuer';

  // Algoritmo
  const rawAlgo = (rawParams['algorithm'] || 'SHA1').toUpperCase();
  if (rawAlgo !== 'SHA1' && rawAlgo !== 'SHA256' && rawAlgo !== 'SHA512') {
    throw new OtpUriError(`Algoritmo no soportado: '${rawAlgo}'. Algoritmos soportados: SHA1, SHA256, SHA512.`);
  }
  const algorithm = rawAlgo as OtpAlgorithm;

  // Dígitos (por defecto 6)
  let digits = 6;
  if (rawParams['digits']) {
    const d = parseInt(rawParams['digits'], 10);
    if (isNaN(d) || d < 6 || d > 10) {
      throw new OtpUriError(`Parámetro digits inválido: '${rawParams['digits']}'. Debe ser entre 6 y 10.`);
    }
    digits = d;
  }

  // Periodo (solo TOTP, por defecto 30)
  let period = 30;
  if (rawParams['period']) {
    const p = parseInt(rawParams['period'], 10);
    if (isNaN(p) || p <= 0) {
      throw new OtpUriError(`Parámetro period inválido: '${rawParams['period']}'. Debe ser un entero positivo.`);
    }
    period = p;
  }

  // Contador (solo HOTP)
  let counter: number | undefined;
  if (type === 'hotp') {
    if (rawParams['counter'] === undefined) {
      throw new OtpUriError("El modo HOTP requiere el parámetro 'counter'.");
    }
    const c = parseInt(rawParams['counter'], 10);
    if (isNaN(c) || c < 0) {
      throw new OtpUriError(`Parámetro counter inválido para HOTP: '${rawParams['counter']}'.`);
    }
    counter = c;
  }

  return {
    type,
    label: fullLabel,
    issuer,
    account,
    secret,
    algorithm,
    digits,
    period,
    counter,
    rawParams,
  };
}

/**
 * Crea una URI estándar otpauth:// compatible con Google Authenticator
 */
export function createOtpUri(options: CreateOtpUriOptions): string {
  const {
    type = 'totp',
    account,
    issuer,
    secret,
    algorithm = 'SHA1',
    digits = 6,
    period = 30,
    counter,
  } = options;

  if (!account || !account.trim()) {
    throw new OtpUriError("El campo 'account' es obligatorio.");
  }
  if (!issuer || !issuer.trim()) {
    throw new OtpUriError("El campo 'issuer' es obligatorio.");
  }
  if (!secret || !secret.trim()) {
    throw new OtpUriError("El campo 'secret' es obligatorio.");
  }

  const cleanSecret = secret.toUpperCase().replace(/[\s=-]/g, '');
  if (!isValidBase32(cleanSecret)) {
    throw new OtpUriError('El secreto provisto no es una cadena Base32 válida.');
  }

  if (type === 'hotp' && (counter === undefined || counter === null || counter < 0)) {
    throw new OtpUriError("El tipo HOTP requiere un valor de 'counter' mayor o igual a 0.");
  }

  // Construir el label estándar: Issuer:Account
  const encodedIssuer = encodeURIComponent(issuer.trim());
  const encodedAccount = encodeURIComponent(account.trim());
  const label = `${encodedIssuer}:${encodedAccount}`;

  const queryParams = new URLSearchParams();
  queryParams.set('secret', cleanSecret);
  queryParams.set('issuer', issuer.trim());
  queryParams.set('algorithm', algorithm);
  queryParams.set('digits', digits.toString());

  if (type === 'totp') {
    queryParams.set('period', period.toString());
  } else if (type === 'hotp' && counter !== undefined) {
    queryParams.set('counter', counter.toString());
  }

  return `otpauth://${type}/${label}?${queryParams.toString()}`;
}
