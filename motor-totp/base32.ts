/**
 * Implementación de codificación y decodificación Base32 bajo RFC 4648
 */

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Valida si una cadena de texto es una clave Base32 válida
 */
export function isValidBase32(str: string): boolean {
  if (typeof str !== 'string' || str.trim().length === 0) {
    return false;
  }
  const clean = str.toUpperCase().replace(/[\s=-]/g, '');
  if (clean.length === 0) {
    return false;
  }
  return /^[A-Z2-7]+$/.test(clean);
}

/**
 * Codifica un Buffer o Uint8Array a una cadena Base32
 */
export function encodeBase32(buffer: Uint8Array | Buffer, pad = false): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += ALPHABET[(value << (5 - bits)) & 31];
  }

  if (pad) {
    while (output.length % 8 !== 0) {
      output += '=';
    }
  }

  return output;
}

/**
 * Decodifica una cadena Base32 a un Buffer de bytes
 */
export function decodeBase32(base32Str: string): Buffer {
  if (typeof base32Str !== 'string') {
    throw new TypeError('El secreto Base32 debe ser una cadena de texto.');
  }

  const clean = base32Str.toUpperCase().replace(/[\s=-]/g, '');
  if (clean.length === 0) {
    throw new Error('Cadena Base32 vacía o inválida.');
  }

  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const char = clean[i];
    const idx = ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error(`Carácter Base32 inválido: '${char}' en la posición ${i}.`);
    }
    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return Buffer.from(out);
}
