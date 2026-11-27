/**
 * Motor OCR (Reconocimiento Óptico de Caracteres) para 2FA
 * Combina Tesseract.js sobre imágenes reales con normalización inteligente
 * para extraer URIs otpauth://, secretos Base32, códigos de respaldo XXXX-XXXX y tokens.
 */

import { createWorker } from 'tesseract.js';
import { isValidBase32 } from './base32.js';
import { parseOtpUri } from './uri-parser.js';
import type { OcrScanResult, ParsedOtpUri } from './types.js';

export class OcrScanner {
  /**
   * Corrige errores típicos de OCR en candidatos Base32 (ej: 0->O, 1->I, 8->B)
   * únicamente cuando el candidato tiene longitud suficiente para ser una clave secreta.
   */
  private static normalizeOcrBase32Candidate(candidate: string): string {
    return candidate
      .toUpperCase()
      .replace(/[\s-]/g, '')
      .replace(/0/g, 'O')
      .replace(/1/g, 'I')
      .replace(/8/g, 'B');
  }

  /**
   * Extrae de texto reconocido por OCR todas las URIs otpauth://, secretos Base32,
   * códigos de respaldo XXXX-XXXX y códigos TOTP de 6 dígitos.
   */
  static extractOtpDataFromText(rawText: string): OcrScanResult {
    const text = (rawText || '').trim();
    if (!text) {
      return {
        found: false,
        rawText: '',
        otpUris: [],
        base32Secrets: [],
        backupCodes: [],
        totpCodes: [],
      };
    }

    // 1. Extraer URIs otpauth://
    const otpUris: ParsedOtpUri[] = [];
    const uriMatches = text.match(/otpauth:\/\/[^\s"'<>]+/gi) ?? [];
    for (const uri of uriMatches) {
      try {
        otpUris.push(parseOtpUri(uri));
      } catch {
        // Ignorar URIs malformadas detectadas parcialmente por OCR
      }
    }

    // 2. Extraer códigos de respaldo en formato XXXX-XXXX (hex/alfanuméricos de 4-4)
    const backupSet = new Set<string>();
    const backupMatches = text.match(/\b[A-Z0-9]{4}-[A-Z0-9]{4}\b/gi) ?? [];
    for (const code of backupMatches) {
      backupSet.add(code.toUpperCase());
    }

    // 3. Extraer secretos Base32 (>= 16 caracteres, agrupados o continuos)
    const secretSet = new Set<string>();
    for (const parsed of otpUris) {
      secretSet.add(parsed.secret);
    }

    // Buscar bloques continuos o separados por espacios/guiones de al menos 16 caracteres Base32
    const candidateBlocks = text.match(/\b(?:[A-Z012-8]{4}[\s-]?){4,}[A-Z012-8=]{0,8}\b/gi) ?? [];
    for (const block of candidateBlocks) {
      // Evitar confundir códigos de respaldo XXXX-XXXX (8 chars) con secretos Base32
      const rawNoSep = block.replace(/[\s=-]/g, '');
      if (rawNoSep.length < 16) continue;

      const normalized = this.normalizeOcrBase32Candidate(block).replace(/=/g, '');
      if (normalized.length >= 16 && isValidBase32(normalized)) {
        secretSet.add(normalized);
      }
    }

    // 4. Extraer códigos TOTP numéricos de 6 dígitos (ej: "123456" o "123 456")
    const totpSet = new Set<string>();
    const totpMatches = text.match(/\b\d{3}\s?\d{3}\b/g) ?? [];
    for (const m of totpMatches) {
      totpSet.add(m.replace(/\s/g, ''));
    }

    const found =
      otpUris.length > 0 ||
      secretSet.size > 0 ||
      backupSet.size > 0 ||
      totpSet.size > 0;

    return {
      found,
      rawText: text,
      otpUris,
      base32Secrets: Array.from(secretSet),
      backupCodes: Array.from(backupSet),
      totpCodes: Array.from(totpSet),
    };
  }

  /**
   * Ejecuta OCR real con Tesseract.js sobre una imagen (Buffer, ruta o Data URL)
   * y extrae automáticamente secretos, URIs otpauth:// y códigos de respaldo.
   */
  static async scanImage(image: Buffer | string, lang = 'eng'): Promise<OcrScanResult> {
    const worker = await createWorker(lang);
    try {
      const {
        data: { text, confidence },
      } = await worker.recognize(image);

      const extracted = this.extractOtpDataFromText(text);
      return {
        ...extracted,
        confidence,
      };
    } finally {
      await worker.terminate();
    }
  }
}
