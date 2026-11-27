/**
 * Escáner real de códigos QR para imágenes PNG, Data URL, Base64 o matrices RGBA
 * Utiliza jsQR + pngjs para decodificar códigos QR reales y extraer URIs otpauth://
 */

import jsQRImport from 'jsqr';
import { PNG } from 'pngjs';
import { parseOtpUri } from './uri-parser.js';
import type { QrScanResult, RgbaImageData } from './types.js';

type JsQrFn = (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst' }
) => { data: string } | null;

const jsQR: JsQrFn =
  (jsQRImport as unknown as { default?: JsQrFn }).default ?? (jsQRImport as unknown as JsQrFn);

export class QrScanner {
  /**
   * Convierte una entrada (Buffer PNG, Data URL PNG o Base64) a matriz RGBA
   */
  private static toRgba(input: Buffer | string | RgbaImageData): RgbaImageData {
    if (
      typeof input === 'object' &&
      !Buffer.isBuffer(input) &&
      'data' in input &&
      'width' in input &&
      'height' in input
    ) {
      return input;
    }

    let pngBuffer: Buffer;
    if (Buffer.isBuffer(input)) {
      pngBuffer = input;
    } else if (typeof input === 'string') {
      const cleaned = input.replace(/^data:image\/png;base64,/i, '').trim();
      if (!cleaned) {
        throw new Error('La cadena de imagen PNG está vacía.');
      }
      pngBuffer = Buffer.from(cleaned, 'base64');
    } else {
      throw new Error('Formato de imagen no soportado para escaneo QR.');
    }

    const png = PNG.sync.read(pngBuffer);
    return {
      data: new Uint8ClampedArray(png.data),
      width: png.width,
      height: png.height,
    };
  }

  /**
   * Escanea una imagen QR real y, si contiene una URI otpauth://, la parsea y valida.
   */
  static scan(input: Buffer | string | RgbaImageData): QrScanResult {
    let rgba: RgbaImageData;
    try {
      rgba = this.toRgba(input);
    } catch (err) {
      return {
        found: false,
        reason: 'INVALID_IMAGE',
        error: err instanceof Error ? err.message : String(err),
      };
    }

    const decoded = jsQR(rgba.data, rgba.width, rgba.height, {
      inversionAttempts: 'attemptBoth',
    });

    if (!decoded || !decoded.data) {
      return {
        found: false,
        reason: 'QR_NOT_FOUND',
      };
    }

    const rawData = decoded.data.trim();
    if (rawData.toLowerCase().startsWith('otpauth://')) {
      try {
        const parsedUri = parseOtpUri(rawData);
        return {
          found: true,
          rawData,
          isOtpUri: true,
          parsedUri,
        };
      } catch (err) {
        return {
          found: true,
          rawData,
          isOtpUri: false,
          reason: 'INVALID_OTP_URI',
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }

    return {
      found: true,
      rawData,
      isOtpUri: false,
    };
  }
}
