import QRCode from 'qrcode';

export class QrService {
  /**
   * Genera una imagen Data URL (Base64 PNG) del código QR a partir de la URL otpauth://
   */
  static async generateDataUrl(otpauthUrl: string): Promise<string> {
    return QRCode.toDataURL(otpauthUrl, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 250,
      color: {
        dark: '#000000',
        light: '#ffffff',
      },
    });
  }

  /**
   * Genera el código QR en formato SVG vectorial
   */
  static async generateSvg(otpauthUrl: string): Promise<string> {
    return QRCode.toString(otpauthUrl, {
      type: 'svg',
      margin: 2,
      errorCorrectionLevel: 'M',
    });
  }
}
