import QRCode from 'qrcode';

/**
 * Generates an inline SVG QR code string for a device pairing code or transfer link.
 */
export async function renderPairingQrSvg(content: string): Promise<string> {
  return QRCode.toString(content, {
    type: 'svg',
    errorCorrectionLevel: 'M',
    margin: 1,
    width: 180,
    color: {
      dark: '#e2e8f0',
      light: '#0f172a',
    },
  });
}
