import { toArrayBuffer } from './encoding';

/**
 * Compresses raw bytes using the native browser CompressionStream ('gzip').
 */
export async function compressGzip(input: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === 'undefined') {
    throw new Error('CompressionStream API is not available in this environment.');
  }

  const cs = new CompressionStream('gzip');
  const blob = new Blob([toArrayBuffer(input)]);
  const compressedStream = blob.stream().pipeThrough(cs);
  const arrayBuffer = await new Response(compressedStream).arrayBuffer();
  return new Uint8Array(arrayBuffer);
}

/**
 * Decompresses gzip bytes using the native browser DecompressionStream ('gzip').
 */
export async function decompressGzip(compressed: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream API is not available in this environment.');
  }

  try {
    const ds = new DecompressionStream('gzip');
    const blob = new Blob([toArrayBuffer(compressed)]);
    const decompressedStream = blob.stream().pipeThrough(ds);
    const arrayBuffer = await new Response(decompressedStream).arrayBuffer();
    return new Uint8Array(arrayBuffer);
  } catch {
    throw new Error('Decompression failed: backup archive is corrupted or truncated.');
  }
}
