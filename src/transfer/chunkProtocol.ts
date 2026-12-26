import { sha256Hex } from '../crypto/encoding';

export const MIN_CHUNK_BYTES = 16 * 1024; // 16 KB
export const DEFAULT_CHUNK_BYTES = 32 * 1024; // 32 KB
export const MAX_CHUNK_BYTES = 64 * 1024; // 64 KB

export const BUFFERED_LOW_THRESHOLD = 64 * 1024; // 64 KB
export const BUFFERED_HIGH_WATER_MARK = 256 * 1024; // 256 KB

export interface TransferMetaMessage {
  type: 'transfer-meta';
  transferId: string;
  totalBytes: number;
  chunkSize: number;
  totalChunks: number;
  sha256: string;
  fileName: string;
}

export interface TransferReadyMessage {
  type: 'transfer-ready';
  transferId: string;
}

export interface TransferEofMessage {
  type: 'transfer-eof';
  transferId: string;
  sha256: string;
}

export interface TransferAckMessage {
  type: 'transfer-ack';
  transferId: string;
  verified: boolean;
  error?: string;
}

export type TransferControlMessage =
  | TransferMetaMessage
  | TransferReadyMessage
  | TransferEofMessage
  | TransferAckMessage;

export function clampChunkSize(requestedBytes: number): number {
  if (!Number.isFinite(requestedBytes)) return DEFAULT_CHUNK_BYTES;
  return Math.max(MIN_CHUNK_BYTES, Math.min(MAX_CHUNK_BYTES, Math.floor(requestedBytes)));
}

/**
 * Slices a Uint8Array backup payload into chunks of 16KB–64KB.
 */
export function splitIntoChunks(
  payload: Uint8Array,
  chunkSizeBytes: number = DEFAULT_CHUNK_BYTES
): Uint8Array[] {
  const size = clampChunkSize(chunkSizeBytes);
  if (payload.byteLength === 0) {
    return [];
  }
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < payload.byteLength; offset += size) {
    chunks.push(payload.subarray(offset, Math.min(offset + size, payload.byteLength)));
  }
  return chunks;
}

/**
 * Encodes a binary DataChannel frame: [Uint32 Big-Endian chunkIndex (4B)][chunk payload].
 */
export function encodeBinaryChunkFrame(
  chunkIndex: number,
  chunkData: Uint8Array
): ArrayBuffer {
  const frame = new Uint8Array(4 + chunkData.byteLength);
  const view = new DataView(frame.buffer);
  view.setUint32(0, chunkIndex, false);
  frame.set(chunkData, 4);
  return frame.buffer;
}

/**
 * Decodes a binary DataChannel frame into its chunk index and data bytes.
 */
export function decodeBinaryChunkFrame(buffer: ArrayBuffer): {
  chunkIndex: number;
  chunkData: Uint8Array;
} {
  if (buffer.byteLength < 4) {
    throw new Error('Malformed binary chunk frame (shorter than 4-byte header).');
  }
  const view = new DataView(buffer);
  const chunkIndex = view.getUint32(0, false);
  const chunkData = new Uint8Array(buffer.slice(4));
  return { chunkIndex, chunkData };
}

export class ChunkReassembler {
  public readonly meta: TransferMetaMessage;
  private readonly chunks: Array<Uint8Array | undefined>;
  private receivedChunksCount = 0;
  private receivedBytesCount = 0;

  constructor(meta: TransferMetaMessage) {
    if (meta.totalBytes <= 0 || meta.totalBytes > 250 * 1024 * 1024) {
      throw new Error(`Invalid transfer byte size (${meta.totalBytes}).`);
    }
    if (meta.totalChunks <= 0 || meta.totalChunks > 50_000) {
      throw new Error(`Invalid total chunk count (${meta.totalChunks}).`);
    }
    this.meta = meta;
    this.chunks = new Array<Uint8Array | undefined>(meta.totalChunks);
  }

  public addChunk(chunkIndex: number, data: Uint8Array): {
    receivedBytes: number;
    totalBytes: number;
    receivedChunks: number;
    totalChunks: number;
    isComplete: boolean;
  } {
    if (chunkIndex < 0 || chunkIndex >= this.meta.totalChunks) {
      throw new Error(`Chunk index ${chunkIndex} out of bounds.`);
    }

    if (!this.chunks[chunkIndex]) {
      this.chunks[chunkIndex] = data;
      this.receivedChunksCount++;
      this.receivedBytesCount += data.byteLength;
    }

    return {
      receivedBytes: this.receivedBytesCount,
      totalBytes: this.meta.totalBytes,
      receivedChunks: this.receivedChunksCount,
      totalChunks: this.meta.totalChunks,
      isComplete: this.receivedChunksCount === this.meta.totalChunks,
    };
  }

  public async reassembleAndVerify(): Promise<{
    bytes: Uint8Array;
    computedSha256: string;
    expectedSha256: string;
    verified: boolean;
  }> {
    if (this.receivedChunksCount !== this.meta.totalChunks) {
      throw new Error(
        `Incomplete transfer: received ${this.receivedChunksCount}/${this.meta.totalChunks} chunks.`
      );
    }

    const assembled = new Uint8Array(this.meta.totalBytes);
    let offset = 0;

    for (let i = 0; i < this.meta.totalChunks; i++) {
      const part = this.chunks[i];
      if (!part) {
        throw new Error(`Missing chunk #${i} during reassembly.`);
      }
      if (offset + part.byteLength > this.meta.totalBytes) {
        throw new Error('Reassembled chunks exceed declared totalBytes.');
      }
      assembled.set(part, offset);
      offset += part.byteLength;
    }

    if (offset !== this.meta.totalBytes) {
      throw new Error(
        `Byte count mismatch: expected ${this.meta.totalBytes}, got ${offset}.`
      );
    }

    const computedSha256 = await sha256Hex(assembled);
    const verified =
      computedSha256.toLowerCase() === this.meta.sha256.trim().toLowerCase();

    return {
      bytes: assembled,
      computedSha256,
      expectedSha256: this.meta.sha256,
      verified,
    };
  }
}
