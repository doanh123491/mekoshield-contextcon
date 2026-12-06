import { createHash } from 'node:crypto';

/**
 * Deterministic seeded PRNG (Mulberry32) so every synthetic dataset,
 * trace replay, and benchmark run is 100% reproducible.
 */
export function createPrng(seed = 20270117) {
  let state = seed >>> 0;
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick(rng, list) {
  return list[Math.floor(rng() * list.length)];
}

export function randInt(rng, min, max) {
  return Math.floor(rng() * (max - min + 1)) + min;
}

/**
 * Generates a deterministic RFC-4122 v4-shaped UUID from a namespace string.
 * Real Meko APIs validate datapack_id and memory_id as standard UUIDs.
 */
export function deterministicUuid(seedText) {
  const hex = createHash('sha256').update(String(seedText)).digest('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    '4' + hex.slice(13, 16),
    ((parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80).toString(16).padStart(2, '0') + hex.slice(18, 20),
    hex.slice(20, 32),
  ].join('-');
}

/**
 * Deterministic 32-char lowercase hex conversation ID (matches Meko's normalized conversation_id).
 */
export function deterministicConversationId(seedText) {
  return createHash('sha256').update(String(seedText)).digest('hex').slice(0, 32);
}

/**
 * Stable SHA-256 hex digest for trace verification & replay hash checks.
 */
export function stableHash(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
