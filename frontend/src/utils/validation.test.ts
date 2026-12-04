import { describe, expect, it } from 'vitest';
import { isValidUuid, normalizeUuid, UUID_PATTERN } from './validation';

describe('UUID structural validation', () => {
  const valid = {
    v4: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3',
    v7: '018f3b1a-9f2c-7b7e-8c10-2a6d4e0b71c3',
    v8: '9f2c3b1a-9f2c-8b7e-8c10-2a6d4e0b71c3',
    uppercase: '5F5F3B1A-9F2C-4B7E-8C10-2A6D4E0B71C3',
    lowercase: '5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c3',
    otherVersion: '5f5f3b1a-9f2c-fb7e-8c10-2a6d4e0b71c3',
  };

  it('accepts a version 4 UUID', () => {
    expect(isValidUuid(valid.v4)).toBe(true);
  });

  it('accepts a version 7 UUID', () => {
    expect(isValidUuid(valid.v7)).toBe(true);
  });

  it('accepts a version 8 UUID', () => {
    expect(isValidUuid(valid.v8)).toBe(true);
  });

  it('accepts uppercase hexadecimal characters', () => {
    expect(isValidUuid(valid.uppercase)).toBe(true);
  });

  it('accepts lowercase hexadecimal characters', () => {
    expect(isValidUuid(valid.lowercase)).toBe(true);
  });

  it('accepts a canonical UUID with a different version nibble', () => {
    expect(isValidUuid(valid.otherVersion)).toBe(true);
    expect(UUID_PATTERN.test(valid.otherVersion)).toBe(true);
  });

  it('preserves whitespace trimming before validation', () => {
    expect(normalizeUuid(`  ${valid.v7}\n`)).toBe(valid.v7);
    expect(isValidUuid(`  ${valid.v7}\n`)).toBe(true);
  });

  it('rejects arbitrary text', () => {
    expect(isValidUuid('not-a-uuid')).toBe(false);
  });

  it('rejects an empty string', () => {
    expect(isValidUuid('')).toBe(false);
  });

  it('rejects a missing UUID group', () => {
    expect(isValidUuid('5f5f3b1a-9f2c-4b7e-2a6d4e0b71c3')).toBe(false);
  });

  it('rejects an incorrect group length', () => {
    expect(isValidUuid('5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71c')).toBe(false);
  });

  it('rejects non-hexadecimal characters', () => {
    expect(isValidUuid('5f5f3b1a-9f2c-4b7e-8c10-2a6d4e0b71g3')).toBe(false);
  });

  it('rejects extra characters before or after the UUID', () => {
    expect(isValidUuid(`x${valid.v4}`)).toBe(false);
    expect(isValidUuid(`${valid.v4}x`)).toBe(false);
  });

  it('rejects incorrect hyphen placement', () => {
    expect(isValidUuid('5f5f3b1a9f2c-4b7e-8c10-2a6d4e0b71c3')).toBe(false);
    expect(isValidUuid('5f5f3b1a-9f2c4b7e-8c10-2a6d4e0b71c3')).toBe(false);
  });
});
