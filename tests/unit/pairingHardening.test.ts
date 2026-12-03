import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { describe, expect, it } from 'vitest';
import {
  CHM_DEVICE_PAIRING_PROTOCOL_ID,
  CHM_DEVICE_PAIRING_VERSION,
  ChmExchangeError,
  MAX_PAIRING_CBOR_BYTES,
  MAX_REGISTRY_EXPORT_BYTES,
  PAIRING_ENVELOPE_KIND,
  buildDeviceRegistrySigningMessage,
  computePairingConfirmationCode,
  createSignedDeviceRegistrySnapshot,
  createSignedEnrollmentCertificate,
  createSignedPairingRequest,
  decodeCanonicalCbor,
  encodePairingEnvelope,
  generateEd25519TestKeypairSync,
  parsePairingQrInput,
  reconcileRegistrySnapshotImport,
  signEd25519WithSeedSync,
} from '../../src/core.js';

// Deterministic past timestamp so "real now" is unambiguously far beyond the
// pairing request TTL (the suite must not depend on the host clock drifting).
const PAST_NOW = 1_700_000_000;

describe('CHM-DEVICE-PAIRING-v1 hardening (audit regressions)', () => {
  it('rejects approval of an already-expired pairing request when issuedAt is supplied', async () => {
    const owner = generateEd25519TestKeypairSync();
    const device = generateEd25519TestKeypairSync();

    const req = await createSignedPairingRequest({
      devicePublicKey: device.publicKey32,
      deviceDisplayName: 'Expired Phone',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(device.seed32, m),
      issuedAt: PAST_NOW,
      ttlSeconds: 300,
    });
    expect(req.payload.expiresAt).toBe(PAST_NOW + 300);

    // `issuedAt` is signed metadata, not a clock: supplying it must NOT move "now"
    // backwards and silently disable the expiry gate.
    await expect(
      createSignedEnrollmentCertificate({
        request: req,
        ownerPublicKey: owner.publicKey32,
        ownerDisplayName: 'Owner',
        signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
        issuedAt: PAST_NOW + 10,
      }),
    ).rejects.toThrow(/expired/i);

    // Positive control: an explicit in-window clock approves the same request.
    const cert = await createSignedEnrollmentCertificate({
      request: req,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 10,
    });
    expect(cert.payload.issuedAt).toBe(PAST_NOW + 10);
  });

  it('refuses to export a registry that conflates two device keys under one deviceId', async () => {
    const owner = generateEd25519TestKeypairSync();
    const victim = generateEd25519TestKeypairSync();
    const attacker = generateEd25519TestKeypairSync();

    const victimReq = await createSignedPairingRequest({
      devicePublicKey: victim.publicKey32,
      deviceDisplayName: 'Victim iPad',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(victim.seed32, m),
      issuedAt: PAST_NOW,
    });
    const victimCert = await createSignedEnrollmentCertificate({
      request: victimReq,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 5,
    });

    // A second device replays the victim's deviceId (self-chosen 16-byte field).
    const attackerReq = await createSignedPairingRequest({
      deviceId: victimCert.payload.deviceId,
      devicePublicKey: attacker.publicKey32,
      deviceDisplayName: 'Victim iPad',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(attacker.seed32, m),
      issuedAt: PAST_NOW + 10,
    });
    const attackerCert = await createSignedEnrollmentCertificate({
      request: attackerReq,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 15,
    });

    await expect(
      createSignedDeviceRegistrySnapshot({
        ownerPublicKey: owner.publicKey32,
        ownerDisplayName: 'Owner',
        signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
        certificates: [victimCert, attackerCert],
        revocations: [],
        exportedAt: PAST_NOW + 20,
      }),
    ).rejects.toThrow(/deviceId|conflict/i);

    // Same device re-enrolled with the SAME key keeps the newest certificate and
    // must remain exportable.
    const reEnrolledReq = await createSignedPairingRequest({
      deviceId: victimCert.payload.deviceId,
      devicePublicKey: victim.publicKey32,
      deviceDisplayName: 'Victim iPad (re-enrolled)',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(victim.seed32, m),
      issuedAt: PAST_NOW + 30,
    });
    const reEnrolledCert = await createSignedEnrollmentCertificate({
      request: reEnrolledReq,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 35,
    });
    const snapshot = await createSignedDeviceRegistrySnapshot({
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      certificates: [victimCert, reEnrolledCert],
      revocations: [],
      exportedAt: PAST_NOW + 40,
    });
    expect(snapshot.payload.certificates).toHaveLength(1);
    expect(snapshot.payload.certificates[0].payload.deviceDisplayName).toBe(
      'Victim iPad (re-enrolled)',
    );
  });

  it('rejects stale signed registry snapshots when a sequence high-water mark is supplied', async () => {
    const owner = generateEd25519TestKeypairSync();
    const device = generateEd25519TestKeypairSync();
    const req = await createSignedPairingRequest({
      devicePublicKey: device.publicKey32,
      deviceDisplayName: 'Phone',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(device.seed32, m),
      issuedAt: PAST_NOW,
    });
    const cert = await createSignedEnrollmentCertificate({
      request: req,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 5,
    });

    const newer = await createSignedDeviceRegistrySnapshot({
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      certificates: [cert],
      revocations: [],
      sequence: 5,
      exportedAt: PAST_NOW + 10,
    });
    const stale = await createSignedDeviceRegistrySnapshot({
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      certificates: [cert],
      revocations: [],
      sequence: 4,
      exportedAt: PAST_NOW + 20,
    });

    // First import establishes the high-water mark host-side.
    const first = reconcileRegistrySnapshotImport({
      input: newer.envelopeBytes,
      existingEntries: [],
      lastAcceptedSequence: 0,
    });
    expect(first.snapshot.payload.sequence).toBe(5);

    // A rollback to an older owner-signed snapshot must be refused, not reconciled.
    expect(() =>
      reconcileRegistrySnapshotImport({
        input: stale.envelopeBytes,
        existingEntries: first.entries,
        lastAcceptedSequence: 5,
      }),
    ).toThrow(ChmExchangeError);

    // Idempotent re-import of the same sequence stays allowed.
    const reimport = reconcileRegistrySnapshotImport({
      input: newer.envelopeBytes,
      existingEntries: first.entries,
      lastAcceptedSequence: 5,
    });
    expect(reimport.snapshot.payload.sequence).toBe(5);
  });

  it('bounds binary pairing artifacts before CBOR decoding and never returns unverified oversized registries', async () => {
    // A syntactically valid kind=4 envelope whose payload exceeds the registry cap.
    const oversizedPayload = new Uint8Array(MAX_REGISTRY_EXPORT_BYTES + 1024).fill(0x61);
    const oversizedRegistry = cborEncode([
      CHM_DEVICE_PAIRING_VERSION,
      CHM_DEVICE_PAIRING_PROTOCOL_ID,
      PAIRING_ENVELOPE_KIND.REGISTRY,
      oversizedPayload,
      new Uint8Array(64),
    ]);

    expect(oversizedRegistry.length).toBeGreaterThan(MAX_REGISTRY_EXPORT_BYTES);
    expect(() => parsePairingQrInput(oversizedRegistry)).toThrow(/exceeds maximum|too large/i);

    // Still accepts small, valid binary artifacts.
    const owner = generateEd25519TestKeypairSync();
    const device = generateEd25519TestKeypairSync();
    const req = await createSignedPairingRequest({
      devicePublicKey: device.publicKey32,
      deviceDisplayName: 'Phone',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(device.seed32, m),
      issuedAt: PAST_NOW,
    });
    expect(req.envelopeBytes.length).toBeLessThanOrEqual(MAX_PAIRING_CBOR_BYTES);
    const parsed = parsePairingQrInput(req.envelopeBytes);
    expect(parsed.kind).toBe('pairing-request');
    expect(owner.publicKey32).toHaveLength(32);
  });

  it('rejects duplicate-key, indefinite-length, truncated, and non-canonical CBOR', () => {
    // {1: 5, 1: 6} — duplicate integer map key.
    expect(() => decodeCanonicalCbor(new Uint8Array([0xa2, 0x01, 0x05, 0x01, 0x06]))).toThrow(
      /repeat map key|INVALID_CBOR|CBOR/i,
    );
    // Indefinite-length array [1, 2, ...] — forbidden by allowIndefinite: false.
    expect(() => decodeCanonicalCbor(new Uint8Array([0x9f, 0x01, 0x02, 0xff]))).toThrow(
      ChmExchangeError,
    );
    // Truncated map.
    expect(() => decodeCanonicalCbor(new Uint8Array([0xa1, 0x01]))).toThrow(ChmExchangeError);
    // Non-canonical (non-minimal) uint encoding of 1.
    expect(() => decodeCanonicalCbor(new Uint8Array([0x18, 0x01]))).toThrow(ChmExchangeError);
    // Duplicate *byte-string* map keys: cborg's Map-based duplicate detection
    // compares object identity, so canonicality is enforced by the re-encoder.
    // The resulting failure must still be a typed ChmExchangeError.
    expect(() =>
      decodeCanonicalCbor(new Uint8Array([0xa2, 0x41, 0x01, 0x01, 0x41, 0x01, 0x02])),
    ).toThrow(ChmExchangeError);
  });

  it('rejects cross-owner registry imports and preserves the local owner entries', async () => {
    const ownerA = generateEd25519TestKeypairSync();
    const ownerB = generateEd25519TestKeypairSync();
    const deviceA = generateEd25519TestKeypairSync();
    const deviceB = generateEd25519TestKeypairSync();

    const makeCert = async (owner: typeof ownerA, device: typeof deviceA) => {
      const req = await createSignedPairingRequest({
        devicePublicKey: device.publicKey32,
        deviceDisplayName: 'Device',
        signWithDeviceKey: (m) => signEd25519WithSeedSync(device.seed32, m),
        issuedAt: PAST_NOW,
      });
      return createSignedEnrollmentCertificate({
        request: req,
        ownerPublicKey: owner.publicKey32,
        ownerDisplayName: 'Owner',
        signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
        nowUnix: PAST_NOW + 5,
      });
    };

    const certA = await makeCert(ownerA, deviceA);
    const certB = await makeCert(ownerB, deviceB);
    const snapA = await createSignedDeviceRegistrySnapshot({
      ownerPublicKey: ownerA.publicKey32,
      ownerDisplayName: 'Owner A',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(ownerA.seed32, m),
      certificates: [certA],
      revocations: [],
      sequence: 1,
      exportedAt: PAST_NOW + 10,
    });
    const snapB = await createSignedDeviceRegistrySnapshot({
      ownerPublicKey: ownerB.publicKey32,
      ownerDisplayName: 'Owner B',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(ownerB.seed32, m),
      certificates: [certB],
      revocations: [],
      sequence: 1,
      exportedAt: PAST_NOW + 10,
    });

    const local = reconcileRegistrySnapshotImport({
      input: snapA.envelopeBytes,
      existingEntries: [],
      expectedOwnerPublicKey: ownerA.publicKey32,
      trustedOwnerPublicKeys: [ownerA.publicKey32],
    });
    expect(local.entries).toHaveLength(1);

    expect(() =>
      reconcileRegistrySnapshotImport({
        input: snapB.envelopeBytes,
        existingEntries: local.entries,
        expectedOwnerPublicKey: ownerA.publicKey32,
      }),
    ).toThrow(/different Owner/i);

    expect(local.entries[0].devicePublicKeyBase64Url).toBe(certA.payload.devicePublicKeyBase64Url);
  });

  it('marks deviceId/key collisions from third-party snapshots conflict-revoked instead of activating them', async () => {
    const owner = generateEd25519TestKeypairSync();
    const victim = generateEd25519TestKeypairSync();
    const attacker = generateEd25519TestKeypairSync();

    const victimReq = await createSignedPairingRequest({
      devicePublicKey: victim.publicKey32,
      deviceDisplayName: 'Victim',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(victim.seed32, m),
      issuedAt: PAST_NOW,
    });
    const victimCert = await createSignedEnrollmentCertificate({
      request: victimReq,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 5,
    });
    const attackerReq = await createSignedPairingRequest({
      deviceId: victimCert.payload.deviceId,
      devicePublicKey: attacker.publicKey32,
      deviceDisplayName: 'Victim',
      signWithDeviceKey: (m) => signEd25519WithSeedSync(attacker.seed32, m),
      issuedAt: PAST_NOW + 10,
    });
    const attackerCert = await createSignedEnrollmentCertificate({
      request: attackerReq,
      ownerPublicKey: owner.publicKey32,
      ownerDisplayName: 'Owner',
      signWithOwnerKey: (m) => signEd25519WithSeedSync(owner.seed32, m),
      nowUnix: PAST_NOW + 15,
    });

    // Hand-craft a third-party snapshot that contains BOTH colliding certs (the
    // library's exporter refuses this, but a foreign implementation may emit it).
    const payload = cborEncode(
      new Map<number, unknown>([
        [1, new Uint8Array(16).fill(3)],
        [2, owner.publicKey32],
        [3, 'Owner'],
        [4, PAST_NOW],
        [5, 1],
        [6, [victimCert.envelopeBytes, attackerCert.envelopeBytes]],
        [7, []],
      ]),
      rfc8949EncodeOptions,
    );
    const sig = signEd25519WithSeedSync(owner.seed32, buildDeviceRegistrySigningMessage(payload));
    const envelope = encodePairingEnvelope(
      PAIRING_ENVELOPE_KIND.REGISTRY,
      payload,
      sig,
      MAX_REGISTRY_EXPORT_BYTES,
    );

    const result = reconcileRegistrySnapshotImport({
      input: envelope,
      existingEntries: [],
      trustedOwnerPublicKeys: [owner.publicKey32],
    });
    expect(result.entries).toHaveLength(1);
    expect(result.entries[0].localVerificationStatus).toBe('conflict-revoked');
  });

  it('binds the pinned owner target into the confirmation code', async () => {
    const ownerA = generateEd25519TestKeypairSync();
    const ownerB = generateEd25519TestKeypairSync();
    const device = generateEd25519TestKeypairSync();

    const reqFor = async (owner: typeof ownerA) =>
      createSignedPairingRequest({
        devicePublicKey: device.publicKey32,
        deviceDisplayName: 'Phone',
        signWithDeviceKey: (m) => signEd25519WithSeedSync(device.seed32, m),
        ownerPublicKey: owner.publicKey32,
        issuedAt: PAST_NOW,
      });

    const reqA = await reqFor(ownerA);
    const reqB = await reqFor(ownerB);
    const codeA = computePairingConfirmationCode({
      requestHash: reqA.requestHash,
      nonce: reqA.payload.nonce,
      devicePublicKey: reqA.payload.devicePublicKey,
    });
    const codeB = computePairingConfirmationCode({
      requestHash: reqB.requestHash,
      nonce: reqB.payload.nonce,
      devicePublicKey: reqB.payload.devicePublicKey,
    });
    expect(codeA).not.toBe(codeB);
  });
});
