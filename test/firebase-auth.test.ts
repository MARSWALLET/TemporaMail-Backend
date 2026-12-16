import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import RedisMock from 'ioredis-mock';
import type { Redis } from 'ioredis';
import { createApiApp } from '../src/api/app.js';
import type { FirebaseTokenVerifier, VerifiedFirebaseIdentity } from '../src/auth/firebaseAuth.js';
import { loadEnv } from '../src/config/env.js';
import type { Mailer } from '../src/mail/mailer.js';
import type { AdminPanelStore, AdminUserRecord } from '../src/storage/adminPanelStore.js';
import type { AdminStore, AuditLogRow } from '../src/storage/adminStore.js';
import { createLogger } from '../src/utils/logger.js';
import { createMemoryAuthStore } from './helpers/memoryAuthStore.js';

function createMockRedis(): Redis {
  return new RedisMock() as unknown as Redis;
}

function extractCookieHeader(setCookieHeader: string | string[] | undefined): string {
  const first = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
  return first ? (first.split(';')[0] ?? '') : '';
}

function createFakeVerifier(
  tokens: Record<string, VerifiedFirebaseIdentity>,
): FirebaseTokenVerifier {
  return {
    async verifyIdToken(idToken: string): Promise<VerifiedFirebaseIdentity> {
      const match = tokens[idToken];
      if (!match) {
        throw new Error('Invalid token');
      }
      return match;
    },
  };
}

function createMinimalAdminStores(adminsList: AdminUserRecord[]) {
  const adminsById = new Map<string, AdminUserRecord>();
  const adminsByEmail = new Map<string, AdminUserRecord>();
  const auditLogs: AuditLogRow[] = [];

  for (const a of adminsList) {
    adminsById.set(a.id, a);
    adminsByEmail.set(a.email.toLowerCase(), a);
  }

  const adminStore = {
    async insertAuditLog(input: {
      actor: string;
      action: string;
      target: string;
      details?: Record<string, unknown>;
    }) {
      auditLogs.push({
        id: auditLogs.length + 1,
        actor: input.actor,
        action: input.action,
        target: input.target,
        details: input.details ?? {},
        createdAt: new Date(),
      });
    },
  } as unknown as AdminStore;

  const adminPanelStore = {
    async findAdminByEmail(email: string) {
      return adminsByEmail.get(email.trim().toLowerCase()) ?? null;
    },
    async findAdminById(id: string) {
      return adminsById.get(id) ?? null;
    },
    async updateAdminLastLogin(id: string) {
      const existing = adminsById.get(id);
      if (existing) {
        const updated = { ...existing, lastLoginAt: new Date() };
        adminsById.set(id, updated);
        adminsByEmail.set(updated.email.toLowerCase(), updated);
      }
    },
  } as unknown as AdminPanelStore;

  return { adminStore, adminPanelStore, auditLogs };
}

describe('Firebase Auth endpoints (User & Admin)', () => {
  const openApps: FastifyInstance[] = [];

  afterEach(async () => {
    while (openApps.length > 0) {
      const app = openApps.pop();
      if (app) await app.close();
    }
  });

  it('authenticates users via POST /api/v1/auth/firebase and issues session cookie', async () => {
    const redis = createMockRedis();
    const { store: authStore } = createMemoryAuthStore();
    const mailer: Mailer = { async sendEmail() {} };
    const config = loadEnv({
      NODE_ENV: 'test',
      ALLOWED_DOMAINS: 'temporamail.site',
      FIREBASE_PROJECT_ID: 'active-area-452016-t0',
    });

    const validToken = 'firebase-user-token-valid-1234567890';
    const disposableToken = 'firebase-disposable-token-1234567890';

    const app = await createApiApp({
      config,
      redis,
      logger: createLogger('firebase-auth-test', 'silent', 'test'),
      authStore,
      mailer,
      firebaseVerifier: createFakeVerifier({
        [validToken]: {
          uid: 'fb-uid-1',
          email: 'alice@gmail.com',
          emailVerified: true,
          signInProvider: 'google.com',
        },
        [disposableToken]: {
          uid: 'fb-uid-2',
          email: 'temp@temporamail.site',
          emailVerified: true,
          signInProvider: 'password',
        },
      }),
    });
    openApps.push(app);

    // Invalid token -> 401
    const badRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/firebase',
      payload: { idToken: 'invalid-token-value-1234567890' },
    });
    expect(badRes.statusCode).toBe(401);

    // Disposable email -> 400
    const dispRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/firebase',
      payload: { idToken: disposableToken },
    });
    expect(dispRes.statusCode).toBe(400);
    expect(dispRes.json().error.code).toBe('DISPOSABLE_EMAIL_NOT_ALLOWED');

    // Valid token -> creates user and sets session cookie
    const okRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/firebase',
      payload: { idToken: validToken, rememberMe: true },
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json().authenticated).toBe(true);
    expect(okRes.json().user.email).toBe('alice@gmail.com');
    expect(okRes.json().user.emailVerified).toBe(true);

    const cookie = extractCookieHeader(okRes.headers['set-cookie']);
    expect(cookie).toContain('tm_session=');

    // Session cookie works on GET /api/v1/account/me
    const meRes = await app.inject({
      method: 'GET',
      url: '/api/v1/account/me',
      headers: { cookie },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().user.email).toBe('alice@gmail.com');
  });

  it('authenticates active admin_users via POST /admin/api/v1/auth/firebase and blocks non-admins', async () => {
    const redis = createMockRedis();
    const { store: authStore } = createMemoryAuthStore();
    const mailer: Mailer = { async sendEmail() {} };
    const adminUser: AdminUserRecord = {
      id: randomUUID(),
      email: 'owner@example.com',
      passwordHash: 'unused',
      role: 'owner',
      totpSecretEncrypted: null,
      totpEnabled: false,
      status: 'active',
      createdAt: new Date(),
      lastLoginAt: null,
    };
    const { adminStore, adminPanelStore, auditLogs } = createMinimalAdminStores([adminUser]);

    const config = loadEnv({
      NODE_ENV: 'test',
      ALLOWED_DOMAINS: 'temporamail.site',
      FIREBASE_PROJECT_ID: 'active-area-452016-t0',
    });

    const adminToken = 'firebase-admin-token-valid-1234567890';
    const strangerToken = 'firebase-stranger-token-1234567890';

    const app = await createApiApp({
      config,
      redis,
      logger: createLogger('firebase-admin-test', 'silent', 'test'),
      authStore,
      mailer,
      adminStore,
      adminPanelStore,
      firebaseVerifier: createFakeVerifier({
        [adminToken]: {
          uid: 'fb-admin-1',
          email: 'owner@example.com',
          emailVerified: true,
          signInProvider: 'google.com',
        },
        [strangerToken]: {
          uid: 'fb-stranger-1',
          email: 'random@gmail.com',
          emailVerified: true,
          signInProvider: 'google.com',
        },
      }),
    });
    openApps.push(app);

    // Random Firebase user cannot log in to Admin -> 403
    const forbidden = await app.inject({
      method: 'POST',
      url: '/admin/api/v1/auth/firebase',
      payload: { idToken: strangerToken },
    });
    expect(forbidden.statusCode).toBe(403);
    expect(forbidden.json().error.code).toBe('ADMIN_FORBIDDEN');

    // Authorized admin_users email succeeds directly (even without TOTP enrolled)
    const okRes = await app.inject({
      method: 'POST',
      url: '/admin/api/v1/auth/firebase',
      payload: { idToken: adminToken },
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json().authenticated).toBe(true);
    expect(okRes.json().admin.email).toBe('owner@example.com');
    expect(auditLogs.some((l) => l.action === 'admin.login.firebase')).toBe(true);

    const cookie = extractCookieHeader(okRes.headers['set-cookie']);
    expect(cookie).toContain('tm_admin_session=');

    // Admin session cookie works on GET /admin/api/v1/auth/me
    const meRes = await app.inject({
      method: 'GET',
      url: '/admin/api/v1/auth/me',
      headers: { cookie },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().admin.email).toBe('owner@example.com');
  });
});
