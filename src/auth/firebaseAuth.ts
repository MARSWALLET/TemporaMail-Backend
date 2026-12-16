import { createRemoteJWKSet, jwtVerify } from 'jose';

export const FIREBASE_JWKS_URL = new URL(
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com',
);

export interface VerifiedFirebaseIdentity {
  readonly uid: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly signInProvider: string | null;
}

export interface FirebaseTokenVerifier {
  verifyIdToken(idToken: string): Promise<VerifiedFirebaseIdentity>;
}

const sharedJwks = createRemoteJWKSet(FIREBASE_JWKS_URL);

export function createFirebaseTokenVerifier(options: {
  readonly projectId: string;
}): FirebaseTokenVerifier {
  const projectId = options.projectId.trim();
  const issuer = `https://securetoken.google.com/${projectId}`;

  return {
    async verifyIdToken(idToken: string): Promise<VerifiedFirebaseIdentity> {
      const { payload } = await jwtVerify(idToken, sharedJwks, {
        algorithms: ['RS256'],
        audience: projectId,
        issuer,
      });

      const uid = typeof payload.sub === 'string' ? payload.sub.trim() : '';
      const email =
        typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
      const emailVerified = payload.email_verified === true;
      const firebaseClaim = payload.firebase as { sign_in_provider?: unknown } | undefined;
      const signInProvider =
        typeof firebaseClaim?.sign_in_provider === 'string'
          ? firebaseClaim.sign_in_provider
          : null;

      if (!uid || !email) {
        throw new Error('Firebase ID token missing required uid or email claim');
      }

      if (typeof payload.auth_time === 'number' && payload.auth_time > Math.floor(Date.now() / 1000) + 60) {
        throw new Error('Firebase ID token auth_time is in the future');
      }

      return {
        uid,
        email,
        emailVerified,
        signInProvider,
      };
    },
  };
}
