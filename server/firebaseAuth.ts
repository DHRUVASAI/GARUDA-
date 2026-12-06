import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import firebaseConfig from '../firebase-applet-config.json';

const BOOTSTRAPPED_ADMIN_EMAILS = new Set(
  [
    'dhruvasai1706@gmail.com',
    ...(process.env.GARUDA_ADMIN_EMAIL || '').split(','),
  ]
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean),
);

let authInstance: ReturnType<typeof getAuth> | null = null;

function getFirebaseAdminAuth() {
  if (authInstance) return authInstance;
  const projectId = firebaseConfig?.projectId;
  if (!projectId || projectId === 'remixed-project-id') {
    return null;
  }
  const app = getApps().length ? getApp() : initializeApp({ projectId });
  authInstance = getAuth(app);
  return authInstance;
}

export interface VerifiedFirebaseCaller {
  uid: string;
  email: string;
  emailVerified: boolean;
  displayName: string;
  isBootstrappedAdmin: boolean;
}

/**
 * Verifies a Firebase client ID token using public Google JWKS certificates.
 * Note: verifyIdToken(token) without checkRevoked needs NO IAM roles and works
 * on both Google-hosted Starter Tier projects and user-owned GCP projects.
 */
export async function verifyFirebaseBearerToken(token: string): Promise<VerifiedFirebaseCaller | null> {
  const adminAuth = getFirebaseAdminAuth();
  if (!adminAuth) return null;
  try {
    const decoded: DecodedIdToken = await adminAuth.verifyIdToken(token);
    const email = (decoded.email || '').toLowerCase();
    const emailVerified = Boolean(decoded.email_verified);
    return {
      uid: decoded.uid,
      email,
      emailVerified,
      displayName: (decoded.name as string | undefined) || email.split('@')[0] || decoded.uid.slice(0, 12),
      isBootstrappedAdmin: emailVerified && BOOTSTRAPPED_ADMIN_EMAILS.has(email),
    };
  } catch {
    return null;
  }
}

export function isFirebaseAuthConfigured(): boolean {
  return Boolean(firebaseConfig?.projectId && firebaseConfig.projectId !== 'remixed-project-id');
}
