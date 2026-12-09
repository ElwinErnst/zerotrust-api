import { registerAs } from '@nestjs/config';

function readSecret(envName: string, fallback: string) {
  const value = process.env[envName]?.trim();
  if (value) return value;

  const runtime = process.env.NODE_ENV ?? 'development';
  if (runtime === 'development' || runtime === 'test') {
    return fallback;
  }

  throw new Error(`${envName} must be configured outside development/test`);
}

export default registerAs('jwt', () => ({
  issuer: process.env.ZT_JWT_ISSUER ?? 'auth',
  audience: process.env.ZT_JWT_AUDIENCE ?? 'zerotrust-api',
  hs256Secret: readSecret('ZT_JWT_HS256_SECRET', 'dev-secret-change-me'),
  jwksUrl: process.env.ZT_JWKS_URL?.trim() || undefined,
}));
