import { createServer, Server } from 'node:http';
import { AddressInfo } from 'node:net';
import { createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import type { ConfigService } from '@nestjs/config';
import jwt from 'jsonwebtoken';
import { JwtVerifyService } from './jwt-verify.service';
import type { JwtConfig } from './types/jwt-config.type';

/**
 * Asserts a verification promise rejects with a 401 Unauthorized.
 *
 * The package throws NestJS's `UnauthorizedException`, but during the
 * HS256->RS256 migration window `@elwinernst/nest-auth` is a local `file:`
 * dependency and yarn copies a second `@nestjs/common` into the package's
 * nested `node_modules`. A cross-copy `instanceof`
 * (`rejects.toThrow(UnauthorizedException)`) is therefore unreliable, so we
 * assert the stable 401 contract (name + status) instead. Once the package is
 * published the duplicate disappears and this still holds.
 */
async function expectUnauthorized(p: Promise<unknown>): Promise<void> {
  await expect(p).rejects.toMatchObject({
    name: 'UnauthorizedException',
    status: 401,
  });
}

const CFG: JwtConfig = {
  issuer: 'auth',
  audience: 'zerotrust-api',
  hs256Secret: 'test-secret',
};

const TENANT = '11111111-1111-1111-1111-111111111111';

function configServiceWith(cfg: JwtConfig | undefined): ConfigService {
  return { get: () => cfg } as unknown as ConfigService;
}

function signAccessToken(overrides: Record<string, unknown> = {}): string {
  const {
    issuer = CFG.issuer,
    audience = CFG.audience,
    secret = CFG.hs256Secret,
    expiresIn = '5m',
    ...claims
  } = overrides;

  return jwt.sign(
    {
      sub: 'user-1',
      tenantId: TENANT,
      roles: ['MEMBER'],
      type: 'access',
      ...claims,
    },
    secret as string,
    {
      issuer: issuer as string,
      audience: audience as string,
      expiresIn: expiresIn as jwt.SignOptions['expiresIn'],
      algorithm: 'HS256',
    },
  );
}

describe('JwtVerifyService', () => {
  const service = new JwtVerifyService(configServiceWith(CFG));

  it('throws when jwt config is missing', () => {
    expect(() => new JwtVerifyService(configServiceWith(undefined))).toThrow(
      'Missing jwt config',
    );
  });

  it('rejects a missing bearer token', async () => {
    await expectUnauthorized(service.verifyBearer(undefined));
  });

  it('rejects a header without the Bearer prefix', async () => {
    await expectUnauthorized(service.verifyBearer('Basic abc'));
  });

  it('verifies a valid access token and maps AuthContext to AuthUser', async () => {
    const token = signAccessToken({
      sub: 'user-42',
      roles: ['OWNER', 'ADMIN'],
    });

    const user = await service.verifyBearer(`Bearer ${token}`);

    expect(user).toEqual({
      sub: 'user-42',
      tenantId: TENANT,
      roles: ['OWNER', 'ADMIN'],
    });
  });

  it('carries over optional actor/app claims when present', async () => {
    const token = signAccessToken({
      actorType: 'service_account',
      clientAppId: 'app-1',
      serviceAccountId: 'svc-1',
    });

    const user = await service.verifyBearer(`Bearer ${token}`);

    expect(user).toMatchObject({
      actorType: 'service_account',
      clientAppId: 'app-1',
      serviceAccountId: 'svc-1',
    });
  });

  it('rejects a token signed with the wrong secret', async () => {
    const token = signAccessToken({ secret: 'wrong-secret' });
    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });

  it('rejects a token with the wrong issuer', async () => {
    const token = signAccessToken({ issuer: 'http://evil.example' });
    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });

  it('rejects a token with the wrong audience', async () => {
    const token = signAccessToken({ audience: 'some-other-api' });
    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });

  it('rejects an expired token', async () => {
    const token = signAccessToken({ expiresIn: '-1s' });
    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });

  it('rejects a token missing the tenantId claim', async () => {
    const token = jwt.sign(
      { sub: 'user-1', roles: ['MEMBER'], type: 'access' },
      CFG.hs256Secret,
      {
        issuer: CFG.issuer,
        audience: CFG.audience,
        expiresIn: '5m',
        algorithm: 'HS256',
      },
    );

    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });

  it('rejects a non-access (e.g. refresh) token', async () => {
    const token = signAccessToken({ type: 'refresh' });
    await expectUnauthorized(service.verifyBearer(`Bearer ${token}`));
  });
});

describe('JwtVerifyService RS256 / dual-mode (JWKS)', () => {
  const kid = 'test-key-1';
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const privatePem = privateKey.export({ type: 'pkcs1', format: 'pem' });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;

  // JWK set the ephemeral server serves, keyed by `kid`.
  const jwk = {
    ...createPublicKey(publicPem).export({ format: 'jwk' }),
    kid,
    use: 'sig',
    alg: 'RS256',
  };

  let server: Server;
  let dualConfig: JwtConfig;
  let service: JwtVerifyService;

  beforeAll(async () => {
    server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    // Dual-mode: both an HS256 secret (legacy) and a JWKS URL (RS256).
    dualConfig = {
      issuer: 'auth',
      audience: 'zerotrust-api',
      hs256Secret: 'test-secret',
      jwksUrl: `http://127.0.0.1:${port}/.well-known/jwks.json`,
    };
    service = new JwtVerifyService(configServiceWith(dualConfig));
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  });

  function signRs256(overrides: Record<string, unknown> = {}): string {
    const {
      issuer = dualConfig.issuer,
      audience = dualConfig.audience,
      ...claims
    } = overrides;

    return jwt.sign(
      {
        sub: 'user-rs',
        tenantId: TENANT,
        roles: ['OWNER'],
        type: 'access',
        sessionId: randomUUID(),
        ...claims,
      },
      privatePem,
      {
        algorithm: 'RS256',
        keyid: kid,
        issuer: issuer as string,
        audience: audience as string,
        expiresIn: '5m',
      },
    );
  }

  it('validates a valid RS256 token via the JWKS endpoint (kid routes RS256)', async () => {
    const token = signRs256({ sub: 'user-rs', roles: ['OWNER', 'ADMIN'] });

    const user = await service.verifyBearer(`Bearer ${token}`);

    expect(user).toMatchObject({
      sub: 'user-rs',
      tenantId: TENANT,
      roles: ['OWNER', 'ADMIN'],
    });
  });

  it('rejects an alg-confusion HS256 token forged with the public key PEM as the secret', async () => {
    // Attacker forges an HS256 token but stamps a `kid` so it routes to the
    // RS256/JWKS branch; the verifier is pinned to ['RS256'] and must reject it
    // instead of treating the public key PEM as an HMAC secret.
    const forged = jwt.sign(
      {
        sub: 'attacker',
        tenantId: TENANT,
        roles: ['OWNER'],
        type: 'access',
      },
      publicPem,
      {
        algorithm: 'HS256',
        keyid: kid,
        issuer: dualConfig.issuer,
        audience: dualConfig.audience,
        expiresIn: '5m',
      },
    );

    await expectUnauthorized(service.verifyBearer(`Bearer ${forged}`));
  });

  it('still validates a legacy HS256 token in dual-mode (no kid routes HS256)', async () => {
    const legacy = jwt.sign(
      {
        sub: 'legacy-user',
        tenantId: TENANT,
        roles: ['MEMBER'],
        type: 'access',
      },
      dualConfig.hs256Secret,
      {
        algorithm: 'HS256',
        issuer: dualConfig.issuer,
        audience: dualConfig.audience,
        expiresIn: '5m',
      },
    );

    const user = await service.verifyBearer(`Bearer ${legacy}`);

    expect(user).toMatchObject({
      sub: 'legacy-user',
      tenantId: TENANT,
      roles: ['MEMBER'],
    });
  });
});
