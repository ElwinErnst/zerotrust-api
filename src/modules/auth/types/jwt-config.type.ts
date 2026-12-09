export type JwtConfig = {
  issuer: string;
  audience: string;
  hs256Secret: string;
  /**
   * JWKS endpoint for RS256 verification. When set alongside `hs256Secret`,
   * the verifier runs in dual-mode: tokens carrying a `kid` are verified
   * RS256 via JWKS, legacy `kid`-less tokens via the HS256 secret.
   */
  jwksUrl?: string;
};
