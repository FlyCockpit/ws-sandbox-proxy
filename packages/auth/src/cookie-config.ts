const HOST_COOKIE_PREFIX = "__Host-better-auth";
const PLAIN_COOKIE_PREFIX = "better-auth";

type AuthCookieConfig = {
  readonly useSecureCookies: false;
  readonly cookiePrefix: typeof HOST_COOKIE_PREFIX | typeof PLAIN_COOKIE_PREFIX;
  readonly defaultCookieAttributes: {
    readonly httpOnly: true;
    readonly secure: boolean;
    readonly path: "/";
    readonly sameSite?: "none";
  };
};

/**
 * Better-Auth cookie prefix and default attributes.
 *
 * On HTTPS origins (all production deploys, plus HTTPS local dev such as
 * portless `https://wssp.localhost`), emit RFC 6265bis `__Host-` cookies:
 * `Secure`, `HttpOnly`, `Path=/`, and no `Domain` (`crossSubDomainCookies`
 * stays disabled). Browsers then bind every auth cookie to this exact host so
 * a compromised sibling subdomain cannot plant or overwrite session, 2FA, or
 * admin-impersonation cookies.
 *
 * `useSecureCookies` is explicitly `false` because Better-Auth otherwise
 * prepends `__Secure-` onto `cookiePrefix` (`__Secure-__Host-…`).
 *
 * Plain `http://` dev/test URLs cannot store `__Host-` / `Secure` cookies in
 * browsers, so they fall back to unprefixed `better-auth.*` cookies.
 */
export function resolveAuthCookieConfig(opts: {
  betterAuthUrl: string;
  nodeEnv: string;
  isCrossOrigin: boolean;
}): AuthCookieConfig {
  const useHostCookies =
    opts.nodeEnv === "production" || opts.betterAuthUrl.toLowerCase().startsWith("https://");
  return {
    useSecureCookies: false,
    cookiePrefix: useHostCookies ? HOST_COOKIE_PREFIX : PLAIN_COOKIE_PREFIX,
    defaultCookieAttributes: opts.isCrossOrigin
      ? { sameSite: "none", secure: true, httpOnly: true, path: "/" }
      : { httpOnly: true, secure: useHostCookies, path: "/" },
  };
}
