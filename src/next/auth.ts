import "server-only";

import { redirect } from "next/navigation";
import { cache } from "react";
import { createEcomoda } from "../core/ecomoda.js";
import type { LoginCredentials } from "../core/types.js";
import {
  type AuthenticatedUser,
  createAccessTokenVerifier,
} from "./access-token.js";
import { createAuthProxy } from "./auth-proxy.js";
import { getEcomodaConfig } from "./config.js";
import { nextCookieJar } from "./cookie-jar.js";
import { type AuthOptions, checkOptions, limitsFrom } from "./options.js";
import { createRefreshOnce } from "./refresh-once.js";
import { createSession } from "./session.js";
import { createSessionCookies } from "./session-cookies.js";
import { createSignIn } from "./sign-in.js";

// Une las piezas con la configuración del proyecto. Se llama una sola vez, en
// src/auth.ts, y de ahí se importa en el proxy, las páginas y las actions.
export function createAuth<Role extends string, Portal extends string>(
  options: AuthOptions<Role, Portal>,
) {
  checkOptions(options);

  const { appIds, roles, publicPaths, loginPath = "/login" } = options;
  const limits = limitsFrom(options);

  const ecomoda = createEcomoda<Portal>({
    getService: getEcomodaConfig,
    appIds,
    scopes: Object.keys(roles),
  });
  const cookies = createSessionCookies(options.cookiePrefix, limits);
  const session = createSession<Role>({
    cookies,
    limits,
    verifyAccessToken: createAccessTokenVerifier(roles),
    refreshOnce: createRefreshOnce(ecomoda.refresh),
    logout: ecomoda.logout,
  });
  const signIn = createSignIn<Portal>(ecomoda, cookies);

  // cache() de React: varias llamadas en la misma petición verifican una vez.
  const getCurrentUser = cache(
    async (): Promise<AuthenticatedUser<Role> | null> =>
      session.readCurrentUser(await nextCookieJar()),
  );

  async function requireUser(): Promise<AuthenticatedUser<Role>> {
    const user = await getCurrentUser();

    if (!user) redirect(loginPath);

    return user;
  }

  return {
    // Para src/proxy.ts
    proxy: createAuthProxy({
      loginPath,
      publicPaths,
      resolveRequestSession: session.resolveRequestSession,
    }),

    // Para páginas y layouts
    getCurrentUser,
    requireUser,

    // Para Server Actions
    login: async (credentials: LoginCredentials<Portal>) =>
      signIn.login(await nextCookieJar(), credentials),
    verifyMfa: async (code: string) =>
      signIn.verifyMfa(await nextCookieJar(), code),
    changePassword: async (currentPassword: string, newPassword: string) =>
      signIn.changePassword(
        await nextCookieJar(),
        currentPassword,
        newPassword,
      ),
    logout: async () => session.endSession(await nextCookieJar()),
  };
}
