import "server-only";

import { redirect } from "next/navigation";
import { cache } from "react";
import { createAuthProxy } from "./auth-proxy.js";
import { nextCookieJar } from "./cookie-jar.js";
import { type AuthOptions, checkOptions, limitsFrom } from "./options.js";
import { createRefreshOnce } from "./refresh-once.js";
import { createSession } from "./session.js";
import { createSessionCookies } from "./session-cookies.js";
import { createSignIn } from "./sign-in.js";

// Une las piezas con la configuración del proyecto. Se llama una sola vez, en
// src/auth.ts, y de ahí se importa en el proxy, las páginas y las actions.
export function createAuth<Credentials, User>(
  options: AuthOptions<Credentials, User>,
) {
  checkOptions(options);

  const { backend, verifyAccessToken, publicPaths } = options;
  const { loginPath = "/login", unavailableMessage } = options;
  const limits = limitsFrom(options);

  const cookies = createSessionCookies(options.cookiePrefix, limits);
  // bind: el backend puede ser una clase que use `this`.
  const session = createSession<User>({
    cookies,
    limits,
    verifyAccessToken,
    refreshOnce:
      backend.refresh && createRefreshOnce(backend.refresh.bind(backend)),
    logout: backend.logout?.bind(backend),
  });
  const signIn = createSignIn(backend, cookies);

  // cache() de React: varias llamadas en la misma petición verifican una vez.
  const getCurrentSession = cache(async () =>
    session.readCurrentSession(await nextCookieJar()),
  );

  async function getCurrentUser(): Promise<User | null> {
    return (await getCurrentSession())?.user ?? null;
  }

  async function requireUser(): Promise<User> {
    const current = await getCurrentSession();

    if (!current) redirect(loginPath);

    return current.user;
  }

  // Para llamar a otras APIs desde el servidor. No lo mandes al navegador.
  async function getAccessToken(): Promise<string | null> {
    return (await getCurrentSession())?.accessToken ?? null;
  }

  return {
    // Para src/proxy.ts
    proxy: createAuthProxy({
      loginPath,
      publicPaths,
      unavailableMessage,
      resolveRequestSession: session.resolveRequestSession,
    }),

    // Para páginas, layouts y Route Handlers
    getCurrentUser,
    requireUser,
    getAccessToken,

    // Para Server Actions
    login: async (credentials: Credentials) =>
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
