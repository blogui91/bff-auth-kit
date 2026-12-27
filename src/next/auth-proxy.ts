import "server-only";

import { type NextRequest, NextResponse } from "next/server";
import type { RequestSession, SessionEndReason } from "./session.js";

export type AuthProxyOptions = {
  readonly loginPath: string;
  readonly publicPaths: readonly string[];
  readonly unavailableMessage?: string;
  readonly resolveRequestSession: (
    request: NextRequest,
  ) => Promise<RequestSession>;
};

function noStore(response: NextResponse): NextResponse {
  response.headers.set("Cache-Control", "private, no-store");

  return response;
}

export function createAuthProxy({
  loginPath,
  publicPaths,
  unavailableMessage = "Servicio no disponible. Intenta de nuevo.",
  resolveRequestSession,
}: AuthProxyOptions) {
  // El login siempre es público: si no, redirigiría a sí mismo sin fin.
  const allPublicPaths = [loginPath, ...publicPaths];

  // Cada ruta incluye sus subrutas, menos "/": esa solo abre la portada.
  function isPublic(pathname: string): boolean {
    return allPublicPaths.some(
      (path) =>
        pathname === path || (path !== "/" && pathname.startsWith(`${path}/`)),
    );
  }

  function redirectToLogin(
    request: NextRequest,
    session: RequestSession,
    reason?: SessionEndReason,
  ): NextResponse {
    const url = new URL(loginPath, request.url);

    if (reason) url.searchParams.set("notice", reason);

    return noStore(session.applyCookies(NextResponse.redirect(url)));
  }

  return async function authProxy(request: NextRequest): Promise<NextResponse> {
    if (isPublic(request.nextUrl.pathname)) return NextResponse.next();

    const session = await resolveRequestSession(request);
    const { resolution } = session;

    switch (resolution.kind) {
      case "authenticated":
        return noStore(session.applyCookies(NextResponse.next()));
      case "anonymous":
        return redirectToLogin(request, session);
      case "ended":
        return redirectToLogin(request, session, resolution.reason);
      case "unavailable":
        return noStore(
          session.applyCookies(
            new NextResponse(unavailableMessage, {
              status: 503,
              headers: { "Retry-After": "5" },
            }),
          ),
        );
    }
  };
}
