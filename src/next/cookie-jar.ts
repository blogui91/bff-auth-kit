import "server-only";

import { cookies } from "next/headers";
import type { NextRequest, NextResponse } from "next/server";

// Las cookies de sesión se leen y escriben a través de un "jar". Existe porque
// hay dos lugares distintos donde se usan:
// - En Server Actions y páginas, con cookies() de next/headers (nextCookieJar).
// - En el proxy, donde cookies() no existe: se leen de la petición y se
//   escriben en la respuesta que el proxy devuelva (proxyCookieJar).

export type CookieOptions = {
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: "strict";
  readonly path: string;
  readonly expires?: Date;
  readonly maxAge?: number;
};

export type CookieJar = {
  get(name: string): string | undefined;
  set(name: string, value: string, options: CookieOptions): void;
  delete(name: string): void;
};

export type ProxyCookieJar = CookieJar & {
  // Copia a la respuesta las cookies que se escribieron o borraron.
  applyTo(response: NextResponse): NextResponse;
};

export function baseCookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict" as const,
    path: "/",
  };
}

// Para borrar se escribe vacía con maxAge 0 y los mismos atributos con los que
// se creó; si no coinciden, el navegador no la borra.
function deletedCookie(): CookieOptions {
  return { ...baseCookieOptions(), maxAge: 0 };
}

export async function nextCookieJar(): Promise<CookieJar> {
  const store = await cookies();

  return {
    get: (name) => store.get(name)?.value,
    set: (name, value, options) => {
      store.set(name, value, options);
    },
    delete: (name) => {
      store.set(name, "", deletedCookie());
    },
  };
}

export function proxyCookieJar(request: NextRequest): ProxyCookieJar {
  const pending = new Map<string, { value: string; options: CookieOptions }>();

  const set = (name: string, value: string, options: CookieOptions) => {
    pending.set(name, { value, options });
  };

  return {
    // Lo escrito en esta misma petición gana sobre lo que trajo el navegador.
    get: (name) => {
      const written = pending.get(name);

      if (written) {
        return written.options.maxAge === 0 ? undefined : written.value;
      }

      return request.cookies.get(name)?.value;
    },
    set,
    delete: (name) => set(name, "", deletedCookie()),
    applyTo: (response) => {
      for (const [name, { value, options }] of pending) {
        response.cookies.set(name, value, options);
      }

      return response;
    },
  };
}
