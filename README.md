# bff-auth-kit

Sesión segura para apps Next.js con cualquier servicio de autenticación. El servidor de Next
guarda los tokens en cookies HttpOnly; el navegador nunca los ve.

Funciona con el servicio que ya tengas: tú escribes cómo se le habla y el paquete se encarga
del resto. No es un proveedor de identidad ni trae pantallas.

## Qué trae y qué pone cada proyecto

| En el paquete | En cada proyecto |
|---|---|
| Cookies, inactividad, duración máxima y renovación | `src/auth-backend.ts`: cómo se habla con tu servicio |
| Verificación de JWT con llaves públicas | `src/auth.ts`: la configuración y quién es el usuario |
| Login, MFA, contraseña temporal y logout | Formularios, validaciones, textos y diseño |
| El proxy que protege las rutas | Server Actions: a dónde redirigir en cada caso |

Hay dos entradas:

- `bff-auth-kit/next`: `createAuth` y `createJwtVerifier`. Solo servidor.
- `bff-auth-kit/core`: el contrato `AuthBackend` y ayudas para llamar a un servicio HTTP. No
  depende de Next.

## Usarlo en un proyecto

Requisitos: Next 16 y React 19. Los ejemplos validan con Zod, pero el paquete no lo necesita.

### 1. Instalar

```bash
npm install "git+https://github.com/blogui91/bff-auth-kit.git#v0.2.0"
```

Si el repo es privado, la cuenta de GitHub de esa computadora, y la del CI, necesitan permiso
de lectura. Si usas llaves SSH, cambia el inicio por `git+ssh://git@github.com/`.

Al instalar desde git, npm compila el paquete. Si tu empresa bloquea los scripts de npm, genera
un archivo con `npm pack` en este repo e instala ese `.tgz`.

### 2. Variables de entorno

El paquete solo lee `AUTH_SESSION_SECRET`. Las demás las nombras tú; `.env.example` trae las
de este ejemplo. Las URLs deben ser https; http solo se acepta en localhost.

### 3. `src/auth-backend.ts`

Aquí va todo lo propio de tu servicio: rutas, nombres de campos y códigos de respuesta.

```ts
import "server-only";

import {
  type AuthBackend,
  createHttpClient,
  expiresIn,
  rateLimited,
  readJson,
  unexpectedStatus,
} from "bff-auth-kit/core";
import { z } from "zod";

// Lo que pide tu login. Puede ser teléfono, usuario, empresa…
export type Credentials = { email: string; password: string };

const http = createHttpClient({
  getBaseUrl: () => process.env.AUTH_SERVICE_URL,
});

const sessionSchema = z.object({
  access_token: z.string().min(1),
  expires_in: z.number().positive(),
  refresh_token: z.string().min(1),
});

async function readSession(response: Response) {
  const body = await readJson(response, sessionSchema.parse);

  return {
    accessToken: body.access_token,
    accessTokenExpiresAt: expiresIn(body.expires_in),
    refreshToken: body.refresh_token,
  };
}

export const backend: AuthBackend<Credentials> = {
  async login({ email, password }) {
    const response = await http.send("POST", "/login", {
      body: { email, password },
    });

    switch (response.status) {
      case 200:
        return { kind: "authenticated", session: await readSession(response) };
      case 401:
        return { kind: "invalid-credentials" };
      case 403:
        return { kind: "rejected", reason: "email-not-verified" };
      case 429:
        return rateLimited(response);
      default:
        throw unexpectedStatus(response);
    }
  },

  async refresh(refreshToken) {
    const response = await http.send("POST", "/refresh", {
      body: { refresh_token: refreshToken },
    });

    if (response.status === 401) return { kind: "rejected" };
    if (!response.ok) throw unexpectedStatus(response);

    return { kind: "refreshed", session: await readSession(response) };
  },

  async logout({ refreshToken }) {
    if (!refreshToken) return;

    const response = await http.send("POST", "/logout", {
      body: { refresh_token: refreshToken },
    });

    if (!response.ok) throw unexpectedStatus(response);
  },
};
```

Reglas del contrato:

- Lo que el servicio contesta se devuelve como un resultado con `kind`. Si no responde o
  responde algo inesperado, se lanza `AuthServiceError`; las ayudas de `core` ya lo hacen.
- Cualquier otro error se considera un bug y no se oculta.
- Solo `login` es obligatorio:

| Función | Si no la pones |
|---|---|
| `refresh` | La sesión termina cuando vence el access token |
| `logout` | Solo se borran las cookies |
| `verifyMfa` | No devuelvas `mfa-required` en el login |
| `changePassword` | No devuelvas `password-change-required` en el login |

Todas, menos `changePassword` y `logout`, reciben al final `{ deviceId }`: un UUID fijo por
navegador, por si tu servicio lo pide.

### 4. `src/auth.ts`

```ts
import "server-only";

import { createAuth, createJwtVerifier } from "bff-auth-kit/next";
import { z } from "zod";
import { backend } from "./auth-backend";

const claimsSchema = z.object({
  sub: z.string().min(1),
  role: z.enum(["admin", "member"]),
});

export const auth = createAuth({
  backend,
  verifyAccessToken: createJwtVerifier({
    getConfig: () => ({
      jwksUrl: process.env.AUTH_JWKS_URL,
      issuer: process.env.AUTH_ISSUER,
      audience: process.env.AUTH_AUDIENCE,
    }),
    // Arma tu usuario con los claims. null = este token no puede entrar.
    toUser: (claims) => {
      const parsed = claimsSchema.safeParse(claims);

      return parsed.success
        ? { id: parsed.data.sub, role: parsed.data.role }
        : null;
    },
  }),
  // Rutas sin sesión, con sus subrutas. El login ya es público.
  publicPaths: ["/sign-up"],
  // Distinto en cada proyecto
  cookiePrefix: "app",
  idleMinutes: 15,
  maxHours: 8,
});
```

Si tu backend usa `password-change-required`, agrega la ruta de esa pantalla a `publicPaths`:
ahí el usuario todavía no tiene una sesión completa.

Opcionales de `createAuth`: `loginPath` (por defecto `/login`) y `unavailableMessage`, el texto
que se muestra si el servicio no responde. Opcional de `createJwtVerifier`: `algorithms` (por
defecto `["RS256"]`).

**Si tu token no es un JWT**, escribe `verifyAccessToken` tú mismo: recibe el token y devuelve
`{ status: "valid", user }`, `{ status: "expired" }` o `{ status: "invalid" }`. Se llama en cada
petición, así que cuida lo que tarda.

### 5. `src/proxy.ts`

```ts
import { auth } from "./auth";

export const proxy = auth.proxy;

export const config = {
  matcher: [
    "/((?!api|_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)",
  ],
};
```

El `matcher` se queda aquí porque Next exige que esté escrito en este archivo. Este ejemplo no
cubre `/api`: cada Route Handler privado debe llamar a `auth.getCurrentUser()`.

### 6. Páginas

```tsx
import { auth } from "../auth";

export default async function HomePage() {
  const user = await auth.requireUser(); // sin sesión, manda al login

  return <p>{user.role}</p>;
}
```

- `auth.getCurrentUser()` hace lo mismo, pero devuelve `null` en lugar de redirigir.
- `auth.getAccessToken()` devuelve el token ya verificado para llamar a otras APIs desde el
  servidor, o `null`. No lo pases a un componente de cliente: acabaría en el navegador.

### 7. Server Action del login

```ts
"use server";

import type { LoginOutcome } from "bff-auth-kit/next";
import { redirect } from "next/navigation";
import { z } from "zod";
import { auth } from "../auth";

const loginSchema = z.object({
  email: z.email().max(254),
  password: z.string().min(1).max(256),
});

export type LoginState = LoginOutcome | { kind: "invalid-input" } | null;

export async function loginAction(
  _previous: LoginState,
  formData: FormData,
): Promise<LoginState> {
  const parsed = loginSchema.safeParse(Object.fromEntries(formData));

  if (!parsed.success) return { kind: "invalid-input" };

  const result = await auth.login(parsed.data);

  switch (result.kind) {
    case "authenticated":
      return redirect("/");
    case "mfa-required":
      return redirect("/login/mfa");
    case "password-change-required":
      return redirect("/change-password");
    default:
      return result; // la pantalla muestra el mensaje
  }
}
```

Los resultados nunca llevan tokens: `auth.login` ya guardó las cookies. La pantalla del código
MFA vive bajo `/login`, así que también es pública.

### 8. Las otras acciones

| Función | Resultados (`kind`) |
|---|---|
| `auth.login(credenciales)` | `authenticated`, `mfa-required`, `password-change-required`, `invalid-credentials`, `locked`, `rejected` (con `reason`) |
| `auth.verifyMfa(code)` | `authenticated`, `password-change-required`, `no-challenge`, `invalid-code` |
| `auth.changePassword(actual, nueva)` | `changed`, `expired`, `wrong-current-password`, `password-rejected` |
| `auth.logout()` | No devuelve nada; después redirige tú al login |

Las tres primeras también pueden devolver `rate-limited` (a veces con `retryAfterSeconds`) y
`unavailable` (el servicio no respondió). Con `no-challenge` y `expired` hay que volver al login.

`changePassword` es para la contraseña temporal del login. Para que un usuario con sesión cambie
la suya, llama a tu servicio con `auth.getAccessToken()`.

Cuando el proxy cierra una sesión redirige al login con `?notice=` y el motivo. El texto de cada
aviso lo pone el proyecto:

| Motivo | Qué pasó |
|---|---|
| `idle` | Inactividad |
| `absolute` | Llegó a la duración máxima |
| `expired` | Venció el token y no hay cómo renovarlo |
| `invalid` | El token no pasó la verificación |
| `rejected` | El servicio no aceptó renovarlo |

## Límites conocidos

- **Varias instancias en producción:** la renovación se coordina en la memoria de un solo
  proceso. Si tu servicio acepta cada refresh token una sola vez y tienes más de una instancia,
  dos renovaciones a la vez pueden cerrar una sesión válida. Hay que resolverlo antes de
  desplegar así (por ejemplo, con Redis).
- **Login con redirección (OAuth, "Entrar con Google"):** no está incluido. El paquete espera que
  el login se haga desde tu propio formulario.
- **Cookies `SameSite=Strict`:** quien llega desde un enlace en otro sitio o en un correo ve el
  login en esa primera carga, aunque tenga sesión.
- **React Native:** `core` no usa Next ni Node, pero no se ha probado en un teléfono.

## Trabajar en el paquete

```bash
npm install
npm test
npm run typecheck
npm run lint
npm run build
```

```
src/
├── core/                    no depende de Next
│   ├── backend.ts           AuthBackend: lo que escribe cada proyecto
│   ├── types.ts             los resultados del contrato
│   ├── http-client.ts       ayudas para un servicio HTTP con JSON
│   └── service-url.ts       exige https
└── next/
    ├── auth.ts              createAuth: une todo. Empieza a leer por aquí
    ├── options.ts           la configuración y su validación
    ├── sign-in.ts           login, MFA y cambio de contraseña: llama y guarda cookies
    ├── session.ts           la sesión de cada petición: resolver, renovar, cerrar
    ├── auth-proxy.ts        qué hace el proxy con cada resultado
    ├── jwt-verifier.ts      verifica un JWT (firma, emisor, audiencia, vencimiento)
    ├── session-cookies.ts   leer y guardar las cookies
    ├── session-activity.ts  inactividad y duración máxima
    ├── refresh-once.ts      una sola renovación aunque lleguen varias peticiones
    ├── cookie-jar.ts        cookies en una action o en el proxy
    ├── signed-value.ts      firma de la cookie de actividad
    ├── session-secret.ts    lee AUTH_SESSION_SECRET
    └── log-service-error.ts registra el error sin exponer tokens
```

Para publicar una versión: sube `version` en `package.json`, haz commit y crea el tag
(`v0.3.0`). Cada proyecto actualiza cambiando el tag que instala.
