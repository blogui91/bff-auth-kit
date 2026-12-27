# @ecomoda/auth-kit

Autenticación contra Ecomoda para apps Next.js: login, MFA, cambio de contraseña temporal,
sesión en cookies HttpOnly y proxy. Los tokens nunca llegan al navegador.

Sale del módulo `auth` de `terramoda_web_app`. Está en `0.x` porque el contrato con el
backend real (.NET) todavía puede cambiar.

## Qué trae y qué pone cada proyecto

| En el paquete | En cada proyecto |
|---|---|
| Llamadas a Ecomoda y validación de sus respuestas | `src/auth.ts` con su configuración |
| Cookies, inactividad, duración máxima y renovación | `src/proxy.ts` con su `matcher` |
| Verificación del token y rol del usuario | Formularios, textos y diseño |
| Validación de teléfono, código MFA y contraseña nueva | Server Actions: a dónde redirigir en cada caso |

Hay dos entradas:

- `@ecomoda/auth-kit/next`: `createAuth`. Solo servidor.
- `@ecomoda/auth-kit/core`: llamadas a Ecomoda, tipos y validaciones. No depende de Next.

## Usarlo en un proyecto

Requisitos: Next 16, React 19 y Zod 4.

### 1. Instalar

```bash
npm install "git+https://github.com/blogui91/ecomoda-auth-kit.git#v0.1.0"
```

El repo es privado: la cuenta de GitHub de esa computadora, y la del CI, necesitan permiso de
lectura. Si usas llaves SSH, cambia el inicio por `git+ssh://git@github.com/`.

Al instalar desde git, npm compila el paquete. Si la empresa bloquea los scripts de npm, genera
un archivo con `npm pack` en este repo e instala ese `.tgz`.

### 2. Variables de entorno

Copia las cinco de `.env.example` a `.env.local`. Las URLs deben ser https; http solo se
acepta en localhost y fuera de producción.

### 3. `src/auth.ts`

```ts
import "server-only";

import { createAuth } from "@ecomoda/auth-kit/next";

export const auth = createAuth({
  // Por dónde entra el usuario → app_id que espera Ecomoda
  appIds: { admin: "terramoda-web-admin", employee: "terramoda-web-app" },
  // Rol de Ecomoda → rol de esta app. Un rol que no esté aquí no puede entrar.
  roles: { Admin: "admin", User: "employee" },
  // Rutas sin sesión, con sus subrutas. El login ya es público.
  publicPaths: ["/change-password", "/onboarding"],
  // Distinto en cada proyecto
  cookiePrefix: "tm",
  idleMinutes: 5,
  maxHours: 8,
});
```

`loginPath` es opcional; por defecto es `/login`. Si algo está mal configurado, `createAuth`
falla al arrancar y dice qué.

### 4. `src/proxy.ts`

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

### 5. Páginas

```tsx
import { auth } from "../auth";

export default async function HomePage() {
  const user = await auth.requireUser(); // sin sesión, manda al login

  return <p>{user.role}</p>;
}
```

`auth.getCurrentUser()` hace lo mismo, pero devuelve `null` en lugar de redirigir.

### 6. Server Action del login

```ts
"use server";

import { loginPasswordSchema, phoneSchema } from "@ecomoda/auth-kit/core";
import type { LoginOutcome } from "@ecomoda/auth-kit/next";
import { redirect } from "next/navigation";
import { z } from "zod";
import { auth } from "../auth";

const loginSchema = z.object({
  phone: phoneSchema,
  password: loginPasswordSchema,
  portal: z.enum(["admin", "employee"]),
});

export type LoginState = LoginOutcome | { kind: "invalid-input" } | null;

export async function loginAction(
  _previous: LoginState,
  formData: FormData,
): Promise<LoginState> {
  const parsed = loginSchema.safeParse(Object.fromEntries(formData));

  if (!parsed.success) return { kind: "invalid-input" };

  const result = await auth.login({
    identifier: parsed.data.phone,
    identifierType: "PHONE", // también EMAIL, RFC, CURP y USERNAME
    password: parsed.data.password,
    portal: parsed.data.portal,
  });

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

Los resultados nunca llevan tokens: `auth.login` ya guardó las cookies.

### 7. Las otras acciones

| Función | Resultados (`kind`) |
|---|---|
| `auth.login(...)` | `authenticated`, `mfa-required`, `password-change-required`, `invalid-credentials`, `locked` |
| `auth.verifyMfa(code)` | `authenticated`, `password-change-required`, `no-challenge`, `invalid-code` |
| `auth.changePassword(actual, nueva)` | `changed`, `expired`, `wrong-current-password`, `password-rejected` |
| `auth.logout()` | No devuelve nada; después redirige tú al login |

Las tres primeras también pueden devolver `rate-limited` (a veces con `retryAfterSeconds`) y
`unavailable` (Ecomoda no respondió). Con `no-challenge` y `expired` hay que volver al login.

Cuando el proxy cierra una sesión redirige a `/login?notice=` con `idle`, `absolute`,
`invalid` o `rejected`. El texto de cada aviso lo pone el proyecto.

## Límites conocidos

- **Varias instancias en producción:** la renovación de sesión se coordina en la memoria de un
  solo proceso. Con más de una instancia, dos renovaciones a la vez pueden cerrar una sesión
  válida. Hay que resolverlo antes de desplegar así (por ejemplo, con Redis).
- **Token para otras APIs:** el paquete no expone el access token. Si un proyecto lo necesita
  para llamar a su backend, hay que agregarlo.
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
│   ├── ecomoda.ts           único archivo que habla con Ecomoda
│   ├── ecomoda.schemas.ts   forma de sus respuestas
│   ├── ecomoda.mapper.ts    nombres de Ecomoda → nombres nuestros
│   ├── types.ts
│   └── schemas/             teléfono, código MFA y contraseña nueva
└── next/
    ├── auth.ts              createAuth: une todo. Empieza a leer por aquí
    ├── options.ts           la configuración y su validación
    ├── sign-in.ts           login, MFA y cambio de contraseña: llama y guarda cookies
    ├── session.ts           la sesión de cada petición: resolver, renovar, cerrar
    ├── auth-proxy.ts        qué hace el proxy con cada resultado
    ├── session-cookies.ts   leer y guardar las cookies
    ├── session-activity.ts  inactividad y duración máxima
    ├── access-token.ts      verifica el token (firma, emisor, rol)
    ├── refresh-once.ts      una sola renovación aunque lleguen varias peticiones
    ├── cookie-jar.ts        cookies en una action o en el proxy
    ├── signed-value.ts      firma de la cookie de actividad
    ├── log-ecomoda-error.ts registra el error sin exponer tokens
    └── config.ts            variables de entorno
```

Para publicar una versión: sube `version` en `package.json`, haz commit y crea el tag
(`v0.2.0`). Cada proyecto actualiza cambiando el tag que instala.
