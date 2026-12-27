import { z } from "zod";

// `scopes` son los roles de Ecomoda que esta app conoce (las llaves de `roles`).
// Un scope que no está en la lista se rechaza: nunca se asume un rol.
export function sessionBodySchemaFor(scopes: readonly string[]) {
  return z.object({
    access_token: z.string().min(1),
    expires_in: z.number().positive(),
    refresh_token: z.string().min(1),
    scope: z.enum(scopes),
    must_change_password: z.boolean().optional(),
  });
}

export const mfaBodySchema = z.object({
  mfa_token: z.string().min(1),
  expires_in: z.number().positive(),
});

export type SessionBody = z.infer<ReturnType<typeof sessionBodySchemaFor>>;
export type MfaBody = z.infer<typeof mfaBodySchema>;
