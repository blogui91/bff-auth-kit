import { z } from "zod";

// Teléfono de México: acepta espacios, guiones y prefijo, y entrega +52XXXXXXXXXX.
export const phoneSchema = z
  .string()
  .max(32)
  .transform((value) => value.replace(/\D/g, ""))
  .pipe(z.string().regex(/^(52)?\d{10}$/, "Teléfono inválido"))
  .transform((digits) => `+52${digits.slice(-10)}`);

export const loginPasswordSchema = z.string().min(12).max(256);
