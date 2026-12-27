const LOOPBACK_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

// Por estas URLs viajan contraseñas y llaves: https siempre, http solo si el
// servicio está en la misma máquina.
export function checkServiceUrl(name: string, value: string | undefined): URL {
  if (!value) throw new Error(`${name} está vacía`);
  if (!URL.canParse(value)) throw new Error(`${name} no es una URL válida`);

  const url = new URL(value);
  const isLocalHttp =
    url.protocol === "http:" && LOOPBACK_HOSTS.includes(url.hostname);

  if (url.protocol !== "https:" && !isLocalHttp) {
    throw new Error(`${name} debe usar https (http solo en localhost)`);
  }

  return url;
}
