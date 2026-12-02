// Ports that fetch() refuses to connect to ("bad ports" in the WHATWG Fetch spec; undici enforces the list).
// Only the ones an OS can hand out as an ephemeral port matter here: on Windows the dynamic range can start at 1024,
// so `listen(0)` occasionally returns e.g. 3659 or 6000 and the test then fails with "bad port".
export const FETCH_BAD_PORTS = new Set([
  1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
]);

// listen(0) on `host`, retrying until the OS gives a port fetch() will connect to.
export async function listenFetchSafe(server, host = "127.0.0.1") {
  for (let i = 0; i < 20; i++) {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, host, () => {
        server.off("error", reject);
        resolve();
      });
    });
    if (!FETCH_BAD_PORTS.has(server.address().port)) return server.address().port;
    await new Promise((r) => server.close(r));
  }
  throw new Error("could not get a fetch-safe port after 20 tries");
}
