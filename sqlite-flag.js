// node:sqlite is unflagged from Node 22.13. Older 22.x (22.5 to 22.12) has it only behind --experimental-sqlite.
export const SQLITE_FLAG = "--experimental-sqlite";

export function needsSqliteFlag(version = process.versions.node) {
  const [major, minor] = String(version).split(".").map(Number);
  return !(major > 22 || (major === 22 && minor >= 13));
}

// The NODE_OPTIONS value init writes into the server's env: the flag on an old Node, nothing otherwise.
export const sqliteNodeOptions = (version) => (needsSqliteFlag(version) ? SQLITE_FLAG : undefined);

// Does this NODE_OPTIONS string / execArgv list already carry the flag?
export const hasSqliteFlag = (nodeOptions = "", execArgv = []) =>
  String(nodeOptions).split(/\s+/).includes(SQLITE_FLAG) || execArgv.includes(SQLITE_FLAG);
