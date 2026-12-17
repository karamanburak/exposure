// Who can reach a listening address: every interface, only this machine, or one specific address.
// Shared by the ss and docker inspect parsers so both sides of the door map speak the same language.

export type Scope = "all" | "loopback" | "address";

/** IPv4, IPv6 or both; "any" for a socket on `*`, which takes both families. */
export type Family = 4 | 6 | "any";

/**
 * Strips brackets and an interface suffix: "[::1]" → "::1", "127.0.0.53%lo" → "127.0.0.53".
 * ss puts the interface of a link-local socket after the bracket: "[fe80::1]%eth0" → "fe80::1" on eth0.
 */
export function bareAddress(address: string): { address: string; iface: string | null } {
  const at = address.indexOf("%");
  const host = (at < 0 ? address : address.slice(0, at)).replace(/^\[|\]$/g, "");
  return { address: host, iface: at < 0 ? null : address.slice(at + 1).replace(/\]$/, "") };
}

export function familyOf(address: string): Family {
  if (address === "*" || address === "") return "any";
  // an IPv4-mapped address (::ffff:127.0.0.1) is an IPv6 socket
  return address.includes(":") ? 6 : 4;
}

/** An IPv4 or IPv6 address as a number, with its width in bits; null when it is not an address. */
export function toBits(address: string): { value: bigint; bits: 32 | 128 } | null {
  const v4 = address.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((p) => p > 255)) return null;
    return { value: parts.reduce((acc, p) => (acc << 8n) | BigInt(p), 0n), bits: 32 };
  }
  if (!address.includes(":")) return null;
  let text = address.toLowerCase();
  // a trailing IPv4 part (::ffff:127.0.0.1) is two groups
  const tail = text.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (tail) {
    const v = toBits(tail[1]!);
    if (!v) return null;
    text = text.slice(0, -tail[1]!.length) + `${(v.value >> 16n).toString(16)}:${(v.value & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [...head, ...Array(missing).fill("0"), ...rest];
  if (groups.some((g) => !/^[\da-f]{1,4}$/.test(g))) return null;
  return { value: groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n), bits: 128 };
}

/** "172.18.0.2" in "172.16.0.0/12"; a bare address is a /32 or /128. False across families. */
export function inCidr(address: string, cidr: string): boolean {
  const [net, len] = cidr.split("/");
  const a = toBits(address);
  const n = toBits(net!);
  if (!a || !n || a.bits !== n.bits) return false;
  const prefix = len === undefined ? a.bits : Number(len);
  const shift = BigInt(a.bits - prefix);
  return a.value >> shift === n.value >> shift;
}

export function scopeOf(address: string): Scope {
  const a = address.toLowerCase();
  if (a === "*" || a === "" || a === "0.0.0.0" || a === "::") return "all";
  if (a.startsWith("127.") || a === "::1" || a.startsWith("::ffff:127.")) return "loopback";
  return "address";
}
