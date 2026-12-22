export interface MyIPAddress {
  ip: string; added: boolean;
  client: { id: number; name: string; blocked: boolean; throttled: boolean };
}
export interface MyIPResult { addresses: MyIPAddress[] }

// Separate IPv4-only and IPv6-only hosts are needed to discover both families.
// Each lookup fails independently; unavailable IPv6 must not discard IPv4.
export async function discoverMyIPs(): Promise<string[]> {
  const lookup = async (host: string, v6: boolean): Promise<string | null> => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 4000);
    try {
      const r = await fetch('https://' + host + '/?format=json', {
        signal: controller.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
      if (!r.ok) return null;
      const data: unknown = await r.json();
      const ip = (data as { ip?: unknown } | null)?.ip;
      if (typeof ip !== 'string') return null;
      const value = ip.trim();
      // The server parses and canonicalizes the address before saving it.
      if (v6) {
        if (!value.includes(':')) return null;
        return new URL('http://[' + value + ']/').hostname.slice(1, -1);
      }
      if (/^[0-9]{1,3}([.][0-9]{1,3}){3}$/.test(value) && value.split('.').every(n => +n <= 255)) return value;
      return null;
    } catch { return null; }
    finally { window.clearTimeout(timeout); }
  };
  const ips = await Promise.all([lookup('api.ipify.org', false), lookup('api6.ipify.org', true)]);
  return ips.filter((ip): ip is string => ip !== null);
}

export function myIPMessage(result: MyIPResult): string {
  return result.addresses.map(a => a.ip + (a.added ? ' added to ' : ' already added to ') + a.client.name
    + (a.client.blocked ? ' (currently blocked)' : a.client.throttled ? ' (throttled)' : '')).join('. ') + '.';
}
