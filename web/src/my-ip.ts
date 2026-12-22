export interface MyIPAddress {
  ip: string; added: boolean;
  client: { id: number; name: string; blocked: boolean; throttled: boolean };
}
export interface MyIPResult { addresses: MyIPAddress[] }

// Providers can be blocked independently on Iranian ISPs. Race independent hosts
// for each family, cancel the rest after success, and bound all lookups to 4 s.
// A missing family must not discard the working one or prevent panel-side fallback.
const providers = [
  ['https://ipv4.icanhazip.com/', 'https://v4.ident.me/', 'https://api-ipv4.ip.sb/ip'],
  ['https://ipv6.icanhazip.com/', 'https://v6.ident.me/', 'https://api-ipv6.ip.sb/ip'],
];

function parseIP(value: string, v6: boolean): string | null {
  value = value.trim();
  if (v6) {
    if (!/^[0-9a-f:]+$/i.test(value) || !value.includes(':')) return null;
    try {
      const ip = new URL('http://[' + value + ']/').hostname.slice(1, -1);
      return ip.startsWith('::ffff:') ? null : ip;
    } catch { return null; }
  }
  if (/^[0-9]{1,3}([.][0-9]{1,3}){3}$/.test(value) && value.split('.').every(n => +n <= 255)) {
    return value.split('.').map(Number).join('.');
  }
  return null;
}

async function lookupFamily(urls: string[], v6: boolean): Promise<string | null> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 4000);
  try {
    return await Promise.any(urls.map(async url => {
      const r = await fetch(url, {
        signal: controller.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
      if (!r.ok) throw new Error('IP lookup unavailable');
      const ip = parseIP(await r.text(), v6);
      if (!ip) throw new Error('Invalid IP lookup response');
      return ip;
    }));
  } catch { return null; }
  finally { window.clearTimeout(timeout); controller.abort(); }
}

export async function discoverMyIPs(): Promise<string[]> {
  const ips = await Promise.all([lookupFamily(providers[0], false), lookupFamily(providers[1], true)]);
  return ips.filter((ip): ip is string => ip !== null);
}

export function myIPMessage(result: MyIPResult): string {
  return result.addresses.map(a => a.ip + (a.added ? ' added to ' : ' already added to ') + a.client.name
    + (a.client.blocked ? ' (currently blocked)' : a.client.throttled ? ' (throttled)' : '')).join('. ') + '.';
}
