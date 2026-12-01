import dgram from 'node:dgram';

/** One name in the fake zone. */
export type ZoneEntry = {
  cname?: string;
  a?: string[];
  aaaa?: string[];
  /** Answer these query types with SERVFAIL. */
  servfail?: ('A' | 'AAAA' | 'CNAME')[];
  /** Never answer, so clients time out. */
  silent?: boolean;
};
export type Zone = Record<string, ZoneEntry>;

const TYPE = { A: 1, CNAME: 5, AAAA: 28 } as const;

function encodeName(name: string): Buffer {
  const parts = name.split('.');
  return Buffer.concat([
    ...parts.map(p =>
      Buffer.concat([Buffer.from([p.length]), Buffer.from(p, 'ascii')])
    ),
    Buffer.from([0]),
  ]);
}

function ipv4Bytes(ip: string): Buffer {
  return Buffer.from(ip.split('.').map(Number));
}

function ipv6Bytes(ip: string): Buffer {
  const [head = '', tail = ''] = ip.split('::');
  const h = head === '' ? [] : head.split(':');
  const t = tail === '' ? [] : tail.split(':');
  const groups = [
    ...h,
    ...new Array<string>(8 - h.length - t.length).fill('0'),
    ...t,
  ];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
}

function record(type: number, rdata: Buffer): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0xc00c, 0); // pointer to the question name
  header.writeUInt16BE(type, 2);
  header.writeUInt16BE(1, 4); // class IN
  header.writeUInt32BE(60, 6); // ttl
  header.writeUInt16BE(rdata.length, 10);
  return Buffer.concat([header, rdata]);
}

function parseQuestion(msg: Buffer) {
  let i = 12;
  const labels: string[] = [];
  while (msg[i] !== 0) {
    const len = msg[i]!;
    labels.push(msg.toString('ascii', i + 1, i + 1 + len));
    i += len + 1;
  }
  i += 1;
  const qtype = msg.readUInt16BE(i);
  return {
    name: labels.join('.').toLowerCase(),
    qtype,
    question: msg.subarray(12, i + 4),
  };
}

/** A tiny authoritative DNS server on 127.0.0.1, so the real resolver can be tested offline. */
export async function startFakeDns(zone: Zone) {
  const socket = dgram.createSocket('udp4');
  const queries: { name: string; type: number }[] = [];

  socket.on('message', (msg, remote) => {
    const { name, qtype, question } = parseQuestion(msg);
    queries.push({ name, type: qtype });
    const entry = zone[name];
    if (entry?.silent) return;

    let rcode = 0;
    const answers: Buffer[] = [];
    if (entry === undefined) {
      rcode = 3; // NXDOMAIN
    } else {
      const typeName = Object.entries(TYPE).find(
        ([, v]) => v === qtype
      )?.[0] as keyof typeof TYPE | undefined;
      if (typeName !== undefined && entry.servfail?.includes(typeName)) {
        rcode = 2; // SERVFAIL
      } else if (qtype === TYPE.CNAME && entry.cname !== undefined) {
        answers.push(record(TYPE.CNAME, encodeName(entry.cname)));
      } else if (qtype === TYPE.A) {
        for (const ip of entry.a ?? [])
          answers.push(record(TYPE.A, ipv4Bytes(ip)));
      } else if (qtype === TYPE.AAAA) {
        for (const ip of entry.aaaa ?? [])
          answers.push(record(TYPE.AAAA, ipv6Bytes(ip)));
      }
    }

    const header = Buffer.alloc(12);
    msg.copy(header, 0, 0, 2); // same id
    header.writeUInt16BE(0x8180 | rcode, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(answers.length, 6);
    socket.send(
      Buffer.concat([header, question, ...answers]),
      remote.port,
      remote.address
    );
  });

  await new Promise<void>(resolve => socket.bind(0, '127.0.0.1', resolve));
  const { port } = socket.address();
  return {
    address: `127.0.0.1:${port}`,
    queries,
    close: () => new Promise<void>(resolve => socket.close(() => resolve())),
  };
}
