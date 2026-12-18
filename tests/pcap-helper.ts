/** Minimal classic PCAP (Ethernet) builder for tests. */

function ipv4Packet(src: string, dst: string, protocol: number, payloadLength: number, transport: Buffer): Buffer {
  const ihl = 20;
  const totalLength = ihl + transport.length;
  const packet = Buffer.alloc(14 + totalLength);

  // Ethernet header
  Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]).copy(packet, 0); // dst MAC
  Buffer.from([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]).copy(packet, 6); // src MAC
  packet.writeUInt16BE(0x0800, 12);

  const ip = packet.subarray(14);
  ip.writeUInt8(0x45, 0); // version 4, IHL 5
  ip.writeUInt16BE(totalLength, 2);
  ip.writeUInt8(64, 8); // TTL
  ip.writeUInt8(protocol, 9);
  const parseIp = (s: string) => s.split(".").map((part) => Number(part));
  Buffer.from(parseIp(src)).copy(ip, 12);
  Buffer.from(parseIp(dst)).copy(ip, 16);
  transport.copy(ip, ihl);
  void payloadLength;

  return packet;
}

function tcpSegment(sport: number, dport: number, payload: Buffer = Buffer.alloc(0)): Buffer {
  const tcp = Buffer.alloc(20 + payload.length);
  tcp.writeUInt16BE(sport, 0);
  tcp.writeUInt16BE(dport, 2);
  tcp.writeUInt32BE(1000, 4); // seq
  tcp.writeUInt32BE(2000, 8); // ack
  tcp.writeUInt8(0x50, 12); // data offset 5
  tcp.writeUInt8(0x18, 13); // flags: PSH ACK
  tcp.writeUInt16BE(64240, 14); // window
  payload.copy(tcp, 20);
  return tcp;
}

function udpDatagram(sport: number, dport: number, payload: Buffer = Buffer.alloc(0)): Buffer {
  const udp = Buffer.alloc(8 + payload.length);
  udp.writeUInt16BE(sport, 0);
  udp.writeUInt16BE(dport, 2);
  udp.writeUInt16BE(8 + payload.length, 4); // length
  payload.copy(udp, 8);
  return udp;
}

function dnsQuery(name: string): Buffer {
  const labels = name.split(".").map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, "ascii")]));
  const question = Buffer.concat([...labels, Buffer.from([0]), Buffer.from([0, 1, 0, 1])]); // QTYPE A, QCLASS IN
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x1234, 0); // id
  header.writeUInt16BE(0x0100, 2); // standard query, recursion desired
  header.writeUInt16BE(1, 4); // qdcount
  return Buffer.concat([header, question]);
}

function tlsClientHello(sni: string): Buffer {
  const name = Buffer.from(sni, "ascii");
  const serverName = Buffer.concat([
    Buffer.from([0x00, name.length >> 8, name.length & 0xff]), // name type host_name, length
    name,
  ]);
  const sniExtension = Buffer.concat([
    Buffer.from([0x00, 0x00]), // type server_name
    Buffer.from([(serverName.length + 2) >> 8, (serverName.length + 2) & 0xff]),
    Buffer.from([serverName.length >> 8, serverName.length & 0xff]),
    serverName,
  ]);
  const extensions = Buffer.concat([sniExtension]);
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), // client version TLS 1.2
    Buffer.alloc(32, 7), // random
    Buffer.from([0]), // session id length
    Buffer.from([0, 2, 0x13, 0x01]), // cipher suites: TLS_AES_128_GCM_SHA256
    Buffer.from([1, 0]), // compression: null
    Buffer.from([extensions.length >> 8, extensions.length & 0xff]),
    extensions,
  ]);
  const handshake = Buffer.concat([
    Buffer.from([0x01, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]),
    body,
  ]);
  return Buffer.concat([
    Buffer.from([0x16, 0x03, 0x01, handshake.length >> 8, handshake.length & 0xff]),
    handshake,
  ]);
}

function httpRequest(): Buffer {
  return Buffer.from("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n", "ascii");
}

function icmpEcho(): Buffer {
  const icmp = Buffer.alloc(8);
  icmp.writeUInt8(8, 0); // echo request
  icmp.writeUInt8(0, 1);
  icmp.writeUInt16BE(0, 2);
  return icmp;
}

function ipv6Packet(src: string, dst: string, nextHeader: number, transport: Buffer): Buffer {
  const packet = Buffer.alloc(14 + 40 + transport.length);
  Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]).copy(packet, 0);
  Buffer.from([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]).copy(packet, 6);
  packet.writeUInt16BE(0x86dd, 12);

  const ip = packet.subarray(14);
  ip.writeUInt8(0x60, 0); // version 6
  ip.writeUInt16BE(transport.length, 4); // payload length
  ip.writeUInt8(nextHeader, 6); // next header
  ip.writeUInt8(64, 7); // hop limit
  const groups = (address: string): Buffer => {
    const bytes = Buffer.alloc(16);
    address.split(":").forEach((group, index) => bytes.writeUInt16BE(parseInt(group, 16), index * 2));
    return bytes;
  };
  groups(src).copy(ip, 8);
  groups(dst).copy(ip, 24);
  transport.copy(ip, 40);
  return packet;
}

export function makePcap(): Uint8Array {
  const packets = [
    ipv4Packet("192.168.1.1", "93.184.216.34", 6, 0, tcpSegment(49200, 443)),
    ipv4Packet("192.168.1.1", "8.8.8.8", 17, 0, udpDatagram(53000, 53)),
    ipv4Packet("192.168.1.1", "192.168.1.254", 1, 0, icmpEcho()),
    ipv4Packet("192.168.1.1", "8.8.8.8", 17, 0, udpDatagram(53001, 53, dnsQuery("example.com"))),
    ipv4Packet("192.168.1.1", "93.184.216.34", 6, 0, tcpSegment(49201, 80, httpRequest())),
    ipv6Packet("2001:4860:4860::8888", "2001:4860:4860::8844", 6, tcpSegment(49202, 443, tlsClientHello("secure.example.org"))),
  ];
  const timestamps = [1700000000, 1700000001, 1700000002, 1700000003, 1700000004, 1700000005];

  const totalLength = 24 + packets.reduce((sum, packet) => sum + 16 + packet.length, 0);
  const buf = Buffer.alloc(totalLength);
  buf.writeUInt32LE(0xa1b2c3d4, 0); // magic: µs, LE
  buf.writeUInt16LE(2, 4); // version major
  buf.writeUInt16LE(4, 6); // version minor
  buf.writeInt32LE(0, 8); // thiszone
  buf.writeUInt32LE(0, 12); // sigfigs
  buf.writeUInt32LE(65535, 16); // snaplen
  buf.writeUInt32LE(1, 20); // network: Ethernet

  let offset = 24;
  for (let i = 0; i < packets.length; i++) {
    const packet = packets[i]!;
    buf.writeUInt32LE(timestamps[i]!, offset);
    buf.writeUInt32LE(i * 1000, offset + 4);
    buf.writeUInt32LE(packet.length, offset + 8);
    buf.writeUInt32LE(packet.length, offset + 12);
    packet.copy(buf, offset + 16);
    offset += 16 + packet.length;
  }

  return new Uint8Array(buf);
}
