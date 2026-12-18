/** Shared binary fixture. */

/** Builds a minimal 64-bit Mach-O with one LC_SEGMENT_64, LC_MAIN, LC_CODE_SIGNATURE and LC_UUID. */
export function makeMacho64(): Uint8Array {
  const buf = Buffer.alloc(0x400);
  buf.writeUInt32LE(0xfeedfacf, 0); // magic (bytes cf fa ed fe)
  buf.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  buf.writeUInt32LE(0, 8); // cpusubtype
  buf.writeUInt32LE(2, 12); // filetype: execute
  buf.writeUInt32LE(5, 16); // ncmds
  buf.writeUInt32LE(0x48 + 0x18 + 0x10 + 0x18 + 48, 20); // sizeofcmds
  buf.writeUInt32LE(0x00218085, 24); // flags (PIE | dead-strippable | twolevel etc.)
  buf.writeUInt32LE(0, 28); // reserved

  let offset = 32;
  // LC_SEGMENT_64: 72 bytes
  buf.writeUInt32LE(0x19, offset);
  buf.writeUInt32LE(72, offset + 4);
  buf.write("__TEXT\0", offset + 8, "ascii");
  buf.writeBigUInt64LE(0x100000000n, offset + 24); // vmaddr
  buf.writeBigUInt64LE(0x1000n, offset + 32); // vmsize
  buf.writeBigUInt64LE(0x1000n, offset + 40); // fileoff
  buf.writeBigUInt64LE(0x1000n, offset + 48); // filesize
  buf.writeUInt32LE(7, offset + 56); // maxprot: rwx
  buf.writeUInt32LE(5, offset + 60); // initprot: r-x
  buf.writeUInt32LE(0, offset + 64); // nsects
  buf.writeUInt32LE(0, offset + 68); // flags
  offset += 72;

  // LC_MAIN: 24 bytes
  buf.writeUInt32LE(0x80000028, offset);
  buf.writeUInt32LE(24, offset + 4);
  buf.writeBigUInt64LE(0x1234n, offset + 8); // entryoff
  buf.writeBigUInt64LE(0n, offset + 16); // stacksize
  offset += 24;

  // LC_CODE_SIGNATURE: 16 bytes
  buf.writeUInt32LE(0x1d, offset);
  buf.writeUInt32LE(16, offset + 4);
  buf.writeUInt32LE(0x2000, offset + 8); // dataoff
  buf.writeUInt32LE(0x100, offset + 12); // datasize
  offset += 16;

  // LC_UUID: 24 bytes
  buf.writeUInt32LE(0x1b, offset);
  buf.writeUInt32LE(24, offset + 4);
  Buffer.from("00112233445566778899aabbccddeeff", "hex").copy(buf, offset + 8);
  offset += 24;

  // LC_LOAD_DYLIB: 48 bytes, name at command offset 24.
  buf.writeUInt32LE(0x0c, offset);
  buf.writeUInt32LE(48, offset + 4);
  buf.writeUInt32LE(24, offset + 8); // lc_str offset
  buf.write("@rpath/libfoo.dylib\0", offset + 24, "ascii");

  return new Uint8Array(buf);
}
