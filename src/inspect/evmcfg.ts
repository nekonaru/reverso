/** EVM basic-block control flow graph, plus optional four-byte selector names. */
import { parseEvm, type EvmInfo } from "./evm.js";

export interface EvmBlock {
  start: number;
  end: number;
  instructions: number;
}

export interface EvmCfg {
  blocks: EvmBlock[];
  edges: Array<{ from: number; to: number }>;
  selectors: Array<{ selector: string; signature: string | null }>;
}

export function parseEvmCfg(input: string | Uint8Array, selectorMap: Record<string, string> = {}): EvmCfg {
  const info: EvmInfo = parseEvm(input);
  if (info.instructions.length === 0) return { blocks: [], edges: [], selectors: [] };

  const jumpDestinations = new Set<number>();
  const terminators = new Set(["JUMP", "JUMPI", "STOP", "RETURN", "REVERT", "SELFDESTRUCT", "INVALID"]);
  for (const instruction of info.instructions) {
    if (instruction.name === "JUMPDEST") jumpDestinations.add(instruction.offset);
  }

  const boundaries = new Set<number>([0]);
  for (const instruction of info.instructions) {
    if (jumpDestinations.has(instruction.offset) || terminators.has(instruction.name)) {
      boundaries.add(instruction.offset);
      if (instruction.offset + 1 < info.bytes) boundaries.add(instruction.offset + 1);
    }
  }
  const starts = [...boundaries].sort((a, b) => a - b).filter((offset) => info.instructions.some((i) => i.offset === offset));
  const blocks: EvmBlock[] = [];
  for (let i = 0; i < starts.length; i++) {
    const start = starts[i]!;
    const end = i + 1 < starts.length ? starts[i + 1]! : info.bytes;
    blocks.push({
      start,
      end,
      instructions: info.instructions.filter((item) => item.offset >= start && item.offset < end).length,
    });
  }

  const edges: Array<{ from: number; to: number }> = [];
  for (const block of blocks) {
    if (blocks.indexOf(block) + 1 < blocks.length) {
      edges.push({ from: block.start, to: blocks[blocks.indexOf(block) + 1]!.start });
    }
    const last = info.instructions
      .slice()
      .reverse()
      .find((item) => item.offset >= block.start && item.offset < block.end && terminators.has(item.name));
    if (last && (last.name === "JUMP" || last.name === "JUMPI")) {
      const precedingPush = info.instructions
        .slice()
        .reverse()
        .find((item) => item.offset < last.offset && item.pushValue);
      if (precedingPush?.pushValue && /^[0-9a-f]{1,4}$/.test(precedingPush.pushValue)) {
        const target = parseInt(precedingPush.pushValue, 16);
        if (jumpDestinations.has(target)) edges.push({ from: block.start, to: target });
      }
    }
  }

  const selectors = info.push4Candidates.map((selector) => ({
    selector,
    signature: selectorMap[selector] ?? selectorMap[selector.replace(/^0x/, "")] ?? null,
  }));
  return { blocks, edges, selectors };
}
