"""Static ELF call-depth audit; does not load BPF or simulate the verifier."""
import sys
import struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

with open(sys.argv[1], 'rb') as stream:
    elf = ELFFile(stream)
    symbols = elf.get_section_by_name('.symtab')
    funcs = {(s['st_shndx'], s['st_value']): s for s in symbols.iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)}
    relocations = {}
    for section in elf.iter_sections():
        if isinstance(section, RelocationSection):
            for rel in section.iter_relocations():
                relocations[section['sh_info'], rel['r_offset']] = symbols.get_symbol(rel['r_info_sym'])
    edges = {s.name: [] for s in funcs.values()}
    stacks = {}
    for (sec, start), symbol in funcs.items():
        data = elf.get_section(sec).data()
        stack = 0
        for pos in range(start, start + symbol['st_size'], 8):
            op, regs, off, imm = struct.unpack_from('<BBhi', data, pos)
            dst, src = regs & 15, regs >> 4
            if (op & 7 in (2, 3) and dst == 10) or (op & 7 == 1 and src == 10):
                stack = max(stack, -off)
            if op != 0x85 or src != 1:
                continue
            rel = relocations.get((sec, pos))
            if rel is not None:
                if not isinstance(rel['st_shndx'], int):
                    continue  # External kfunc, not a BPF subprogram frame.
                target = (rel['st_shndx'], rel['st_value'] + (imm + 1) * 8)
            else:
                target = (sec, pos + (imm + 1) * 8)
            assert target in funcs, (symbol.name, target)
            edges[symbol.name].append(funcs[target].name)
        stacks[symbol.name] = (stack + 31) // 32 * 32
    def paths(name):
        return [[name] + p for child in edges[name] for p in paths(child)] or [[name]]
    all_paths = [p for name in edges for p in paths(name)]
    longest = max(all_paths, key=len)
    deepest = max(all_paths, key=lambda p: sum(stacks[n] for n in p))
    for name, children in edges.items():
        if children:
            print(name + ' -> ' + ', '.join(dict.fromkeys(children)))
    print('Maximum BPF frames:', len(longest), ' -> '.join(longest))
    print('Maximum summed rounded direct stack accesses:', sum(stacks[n] for n in deepest), 'bytes;', ' -> '.join(deepest))
    for sec_name in ('struct_ops/claw_select_cpu', 'struct_ops/claw_enqueue', 'struct_ops/claw_dispatch',
                     'struct_ops/claw_running', 'struct_ops/claw_stopping', 'struct_ops/claw_runnable'):
        sec = elf.get_section_by_name(sec_name)
        if sec is not None:
            print(f'{sec_name} instruction slots:', sec['sh_size'] // 8)
    assert len(longest) <= 4, f'expected <= 4 frames, got {len(longest)}'
    assert sum(stacks[n] for n in deepest) <= 512, f'stack overflow: {sum(stacks[n] for n in deepest)}'
