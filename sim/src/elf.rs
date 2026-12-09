//! Minimal ELF32 (little-endian, RISC-V) loader — no external deps.
//!
//! Parses PT_LOAD segments into machine memory and the symbol table so callers
//! can locate symbols such as `tohost`.

use std::collections::HashMap;

use crate::machine::Machine;

const EM_RISCV: u16 = 243;
const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;

pub struct Segment {
    pub paddr: u32,
    pub data: Vec<u8>,
    pub memsz: u32,
}

pub struct Elf32 {
    pub entry: u32,
    pub segments: Vec<Segment>,
    pub symbols: HashMap<String, u32>,
}

fn rd_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}
fn rd_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}

impl Elf32 {
    pub fn parse(data: &[u8]) -> Result<Elf32, String> {
        if data.len() < 52 || &data[0..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        if data[4] != 1 {
            return Err("only ELF32 supported".into());
        }
        if data[5] != 1 {
            return Err("only little-endian supported".into());
        }
        let machine = rd_u16(data, 18);
        if machine != EM_RISCV {
            return Err(format!("not a RISC-V ELF (e_machine={machine})"));
        }
        let entry = rd_u32(data, 24);
        let e_phoff = rd_u32(data, 28) as usize;
        let e_shoff = rd_u32(data, 32) as usize;
        let e_phentsize = rd_u16(data, 42) as usize;
        let e_phnum = rd_u16(data, 44) as usize;
        let e_shentsize = rd_u16(data, 46) as usize;
        let e_shnum = rd_u16(data, 48) as usize;

        let mut segments = Vec::new();
        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            let p_type = rd_u32(data, off);
            if p_type != PT_LOAD {
                continue;
            }
            let p_offset = rd_u32(data, off + 4) as usize;
            let p_vaddr = rd_u32(data, off + 8);
            let p_paddr = rd_u32(data, off + 12);
            let p_filesz = rd_u32(data, off + 16) as usize;
            let p_memsz = rd_u32(data, off + 20);
            if p_memsz == 0 {
                continue;
            }
            segments.push(Segment {
                paddr: if p_paddr != 0 { p_paddr } else { p_vaddr },
                data: data[p_offset..p_offset + p_filesz].to_vec(),
                memsz: p_memsz,
            });
        }

        let symbols = Self::parse_symbols(data, e_shoff, e_shentsize, e_shnum);
        Ok(Elf32 {
            entry,
            segments,
            symbols,
        })
    }

    fn parse_symbols(
        data: &[u8],
        shoff: usize,
        shentsize: usize,
        shnum: usize,
    ) -> HashMap<String, u32> {
        let mut syms = HashMap::new();
        if shoff == 0 || shnum == 0 || shentsize == 0 {
            return syms;
        }
        let mut sections = Vec::new();
        for i in 0..shnum {
            let off = shoff + i * shentsize;
            sections.push((
                rd_u32(data, off + 4),  // sh_type
                rd_u32(data, off + 16) as usize, // sh_offset
                rd_u32(data, off + 20) as usize, // sh_size
                rd_u32(data, off + 24) as usize, // sh_link
                rd_u32(data, off + 36) as usize, // sh_entsize
            ));
        }
        for &(sh_type, sh_offset, sh_size, sh_link, entsize) in &sections {
            if sh_type != SHT_SYMTAB || entsize == 0 || sh_link >= sections.len() {
                continue;
            }
            let (_, str_off, str_size, _, _) = sections[sh_link];
            let strtab = &data[str_off..str_off + str_size];
            let count = sh_size / entsize;
            for j in 0..count {
                let o = sh_offset + j * entsize;
                let st_name = rd_u32(data, o) as usize;
                let st_value = rd_u32(data, o + 4);
                if st_name >= strtab.len() {
                    continue;
                }
                let end = strtab[st_name..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| st_name + p)
                    .unwrap_or(strtab.len());
                if end > st_name {
                    let name = String::from_utf8_lossy(&strtab[st_name..end]).to_string();
                    syms.insert(name, st_value);
                }
            }
        }
        syms
    }

    pub fn load(&self, m: &mut Machine) {
        for seg in &self.segments {
            m.mem_write_bytes(seg.paddr, &seg.data);
            if seg.memsz as usize > seg.data.len() {
                let pad = vec![0u8; seg.memsz as usize - seg.data.len()];
                m.mem_write_bytes(seg.paddr + seg.data.len() as u32, &pad);
            }
        }
        m.set_pc(self.entry);
    }

    pub fn symbol(&self, name: &str) -> Option<u32> {
        self.symbols.get(name).copied()
    }
}
