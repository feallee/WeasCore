// Copyright (C) weas.top team. All rights reserved.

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

// ---------------------------------------------------------------------------
// ELF64 loader (little-endian RISC-V). Uses paddr, which is what bare-metal
// kernels such as riscv-angel's vmlinux expect.
// ---------------------------------------------------------------------------

pub struct Segment64 {
    pub paddr: u64,
    pub data: Vec<u8>,
    pub memsz: u64,
}

pub struct Elf64 {
    pub entry: u64,
    pub segments: Vec<Segment64>,
    pub symbols: HashMap<String, u64>,
}

fn rd_u64(d: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[off..off + 8]);
    u64::from_le_bytes(b)
}

pub fn elf_class(data: &[u8]) -> Result<u8, String> {
    if data.len() < 16 || &data[0..4] != b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    match data[4] {
        1 => Ok(32),
        2 => Ok(64),
        c => Err(format!("unsupported ELF class {c}")),
    }
}

impl Elf64 {
    pub fn parse(data: &[u8]) -> Result<Elf64, String> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        if data[4] != 2 {
            return Err("only ELF64 supported".into());
        }
        if data[5] != 1 {
            return Err("only little-endian supported".into());
        }
        let machine = rd_u16(data, 18);
        if machine != EM_RISCV {
            return Err(format!("not a RISC-V ELF (e_machine={machine})"));
        }
        let entry = rd_u64(data, 24);
        let e_phoff = rd_u64(data, 32) as usize;
        let e_shoff = rd_u64(data, 40) as usize;
        let e_phentsize = rd_u16(data, 54) as usize;
        let e_phnum = rd_u16(data, 56) as usize;
        let e_shentsize = rd_u16(data, 58) as usize;
        let e_shnum = rd_u16(data, 60) as usize;

        let mut segments = Vec::new();
        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            if off + 56 > data.len() {
                return Err("truncated program headers".into());
            }
            if rd_u32(data, off) != PT_LOAD {
                continue;
            }
            let p_offset = rd_u64(data, off + 8) as usize;
            let p_vaddr = rd_u64(data, off + 16);
            let p_paddr = rd_u64(data, off + 24);
            let p_filesz = rd_u64(data, off + 32) as usize;
            let p_memsz = rd_u64(data, off + 40);
            if p_memsz == 0 {
                continue;
            }
            if p_offset + p_filesz > data.len() {
                return Err("segment outside ELF file".into());
            }
            let _ = p_vaddr; // high virtual addresses are not used by the flat host
            segments.push(Segment64 {
                paddr: p_paddr,
                data: data[p_offset..p_offset + p_filesz].to_vec(),
                memsz: p_memsz,
            });
        }

        let symbols = Self::parse_symbols(data, e_shoff, e_shentsize, e_shnum);
        Ok(Elf64 {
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
    ) -> HashMap<String, u64> {
        let mut syms = HashMap::new();
        if shoff == 0 || shnum == 0 || shentsize < 64 {
            return syms;
        }
        let mut sections = Vec::new();
        for i in 0..shnum {
            let off = shoff + i * shentsize;
            if off + 64 > data.len() {
                return syms;
            }
            sections.push((
                rd_u32(data, off + 4),
                rd_u64(data, off + 24) as usize,
                rd_u64(data, off + 32) as usize,
                rd_u32(data, off + 40) as usize,
                rd_u64(data, off + 56) as usize,
            ));
        }
        for &(sh_type, sh_offset, sh_size, sh_link, entsize) in &sections {
            if sh_type != SHT_SYMTAB || entsize < 24 || sh_link >= sections.len() {
                continue;
            }
            let (_, str_off, str_size, _, _) = sections[sh_link];
            if str_off + str_size > data.len() || sh_offset + sh_size > data.len() {
                continue;
            }
            let strtab = &data[str_off..str_off + str_size];
            let count = sh_size / entsize;
            for j in 0..count {
                let o = sh_offset + j * entsize;
                let st_name = rd_u32(data, o) as usize;
                let st_value = rd_u64(data, o + 8);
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

    pub fn max_addr(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.paddr.saturating_add(s.memsz))
            .max()
            .unwrap_or(0)
    }

    pub fn load(&self, m: &mut Machine) {
        for seg in &self.segments {
            m.mem_write_bytes64(seg.paddr, &seg.data);
            if seg.memsz > seg.data.len() as u64 {
                let pad = vec![0u8; (seg.memsz - seg.data.len() as u64) as usize];
                m.mem_write_bytes64(seg.paddr + seg.data.len() as u64, &pad);
            }
        }
        m.set_pc64(self.entry);
    }

    pub fn symbol(&self, name: &str) -> Option<u64> {
          self.symbols.get(name).copied()
    }
}
