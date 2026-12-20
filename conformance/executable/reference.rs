//! Generate standalone image decisions using Rust's public validation path.
use ivm::IVM;
use ivm_abi::{
    IvmProfileId, VMError,
    metadata::{
        EmbeddedContractDebugInfoV1, EmbeddedFunctionBudgetReportV1, EmbeddedSourceLocation,
        EmbeddedSourceMapEntryV1, LiteralDirectory, LiteralKindV1, ProgramMetadata,
        ValidatedLiteral, encode_literal_descriptor,
    },
    pointer_abi::{PointerType, encode_tlv},
    syscalls::syscalls_for_policy,
};
use std::io::{self, BufWriter, Write};

const ABI: IvmProfileId = IvmProfileId::C10_ABI_V1;
const CARRIER: IvmProfileId = IvmProfileId::C10_GENERIC_CARRIER;
const LIFECYCLE: IvmProfileId = IvmProfileId::C10_RUNTIME_LIFECYCLE;
const HALT: u32 = 0x4900_0000;

#[derive(Default)]
struct Cases {
    vectors: Vec<u8>,
    accepted: usize,
    refused: usize,
}
impl Cases {
    fn size(&mut self, n: usize) {
        self.vectors.extend(u32::try_from(n).unwrap().to_le_bytes());
    }
    fn add(&mut self, profile: IvmProfileId, image: &[u8]) {
        let accepted = match IVM::validate_program_for_profile(image, profile) {
            Ok(()) => true,
            Err(VMError::Trap(_)) => false,
            Err(other) => panic!("local failure producing fixture: {other:?}"),
        };
        self.vectors.push(if accepted { 1 } else { 2 });
        self.vectors.push(if profile == ABI {
            1
        } else if profile == CARRIER {
            3
        } else {
            2
        });
        self.size(image.len());
        self.vectors.extend(image);
        if !accepted {
            self.refused += 1;
            return;
        }
        self.accepted += 1;
        let h = ProgramMetadata::parse_for_profile(image, profile).unwrap();
        assert!(h.contract_interface.is_none());
        let directory =
            LiteralDirectory::validate(image, h.header_len, h.literal_section, profile.policy())
                .unwrap();
        self.size(h.header_len);
        self.size(h.code_offset - h.header_len);
        self.size(image.len() - h.header_len);
        self.vectors.push(h.metadata.mode);
        self.vectors.extend(h.metadata.max_cycles.to_le_bytes());
        self.size(directory.len());
        if let Some(s) = h.literal_section {
            self.size(s.start);
            self.size(s.data_end);
            let mut start = s.data_start;
            for entry in directory.iter() {
                let (pointer, bits, width) = match entry {
                    ValidatedLiteral::I64(bits) => (false, bits, 8),
                    ValidatedLiteral::Pointer {
                        address,
                        type_id,
                        payload,
                    } => {
                        assert_eq!(address as usize, start - h.header_len);
                        (true, address, encode_tlv(type_id, payload).unwrap().len())
                    }
                };
                self.vectors.push(u8::from(pointer));
                self.vectors.extend(bits.to_le_bytes());
                self.size(start);
                start += width;
                self.size(start);
            }
            assert_eq!(start, s.data_end);
        } else {
            self.size(h.code_offset);
            self.size(h.code_offset);
        }
    }
}

fn words(prefix: &[u8], code: &[u32]) -> Vec<u8> {
    let mut p = prefix.to_vec();
    p.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    p
}
fn literals(prefix: &[u8], ty: PointerType, length: usize) -> Vec<u8> {
    let ptr = encode_tlv(ty, &vec![0xa5; length]).unwrap();
    let mut p = prefix.to_vec();
    let pad = (4 - (p.len() + ptr.len()) % 4) % 4;
    p.extend(b"LTLB");
    p.extend(3u32.to_le_bytes());
    p.extend((pad as u32).to_le_bytes());
    p.extend(((ptr.len() + 16) as u32).to_le_bytes());
    for (k, at) in [
        (LiteralKindV1::I64, 40),
        (LiteralKindV1::PointerTlv, 48),
        (LiteralKindV1::I64, 48 + ptr.len()),
    ] {
        p.extend(
            encode_literal_descriptor(k, at as u64)
                .unwrap()
                .to_le_bytes(),
        );
    }
    p.extend(i64::MIN.to_le_bytes());
    p.extend(ptr);
    p.extend((-1i64).to_le_bytes());
    p.resize(p.len() + pad, 0);
    p
}
fn debug(full: bool, path: bool) -> Vec<u8> {
    let src = EmbeddedSourceLocation {
        source_path: path.then(|| "path/契約.ko".to_owned()),
        source_id: 1,
        byte_start: 2,
        byte_end: 3,
        line: 4,
        column: 5,
    };
    let mut meta = EmbeddedContractDebugInfoV1 {
        source_map: vec![],
        budget_report: vec![],
    };
    if full {
        meta.source_map.push(EmbeddedSourceMapEntryV1 {
            function_name: "main".to_owned(),
            pc_start: 0,
            pc_end: 4,
            source: src.clone(),
        });
        for source in [None, Some(src)] {
            meta.budget_report.push(EmbeddedFunctionBudgetReportV1 {
                function_name: "main".to_owned(),
                pc_start: 0,
                pc_end: 4,
                bytecode_bytes: 4,
                bytecode_words: 1,
                frame_bytes: 0,
                jump_span_words: 0,
                jump_range_risk: true,
                source,
            });
        }
    }
    meta.encode_section()
}
fn main() -> io::Result<()> {
    let mut c = Cases::default();
    for p in [ABI, CARRIER, LIFECYCLE] {
        let h = ProgramMetadata::default().encode_for_profile(p);
        for selected in [ABI, CARRIER, LIFECYCLE] {
            c.add(selected, &words(&h, &[HALT]));
        }
        if p == LIFECYCLE {
            continue;
        }
        for n in 0..=h.len() {
            c.add(p, &h[..n]);
        }
        for n in 0..h.len() {
            let mut fault = words(&h, &[HALT]);
            fault[n] ^= 1;
            c.add(p, &fault);
        }
        let mut zk = h.clone();
        zk[6] = 1;
        zk[7..15].copy_from_slice(&0x1020_3040_5060_7080u64.to_le_bytes());
        c.add(p, &words(&zk, &[HALT]));
        for op in 0u32..=255 {
            for operand in [0, 0x00ff_ffff] {
                c.add(p, &words(&h, &[HALT, (op << 24) | operand]));
            }
            if ivm_abi::instruction::wide::is_valid_opcode(op as u8) {
                for bit in 0..24 {
                    c.add(p, &words(&h, &[HALT, (op << 24) | (1 << bit)]));
                }
            }
        }
        for number in (0..512)
            .chain(syscalls_for_policy(ABI.policy()).iter().copied())
            .chain([0xff0000, 0xffffff])
        {
            c.add(p, &words(&h, &[HALT, 0x6000_0000 | number]));
        }
        for tail in [
            b"CNTR".as_slice(),
            b"DBG1",
            b"LTLB",
            b"\0LTLB",
            b"\0",
            b"\0\0",
            b"\0\0\0",
        ] {
            c.add(p, &[h.as_slice(), tail].concat());
        }
        for ty in [
            PointerType::Blob,
            PointerType::NoritoBytes,
            PointerType::Int,
            PointerType::AccountId,
        ] {
            for n in 0..4 {
                let table = literals(&h, ty, n);
                for word in [
                    0x3500_0000,
                    0x34f8_0001,
                    0x35f8_0002,
                    0x3400_0000,
                    0x3500_0001,
                    0x3400_0003,
                    0x3500_ffff,
                    0x3401_0001,
                    0x3504_0002,
                ] {
                    c.add(p, &words(&table, &[HALT, word]));
                }
            }
        }
        let table = literals(&h, PointerType::Blob, 4);
        for n in h.len()..table.len() {
            let mut fault = words(&table, &[0x3508_0000, 0x3410_0001, HALT]);
            fault[n] ^= 1;
            c.add(p, &fault);
        }
        for section in [debug(false, false), debug(true, false), debug(true, true)] {
            let prefix = [h.as_slice(), &section].concat();
            c.add(p, &words(&prefix, &[HALT]));
            c.add(
                p,
                &words(
                    &literals(&prefix, PointerType::Blob, 4),
                    &[0x3400_0001, HALT],
                ),
            );
            let mut bad = prefix;
            *bad.last_mut().unwrap() ^= 1;
            c.add(p, &words(&bad, &[HALT]));
            if p == ABI {
                // Preserve the outer checksum so field and collection faults reach typed decode.
                for i in 48..section.len() {
                    let mut probe = section.clone();
                    probe[i] ^= 0x80;
                    let crc = norito::core::hardware_crc64(&probe[48..]);
                    probe[39..47].copy_from_slice(&crc.to_le_bytes());
                    c.add(p, &words(&[h.as_slice(), &probe].concat(), &[HALT]));
                }
            }
        }
    }
    let mut image = ProgramMetadata::default().encode_for_profile(ABI);
    image.extend(HALT.to_le_bytes().repeat(1 << 18));
    c.add(ABI, &image);
    image.push(0);
    c.add(ABI, &image);
    c.vectors.push(0);
    eprintln!(
        "{} Rust C10 executable decisions ({} accepted, {} refused)",
        c.accepted + c.refused,
        c.accepted,
        c.refused
    );
    BufWriter::new(io::stdout()).write_all(&c.vectors)
}
