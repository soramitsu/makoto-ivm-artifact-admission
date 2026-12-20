//! Produce literal-stage cases from the stock Rust artifact verifier and pointer/numeric codecs.
use iroha_primitives::numeric_abi::{
    DECIMAL_SCHEMA_HASH_V1, DecimalValueV1, INT_SCHEMA_HASH_V1, IntValueV1,
    QUANTITY_SCHEMA_HASH_V1, QuantityValueV1,
};
use ivm_abi::{
    IvmProfileId,
    metadata::{
        LiteralDirectory, LiteralKindV1, ProgramMetadata, ValidatedLiteral,
        encode_literal_descriptor,
    },
    pointer_abi::{PointerType, encode_tlv},
};
use std::io::{self, BufWriter, Write as _};

type Literal = (LiteralKindV1, Vec<u8>);
fn frame(ty: PointerType, mantissa: &[u8], scale: u8) -> Vec<u8> {
    let mut body = (mantissa.len() as u32).to_le_bytes().to_vec();
    body.extend(mantissa);
    let schema = match ty {
        PointerType::Int => INT_SCHEMA_HASH_V1,
        PointerType::Decimal => {
            body.push(scale);
            DECIMAL_SCHEMA_HASH_V1
        }
        PointerType::Quantity => {
            body.push(scale);
            QUANTITY_SCHEMA_HASH_V1
        }
        _ => unreachable!(),
    };
    let mut out = b"NRT0\0\0".to_vec();
    out.extend(schema);
    out.push(0);
    out.extend((body.len() as u64).to_le_bytes());
    out.extend(norito::core::hardware_crc64(&body).to_le_bytes());
    out.push(0);
    out.extend(body);
    out
}
fn table(image: &[u8], header: usize, items: &[Literal], code: &[u8]) -> Vec<u8> {
    let mut out = image.to_vec();
    let prefix = 16 + 8 * items.len();
    let length = items.iter().map(|(_, b)| b.len()).sum::<usize>();
    let pad = (4 - (image.len() - header + prefix + length) % 4) % 4;
    out.extend(b"LTLB");
    out.extend((items.len() as u32).to_le_bytes());
    out.extend((pad as u32).to_le_bytes());
    out.extend((length as u32).to_le_bytes());
    let mut offset = prefix;
    for (kind, b) in items {
        out.extend(
            encode_literal_descriptor(*kind, offset as u64)
                .unwrap()
                .to_le_bytes(),
        );
        offset += b.len();
    }
    for (_, b) in items {
        out.extend(b);
    }
    out.resize(out.len() + pad, 0);
    out.extend(code);
    out
}
struct Cases {
    out: BufWriter<io::Stdout>,
    total: usize,
    full: usize,
    checked: usize,
    local: usize,
}
impl Cases {
    fn size(&mut self, n: usize) {
        self.out.write_all(&(n as u32).to_le_bytes()).unwrap();
    }
    fn add(&mut self, p: IvmProfileId, after: usize, b: &[u8], deploy: bool) {
        self.total += 1;
        // The full verifier owns all other contract checks on the real deployable corpus.
        let admitted = deploy.then(|| {
            self.full += 1;
            ivm_artifact_admission::verify_contract_artifact_for_profile(b, p).is_ok()
        });
        let parsed = ProgramMetadata::parse_for_profile(b, p);
        let mut coords = None;
        let mut local = false;
        if let Ok(h) = parsed {
            let real_after = h.literal_section.map_or(h.code_offset, |x| x.start);
            if real_after == after
                && h.contract_debug.is_none()
                && (b.len() - h.code_offset) % 4 == 0
                && let Ok(d) =
                    LiteralDirectory::validate(b, h.header_len, h.literal_section, p.policy())
            {
                let good_payloads = d.iter().all(|lit| match lit {
                    ValidatedLiteral::I64(_) => true,
                    ValidatedLiteral::Pointer {
                        type_id, payload, ..
                    } => match type_id {
                        PointerType::AccountId => norito::decode_canonical_for_admission::<
                            iroha_data_model::account::AccountId,
                        >(
                            payload,
                            ivm_abi::codec::canonical_norito_decode_limits(payload.len()),
                        )
                        .is_ok(),
                        PointerType::AssetDefinitionId => {
                            ivm_abi::codec::decode_canonical_norito::<
                                iroha_data_model::asset::AssetDefinitionId,
                            >(payload)
                            .is_ok()
                        }
                        PointerType::Json => ivm_abi::codec::decode_canonical_norito::<
                            iroha_primitives::json::Json,
                        >(payload)
                        .is_ok(),
                        PointerType::Name => ivm_abi::codec::decode_canonical_norito::<
                            iroha_model_base::name::Name,
                        >(payload)
                        .is_ok(),
                        PointerType::Int => IntValueV1::decode_frame(payload).is_ok(),
                        PointerType::Decimal => DecimalValueV1::decode_frame(payload).is_ok(),
                        PointerType::Quantity => QuantityValueV1::decode_frame(payload).is_ok(),
                        PointerType::Blob | PointerType::NoritoBytes => true,
                        _ => {
                            local = true;
                            true
                        }
                    },
                });
                let good_code = b[h.code_offset..].chunks_exact(4).all(|x| {
                    let word = u32::from_le_bytes(x.try_into().unwrap());
                    use ivm_abi::instruction::wide::{self, memory};
                    match wide::opcode(word) {
                        memory::LDLIT => matches!(
                            d.get(wide::literal_index(word)),
                            Some(ValidatedLiteral::Pointer { .. })
                        ),
                        memory::LDI64 => matches!(
                            d.get(wide::literal_index(word)),
                            Some(ValidatedLiteral::I64(_))
                        ),
                        _ => true,
                    }
                });
                if good_payloads && good_code {
                    coords = Some(h.literal_section.map_or([0, after, after, after], |x| {
                        [x.count, x.data_start, x.data_end, x.code_offset]
                    }));
                }
            }
        }
        if let Some(admitted) = admitted {
            assert_eq!(
                admitted,
                coords.is_some(),
                "case {} changed another contract rule",
                self.total
            );
        }
        let op = match coords {
            Some(_) if local => {
                self.local += 1;
                3
            }
            Some(_) => {
                self.checked += 1;
                1
            }
            None => 2,
        };
        let id = if p == IvmProfileId::C10_ABI_V1 {
            1
        } else if p == IvmProfileId::C10_RUNTIME_LIFECYCLE {
            2
        } else {
            3
        };
        self.out.write_all(&[op, id]).unwrap();
        self.size(b.len());
        self.size(after);
        self.out.write_all(b).unwrap();
        if op == 1 {
            for n in coords.unwrap() {
                self.size(n)
            }
        }
    }
}
fn main() {
    let paths = std::env::args().skip(1).collect::<Vec<_>>();
    let ordinary = IvmProfileId::C10_ABI_V1;
    let base = std::fs::read(&paths[0]).unwrap();
    let parsed = ProgramMetadata::parse_for_profile(&base, ordinary).unwrap();
    let section = parsed.literal_section.unwrap();
    let mut c = Cases {
        out: BufWriter::new(io::stdout()),
        total: 0,
        full: 0,
        checked: 0,
        local: 0,
    };
    let prefix = &base[..section.start];
    let code = &base[section.code_offset..];
    let raw =
        LiteralDirectory::validate(&base, parsed.header_len, Some(section), ordinary.policy())
            .unwrap();
    let mut items = Vec::new();
    let mut pointer = None;
    for entry in raw.iter() {
        items.push(match entry {
            ValidatedLiteral::I64(v) => (LiteralKindV1::I64, v.to_le_bytes().to_vec()),
            ValidatedLiteral::Pointer {
                type_id, payload, ..
            } => {
                assert_eq!(type_id, PointerType::Int);
                pointer = Some(items.len());
                (
                    LiteralKindV1::PointerTlv,
                    encode_tlv(type_id, payload).unwrap(),
                )
            }
        });
    }
    let index = pointer.unwrap();
    assert_eq!(table(prefix, parsed.header_len, &items, code), base);
    c.add(ordinary, prefix.len(), &base, true);
    for ty in [
        PointerType::Int,
        PointerType::Decimal,
        PointerType::Quantity,
    ] {
        let mut raw_values = vec![
            vec![],
            vec![0],
            vec![1],
            vec![10],
            vec![0xf6],
            vec![0x80],
            vec![0, 0],
            vec![0xff, 0xff],
            vec![0xff],
            vec![0x80, 0],
            vec![0x7f, 0xff],
            vec![0; 65],
        ];
        for n in 1..=64 {
            for high in [0x7f, 0x80] {
                let mut m = vec![0; n];
                m[n - 1] = high;
                raw_values.push(m);
            }
        }
        for mantissa in &raw_values {
            for scale in if ty == PointerType::Int {
                &[0u8][..]
            } else {
                &[0u8, 1, 28, 29][..]
            } {
                items[index].1 = encode_tlv(ty, &frame(ty, mantissa, *scale)).unwrap();
                c.add(
                    ordinary,
                    prefix.len(),
                    &table(prefix, parsed.header_len, &items, code),
                    true,
                );
            }
        }
        let valid = frame(ty, &[1], 0);
        for i in 0..valid.len() {
            let mut fault = valid.clone();
            fault[i] ^= 1;
            items[index].1 = encode_tlv(ty, &fault).unwrap();
            c.add(
                ordinary,
                prefix.len(),
                &table(prefix, parsed.header_len, &items, code),
                true,
            );
        }
        for other in [
            PointerType::Int,
            PointerType::Decimal,
            PointerType::Quantity,
        ] {
            items[index].1 = encode_tlv(other, &valid).unwrap();
            c.add(
                ordinary,
                prefix.len(),
                &table(prefix, parsed.header_len, &items, code),
                true,
            );
        }
    }
    let empty = iroha_primitives::json::Json::from_raw_json("{}".to_owned()).unwrap();
    let nominal = ivm_abi::codec::encode_canonical_norito(&empty).unwrap();
    for text in [
        r#"{"a":[-0.0,0.00001,1e+20],"b":"\u001f"}"#,
        r#"{"b":1,"a":2}"#,
        r#"{"a":1,"a":2}"#,
        r#""\u001F""#,
        "1e20",
        "1e+20",
        "0.10000000000000001",
        "0.1",
        " null",
        "true",
        &format!("{}{}", "[".repeat(32), "]".repeat(32)),
        &format!("{}{}", "[".repeat(33), "]".repeat(33)),
    ] {
        // Keep the envelope, checksum and both compact lengths valid even
        // when the spelling itself is refused by the stock JSON decoder.
        assert!(text.len() < 126);
        let mut probe = nominal[..40].to_vec();
        probe.extend([(text.len() + 1) as u8, text.len() as u8]);
        probe.extend(text.as_bytes());
        probe[23..31].copy_from_slice(&((text.len() + 2) as u64).to_le_bytes());
        let crc = norito::core::hardware_crc64(&probe[40..]);
        probe[31..39].copy_from_slice(&crc.to_le_bytes());
        items[index].1 = encode_tlv(PointerType::Json, &probe).unwrap();
        let image = table(prefix, parsed.header_len, &items, code);
        c.add(ordinary, prefix.len(), &image, true);
    }
    let asset = iroha_data_model::asset::AssetDefinitionId::parse_address_literal(
        "6pEP9RjNoZ7beWkT3pLfKoM1dyfi",
    )
    .unwrap();
    let nominal = norito::encode_canonical(&asset).unwrap();
    for mutation in [
        None,
        Some(6),
        Some(39),
        Some(40),
        Some(53),
        Some(57),
        Some(71),
    ] {
        let mut probe = nominal.clone();
        if let Some(at) = mutation {
            probe[at] ^= 0xf0;
            let crc = norito::core::hardware_crc64(&probe[40..]);
            probe[31..39].copy_from_slice(&crc.to_le_bytes());
        }
        items[index].1 = encode_tlv(PointerType::AssetDefinitionId, &probe).unwrap();
        let image = table(prefix, parsed.header_len, &items, code);
        c.add(ordinary, prefix.len(), &image, true);
    }
    let sample = "預金".parse::<iroha_model_base::name::Name>().unwrap();
    let nominal = ivm_abi::codec::encode_canonical_norito(&sample).unwrap();
    for text in [
        "balance",
        "預金",
        "e\u{301}",
        "has space",
        &"x".repeat(255),
        &"x".repeat(256),
    ] {
        let mut frame = ivm_abi::codec::encode_canonical_norito(&text.to_owned()).unwrap();
        frame[6..22].copy_from_slice(&nominal[6..22]);
        for mutation in [None, Some(6), Some(31), Some(39)] {
            let mut probe = frame.clone();
            if let Some(offset) = mutation {
                probe[offset] ^= 1;
            }
            items[index].1 = encode_tlv(PointerType::Name, &probe).unwrap();
            let image = table(prefix, parsed.header_len, &items, code);
            c.add(ordinary, prefix.len(), &image, true);
        }
    }
    // The signed caller captured by the four-validator comparison is public.
    let key: iroha_data_model::PublicKey =
        "ed0120597CC9829153D54F643A200176C145BB79E26C3FDEC868283F560AD3AF31D318"
            .parse()
            .unwrap();
    let account = iroha_data_model::account::AccountId::new(key);
    let original = norito::encode_canonical(&account).unwrap();
    assert_eq!(original.len(), 98);
    assert_eq!(original[39], 0);
    let mut account_frames = vec![original.clone()];
    for at in [6, 31, 39, 97] {
        let mut changed = original.clone();
        changed[at] ^= 1;
        account_frames.push(changed);
    }
    for (at, value) in [
        (39, 2),
        (40, 49),
        (48, 0),
        (48, 8),
        (49, 0),
        (49, 200),
        (97, 255),
    ] {
        let mut changed = original.clone();
        changed[at] = value;
        let checksum = norito::core::hardware_crc64(&changed[40..]);
        changed[31..39].copy_from_slice(&checksum.to_le_bytes());
        account_frames.push(changed);
    }
    for (header, curve) in [(12, 0), (20, 0), (12, 1), (20, 1)] {
        let mut changed = original.clone();
        changed[48..50].copy_from_slice(&[header, curve]);
        let checksum = norito::core::hardware_crc64(&changed[40..]);
        changed[31..39].copy_from_slice(&checksum.to_le_bytes());
        account_frames.push(changed);
    }
    account_frames.push(original[..97].to_vec());
    for frame in account_frames {
        items[index].1 = encode_tlv(PointerType::AccountId, &frame).unwrap();
        c.add(
            ordinary,
            prefix.len(),
            &table(prefix, parsed.header_len, &items, code),
            true,
        );
    }
    for ty in [PointerType::Blob, PointerType::NoritoBytes] {
        for n in [0, 1, 63, 1024] {
            items[index].1 = encode_tlv(ty, &vec![0xbe; n]).unwrap();
            c.add(
                ordinary,
                prefix.len(),
                &table(prefix, parsed.header_len, &items, code),
                true,
            );
        }
    }
    // Each injected case changes just one field in the original admitted compiler output.
    for i in section.start + 4..section.data_end {
        let mut b = base.clone();
        b[i] ^= 0x80;
        c.add(ordinary, prefix.len(), &b, true);
    }
    for pc in (section.code_offset..base.len()).step_by(4) {
        if matches!(base[pc + 3], 0x34 | 0x35) {
            let mut b = base.clone();
            b[pc..pc + 2].copy_from_slice(&u16::MAX.to_le_bytes());
            c.add(ordinary, prefix.len(), &b, true);
            let mut b = base.clone();
            b[pc + 3] ^= 1;
            c.add(ordinary, prefix.len(), &b, true);
        }
    }
    for path in &paths[1..] {
        let b = std::fs::read(path).unwrap();
        let parsed = ProgramMetadata::parse_for_profile(&b, ordinary).unwrap();
        c.add(ordinary, parsed.literal_section.unwrap().start, &b, true);
    }
    for profile in IvmProfileId::IMPLEMENTED {
        let prefix = ProgramMetadata::default().encode_for_profile(profile);
        for ty in [
            PointerType::Blob,
            PointerType::NoritoBytes,
            PointerType::Int,
        ] {
            let envelope = if ty == PointerType::Int {
                encode_tlv(ty, &frame(ty, &[4], 0)).unwrap()
            } else {
                encode_tlv(ty, b"abc").unwrap()
            };
            let items = [
                (LiteralKindV1::PointerTlv, envelope),
                (LiteralKindV1::I64, 3u64.to_le_bytes().to_vec()),
            ];
            for ops in [
                vec![],
                vec![0, 0, 0, 0x34, 1, 0, 0, 0x35],
                vec![0, 0, 0, 0x35],
                vec![8, 0, 0, 0x34],
                vec![0],
            ] {
                let b = table(&prefix, prefix.len(), &items, &ops);
                c.add(profile, prefix.len(), &b, false);
            }
        }
        let b = table(&prefix, prefix.len(), &[], &[]);
        for n in prefix.len()..b.len() {
            c.add(profile, prefix.len(), &b[..n], false);
        }
        c.add(profile, prefix.len() + 1, &b, false);
        let mut wrong = prefix.clone();
        wrong[4] ^= 1;
        c.add(profile, prefix.len(), &wrong, false);
    }
    let prefix = ProgramMetadata::default().encode_for_profile(IvmProfileId::C10_ABI_V1);
    // All 65535 scalar descriptors and 65535 eight-byte values fit exactly in the Rust 1 MiB image.
    let items = vec![(LiteralKindV1::I64, vec![0; 8]); 65535];
    let b = table(&prefix, prefix.len(), &items, &[]);
    assert_eq!(b.len() - prefix.len(), 1048576);
    c.add(IvmProfileId::C10_ABI_V1, prefix.len(), &b, false);
    c.out.write_all(&[0]).unwrap();
    eprintln!(
        "{} Rust comparisons, including {} whole-artifact admissions, {} successful literal checks and {} local unsupported types",
        c.total, c.full, c.checked, c.local
    );
}
