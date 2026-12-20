//! Produce signed, compiler-built C10 public entry decisions with the public Rust verifier.
use iroha_crypto::{Algorithm, KeyPair, PublicKey, Signature};
use ivm_abi::{
    IvmProfileId,
    metadata::{EmbeddedContractInterfaceV1, ProgramMetadata, contract_code_hash},
};
use std::{
    io::{self, Write},
    sync::Arc,
};
const ABI: IvmProfileId = IvmProfileId::C10_ABI_V1;

fn compile(name: &str, selector: &str) -> Vec<u8> {
    let source = format!("seiyaku {name} {{ kotoage fn {selector}() authorize(anyone) {{}} }}");
    kotodama_lang::compiler::Compiler::new()
        .compile_source(&source)
        .unwrap()
}

fn rewrite(image: &[u8], mutate: impl FnOnce(&mut EmbeddedContractInterfaceV1)) -> Vec<u8> {
    let parsed = ProgramMetadata::parse_for_profile(image, ABI).unwrap();
    let mut cntr = parsed.contract_interface.unwrap();
    mutate(&mut cntr);
    let mut out = cntr.encode_section_with_prefix(image[..48].to_vec());
    if let Some(s) = parsed.literal_section {
        let start = out.len();
        out.extend(&image[s.start..s.data_end]);
        let pad = (4 - out.len() % 4) % 4;
        out[start + 8..start + 12].copy_from_slice(&(pad as u32).to_le_bytes());
        out.resize(out.len() + pad, 0);
    }
    out.extend(&image[parsed.code_offset..]);
    out
}

#[derive(Clone, Copy)]
enum StateProbe {
    Read,
    Write,
}

#[derive(Default)]
struct Cases {
    result: Option<&'static str>,
    multi_bool: bool,
    mixed: bool,
    state: Option<StateProbe>,
    out: Vec<u8>,
    yes: usize,
    no: usize,
}
impl Cases {
    fn size(&mut self, n: usize) {
        self.out.extend(u32::try_from(n).unwrap().to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.size(b.len());
        self.out.extend(b);
    }
    fn check(&mut self, label: &str, image: &[u8], selector: &str, want: bool) {
        let verified = ivm::prepare_contract_for_profile(Arc::from(image), ABI);
        let mut manifest = match &verified {
            Ok(v) => v.manifest().clone(),
            Err(_) => {
                let original = if let Some(mode) = self.state {
                    match mode {
                        StateProbe::Read => STATE_READER.to_vec(),
                        StateProbe::Write => STATE_WRITER.to_vec(),
                    }
                } else if self.result == Some("int") {
                    integer("kotoage", "value")
                } else if self.result == Some("bool") {
                    boolean("kotoage", "bool flag", "flag")
                } else {
                    compile("Sample", "run")
                };
                let valid = ivm::prepare_contract_for_profile(Arc::from(original), ABI).unwrap();
                let mut m = valid.manifest().clone();
                m.code_hash = Some(contract_code_hash(image));
                // Bind malformed typed descriptors to their own projection so
                // the signature alone cannot account for admission refusal.
                if (self.state.is_some() || self.result.is_some())
                    && let Ok(parsed) = ProgramMetadata::parse_for_profile(image, ABI)
                    && let Some(cntr) = parsed.contract_interface
                {
                    if self.state.is_some() {
                        m.states.as_mut().unwrap()[0].name = cntr.states[0].name.clone();
                    }
                    m.entrypoints = Some(
                        cntr.entrypoints
                            .iter()
                            .map(|e| e.to_manifest_descriptor())
                            .collect(),
                    );
                }
                m
            }
        };
        let signer = KeyPair::from_seed(vec![33; 32], Algorithm::Ed25519);
        let budget = iroha_allocation::AllocationBudget::new(10_485_760);
        let _scratch = budget.try_reserve_bytes(8_388_608).unwrap();
        let ctx = norito::core::DecodeBudgetContext::try_new_owned(
            norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
            &budget,
        )
        .unwrap();
        match label {
            "other_fingerprint" => manifest.compiler_fingerprint = Some("other".to_owned()),
            "other_seiyaku" => manifest.seiyaku_name = Some("Another".to_owned()),
            "other_code" => manifest.code_hash = Some(contract_code_hash(b"other")),
            "other_entry" => manifest.entrypoints.as_mut().unwrap()[0].name = "other".into(),
            "other_parameter" => {
                manifest.entrypoints.as_mut().unwrap()[0].params[0].name = "other".into()
            }
            "other_return" => {
                manifest.entrypoints.as_mut().unwrap()[0].return_type = Some("()".into())
            }
            "other_states" => manifest.states = None,
            "state_order" => manifest.states.as_mut().unwrap().reverse(),
            "other_state_name" => manifest.states.as_mut().unwrap()[0].name = "head".into(),
            "other_write_key" => {
                manifest.entrypoints.as_mut().unwrap()[0].write_keys[0] = "*".into()
            }
            "other_map_key" => {
                let ty = &mut manifest.states.as_mut().unwrap()[0].type_name;
                *ty = ty.replacen("StateMap<bool, ", "StateMap<int, ", 1);
            }
            "other_map_value" => {
                let ty = &mut manifest.states.as_mut().unwrap()[0].type_name;
                let value = if ty == "StateMap<bool, bool>" {
                    "int"
                } else {
                    "bool"
                };
                *ty = format!("StateMap<bool, {value}>");
            }
            "other_state_type" => {
                let ty = &mut manifest.states.as_mut().unwrap()[0].type_name;
                *ty = if ty == "int" { "bool" } else { "int" }.into();
            }
            "other_read_key" => manifest.entrypoints.as_mut().unwrap()[0].read_keys[0] = "*".into(),
            "other_errors" => manifest.error_types = None,
            _ => {}
        }
        let signed = manifest.try_signed(&ctx, 1_048_576, &signer).unwrap();
        let proof = signed.provenance.as_ref().unwrap();
        let mut frame = signed.signature_payload_bytes(&ctx, 1_048_576).unwrap();
        let mut signature = proof.signature.payload().to_vec();
        let mut public = proof.signer.to_bytes().1.to_vec();
        let mut hash = contract_code_hash(image).as_ref().to_vec();
        match label {
            "other_key" => {
                public = KeyPair::from_seed(vec![34; 32], Algorithm::Ed25519)
                    .public_key()
                    .to_bytes()
                    .1
                    .to_vec()
            }
            "signature" => signature[21] ^= 1,
            "registered_hash" => hash[6] ^= 1,
            "frame" => frame[45] ^= 1,
            "frame_tail" => frame.push(0),
            _ => {}
        }
        let key = PublicKey::from_bytes(Algorithm::Ed25519, &public).unwrap();
        let accepted = verified.as_ref().is_ok_and(|v| {
            v.entrypoint_pc(selector).is_some()
                && v.manifest()
                    .signature_payload_bytes(&ctx, 1_048_576)
                    .unwrap()
                    == frame
                && Signature::from_bytes(&signature)
                    .verify(&key, &frame)
                    .is_ok()
                && contract_code_hash(image).as_ref() == hash.as_slice()
        });
        assert_eq!(accepted, want, "{label}: {:?}", verified.as_ref().err());
        let positive = match self.result {
            Some("()") if matches!(self.state, Some(StateProbe::Write)) => 19,
            Some("()") => 17,
            Some(_) if self.mixed => 11,
            None if matches!(self.state, Some(StateProbe::Read)) => 13,
            None if matches!(self.state, Some(StateProbe::Write)) => 15,
            None => 3,
            Some("bool") if self.multi_bool => 9,
            Some("bool") => 5,
            Some("int") => 7,
            _ => unreachable!(),
        };
        self.out
            .push(if accepted { positive } else { positive + 1 });
        self.bytes(image);
        self.bytes(&frame);
        self.out.extend(public);
        self.out.extend(signature);
        self.out.extend(hash);
        self.bytes(selector.as_bytes());
        if accepted {
            self.yes += 1;
            let loaded = verified.unwrap();
            self.size(loaded.instruction_entry_pc() as usize);
            self.size(loaded.entrypoint_pc(selector).unwrap() as usize);
            let call = &loaded.contract_interface().callables[0];
            self.size(call.frame_bytes as usize);
            if self.state.is_some() {
                let states = &loaded.contract_interface().states;
                if matches!(self.state, Some(StateProbe::Write)) {
                    self.size(states.len());
                }
                for state in states {
                    self.bytes(state.name.as_bytes());
                    use ivm::EmbeddedStateType as Ty;
                    if matches!(self.state, Some(StateProbe::Read)) && matches!(state.ty, Ty::Bool)
                    {
                        continue;
                    }
                    let value = match &state.ty {
                        Ty::StateMap { key, value } => {
                            assert!(matches!(key.as_ref(), Ty::Bool));
                            self.out.extend([16, 3]);
                            value.as_ref()
                        }
                        ty => ty,
                    };
                    self.out.push(match value {
                        Ty::Int => 0,
                        Ty::Decimal => 1,
                        Ty::Quantity => 2,
                        Ty::Bool => 3,
                        Ty::String => 4,
                        Ty::Bytes => 5,
                        Ty::Name => 12,
                        Ty::Unit => 20,
                        _ => panic!("expected a scalar writer"),
                    });
                }
            }
            if let Some(ty) = self.result {
                self.size(call.argument_word_count().unwrap());
                let entry = loaded.entrypoint_descriptor(selector).unwrap();
                assert_eq!(entry.return_type.as_deref(), Some(ty));
                self.out.push(match ty {
                    "()" => 0,
                    "bool" => 1,
                    "int" => 2,
                    _ => unreachable!(),
                });
                if self.state.is_some() {
                    let schema = entry.argument_schema.as_ref().unwrap();
                    let frame = norito::encode_canonical(schema).unwrap();
                    self.bytes(&frame[40..]);
                }
            }
        } else {
            self.no += 1;
        }
    }
}

fn boolean(kind: &str, params: &str, value: &str) -> Vec<u8> {
    let source = format!(
        "seiyaku Sample {{ {kind} fn run({params}) authorize(anyone) -> bool {{ {value} }} }}"
    );
    kotodama_lang::compiler::Compiler::new()
        .compile_source(&source)
        .unwrap()
}

fn bool_cases() -> io::Result<()> {
    let mut cases = Cases {
        result: Some("bool"),
        ..Cases::default()
    };
    let yes = boolean("kotoage", "", "true");
    let no = boolean("kotoage", "", "false");
    let identity = boolean("kotoage", "bool flag", "flag");
    cases.check("true", &yes, "run", true);
    cases.check("false", &no, "run", true);
    cases.check("identity", &identity, "run", true);
    cases.check("view", &boolean("view", "", "true"), "run", true);
    cases.check(
        "view_identity",
        &boolean("view", "bool flag", "flag"),
        "run",
        true,
    );
    cases.check(
        "renamed",
        &boolean("kotoage", "bool ready", "ready"),
        "run",
        true,
    );
    // An out-of-domain Bool is rejected during execution, not preparation.
    let mut invalid_return = yes.clone();
    let code = ProgramMetadata::parse_for_profile(&yes, ABI)
        .unwrap()
        .code_offset;
    invalid_return[code + 12..code + 16].copy_from_slice(&0x20b0_0002u32.to_le_bytes());
    cases.check("noncanonical_result", &invalid_return, "run", true);
    controls(&mut cases, &identity, &yes, "int");
    cases.out.push(0);
    eprintln!(
        "{} signed Bool entry decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn argument_controls(cases: &mut Cases, identity: &[u8], other_type: &str) {
    cases.check(
        "missing_schema",
        &rewrite(identity, |c| c.entrypoints[0].argument_schema = None),
        "run",
        false,
    );
    cases.check(
        "missing_params",
        &rewrite(identity, |c| c.entrypoints[0].params.clear()),
        "run",
        false,
    );
    cases.check(
        "parameter_name",
        &rewrite(identity, |c| {
            c.entrypoints[0].params[0].name = "other".to_owned()
        }),
        "run",
        false,
    );
    cases.check(
        "parameter_type",
        &rewrite(identity, |c| {
            c.entrypoints[0].params[0].type_name = other_type.to_owned()
        }),
        "run",
        false,
    );
    cases.check(
        "missing_argument_type",
        &rewrite(identity, |c| c.callables[0].arguments.nodes.clear()),
        "run",
        false,
    );
}

fn controls(cases: &mut Cases, identity: &[u8], result_image: &[u8], other_type: &str) {
    for label in [
        "other_parameter",
        "other_return",
        "other_key",
        "signature",
        "registered_hash",
        "frame_tail",
    ] {
        cases.check(label, identity, "run", false);
    }
    cases.check("wrong_selector", identity, "other", false);
    argument_controls(cases, identity, other_type);
    cases.check(
        "missing_return_type",
        &rewrite(result_image, |c| c.entrypoints[0].return_type = None),
        "run",
        false,
    );
    cases.check(
        "missing_return_schema",
        &rewrite(result_image, |c| c.entrypoints[0].return_schema = None),
        "run",
        false,
    );
    cases.check(
        "wrong_return_spelling",
        &rewrite(result_image, |c| {
            c.entrypoints[0].return_type = Some("()".to_owned())
        }),
        "run",
        false,
    );
    let unit = compile("Sample", "run");
    let root = ProgramMetadata::parse_for_profile(&unit, ABI)
        .unwrap()
        .contract_interface
        .unwrap();
    cases.check(
        "wrong_return_call",
        &rewrite(result_image, |c| {
            c.callables[0].results = root.callables[0].results.clone()
        }),
        "run",
        false,
    );
    cases.check(
        "wrong_return_schema",
        &rewrite(identity, |c| {
            c.entrypoints[0].return_schema = root.entrypoints[0].return_schema.clone()
        }),
        "run",
        false,
    );
}

fn integer(kind: &str, name: &str) -> Vec<u8> {
    int_expression(kind, name, name)
}

fn int_expression(kind: &str, name: &str, expr: &str) -> Vec<u8> {
    let source = format!(
        "seiyaku Sample {{ {kind} fn run(int {name}) authorize(anyone) -> int {{ {expr} }} }}"
    );
    kotodama_lang::compiler::Compiler::new()
        .compile_source(&source)
        .unwrap()
}

fn int_math_cases() -> io::Result<()> {
    let mut cases = Cases {
        result: Some("int"),
        ..Cases::default()
    };
    let expressions = [
        "value + value",
        "value - 1",
        "value * value",
        "-value",
        "value / value",
        "value % value",
        "value - value",
        "1 / value",
        "value + 1",
        "value * 2 + 1",
    ];
    let images = expressions.map(|expr| int_expression("kotoage", "value", expr));
    for (expr, image) in expressions.iter().zip(&images) {
        cases.check(expr, image, "run", true);
    }
    cases.check(
        "renamed_view",
        &int_expression("view", "amount", "amount + amount"),
        "run",
        true,
    );

    // Preserve the same arithmetic program and separately re-sign every
    // altered image. Invalid code can never rely on a stale signature.
    let sub = &images[1];
    let parsed = ProgramMetadata::parse_for_profile(sub, ABI).unwrap();
    let code = parsed.code_offset;
    for (label, index, expected, replacement) in [
        ("unknown_syscall", 10, 0x6001_0106u32, 0x60ff_ffffu32),
        ("unreachable_unknown", 0, 0x4900_0000, 0x60ff_ffff),
        ("missing_literal", 6, 0x3458_0000, 0x3458_ffff),
        ("scalar_as_pointer", 6, 0x3458_0000, 0x3458_0001),
        ("invalid_return", 16, 0x4800_4000, 0x4800_8000),
        ("scall_fallthrough", 16, 0x4800_4000, 0x6001_0106),
    ] {
        let mut changed = sub.clone();
        let at = code + index * 4;
        assert_eq!(changed[at..at + 4], expected.to_le_bytes());
        changed[at..at + 4].copy_from_slice(&replacement.to_le_bytes());
        cases.check(label, &changed, "run", false);
    }
    let mut literal = sub.clone();
    let section = parsed.literal_section.unwrap();
    literal[section.data_end - 9] ^= 1;
    cases.check("wrong_literal_digest", &literal, "run", false);
    controls(&mut cases, &images[0], sub, "bool");
    cases.out.push(0);
    eprintln!(
        "{} signed Int arithmetic decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn int_cases() -> io::Result<()> {
    // Both typed signatures use the value namespace for parameter names.
    let amount = boolean("kotoage", "bool amount", "amount");
    let prepared = ivm::prepare_contract_for_profile(Arc::from(amount), ABI).unwrap();
    let schema = prepared
        .entrypoint_descriptor("run")
        .unwrap()
        .argument_schema
        .as_ref()
        .unwrap();
    let wire = norito::encode_canonical(schema).unwrap();
    assert_eq!(&wire[40..], b"\x25\x01\0\0\0\0\0\0\0\x1c\x07\x06amount\x13\x12\x01\0\0\0\0\0\0\0\x09\x05\0\0\0\x04\x03\0\0\0");
    let mut cases = Cases {
        result: Some("int"),
        ..Cases::default()
    };
    let identity = integer("kotoage", "value");
    cases.check("identity", &identity, "run", true);
    cases.check("view_identity", &integer("view", "value"), "run", true);
    cases.check("renamed", &integer("kotoage", "amount"), "run", true);
    // Runtime validates the returned pointer after executing admitted code.
    let code = ProgramMetadata::parse_for_profile(&identity, ABI)
        .unwrap()
        .code_offset;
    for (label, index, expected, replacement) in [
        ("null_result", 4, 0x30b6_c000u32, 0x20b0_0000u32),
        ("table_pointer", 4, 0x30b6_c000, 0x20b6_c000),
        ("no_result_write", 6, 0x31b7_4000, 0x2000_0000),
    ] {
        let mut changed = identity.clone();
        let at = code + index * 4;
        assert_eq!(changed[at..at + 4], expected.to_le_bytes());
        changed[at..at + 4].copy_from_slice(&replacement.to_le_bytes());
        cases.check(label, &changed, "run", true);
    }
    controls(&mut cases, &identity, &identity, "bool");
    cases.check("other_code", &identity, "run", false);
    cases.check("other_entry", &identity, "run", false);
    let flag = boolean("kotoage", "bool value", "value");
    let descriptor = ProgramMetadata::parse_for_profile(&flag, ABI)
        .unwrap()
        .contract_interface
        .unwrap();
    cases.check(
        "wrong_argument_schema",
        &rewrite(&identity, |c| {
            c.entrypoints[0].argument_schema = descriptor.entrypoints[0].argument_schema.clone()
        }),
        "run",
        false,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed Int entry decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn flags(kind: &str, count: usize, expression: &str) -> Vec<u8> {
    let params = (0..count)
        .map(|i| format!("bool flag{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    boolean(kind, &params, expression)
}

fn multi_bool_cases() -> io::Result<()> {
    let mut cases = Cases {
        result: Some("bool"),
        multi_bool: true,
        ..Cases::default()
    };
    for count in 2..=16 {
        let identity = flags("kotoage", count, &format!("flag{}", count - 1));
        cases.check("last", &identity, "run", true);
    }
    for (label, image) in [
        ("first", flags("kotoage", 16, "flag0")),
        ("middle", flags("kotoage", 16, "flag8")),
        ("view", flags("view", 3, "flag1")),
        (
            "renamed",
            boolean("kotoage", "bool amount, bool enabled", "amount"),
        ),
        ("and", flags("kotoage", 2, "flag0 && flag1")),
    ] {
        cases.check(label, &image, "run", true);
    }
    let pair = flags("kotoage", 2, "flag1");
    controls(&mut cases, &pair, &pair, "int");
    let many = flags("kotoage", 16, "flag15");
    cases.check(
        "duplicate",
        &rewrite(&many, |c| {
            let entry = &mut c.entrypoints[0];
            entry.params[15].name = "flag0".into();
            entry.argument_schema.as_mut().unwrap().fields[15].name = "flag0".into();
        }),
        "run",
        false,
    );
    cases.check(
        "keyword",
        &rewrite(&many, |c| {
            let entry = &mut c.entrypoints[0];
            entry.params[15].name = "hajimari".into();
            entry.argument_schema.as_mut().unwrap().fields[15].name = "hajimari".into();
        }),
        "run",
        false,
    );
    cases.check(
        "wrong_order",
        &rewrite(&many, |c| {
            c.entrypoints[0]
                .argument_schema
                .as_mut()
                .unwrap()
                .fields
                .swap(14, 15)
        }),
        "run",
        false,
    );
    cases.check(
        "last_argument_missing",
        &rewrite(&many, |c| {
            c.callables[0].arguments.nodes.pop();
        }),
        "run",
        false,
    );
    cases.check(
        "last_parameter_missing",
        &rewrite(&many, |c| {
            c.entrypoints[0].params.pop();
        }),
        "run",
        false,
    );
    cases.check(
        "last_schema_field_missing",
        &rewrite(&many, |c| {
            c.entrypoints[0]
                .argument_schema
                .as_mut()
                .unwrap()
                .fields
                .pop();
        }),
        "run",
        false,
    );
    let int = integer("kotoage", "value");
    let descriptor = ProgramMetadata::parse_for_profile(&int, ABI)
        .unwrap()
        .contract_interface
        .unwrap();
    cases.check(
        "last_callable_type",
        &rewrite(&many, |c| {
            c.callables[0].arguments.nodes[15] = descriptor.callables[0].arguments.nodes[0].clone();
        }),
        "run",
        false,
    );
    // With all three inputs true the call can exhaust gas after successful
    // argument prepayment. Keep this case last for the execution differential.
    cases.check(
        "conjunction",
        &flags("kotoage", 16, "flag0 && flag8 && flag15"),
        "run",
        true,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed multi-Bool entry decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn mixed_cases() -> io::Result<()> {
    let mut cases = Cases {
        mixed: true,
        ..Cases::default()
    };
    let wide = (0..16)
        .map(|i| format!("int v{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let alternating = (0..16)
        .map(|i| {
            let ty = if i % 2 == 0 { "bool" } else { "int" };
            format!("{ty} v{i}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut images = Vec::new();
    for (params, result, expr) in [
        ("int a, int b", "int", "a+b"),
        ("bool flag, int i, int j", "int", "if flag { i } else { j }"),
        ("int a, bool flag, int b", "bool", "flag"),
        ("int a, bool flag, int b", "int", "b"),
        ("int i, int j, bool flag", "int", "if flag { i } else { j }"),
        ("int a, int b", "int", "a - b"),
        ("int a, int b", "int", "a / b"),
        ("int a, bool flag", "bool", "flag"),
        ("bool flag, int a", "int", "a"),
        (wide.as_str(), "int", "v15"),
        (alternating.as_str(), "int", "v9"),
        (alternating.as_str(), "bool", "v14"),
        ("int a, int b", "bool", "a < b"),
        ("int a, int b", "bool", "a <= b"),
        ("int a, int b", "bool", "a > b"),
        ("int a, int b", "bool", "a >= b"),
        ("int a, int b", "bool", "a == b"),
        ("int a, int b", "bool", "a != b"),
        ("bool a, bool b", "int", "if a { 1 } else { 0 }"),
    ] {
        let source = format!(
            "seiyaku Sample {{ kotoage fn run({params}) authorize(anyone) -> {result} {{ {expr} }} }}"
        );
        let image = kotodama_lang::compiler::Compiler::new()
            .compile_source(&source)
            .unwrap();
        cases.result = Some(result);
        cases.check(&source, &image, "run", true);
        images.push(image);
    }

    cases.result = Some("int");
    controls(&mut cases, &images[0], &images[0], "bool");
    // Re-sign each malformed (Bool, Int, Int) descriptor independently. Even
    // equal word counts must preserve all three leaf kinds and their order.
    let mixed = &images[1];
    cases.check(
        "call_order",
        &rewrite(mixed, |c| {
            c.callables[0].arguments.nodes.swap(0, 2);
        }),
        "run",
        false,
    );
    cases.check(
        "parameter_order",
        &rewrite(mixed, |c| {
            c.entrypoints[0].params.swap(0, 1);
        }),
        "run",
        false,
    );
    cases.check(
        "duplicate_name",
        &rewrite(mixed, |c| {
            let entry = &mut c.entrypoints[0];
            entry.params[2].name = "flag".into();
            entry.argument_schema.as_mut().unwrap().fields[2].name = "flag".into();
        }),
        "run",
        false,
    );
    cases.check(
        "schema_type",
        &rewrite(mixed, |c| {
            let fields = &mut c.entrypoints[0].argument_schema.as_mut().unwrap().fields;
            fields[2].ty = fields[0].ty.clone();
        }),
        "run",
        false,
    );
    cases.check(
        "call_type",
        &rewrite(mixed, |c| {
            let nodes = &mut c.callables[0].arguments.nodes;
            nodes[1] = nodes[0].clone();
        }),
        "run",
        false,
    );
    cases.check(
        "param_type",
        &rewrite(mixed, |c| {
            c.entrypoints[0].params[2].type_name = "bool".into();
        }),
        "run",
        false,
    );
    cases.check(
        "call_length",
        &rewrite(mixed, |c| {
            c.callables[0].arguments.nodes.pop();
        }),
        "run",
        false,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed mixed entry decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

// Direct-path StateProbe from the Rust --contract-state execution capture.
// Rebind its complete signed projection for each descriptor mutation.
const STATE_READER: &[u8] = include_bytes!("state-reader-a1fce15b31.to");

fn reader_cases() -> io::Result<()> {
    let mut cases = Cases {
        state: Some(StateProbe::Read),
        ..Cases::default()
    };
    let original = STATE_READER;
    cases.check("has_len", original, "run", true);
    for (key, write, accepted) in [
        ("*", false, true),
        ("*", true, true),
        ("state:other", false, true),
        ("state:balance/subkey", true, true),
        ("state:", false, true),
        ("", false, false),
        ("   ", true, false),
        ("balance", false, false),
        ("ledger:account", true, false),
    ] {
        let image = rewrite(original, |c| {
            let e = &mut c.entrypoints[0];
            e.read_keys.clear();
            if write {
                e.write_keys.push(key.into());
            } else {
                e.read_keys.push(key.into());
            }
        });
        cases.check(key, &image, "run", accepted);
    }
    for (name, accepted) in [
        ("amount", true),
        ("other", true),
        ("int", false),
        ("", false),
    ] {
        // Admission checks a hint's access class. Exact StatePath matching
        // against the declared name is an execution-time obligation.
        let image = rewrite(original, |c| c.states[0].name = name.into());
        cases.check("renamed_state", &image, "run", accepted);
    }
    cases.check(
        "uncovered",
        &rewrite(original, |c| c.entrypoints[0].read_keys.clear()),
        "run",
        false,
    );
    cases.check("other_selector", original, "absent", false);
    for label in [
        "other_states",
        "other_state_name",
        "other_state_type",
        "other_read_key",
        "other_entry",
        "other_key",
        "signature",
        "registered_hash",
    ] {
        cases.check(label, original, "run", false);
    }
    let parsed = ProgramMetadata::parse_for_profile(original, ABI).unwrap();
    for (label, number) in [
        ("unreported_write", ivm::syscalls::SYSCALL_STATE_SET),
        ("unreported_delete", ivm::syscalls::SYSCALL_STATE_DEL),
        ("unknown", 0xffffff),
    ] {
        let mut changed = original.to_vec();
        let at = parsed.code_offset + 4;
        let word = ivm_abi::encoding::wide::encode_scall(number);
        changed[at..at + 4].copy_from_slice(&word.to_le_bytes());
        cases.check(label, &changed, "run", false);
    }
    cases.out.push(0);
    eprintln!(
        "{} signed state reader decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

// The pinned artifact builder varies the final deletion and the actual
// StatePath. Admission covers the reserved name; the execution host applies
// namespace policy when the caller attempts the write.
const STATE_WRITER: &[u8] = include_bytes!("state-write-a1fce15b31.to");
const STATE_CLEAR: &[u8] = include_bytes!("state-clear-a1fce15b31.to");
const STATE_RESERVED: &[u8] = include_bytes!("state-reserved-a1fce15b31.to");

// One Boolean-key StateMap for every supported scalar value. These
// deployments come from f97cf37652 contract_typed with mode map-write.
fn map_cases() -> io::Result<()> {
    let mut cases = Cases {
        state: Some(StateProbe::Write),
        ..Cases::default()
    };
    for image in [
        include_bytes!("state-map-bool.to").as_slice(),
        include_bytes!("state-map-int.to").as_slice(),
        include_bytes!("state-map-decimal.to").as_slice(),
        include_bytes!("state-map-quantity.to").as_slice(),
        include_bytes!("state-map-bytes.to").as_slice(),
        include_bytes!("state-map-name.to").as_slice(),
        include_bytes!("state-map-string.to").as_slice(),
        include_bytes!("state-map-unit.to").as_slice(),
    ] {
        cases.check("map-write", image, "run", true);
        for label in [
            "signature",
            "other_state_name",
            "other_state_type",
            "other_map_key",
            "other_map_value",
        ] {
            cases.check(label, image, "run", false);
        }
    }
    cases.out.push(0);
    eprintln!(
        "{} signed Boolean-key map decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

// Read-only C10 images from f97cf37652. Invalid cursor and page limits
// pass loader verification and fail during execution.
fn range_cases() -> io::Result<()> {
    let mut cases = Cases {
        state: Some(StateProbe::Read),
        ..Cases::default()
    };
    for image in [
        include_bytes!("state-range-count.to").as_slice(),
        include_bytes!("state-range-empty.to").as_slice(),
        include_bytes!("state-range-full-page.to").as_slice(),
        include_bytes!("state-range-scan.to").as_slice(),
        include_bytes!("state-range-zero-limit.to").as_slice(),
        include_bytes!("state-range-bad-limit.to").as_slice(),
        include_bytes!("state-range-bad-cursor.to").as_slice(),
        include_bytes!("state-range-wrong-scope.to").as_slice(),
    ] {
        cases.check("map-read", image, "run", true);
        cases.check("signature", image, "run", false);
        cases.check("other_map_key", image, "run", false);
        cases.check("other_map_value", image, "run", false);
        cases.check("other_read_key", image, "run", false);
        let unreported = rewrite(image, |c| c.entrypoints[0].read_keys.clear());
        cases.check("missing_hint", &unreported, "run", false);
    }
    cases.out.push(0);
    eprintln!(
        "{} signed map reader decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn writer_cases() -> io::Result<()> {
    let mut cases = Cases {
        state: Some(StateProbe::Write),
        ..Cases::default()
    };
    let original = STATE_WRITER;
    cases.check("write", original, "run", true);
    cases.check("clear", STATE_CLEAR, "run", true);
    cases.check("reserved", STATE_RESERVED, "run", true);

    let cycle = include_bytes!("state-cycle.to");
    let abort = include_bytes!("state-abort.to");
    cases.check("trace_bound", cycle, "run", true);
    cases.check("abort", abort, "run", true);
    cases.check("signature", cycle, "run", false);
    cases.check("other_selector", abort, "absent", false);
    let mut missing = cycle.to_vec();
    missing[7..15].fill(0);
    cases.check("missing_trace_bound", &missing, "run", false);
    let mismatch = rewrite(cycle, |c| c.features_bitmap = 0);
    cases.check("trace_feature_mismatch", &mismatch, "run", false);

    // These are the actual deployment bytes from contract_typed at 07ff34887b.
    for image in [
        include_bytes!("state-bytes-write.to").as_slice(),
        include_bytes!("state-decimal-arithmetic.to").as_slice(),
        include_bytes!("state-decimal-divide.to").as_slice(),
        include_bytes!("state-decimal-write.to").as_slice(),
        include_bytes!("state-int-arithmetic.to").as_slice(),
        include_bytes!("state-int-divide.to").as_slice(),
        include_bytes!("state-int-write.to").as_slice(),
        include_bytes!("state-name-write.to").as_slice(),
        include_bytes!("state-quantity-write.to").as_slice(),
        include_bytes!("state-string-write.to").as_slice(),
        include_bytes!("state-unit-write.to").as_slice(),
    ] {
        cases.check("scalar", image, "run", true);
        cases.check("signature", image, "run", false);
        cases.check("other_state_type", image, "run", false);
    }

    // Signed limit, declaration-order and numeric rejection probes.
    for image in [
        include_bytes!("state-items-1.to").as_slice(),
        include_bytes!("state-items-get-1.to").as_slice(),
        include_bytes!("state-multi-slots-3.to").as_slice(),
        include_bytes!("state-multi-slots-8.to").as_slice(),
        include_bytes!("state-multi-delete-2.to").as_slice(),
        include_bytes!("state-multi-delete-8.to").as_slice(),
        include_bytes!("state-math-negative-quantity.to").as_slice(),
        include_bytes!("state-math-underflow.to").as_slice(),
        include_bytes!("state-math-address.to").as_slice(),
        include_bytes!("state-int-pointer.to").as_slice(),
        include_bytes!("state-decimal-pointer.to").as_slice(),
        include_bytes!("state-multi-hints.to").as_slice(),
        include_bytes!("state-multi-cycle.to").as_slice(),
        include_bytes!("state-multi-contract-abort.to").as_slice(),
        include_bytes!("state-multi-fee-read.to").as_slice(),
        include_bytes!("state-multi-foreign-get.to").as_slice(),
        include_bytes!("state-block-rollback.to").as_slice(),
        include_bytes!("state-block-clock.to").as_slice(),
        include_bytes!("state-block-identity.to").as_slice(),
        include_bytes!("state-block-identity-wrong.to").as_slice(),
        include_bytes!("state-balance-read.to").as_slice(),
        include_bytes!("state-large-write.to").as_slice(),
        include_bytes!("state-multi-large-set.to").as_slice(),
        include_bytes!("state-multi-large-open.to").as_slice(),
        include_bytes!("state-pair-string.to").as_slice(),
        include_bytes!("state-pair-bytes.to").as_slice(),
        include_bytes!("state-pair-name.to").as_slice(),
        include_bytes!("state-pair-quantity.to").as_slice(),
        include_bytes!("state-pair-unit.to").as_slice(),
        include_bytes!("state-pair-int.to").as_slice(),
        include_bytes!("state-pair-decimal.to").as_slice(),
        include_bytes!("state-multi-slots-9.to").as_slice(),
        include_bytes!("state-multi-slots-16.to").as_slice(),
    ] {
        cases.check("typed", image, "run", true);
        cases.check("signature", image, "run", false);
        cases.check("other_state_type", image, "run", false);
    }
    for image in [
        include_bytes!("state-multi-slots-3.to").as_slice(),
        include_bytes!("state-multi-slots-8.to").as_slice(),
        include_bytes!("state-multi-slots-9.to").as_slice(),
        include_bytes!("state-multi-slots-16.to").as_slice(),
    ] {
        cases.check("state_order", image, "run", false);
        let duplicate = rewrite(image, |c| c.states[1].name = c.states[0].name.clone());
        cases.check("duplicate_state", &duplicate, "run", false);
    }

    // A complete state hint alone cannot cover a ledger read. A global
    // write hint covers reads as well (Iroha ca0cf479d4, balance-read).
    let balance = include_bytes!("state-balance-read.to");
    for (read, write, accepted) in [
        (None, "state:balance", false),
        (Some("state:balance"), "state:balance", false),
        (None, "*", true),
    ] {
        let image = rewrite(balance, |c| {
            let entry = &mut c.entrypoints[0];
            entry.read_keys = read.into_iter().map(str::to_owned).collect();
            entry.write_keys = vec![write.to_owned()];
        });
        cases.check("balance_read_claim", &image, "run", accepted);
    }

    // a1fce15b31 and ca0cf479d4 both classify any nonblank hint other
    // than "*" or a "state:" prefix as a ledger key. Classification uses
    // the original spelling. A ledger write key also covers ledger reads.
    let claims: &[(&[&str], &[&str], bool)] = &[
        (&["asset:balance"], &["state:balance"], true),
        (&[], &["asset:balance", "state:balance"], true),
        (&["state:other", "account:owner"], &["state:balance"], true),
        (&["state:other"], &["state:other", "ledger:account"], true),
        (&[" state:balance"], &["state:balance"], true),
        (&["\u{8cec}\u{7c3f}"], &["state:balance"], true),
        (&[], &["asset:balance"], false),
        (&["*"], &["ledger:account"], false),
        (&["state:"], &["state:balance"], false),
        (&[""], &["state:balance"], false),
        (&[" \t\n"], &["state:balance"], false),
        (&["\u{a0}\u{2003}\u{3000}"], &["state:balance"], false),
    ];
    for &(reads, writes, accepted) in claims {
        let image = rewrite(balance, |c| {
            let entry = &mut c.entrypoints[0];
            entry.read_keys = reads.iter().map(|key| (*key).to_owned()).collect();
            entry.write_keys = writes.iter().map(|key| (*key).to_owned()).collect();
        });
        cases.check("balance_named_claim", &image, "run", accepted);
        if reads == ["asset:balance"] {
            cases.check("other_read_key", &image, "run", false);
            cases.check("other_write_key", &image, "run", false);
        }
    }

    // The signed writer stages a State SET and a separate scoped asset transfer.
    // The false Unit return and explicit dataspace are runtime decisions.
    let transfer = include_bytes!("state-ledger-transfer.to");
    let scoped = include_bytes!("state-ledger-transfer-ds.to");
    for image in [
        transfer.as_slice(),
        include_bytes!("state-ledger-transfer-fail.to").as_slice(),
        scoped.as_slice(),
        include_bytes!("state-ledger-transfer-return.to").as_slice(),
        include_bytes!("state-ledger-pair.to").as_slice(),
        include_bytes!("state-ledger-overdraw.to").as_slice(),
        include_bytes!("state-ledger-repeat.to").as_slice(),
        include_bytes!("state-ledger-short.to").as_slice(),
    ] {
        cases.check("transfer", image, "run", true);
        cases.check("signature", image, "run", false);
        cases.check("registered_hash", image, "run", false);
    }
    // A wildcard grants both writes. Otherwise the entry needs distinct
    // State and ledger claims in its write list, independently of reads.
    let claims: &[(&[&str], &[&str], bool)] = &[
        (&[], &["*"], true),
        (&[], &["state:balance", "asset:balance"], true),
        (&["state:balance"], &["ledger:account", "state:other"], true),
        (&[], &["state:other", " state:balance"], true),
        (&[], &["state:other", "*"], true),
        (&[], &["state:balance"], false),
        (&["*"], &["state:balance"], false),
        (&["asset:balance"], &["state:balance"], false),
        (&["state:balance"], &["asset:balance"], false),
        (&["*"], &[], false),
        (&[], &["state:balance", "state:other"], false),
        (&[], &["state:balance", ""], false),
        (&[], &["state:balance", "   "], false),
    ];
    for &(reads, writes, accepted) in claims {
        let image = rewrite(transfer, |c| {
            let entry = &mut c.entrypoints[0];
            entry.read_keys = reads.iter().map(|key| (*key).to_owned()).collect();
            entry.write_keys = writes.iter().map(|key| (*key).to_owned()).collect();
        });
        cases.check("transfer_claim", &image, "run", accepted);
        if writes == ["ledger:account", "state:other"] {
            cases.check("other_write_key", &image, "run", false);
        }
    }
    // Supply operations also need a write claim. Reading the holding
    // or declaring just the contract-local key never authorizes a debit.
    for image in [
        include_bytes!("state-ledger-mint.to").as_slice(),
        include_bytes!("state-ledger-burn.to").as_slice(),
        include_bytes!("state-ledger-mint-pair.to").as_slice(),
        include_bytes!("state-ledger-burn-pair.to").as_slice(),
    ] {
        cases.check("supply", image, "run", true);
        cases.check("signature", image, "run", false);
        cases.check("registered_hash", image, "run", false);
        for &(reads, writes, accepted) in claims {
            let changed = rewrite(image, |c| {
                let entry = &mut c.entrypoints[0];
                entry.read_keys = reads.iter().map(|key| (*key).to_owned()).collect();
                entry.write_keys = writes.iter().map(|key| (*key).to_owned()).collect();
            });
            cases.check("supply_claim", &changed, "run", accepted);
        }
    }

    // Change the final DataSpaceId frame, keeping the directory, TLV
    // digest and signature internally consistent even on rejected cases.
    let meta = ProgramMetadata::parse_for_profile(scoped, ABI).unwrap();
    let end = meta.literal_section.unwrap().data_end;
    let start = end - (7 + 49 + 32);
    let dataspace = &scoped[start + 7..end - 32];
    assert_eq!(&dataspace[40..], &[8, 7, 0, 0, 0, 0, 0, 0, 0]);
    for (label, accepted) in [
        ("original", true),
        ("dataspace_zero", true),
        ("dataspace_max", true),
        ("dataspace_schema", false),
        ("dataspace_layout", false),
        ("dataspace_width", false),
        ("dataspace_crc", false),
    ] {
        let mut payload = dataspace.to_vec();
        match label {
            "dataspace_zero" => payload[41..].fill(0),
            "dataspace_max" => payload[41..].fill(0xff),
            "dataspace_schema" => payload[6] ^= 1,
            "dataspace_layout" => payload[39] = 0,
            "dataspace_width" => payload[40] = 7,
            _ => {}
        }
        let crc = norito::core::crc64_fallback(&payload[40..]);
        payload[31..39].copy_from_slice(&crc.to_le_bytes());
        if label == "dataspace_crc" {
            payload[31] ^= 1;
        }
        let tlv = ivm_abi::pointer_abi::encode_tlv(
            ivm_abi::pointer_abi::PointerType::DataSpaceId,
            &payload,
        )
        .unwrap();
        let mut image = scoped.to_vec();
        image[start..end].copy_from_slice(&tlv);
        if label == "original" {
            assert_eq!(image, scoped);
        } else {
            cases.check(label, &image, "run", accepted);
        }
    }

    // Typed Boolean writes count the same slot after SET and again after DEL.
    let count = include_bytes!("state-count-write.to");
    cases.check("count_after_set", count, "run", true);
    cases.check(
        "count_after_delete",
        include_bytes!("state-count-clear.to"),
        "run",
        true,
    );
    cases.check("signature", count, "run", false);
    cases.check("registered_hash", count, "run", false);
    let mut invalid = count.to_vec();
    let at = invalid.len() - 20;
    assert_eq!(invalid[at..at + 4], 0x6001_0033u32.to_le_bytes());
    invalid[at..at + 4].copy_from_slice(&0x60ff_ffffu32.to_le_bytes());
    cases.check("unknown_count", &invalid, "run", false);

    for (key, accepted) in [
        ("state:balance", true),
        ("*", true),
        ("state:other", true),
        ("state:balance/subkey", true),
        ("", false),
        ("   ", false),
        ("ledger:account", false),
    ] {
        // A write hint covers reads as well. A read hint cannot cover a write.
        let image = rewrite(original, |c| {
            let e = &mut c.entrypoints[0];
            e.read_keys.clear();
            e.write_keys[0] = key.into();
        });
        cases.check(key, &image, "run", accepted);
    }
    for read in ["*", "state:balance"] {
        let image = rewrite(original, |c| {
            let e = &mut c.entrypoints[0];
            e.write_keys.clear();
            e.read_keys[0] = read.into();
        });
        cases.check("read_only", &image, "run", false);
    }
    cases.check(
        "state_keyword",
        &rewrite(original, |c| c.states[0].name = "state".into()),
        "run",
        false,
    );
    cases.check(
        "view_cannot_mutate",
        &rewrite(original, |c| {
            let view = boolean("view", "", "true");
            let interface = ProgramMetadata::parse_for_profile(&view, ABI)
                .unwrap()
                .contract_interface
                .unwrap();
            c.entrypoints[0].kind = interface.entrypoints[0].kind;
        }),
        "run",
        false,
    );
    cases.check("other_selector", original, "absent", false);
    for label in [
        "other_states",
        "other_state_name",
        "other_state_type",
        "other_read_key",
        "other_write_key",
        "other_entry",
        "other_key",
        "signature",
        "registered_hash",
    ] {
        cases.check(label, original, "run", false);
    }
    let parsed = ProgramMetadata::parse_for_profile(original, ABI).unwrap();
    let section = parsed.literal_section.unwrap();
    let mut changed = original.to_vec();
    changed[section.data_end - 1] ^= 1;
    cases.check("false_record_digest", &changed, "run", false);
    for (label, index, old, new) in [
        ("missing_false", 6, 0x3448_0002u32, 0x3448_0003u32),
        ("unknown_set", 10, 0x6000_0051, 0x60ff_ffff),
        ("bad_return", 24, 0x4800_4000, 0x4800_8000),
    ] {
        let at = parsed.code_offset + 4 * index;
        let mut changed = original.to_vec();
        assert_eq!(changed[at..at + 4], old.to_le_bytes());
        changed[at..at + 4].copy_from_slice(&new.to_le_bytes());
        cases.check(label, &changed, "run", false);
    }

    // Carry the verified Bool schema and the state declaration in the
    // same case, including a second accepted spelling of the parameter.
    cases.result = Some("()");
    let reviewed = include_bytes!("state-block-argument-write.to");
    cases.check("reviewed_writer", reviewed, "run", true);
    let renamed = rewrite(reviewed, |c| {
        let entry = &mut c.entrypoints[0];
        entry.params[0].name = "ready".into();
        entry.argument_schema.as_mut().unwrap().fields[0].name = "ready".into();
    });
    cases.check("renamed_writer", &renamed, "run", true);
    for label in [
        "other_parameter",
        "other_write_key",
        "other_state_type",
        "signature",
        "registered_hash",
    ] {
        cases.check(label, reviewed, "run", false);
    }
    cases.check("wrong_selector", reviewed, "other", false);
    argument_controls(&mut cases, reviewed, "int");
    cases.check(
        "no_write_claim",
        &rewrite(reviewed, |c| c.entrypoints[0].write_keys.clear()),
        "run",
        false,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed state writer decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn unit_argument_cases() -> io::Result<()> {
    let mut cases = Cases {
        result: Some("()"),
        ..Cases::default()
    };
    let approved = include_bytes!("unit-approved.to");
    cases.check("approval", approved, "run", true);
    let wide = (0..16)
        .map(|i| format!("{} p{i}", if i % 2 == 0 { "bool" } else { "int" }))
        .collect::<Vec<_>>()
        .join(", ");
    for params in ["bool flag", "int amount", "int a, bool flag", &wide] {
        let source =
            format!("seiyaku Sample {{ kotoage fn run({params}) authorize(anyone) {{}} }}");
        let image = kotodama_lang::compiler::Compiler::new()
            .compile_source(&source)
            .unwrap();
        cases.check(&source, &image, "run", true);
        cases.check("other_parameter", &image, "run", false);
        cases.check("signature", &image, "run", false);
    }
    cases.check("other_parameter", approved, "run", false);
    cases.check("signature", approved, "run", false);
    cases.check("wrong_selector", approved, "other", false);
    cases.check(
        "missing_schema",
        &rewrite(approved, |c| c.entrypoints[0].argument_schema = None),
        "run",
        false,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed Unit argument decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}

fn main() -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--unit-args") {
        return unit_argument_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--state-range") {
        return range_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--state-map") {
        return map_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--state-writer") {
        return writer_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--state-reader") {
        return reader_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--mixed") {
        return mixed_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--int-math") {
        return int_math_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--multi-bool") {
        return multi_bool_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--int") {
        return int_cases();
    }
    if std::env::args().nth(1).as_deref() == Some("--bool") {
        return bool_cases();
    }
    let mut cases = Cases::default();
    let image = compile("Sample", "run");
    let parsed = ProgramMetadata::parse_for_profile(&image, ABI).unwrap();
    let offset = parsed.code_offset;
    let last = image.len() - 4;
    cases.check("compiler", &image, "run", true);
    cases.check("another", &compile("Other", "go"), "go", true);
    cases.check("missing", &image, "missing", false);
    for label in [
        "other_key",
        "signature",
        "registered_hash",
        "frame",
        "frame_tail",
        "other_fingerprint",
        "other_seiyaku",
        "other_code",
        "other_entry",
        "other_states",
        "other_errors",
    ] {
        cases.check(label, &image, "run", false);
    }
    let probes: [(&str, u32, bool); 13] = [
        ("branch", 0x40000001, true),
        ("branch_back", 0x40003fff, true),
        ("branch_before", 0x40003ffb, false),
        ("far_jump", 0x4a7fffff, false),
        ("jump", 0x4a000001, true),
        ("unlinked", 0x46000001, true),
        ("unsupported_link", 0x46100001, false),
        ("recursion", 0x46080000, false),
        ("extra_root", 0x4b000001, false),
        ("indirect", 0x48008000, false),
        ("reserved", 0x01000001, false),
        ("invalid_index", 0x35000001, false),
        ("pointer_as_scalar", 0x34000000, false),
    ];
    for (label, word, ok) in probes {
        let mut changed = image.clone();
        changed[offset + 4..offset + 8].copy_from_slice(&word.to_le_bytes());
        cases.check(label, &changed, "run", ok);
    }
    for (label, word) in [
        ("unreachable_syscall", 0x60ff_ffffu32),
        ("unreachable_indirect", 0x48000000),
        ("bad_opcode", 0xff000000),
    ] {
        let mut changed = image.clone();
        changed[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        cases.check(label, &changed, "run", false);
    }
    for word in [0x20000000u32, 0x40003fff] {
        let mut changed = image.clone();
        changed[last..].copy_from_slice(&word.to_le_bytes());
        cases.check("fallthrough", &changed, "run", false);
    }
    for i in [6, 18, 64, 111, parsed.literal_section.unwrap().start + 8] {
        let mut changed = image.clone();
        changed[i] ^= 1;
        cases.check("corrupt", &changed, "run", false);
    }
    for (label, bytes, ok) in [
        ("zero_frame", 0, true),
        ("unaligned_frame", 1, false),
        ("max_frame", 4 << 20, true),
        ("excess_frame", (4 << 20) + 16, false),
    ] {
        cases.check(
            label,
            &rewrite(&image, |c| c.callables[0].frame_bytes = bytes),
            "run",
            ok,
        );
    }
    cases.check(
        "wrong_root",
        &rewrite(&image, |c| c.callables[0].entry_pc = 0),
        "run",
        false,
    );
    cases.check(
        "unaligned_entry",
        &rewrite(&image, |c| {
            c.callables[0].entry_pc = 2;
            c.entrypoints[0].entry_pc = 2;
        }),
        "run",
        false,
    );
    cases.check(
        "empty_errors",
        &rewrite(&image, |c| c.error_types.clear()),
        "run",
        true,
    );
    cases.check(
        "invalid_error_code",
        &rewrite(&image, |c| c.error_types[0].variants[0].code = 0),
        "run",
        false,
    );
    cases.check(
        "complete",
        &rewrite(&image, |c| {
            c.entrypoints[0].access_hints_complete = Some(true)
        }),
        "run",
        true,
    );
    cases.check(
        "missing_reasons",
        &rewrite(&image, |c| {
            c.entrypoints[0].access_hints_complete = Some(false)
        }),
        "run",
        false,
    );
    cases.check(
        "empty_fingerprint",
        &rewrite(&image, |c| c.compiler_fingerprint = "  ".to_owned()),
        "run",
        false,
    );
    cases.check(
        "wrong_callable",
        &rewrite(&image, |c| c.callables[0].results.nodes.clear()),
        "run",
        false,
    );
    // All of these independently signed images pass admission. Their execution
    // outcomes depend on protected call-frame, stack and result-table checks.
    for (label, index, word) in [
        ("unwritten_result", 5, 0x2000_0000u32),
        ("result_pointer", 6, 0x2057_4008),
        ("nonzero_unit", 3, 0x20b0_0001),
        ("uninitialized_stack", 2, 0x2000_0000),
        ("link_low1", 3, 0x2008_4001),
        ("link_low2", 3, 0x2008_4002),
        ("link_next", 3, 0x2008_4004),
        ("link_high", 3, 0x2308_7ffc),
        ("sp_not_restored", 8, 0x20ff_c000),
        ("sp_misaligned", 8, 0x20ff_c008),
        ("sp_above", 8, 0x20ff_c020),
        ("word_count_zero", 7, 0x2058_0000),
        ("word_count_two", 7, 0x2058_0002),
        ("read_before_result", 3, 0x30b3_0000),
        ("write_after_result", 3, 0x3103_0008),
        ("frame_below", 1, 0x20ff_ffe0),
        ("clobber_r12", 3, 0x2060_0000),
        ("clobber_r13", 3, 0x2068_0000),
    ] {
        let mut changed = image.clone();
        let start = offset + 4 * index;
        changed[start..start + 4].copy_from_slice(&word.to_le_bytes());
        cases.check(label, &changed, "run", true);
    }
    cases.check(
        "larger_frame",
        &rewrite(&image, |c| c.callables[0].frame_bytes = 32),
        "run",
        true,
    );
    cases.out.push(0);
    eprintln!(
        "{} signed C10 contract decisions ({} accepted, {} refused)",
        cases.yes + cases.no,
        cases.yes,
        cases.no
    );
    io::stdout().write_all(&cases.out)
}
