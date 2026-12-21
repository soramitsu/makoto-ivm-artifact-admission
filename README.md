# IVM artifact admission for Makoto

This Apache-2.0 Kamotsu library implements the indexed-literal stage of Hyperledger Iroha’s Rust `ivm_artifact_admission` crate. A caller selects an Iroha Virtual Machine profile from authenticated execution context and supplies the original immutable artifact. For a deployable contract, the caller first decodes the typed `CNTR` interface and supplies its end offset. For a generic program, the caller supplies its fixed-header length.

`literal_admission::check(profile, image, used, after_interface, out)` checks that the selected profile, fixed header, section order, supplied offset, executable word boundaries, and 1 MiB program image ceiling agree. It validates the optional `LTLB` section in place. It writes the directory and executable coordinates to `out` only on `Checked`.

The directory carries at most 65,536 strictly ordered descriptors. Every byte in the literal data region belongs to one descriptor. Scalar literals occupy exactly eight bytes. Pointer literals require the exact nominal type, version, big-endian length, marked Iroha payload digest and a type allowed by the selected host profile. Integer, decimal and quantity literals also pass strict nominal V1 frame validation. Blob and NoritoBytes payloads carry opaque bytes. Every `LDLIT` and `LDI64` must select an in-range descriptor of the corresponding kind.

`UnsupportedPayload` identifies a recognized and permitted pointer whose structured decoder is still outstanding. A protocol caller must defer local processing in that case. Whole-contract admission also requires canonical `CNTR` decoding, syscall and opcode checks, control-flow and call-graph analysis, access policy checks and manifest derivation. `Checked` covers the literal stage only. TODO: port the remaining typed pointer decoders and whole-contract admission policies.

The standalone IVM loader calls `generic_directory` on the original fixed-header image. It authenticates each complete envelope and validates scalar widths. The generic Rust loader accepts opaque nominal payloads. After checking generic syscall policy, the caller invokes `references` to match every indexed opcode to its descriptor kind. Deployed contracts continue to use `check` for their typed payload rules.

Under C10, an `AccountId` literal is a 98-byte canonical Norito frame. Its fixed-layout header precedes an eight-byte little-endian length and a 50-byte account commitment. The validator delegates class and curve checks to `account_commitment::read` in `iroha_data_model`. A digest does not carry signing authority.

The C10 `DataSpaceId` literal has pointer tag 10 and a 49-byte compact Norito frame. `literal_admission::dataspace_id` checks the nominal schema, checksum and one eight-byte field. Its little-endian identifier can be any u64. Execution determines whether the requested scope is valid for the selected asset.

The archived baseline profile still accepts a compact `AccountId` with a single Ed25519 controller after checking the frame, controller bytes and prime-order point. `authority_account::encode` constructs that historical frame from an authenticated 32-byte public key. Other baseline controller layouts can return `UnsupportedPayload`.

## C10 standalone executable admission

Call `c10_admission::admit(profile, image, used)` with the profile chosen by the execution context. The ordinary ABI and generic carrier accept standalone images. The reader checks the 48-byte header, the 1 MiB suffix bound, every complete literal envelope, all indexed loads and the full instruction stream. C10 reserves operand bits by instruction format. Even an unreachable instruction after HALT must use an assigned opcode with zero reserved bits and a syscall permitted for the selected generic profile. The ordinary ABI may include a canonical compact DBG1 source map and budget report before LTLB. The generic carrier refuses debug metadata. This path rejects CNTR and the lifecycle profile.

Keep the admitted coordinates with their immutable image. Guest program counters and pointers exclude the fixed header. `Program.first` and `Program.end` delimit executable guest addresses. `Program.directory`, `Program.data_end` and the extents returned by `c10_admission::entry` are absolute offsets in the supplied image. `c10_admission::pointer` accepts only the exact guest address of a validated pointer entry. Scalar entries preserve the little-endian two's-complement bits. Generic admission permits an empty stream and leaves jump destinations to execution, as in the Rust loader. Host calls still need execution authority and fuel.

The standalone checker replays 6,495 decisions from Rust `IVM::validate_program_for_profile` at `a1fce15b3107a013076970f0cba0b91b6e4fe681`. Its 2,683 admissions and 3,812 refusals include all opcode bytes, individual operand bits for assigned opcodes, the syscall registry and adjoining gaps, profile substitution, stale and malformed headers, indexed scalar and pointer loads, debug fields with recomputed checksums and the exact image ceiling. Accepted cases also compare instruction coordinates and Rust literal values. The second command regenerates the stream with linked test libraries and checks it against the recorded data.

```sh
python3 conformance/executable/compare.py --kamotsu "$KAMOTSU"
python3 conformance/executable/compare.py --kamotsu "$KAMOTSU" \
  --ivm-rlib "$IVM_RLIB" --ivm-abi-rlib "$ABI_RLIB" --norito-rlib "$NORITO_RLIB"
```

## Signed C10 Unit entry

Use `c10_admission::unit` with a complete non-ZK C10 ABI V1 image, the original canonical `ContractManifestSignaturePayload` frame, the authorized Ed25519 public key and its signature, the registered contract hash and the selected name. The caller obtains the key and registered hash from trusted state. The reader binds the artifact to the signed projection, verifies the selector, matches a single callable to its public entry and checks the typed literal table and every instruction. The selected `Program.entry_pc` is a guest address. It includes the prefix and the relative PC declared by CNTR. `Program.frame_bytes` is the aligned stack reservation for that call. The execution owner must enforce protected returns and result-table integrity.

This entry path supports one public `authorize(anyone)` Kotoage with no arguments, a Unit result and no state, triggers, effects or host calls. It requires an ASCII identifier subset, a compiler fingerprint with a visible ASCII character, and empty access hints with absent or complete reporting. It supports up to 14 nominal errors with up to 14 distinct ASCII variants each, including the compiler's ListError and NumericError catalogs. Every direct target and every required fallthrough must stay inside the instruction stream. A return must be `JALR r0,r1,0`. A second callable, a linked call, embedded debug metadata, an unsupported typed literal or a final instruction requiring a successor leaves the image outside this subset. `None` covers both invalid and unsupported contracts.

The standalone checker also replays 68 signed decisions from the pinned Kotodama compiler and Rust contract preparation API. The 29 admissions include ordinary compiled entries, direct jumps, frame boundaries and independently signed controls that require execution-time checks. The 39 refusals cover the signer, signature, registered hash, selector, manifest projection, literal binding, frame size, callable root, metadata and instruction rules.

## Signed C10 Boolean entries

`c10_admission::public_call` also accepts a stateless Unit Kotoage with one to sixteen public Boolean and Int parameters. The narrower `unit` entry still requires zero parameters. The 17-case Unit argument corpus includes the approval image from Iroha `f97cf37652` and four Kotodama compiler images through sixteen parameters. Five were admitted and twelve signature, selector or schema changes were refused.

`c10_admission::public_call` also accepts public Bool-returning Kotoage or View entries with zero through sixteen Bool parameters. The verifier matches every source name and type to the original compact argument schema and both CS1 tables. Parameter names are distinct and at most 64 bytes long. The same limits on code, state and effects apply. `unit` continues to refuse every Boolean result.

For a parameterized entry, `Program.schema_start` and `Program.schema_end` delimit the original compact schema body inside the immutable image. The execution owner checks the canonical argument record against that schema before entering the selected frame. `Program.argument_words` counts one word per parameter in declaration order. The sixteen-word bound is local to this profile. `Program.bool_result` selects a single public Boolean result word. The runtime must require exactly 0 or 1, even when the signed image passed preparation.

The 24 signed Boolean comparisons use Kotodama constants, identity functions, a renamed parameter, views and a noncanonical result produced at runtime. Rust admits seven and refuses seventeen, including failures of the parameter name, argument type, schema, result declaration, callable tables, selector and signed projection.

The separate 45-case multi-argument corpus includes all arities from two to sixteen. The first binding compiles `seiyaku Sample { kotoage fn run(bool flag0, bool flag1) authorize(anyone) -> bool { flag1 } }`. Rust admits twenty-one cases covering first, middle and last positions, renamed parameters, a View and conjunctions. The final binding evaluates `flag0 && flag8 && flag15` and lets the execution differential exercise gas exhaustion after successful argument prepayment. The twenty-four rejected cases include duplicate and reserved names, reordered fields, and mismatched types and counts at the end of a sixteen-word table.

## Signed C10 Int entries

`c10_admission::public_call` also accepts a Kotoage or View with one Int parameter and an Int result. Both occupy one table word. Each word points to a typed TLV containing the canonical signed 512-bit Int frame. `Program.int_result` describes the return type. `contract_binding::integer_argument` checks for exactly one Int argument. The runtime validates the caller's record and the returned pointer. Parameter names use the value namespace, so `amount` is legal for either Int or Bool.

The 26 signed Int comparisons include three compiler-generated identities, three independently signed programs whose invalid results require runtime checks, and twenty refusals. The first binding compiles `seiyaku Sample { kotoage fn run(int value) authorize(anyone) -> int { value } }`. The other compiler outputs cover a View and the parameter `amount`. The runtime controls return a null pointer, point at the argument table or omit the result write.

Entries with any Int argument or an Int result admit `SCALL` for `INPUT_PUBLISH_TLV` (`0xe0`), checked Int negation, addition, subtraction, multiplication, division and remainder (`0x10104` through `0x10109`), and the six Int comparisons (`0x1010a` through `0x1010f`). The pinned compiler publishes a guest operand before negation and loads literal pointers with `LDLIT`. All other syscalls, including state access, are outside the subset even if Rust can prepare the image. Unit and Boolean-only entries admitted through `public_call` still reject all syscalls. Gas, arithmetic faults and the returned pointer require execution-time checks.

The separate 35-case arithmetic corpus starts with `seiyaku Sample { kotoage fn run(int value) authorize(anyone) -> int { value + value } }`. Eleven compiler outputs cover all six operations, including chained arithmetic, constants in either operand and a View with a renamed parameter. The 24 refusals cover unknown syscalls, invalid literal references and digest, return and fallthrough checks, typed interface mismatches and authorization evidence.

## Signed C10 mixed arguments

A public Kotoage or View with one to sixteen parameters can combine Int and Bool in any order and return either type. The binder checks every parameter against its original name and type, argument schema field and compact CS1 node. Each field occupies one word. For a nonempty table, pass the schema span and argument count to `contract_binding::integer_mask`. Bit `i` is set when word `i` must hold an Int pointer. Clear bits inside the table identify inline Booleans. The call owner validates the corresponding record atoms, pointer frames and execution costs. Baseline `select_arguments` remains Boolean-only.

The mixed comparison checks 43 signed bindings. The 19 admissions include a two-Int sum, conditionals with the Boolean at either end, sixteen Int arguments, alternating types, two Booleans returning an Int and all six comparisons. The 24 refusals cover signed projection mismatches, invalid authorization evidence, changed argument order, duplicate names and disagreements between the source types, embedded schema and CS1 nodes.

## Signed C10 state reads

`c10_admission::state_reader` opts into one public Unit Kotoage with no arguments and a single declared Bool state. It checks the image, registered hash, caller-supplied signer, manifest signature, literal directory, instructions, entrypoint and callable as for `unit`. The signed manifest must project the same state name and spell its type `bool`. Only `STATE_HAS` and `STATE_LEN` are admitted as host calls. The checker rejects all other syscalls even in unreachable instructions. The no-state routes continue to reject these entries.

This subset requires complete access hints and at least one key. Every key must be `*` or begin with `state:`. Under the Rust entry-wide coverage rule, a read or write hint of either class covers reads, regardless of its suffix. During execution the owner still authenticates the opening in the contract's namespace and validates each requested path against the state name from `contract_binding::scalar_name(image, program.directory)`. The caller must distinguish proven absence from unavailable evidence.

The 584-byte `conformance/executable/state-reader-a1fce15b31.to` is the direct-path StateProbe from Rust's `makoto_world_support::contract_state::artifact(false)` in the `--contract-state` capture. An independent run of the original artifact builder with Rust `a1fce15b31` and its pinned IVM, ABI and model libraries reproduced every image byte. The image SHA-256 is `ef8933d1661088bf75f4bb5a81b00f146419fde4fc8adc1e5c20567f853e3b9f`. The comparison re-signs the image and each altered interface through the pinned Rust verifier. The eight admissions include wildcard and alternate state hints, write-list coverage and a renamed state. The 19 refusals include incomplete coverage, reserved identifiers, mismatched state projections, unauthorized signers and unreported writes.

The read-only Boolean map profile admits COUNT and SCAN with an authenticated namespace and complete inventory. The range corpus checks eight admissions and forty refusals from Rust, including signed schema and service checks.

## Signed C10 state writes

`c10_admission::state_writer` requires a signed Unit entry with one to sixteen distinct scalar declarations of type Int, Decimal, Quantity, Bool, String, Bytes, Name or Unit. At least one key in the write list must be `*` or start with `state:`. An empty read list is valid because these write hints also cover reads. A read-list wildcard alone cannot authorize a write. The permitted state calls are `STATE_GET`, `STATE_SET`, `STATE_DEL`, `STATE_HAS`, `STATE_LEN` and `STATE_COUNT`. The last requires a complete authenticated inventory at execution. A reader carrying a write hint still runs under the narrower syscall policy when admitted through `state_reader`.

For an authenticated single-slot writer, `contract_binding::scalar_tag(image, program.directory)` selects the record type and `record_access` for that type returns `Write`. A request for a different record type returns `Unavailable`. Execution must authenticate the opening and contract namespace, check the declared schema and record on mutation, meter calls, enforce scratch and output limits, and publish the overlay only after success.

The signed writer comparison uses the original Rust `contract_state::artifact(false)` builder and `contract_write::append` from `a1fce15b31`. The 924-byte `--contract-state-write` image has SHA-256 `cd827785277d7a2f42f0218ab8a9fd29bf0c12cfe671b6f17444a0da7baad501`. The three output-limit cases use that same image. The `--contract-state-clear` and `--contract-state-reserved` images exercise an additional deletion and a reserved path respectively. Admission accepts the path declaration. Namespace policy applies at execution. The typed `--contract-typed bool write` and `clear` images from Iroha `e89023bece` additionally count the prefix after mutation. Both passed the pinned Rust loader. The explicit ABORT and bounded public trace images test terminal control flow and the signed cycle limit. The CNTR features and image mode must agree. The eleven additional scalar images from Iroha `07ff34887b` include the full Int and Decimal service ranges and division by zero. For each image the Rust loader accepts the original and rejects a different signed type and a damaged signature. Additional comparisons check Quantity conversion and subtraction, pointer failures, groups of two, three and eight declarations, and refusal of duplicate or reordered signed names. For a group use `declared_count` and `declared` on the selected C10 directory. The five grouped images from Iroha `f97cf37652` include a read of a reserved fee key and the CONTRACT_ABORT service. An undeclared descriptor fails at execution. The extended comparison also checks pairs of each scalar type and groups of nine and sixteen, including sixteen read and write hints. Two further images from Rust `20cf7f37cf` exercise larger Bytes records. The block-rollback guest from Rust `9eee2b778e` deletes its first slot before attempting a replacement. Three writers from Rust `2426856b92` compare the current height, signed transaction time, authority and deployed identity. The guest with the wrong expected subject passes admission and fails its protected Unit return. The balance reader from Rust `ca0cf479d4` binds canonical account and definition literals. A wildcard or named ledger hint in either list covers a ledger read. The entry must still declare its State access. A ledger key does not grant State writes, and only the policy and authenticated World can authorize the queried pair. A hint consisting entirely of Unicode whitespace is invalid. The single-key Bytes writer from Iroha `7c60ceff30` includes a 2,048-byte first record. These 51 images cover differing write hints, read-only claims, invalid signatures, altered state projections, an invalid literal digest and bad instructions.

An ordinary nontraced writer with a single Bool scalar can also take up to sixteen public Bool or Int arguments and return Unit. The binder checks each named parameter against the embedded schema, CS1 leaves and signed projection in declaration order. In Rust `ledger-cross-owners-typed` two writers store the same type and accept opposite orders of Bool and Int. Each invocation must bind its own record and check any review against the exact schema span before execution. Readers, map and grouped writers, and writers with a trace bound still require zero arguments.

The 944-byte `state-block-argument-write.to` comes from Iroha `21e0223ace`. To recover it, run `makoto_certified_world_execution DIR --contract-typed bool block-argument-write` and remove the eight-byte little-endian length from `DIR/2.code.bare`. The image SHA-256 is `0b7d8af03c62a5b2b1a0d78b6372a1ddb8b805b004e3bd6405420825a7a939ab`. The signed writer suite adds this guest and a consistently renamed parameter, compares the exact compact schema bytes returned by Rust, and checks twelve refusals for mismatched arguments, descriptor projections, selector, signature, code hash or write access. These 52 writer images give 64 admissions and 146 refusals before the scoped transfer cases below.

A writer that calls `MINT_ASSET` (0x22), `BURN_ASSET` (0x23) or `TRANSFER_ASSET_SCOPED` (0x2c) needs a ledger write claim. Rust classifies the original spelling of each access hint. In `write_keys`, a wildcard covers both State and ledger writes. Otherwise the writer needs both a `state:` key and a nonblank ledger key. A wildcard or ledger entry in `read_keys` alone cannot cover an asset change. An admitted program sets `needs_transfer` and `needs_context`. The executor must authenticate the operation and stage its effect until the transaction commits. An additional balance query independently sets `needs_balance`.

The three signed transfer images come from Iroha `7365a1a9c3`. Run `makoto_certified_world_execution DIR --contract-typed bool MODE` and remove the eight-byte length from `DIR/2.code.bare`. Each stages a Boolean SET and asks to transfer 30 units. The failure guest returns an invalid Unit after the request. The explicit scope guest names dataspace 7. All three pass artifact admission. The comparison checks read-only and mixed hints, conflicting signed keys, changed signatures and registered code hashes. It also re-signs DataSpaceId variants with recomputed TLV digests, including zero, u64::MAX and malformed frames. The five additional transfer programs come from Iroha `10f26b14a4`. The four supply programs come from Iroha `8bdcfffc2c`. Each supply image writes one Boolean and requests either one quantity of 30 or two quantities of 30 and 17. The comparison alters both access lists and checks invalid signatures and registered hashes. Across 64 writer images the pinned Rust verifier and Makoto agree on 103 admissions and 215 refusals.

| Mode | SHA-256 of the deployment image |
| --- | --- |
| `ledger-transfer` | `8b97f15d886211a8db21a295197d4c0ff94d9a01ccd54ab807db7655bcbebeee` |
| `ledger-transfer-fail` | `d22462e631984644be283bbd9e8ffe9e2859cb181cdbba5d2bcdd5dd8fd9f593` |
| `ledger-transfer-ds` | `efb2253a4e88e2db3bf833127c9ba87a98c7ea00d5cb6fafeb4e408e8fdeb886` |
| `ledger-transfer-return` | `995a6b85efd073f637a209f2d7b93ee7b75af3b0ab0214880bc19eac5d34eeca` |
| `ledger-pair` | `ea68be9a3f26209d6dd0df46bb4fb8385df78808e40c66a342eaf7219016a7cb` |
| `ledger-overdraw` | `bc7a061d8e1922a17e2f611319adba16d62ce7b9b5f4773ab8a0cbb6b58bcc66` |
| `ledger-repeat` | `9309dd1e95e58249ef57ecf116a6d8fcd46ec53c59de80aa2f9bf62ed95913bf` |
| `ledger-short` | `23360c0f7a1990eed4889aafbee588d020857074e7e1d3809804742f3d95c73b` |
| `ledger-mint` | `e72b6a09b4e378e2ed2c027e9a8461128b5bd359a717055e12b1fb47e8ede4c4` |
| `ledger-burn` | `47750e1e4c5992945aa0564c4dd152e1c3d2170343b8597e55b5b9fb67bccae6` |
| `ledger-mint-pair` | `239f2d9b97adda372c7883c4420b81814377087de7d9d491c9f172acf37d823b` |
| `ledger-burn-pair` | `32dde2a6d8dbf30489710f43a3eff08c1d5bfa3dd4117a6e06fee187a6fab633` |

A single `StateMap<bool, V>` writer projects one declaration with two possible physical paths. Its key descriptor and value type must match the signature. A separate corpus contains eight admissions and forty refusals for the eight scalar value types.

To compare the recorded standalone and signed streams with a fresh Rust run, use the following command with libraries from the pinned revision. Add `--write-fixture` to regenerate the compressed files.

```sh
python3 conformance/executable/compare.py --kamotsu "$KAMOTSU" \
  --ivm-rlib "$IVM_RLIB" --ivm-abi-rlib "$ABI_RLIB" --norito-rlib "$NORITO_RLIB" \
  --iroha-crypto-rlib "$CRYPTO_RLIB" --iroha-allocation-rlib "$ALLOCATION_RLIB" \
  --kotodama-lang-rlib "$KOTODAMA_RLIB"
```

## Literal conformance

The Rust oracle invokes `verify_contract_artifact_for_profile` on the original Kotodama tuple-return contract and its mutations, alongside the stock `LiteralDirectory`, pointer codec and nominal numeric decoders. It also checks genuine contracts with structured literals, raw programs under separately selected profiles and the maximum 1 MiB literal image. The checked native driver compares accepted coordinates and rejects invalid bindings and bytes.

The pinned Rust revision is `a1fce15b3107a013076970f0cba0b91b6e4fe681`. The first comparison replays the 1,805 recorded decisions, including 786 accepted cases and 1,019 refusals. To regenerate them, run the second comparison with libraries from one build and all three original `.to` programs from the same revision. Omit `--write-fixture` to compare the regenerated stream with the stored fixture.

```sh
kamotsu test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU"
python3 conformance/compare.py --write-fixture --kamotsu "$KAMOTSU" --iroha "$IROHA" \
  --ivm-artifact-admission-rlib "$ADMISSION_RLIB" --ivm-abi-rlib "$ABI_RLIB" \
  --iroha-primitives-rlib "$PRIMITIVES_RLIB" --norito-rlib "$NORITO_RLIB" \
  --iroha-data-model-rlib "$DATA_MODEL_RLIB" --iroha-model-base-rlib "$MODEL_BASE_RLIB"
```

## Signed baseline Unit entry

`contract_binding::select` checks the compact original CNTR interface and signed contract manifest for one public Kotoage entry with no arguments, one Unit result and complete access hints. An entry may have no state and no reads, or one scalar or Boolean-key map with the exact read hint `state:<name>` or `*`. Int, Decimal, Quantity, Bool, String, bytes, Name and Unit scalars can also declare one write hint under the same scope rule. Maps require a scalar value and read-only access. Both hints must match the signed entry. The signed name and type spelling must match the complete original CNTR descriptor. The execution host must authenticate the selected row and enforce the declared scope. Supply the registered artifact hash, the admitted Ed25519 signer, signature and selected name separately from the untrusted image and manifest. The binding hashes the entire .to artifact with the Iroha contract domain, checks the signed header, interface projection, profile and exact selector, then verifies the signature over the original manifest. Successful selection gives the interface end and declared cycle limit. Bytecode execution and transaction permissions belong to the caller. The public [IVM conformance harness](https://github.com/soramitsu/makoto-ivm/tree/main/conformance) exercises this binding through the protected contract entry.

`contract_binding::select_arguments` verifies a public Unit-returning Kotoage entry with one to sixteen public Boolean fields, reporting the immutable schema coordinates and word count. It checks distinct source names, parameter types, recursive schema, compact CALL layout and signed manifest projection before publishing the selection. Field names have a 64-byte local cap.
