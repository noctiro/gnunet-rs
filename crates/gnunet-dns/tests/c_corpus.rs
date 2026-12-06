//! Existing actual normal-C corpus, with explicit pending and correction rows.
use gnunet_dns::{
    AbsoluteTime, Arena, Error, Limits, Name, Packet, Query, RData, Reader, Record, Type,
    decode_hex_native, encode_hex_lower,
};
use std::{fmt::Display, path::PathBuf};

const NOW: AbsoluteTime = AbsoluteTime::from_micros(100_000_000);

fn require<T>(result: Result<T, impl Display>, step: &str) -> Result<T, String> {
    result.map_err(|error| format!("{step}: {error}"))
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("fixture input must contain pairs of ASCII hex digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|error| format!("fixture input hex at byte {i}: {error}"))
        })
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn name(n: Name<'_>) -> Result<String, Error> {
    let mut b = [0; gnunet_dns::MAX_WIRE_NAME_LENGTH];
    let size = n.write_dotted(&mut b)?;
    Ok(hex(&b[..size]))
}
fn query(q: Query<'_>) -> Result<String, Error> {
    Ok(format!("{}/{}/{}", name(q.name)?, q.kind.0, q.class))
}
fn data(d: RData<'_>) -> Result<String, Error> {
    Ok(match d {
        RData::Raw(b) => format!("raw:{}", hex(b)),
        RData::Hostname(n) => format!("host:{}", name(n)?),
        RData::Mx(m) => format!("mx:{}:{}", m.preference, name(m.host)?),
        RData::Srv(s) => format!(
            "srv:{}:{}:{}:{}",
            s.priority,
            s.weight,
            s.port,
            name(s.target)?
        ),
        RData::Soa(s) => format!(
            "soa:{}:{}:{}:{}:{}:{}:{}",
            name(s.mname)?,
            name(s.rname)?,
            s.serial,
            s.refresh,
            s.retry,
            s.expire,
            s.minimum_ttl
        ),
        RData::Uri(u) => format!("uri:{}:{}:{}", u.priority, u.weight, hex(u.target)),
        RData::Cert(c) => format!(
            "cert:{}:{}:{}:{}",
            c.cert_type,
            c.key_tag,
            c.algorithm,
            hex(c.data)
        ),
    })
}
fn record(r: Record<'_>) -> Result<String, Error> {
    Ok(format!(
        "{}/{}/{}/{}",
        name(r.name)?,
        r.kind.0,
        r.class,
        data(r.data)?
    ))
}
fn section<T: Copy>(
    items: &[T],
    project: impl FnMut(T) -> Result<String, Error>,
) -> Result<String, Error> {
    let fields = items
        .iter()
        .copied()
        .map(project)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(fields.join(";"))
}
fn packet(p: Packet<'_, '_>) -> Result<String, Error> {
    Ok(format!(
        "{}/{:04x}/{}|{}|{}|{}",
        hex(&p.id),
        p.flags,
        section(p.queries, query)?,
        section(p.answers, record)?,
        section(p.authority, record)?,
        section(p.additional, record)?,
    ))
}
fn typed<'a>(kind: &str, rd: &mut Reader<'_>, arena: &mut Arena<'a>) -> Result<RData<'a>, String> {
    let result = match kind {
        "mx" => rd.mx(arena).map(RData::Mx),
        "soa" => rd.soa(arena).map(RData::Soa),
        "srv" => rd.srv(arena).map(RData::Srv),
        "cert" => rd.cert(arena).map(RData::Cert),
        "uri" => rd.uri(arena).map(RData::Uri),
        _ => return Err(format!("unknown fixture RDATA kind {kind:?}")),
    };
    result.map_err(|error| format!("decode {kind} RDATA: {error}"))
}
fn assert_capacity(
    id: &str,
    output: &mut [u8],
    capacity: usize,
    encode: impl FnOnce(&mut [u8], &mut usize) -> Result<usize, Error>,
) -> Result<(), String> {
    let mut offset = 3;
    let window = output
        .get_mut(..capacity)
        .ok_or_else(|| format!("fixture output capacity {capacity} exceeds scratch storage"))?;
    assert_eq!(encode(window, &mut offset), Err(Error::Capacity), "{id}");
    assert_eq!(offset, 3, "{id}");
    assert!(output.iter().all(|byte| *byte == 0xa5), "{id}");
    Ok(())
}

fn run_fixture(
    id: &str,
    action: &str,
    input: &[u8],
    arg: &str,
    expected: &str,
) -> Result<(), String> {
    let mut names = [0; 16384];
    let mut arena = Arena::new(&mut names);
    match action {
        "wire-projection" => {
            let n = require(Name::from_wire(input), "decode wire name")?;
            let mut out = [0; gnunet_dns::MAX_WIRE_NAME_LENGTH];
            let size = require(n.encode(&mut out), "encode wire name")?;
            assert_eq!(hex(&out[..size]), expected, "{id}");
        }
        "name" => {
            let start = require(arg.parse(), "parse fixture name offset")?;
            let mut rd = require(
                Reader::at(input, start, input.len(), Limits::DNS),
                "initialize name reader",
            )?;
            let parsed = rd.name(&mut arena);
            if expected == "0" {
                assert!(parsed.is_err(), "{id}");
            } else if let Some(offset) = expected.strip_prefix("accept:") {
                require(parsed.map(|_| ()), "decode accepted name")?;
                let end = require(offset.parse::<usize>(), "parse expected name offset")?;
                assert_eq!(rd.position(), end, "{id}");
            } else {
                let value = require(parsed, "decode name")?;
                let dotted = require(name(value), "project dotted name")?;
                assert_eq!(format!("1:{}:{dotted}", rd.position()), expected, "{id}");
            }
        }
        "query" => {
            let start = require(arg.parse(), "parse fixture query offset")?;
            let mut rd = require(
                Reader::at(input, start, input.len(), Limits::DNS),
                "initialize query reader",
            )?;
            let value = rd.query(&mut arena);
            if expected == "error" {
                assert!(value.is_err(), "{id}");
            } else {
                let value = require(value, "decode query")?;
                assert_eq!(require(query(value), "project query")?, expected, "{id}");
            }
        }
        "record" => {
            let mut rd = require(Reader::new(input, Limits::DNS), "initialize record reader")?;
            let value = rd.record(NOW, &mut arena);
            if expected == "error" {
                assert!(value.is_err(), "{id}");
            } else {
                let value = require(value, "decode record")?;
                assert_eq!(require(record(value), "project record")?, expected, "{id}");
            }
        }
        "packet" | "packet-wire" | "dname-native-defect" => {
            let mut qs = [Query::EMPTY; 16];
            let mut rs = [Record::EMPTY; 64];
            let value = Packet::parse(input, NOW, &mut arena, &mut qs, &mut rs, Limits::DNS);
            if expected == "error" || action == "dname-native-defect" {
                assert!(value.is_err(), "{id}");
            } else {
                let value = require(value, "decode packet")?;
                if action == "packet" {
                    assert_eq!(require(packet(value), "project packet")?, expected, "{id}");
                } else {
                    let mut out = [0; 8192];
                    let size = require(value.encode(NOW, &mut out), "encode packet")?;
                    assert_eq!(hex(&out[..size]), expected, "{id}");
                }
            }
        }
        "hex" => {
            let (encoded, decoded) = expected
                .split_once('/')
                .ok_or("fixture must contain encoded/decoded hex output")?;
            let mut out = [0xa5; 8192];
            let n = require(encode_hex_lower(input, &mut out), "encode lowercase hex")?;
            assert_eq!(hex(&out[..n]), encoded, "{id}");
            let n = require(decode_hex_native(input, &mut out), "decode native hex")?;
            assert_eq!(hex(&out[..n]), decoded, "{id}");
        }
        "typed" | "typed-cap" => {
            let (kind, capacity) = if action == "typed-cap" {
                let (k, c) = arg
                    .split_once(':')
                    .ok_or("fixture argument must contain kind:capacity")?;
                (
                    k,
                    Some(require(c.parse::<usize>(), "parse fixture capacity")?),
                )
            } else {
                (arg, None)
            };
            let mut rd = require(Reader::new(input, Limits::DNS), "initialize typed reader")?;
            let mut output = [0xa5; 4096];
            if kind == "query" {
                let value = require(rd.query(&mut arena), "decode typed query")?;
                if let Some(cap) = capacity {
                    assert_capacity(id, &mut output, cap, |out, offset| {
                        value.encode_at(out, offset)
                    })?;
                } else {
                    let n = require(value.encode(&mut output), "encode typed query")?;
                    assert_eq!(hex(&output[..n]), expected, "{id}");
                }
            } else {
                let value = typed(kind, &mut rd, &mut arena)?;
                if let Some(cap) = capacity {
                    assert_capacity(id, &mut output, cap, |out, offset| {
                        value.encode_at(out, offset)
                    })?;
                } else {
                    let n = require(value.encode(&mut output), "encode typed RDATA")?;
                    assert_eq!(hex(&output[..n]), expected, "{id}");
                }
            }
        }
        "pack-two-query" => {
            let one = require(
                Name::from_dotted(b"example.com", &mut arena),
                "build first name",
            )?;
            let two = require(
                Name::from_dotted(b"second.example", &mut arena),
                "build second name",
            )?;
            let q = [
                Query {
                    name: one,
                    kind: Type::A,
                    class: 1,
                },
                Query {
                    name: two,
                    kind: Type::AAAA,
                    class: 1,
                },
            ];
            let p = Packet::new([0x12, 0x34], 0x8180, &q, &[], &[], &[]);
            let mut out = [0; 128];
            let limit = require(arg.parse(), "parse fixture packet size limit")?;
            let report = require(p.pack(NOW, &mut out, limit), "pack bounded packet")?;
            assert!(report.truncated, "{id}");
            assert_eq!(hex(&out[..report.written]), expected, "{id}");
        }
        "duplicate" => {
            let n = require(
                Name::from_dotted(b"owner.example", &mut arena),
                "build original record name",
            )?;
            let original = Record {
                name: n,
                kind: Type(65000),
                class: 3,
                expiration: NOW,
                data: RData::Raw(b"xyz"),
            };
            let mut other = [0; 256];
            let mut dest = Arena::new(&mut other);
            let copied = require(original.duplicate_into(&mut dest), "duplicate record")?;
            assert_eq!(copied, original, "{id}");
            assert_ne!(
                copied.name.wire().as_ptr(),
                original.name.wire().as_ptr(),
                "{id}"
            );
        }
        _ => return Err(format!("unknown fixture action {action:?}")),
    }
    Ok(())
}

#[test]
fn existing_153_c_observations_are_linked_without_promoting_pending_idna() -> Result<(), String> {
    let mut total = 0;
    let mut native = 0;
    let mut pending = 0;
    let mut corrections = 0;
    let mut executed = 0;
    for (index, row) in include_str!("c_corpus.tsv").lines().enumerate() {
        let fields: Vec<_> = row.split('\t').collect();
        let &[id, action, input, arg, expected, class] = fields.as_slice() else {
            return Err(format!(
                "c_corpus.tsv:{}: expected six fixture fields",
                index + 1
            ));
        };
        let input = unhex(input).map_err(|error| format!("{id}: {error}"))?;
        total += 1;
        if class == "native_compare" {
            native += 1;
        } else if class == "pending_idna" {
            pending += 1;
        } else if class.ends_with("variance") || class == "rfc_correction" {
            corrections += 1;
        }
        match action {
            "pending" => assert_eq!(class, "pending_idna", "{id}"),
            "profile" => assert_eq!(class, "reference_profile", "{id}"),
            _ => {
                run_fixture(id, action, &input, arg, expected)
                    .map_err(|error| format!("{id} ({action}): {error}"))?;
                executed += 1;
            }
        }
    }
    assert_eq!(total, 153);
    assert!(native > 50);
    assert!(pending > 0);
    assert!(corrections > 0);
    assert!(executed > 80);
    if let Some(path) = std::env::var_os("GNUNET_DNS_CORPUS_REPORT").map(PathBuf::from) {
        let report = format!(
            "{{\"total\":{total},\"executed_wire_or_field_actions\":{executed},\"native_comparison_rows\":{native},\"pending_idna_rows\":{pending},\"explicit_correction_or_variance_rows\":{corrections},\"full_idna_verified\":false}}\n"
        );
        std::fs::write(&path, report).map_err(|error| {
            format!("write GNUNET_DNS_CORPUS_REPORT {}: {error}", path.display())
        })?;
    }
    Ok(())
}
