use crate::output::{hex, Packet};
use std::{collections::HashSet, net::Ipv4Addr};

type Fault = (&'static str, &'static str);
fn word(d: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([d[i], d[i + 1]])
}
fn long(d: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(d[i..i + 4].try_into().unwrap())
}
fn ip(d: &[u8], i: usize) -> String {
    Ipv4Addr::new(d[i], d[i + 1], d[i + 2], d[i + 3]).to_string()
}
fn escaped(d: &[u8]) -> String {
    d.iter()
        .map(|&b| match b {
            b'\\' => "\\\\".into(),
            b'\t' => "\\t".into(),
            b'\r' => "\\r".into(),
            b'\n' => "\\n".into(),
            32..=126 => char::from(b).to_string(),
            _ => format!("\\x{b:02x}"),
        })
        .collect()
}
fn name(d: &[u8], cursor: &mut usize) -> Option<String> {
    let mut i = *cursor;
    let mut resume = None;
    let mut seen = HashSet::new();
    let mut labels = Vec::new();
    let mut length = 1;
    loop {
        let n = *d.get(i)? as usize;
        i += 1;
        match n {
            0 => {
                *cursor = resume.unwrap_or(i);
                return Some(if labels.is_empty() { ".".into() } else { labels.join(".") });
            }
            1..=63 => {
                length += n + 1;
                if length > 255 { return None; }
                labels.push(escaped(d.get(i..i + n)?));
                i += n;
            }
            192..=255 => {
                resume.get_or_insert(i + 1);
                i = ((n & 63) << 8) | *d.get(i)? as usize;
                if !seen.insert(i) { return None; }
            }
            _ => return None,
        }
    }
}
fn dns(d: &[u8]) -> Result<(String, usize), Fault> {
    if d.len() < 12 { return Err(("dns", "truncated header")); }
    let (mut i, mut question, mut typ) = (12, ".".to_string(), "None".to_string());
    for n in 0..word(d, 4) {
        let q = name(d, &mut i).ok_or(("dns", "bad question name"))?;
        d.get(i..i + 4).ok_or(("dns", "truncated question"))?;
        if n == 0 {
            question = q;
            typ = word(d, i).to_string();
        }
        i += 4;
    }
    let mut answers = Vec::new();
    for _ in 0..word(d, 6) {
        name(d, &mut i).ok_or(("dns", "bad answer name"))?;
        d.get(i..i + 10).ok_or(("dns", "truncated answer header"))?;
        let size = usize::from(word(d, i + 8));
        let data = d.get(i + 10..i + 10 + size).ok_or(("dns", "truncated answer data"))?;
        if word(d, i) == 1 && word(d, i + 2) == 1 {
            if size != 4 { return Err(("dns", "bad A record length")); }
            answers.push(ip(data, 0));
        }
        i += 10 + size;
    }
    if answers.is_empty() {
        answers.push("-".into());
    }
    let info = format!("id=0x{:04x}  flags=0x{:04x}  qd={}  {question}  qtype={typ}  answers={}",
        word(d, 0), word(d, 2), word(d, 4), answers.join(","));
    Ok((info, i))
}
fn icmp<'a>(p: &mut Packet, d: &'a [u8]) -> Result<&'a [u8], Fault> {
    if d.len() < 4 { return Err(("icmp", "truncated")); }
    p.protocol = "ICMP";
    p.checksums.push(word(d, 2));
    let mut rest = &d[4..];
    let mut detail = format!("type={}  code={}  csum=0x{:04x}", d[0], d[1], word(d, 2));
    p.tail = format!("ICMP  type={}", d[0]);
    if matches!(d[0], 0 | 8) && d.len() >= 8 {
        let echo = format!("id=0x{:04x}  seq={}", word(d, 4), word(d, 6));
        detail += &format!("  {echo}");
        p.tail += &format!("  id=0x{:04x} seq={}", word(d, 4), word(d, 6));
        rest = &d[8..];
    }
    p.layer("ICMP", detail);
    if matches!(d[0], 3 | 11) && d.len() >= 28 {
        let q = &d[8..];
        let off = usize::from(q[0] & 15) * 4;
        if q[0] >> 4 == 4 && (20..=q.len()).contains(&off) {
            let (src, dst) = (ip(q, 12), ip(q, 16));
            let mut info = format!("{src} → {dst}   ttl={}  proto={}  id=0x{:04x}", q[8], q[9], word(q, 4));
            p.tail += &format!("  orig={src}→{dst}");
            p.hosts.extend([src, dst]);
            if matches!(q[9], 6 | 17) && word(q, 6) & 8191 == 0 && q.len() >= off + 4 {
                let (s, t) = (word(q, off), word(q, off + 2));
                p.ports.extend([s, t]);
                info += &format!("  {s} → {t}");
                p.tail += &format!(":{t}");
            }
            p.layer("Quoted", info);
            rest = q;
        }
    }
    Ok(rest)
}
fn transport<'a>(p: &mut Packet, proto: u8, d: &'a [u8]) -> Result<&'a [u8], Fault> {
    if proto == 1 { return icmp(p, d); }
    let (mut body, flags);
    if proto == 6 {
        if d.len() < 20 { return Err(("tcp", "truncated")); }
        let off = usize::from(d[12] >> 4) * 4;
        if !(20..=d.len()).contains(&off) { return Err(("tcp", "bad data offset")); }
        flags = ["FIN", "SYN", "RST", "PSH", "ACK", "URG"]
            .iter()
            .enumerate()
            .filter_map(|(i, f)| (d[13] & (1 << i) != 0).then_some(*f))
            .collect::<Vec<_>>()
            .join(",");
        p.checksums.push(word(d, 16));
        p.protocol = "TCP";
        body = &d[off..];
    } else {
        if d.len() < 8 { return Err(("udp", "truncated")); }
        let len = usize::from(word(d, 4));
        if !(8..=d.len()).contains(&len) { return Err(("udp", "bad length")); }
        p.checksums.push(word(d, 6));
        p.protocol = "UDP";
        body = &d[8..len];
        flags = String::new();
    }
    let (s, t) = (word(d, 0), word(d, 2));
    p.ports.extend([s, t]);
    let fields = if proto == 6 {
        p.tail = format!("TCP  [{flags}]");
        format!("seq={}  flags={}  win={}  ack={}", long(d, 4), if flags.is_empty() { "-" } else { &flags }, word(d, 14), long(d, 8))
    } else {
        p.tail = "UDP".into();
        format!("len={}", word(d, 4))
    };
    p.layer(p.protocol, format!("{s} → {t}   {fields}"));
    if !body.is_empty() {
        let port = [t, s].into_iter().find(|v| if proto == 6 { matches!(v, 80 | 8080 | 443) } else { *v == 53 });
        let (app, info) = match port {
            Some(53) => {
                let (info, end) = dns(body)?;
                p.layer("DNS", info.clone());
                p.layer("Wire", format!("hex={}", hex(body, "")));
                body = &body[end..];
                ("DNS", info)
            }
            Some(443) => ("TLS", "encrypted".into()),
            Some(_) => {
                let n = body.iter().position(|&b| b == b'\n').unwrap_or(body.len());
                let line = &body[..n];
                let end = line.iter().rposition(|&b| b != b'\r').map_or(0, |i| i + 1);
                let info = escaped(&line[..end]);
                body = body.get(n + 1..).unwrap_or_default();
                ("HTTP", info)
            }
            None => ("", String::new()),
        };
        if !app.is_empty() {
            if app != "DNS" {
                p.layer(app, info.clone());
            }
            p.application = format!("{app} {info}");
        }
    }
    p.endpoints = [format!("{}:{s}", p.endpoints[0]), format!("{}:{t}", p.endpoints[1])];
    Ok(body)
}
fn decode<'a>(p: &mut Packet, frame: &'a [u8]) -> Result<&'a [u8], Fault> {
    if frame.len() < 14 { return Err(("eth", "truncated")); }
    let (src, dst, kind) = (hex(&frame[6..12], ":"), hex(&frame[..6], ":"), word(frame, 12));
    p.layer("Ethernet", format!("{src} → {dst}   type=0x{kind:04x}"));
    p.endpoints = [src, dst];
    let d = &frame[14..];
    if kind == 0x0806 {
        if d.len() < 28 { return Err(("arp", "truncated")); }
        if d[..6] != [0, 1, 8, 0, 6, 4] { return Err(("arp", "unsupported hw/proto pair")); }
        let (s, t, a, b, op) = (hex(&d[8..14], ":"), hex(&d[18..24], ":"), ip(d, 14), ip(d, 24), word(d, 6));
        p.layer("ARP", format!("{s} → {t}   opcode={op}  {a} → {b}"));
        p.tail = match op {
            1 => format!("request  who-has  {b}"),
            2 => format!("reply  {a}  is-at  {s}"),
            _ => format!("opcode={op}  {a} → {b}"),
        };
        p.hosts.extend([a, b]);
        p.endpoints = [s, t];
        p.protocol = "ARP";
        p.network = "ARP";
        return Ok(&d[28..]);
    }
    if kind != 0x0800 {
        p.tail = format!("type=0x{kind:04x}");
        return Ok(d);
    }
    if d.len() < 20 { return Err(("ipv4", "truncated")); }
    let (off, len) = (usize::from(d[0] & 15) * 4, usize::from(word(d, 2)));
    if d[0] >> 4 != 4 || off < 20 || !(off..=d.len()).contains(&len) { return Err(("ipv4", "bad header length or version")); }
    let (s, t, proto) = (ip(d, 12), ip(d, 16), d[9]);
    p.layer("IPv4", format!("{s} → {t}   ttl={}  proto={proto}  len={len}  id=0x{:04x}", d[8], word(d, 4)));
    p.checksums.push(word(d, 10));
    p.network = "IPv4";
    p.hosts.extend([s.clone(), t.clone()]);
    p.endpoints = [s, t];
    if word(d, 6) & 0x3fff != 0 {
        p.tail = "frag".into();
    } else if matches!(proto, 1 | 6 | 17) {
        return transport(p, proto, &d[off..len]);
    } else {
        p.tail = format!("proto={proto}");
    }
    Ok(&d[off..len])
}
pub fn parse(frame: &[u8]) -> Packet {
    let mut p = Packet { network: "other", endpoints: ["?".into(), "?".into()], ..Packet::default() };
    match decode(&mut p, frame) {
        Ok(rest) => {
            if p.network != "ARP" {
                p.tail += &format!("  len={}", rest.len());
            }
            if !p.application.is_empty() {
                p.tail += &format!("  {}", p.application);
            } else if !rest.is_empty() {
                let info = format!("hex={}", hex(&rest[..rest.len().min(16)], ""));
                p.tail += &format!("  {info}");
                p.layers.push(format!("{}[Payload]  {info}", "  ".repeat(p.depth)));
            }
        }
        Err((key, why)) => {
            p.error = Some((key, why));
            p.layer("Malformed", key.into());
            p.tail = format!("malformed={key}");
        }
    }
    p
}
