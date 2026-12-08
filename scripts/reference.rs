use crate::{parse::parse, selfcheck::frames};
#[test]
fn reference_outputs() {
    use crate::Opts;
    use clap::Parser;
    let reference = include_str!("reference-output.txt");
    let samples = frames();
    let rows: Vec<_> = reference.strip_suffix('\n').unwrap().split("\n\n").collect();
    assert_eq!(rows.len(), samples.len());
    for ((ts, raw), row) in samples.iter().zip(rows) {
        let pkt = parse(raw);
        let summary = pkt.summary(*ts);
        let (expected, layers) = row.split_once('\n').unwrap();
        assert_eq!(summary.split_once("  ").unwrap().1, expected);
        assert_eq!(pkt.layers.join("\n"), layers);
    }
    let opts = Opts::parse_from(["wirefish", "--port", "33434", "--host", "8.8.8.8"]);
    assert!(parse(&samples[11].1).matches(&opts));
    assert!(!parse(&samples[12].1).matches(&opts));
}

#[test]
fn dns_response_bounds() {
    let frame = &frames()[2].1;
    const DNS_OFFSET: usize = 42;
    let question = &frame[DNS_OFFSET + 12..];
    let response = |questions: u16, question_bytes: &[u8], records: &[&[u8]]| {
        let mut raw = frame[..DNS_OFFSET + 12].to_vec();
        raw[DNS_OFFSET + 2..DNS_OFFSET + 4].copy_from_slice(&0x8180u16.to_be_bytes());
        raw[DNS_OFFSET + 4..DNS_OFFSET + 6].copy_from_slice(&questions.to_be_bytes());
        raw[DNS_OFFSET + 6..DNS_OFFSET + 8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        raw.extend_from_slice(question_bytes);
        for record in records {
            raw.extend_from_slice(record);
        }
        let ip_len = (raw.len() - 14) as u16;
        let udp_len = ip_len - 20;
        raw[16..18].copy_from_slice(&ip_len.to_be_bytes());
        raw[38..40].copy_from_slice(&udp_len.to_be_bytes());
        parse(&raw)
    };

    let a = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    let cname = [0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12];
    let mut other_class = a;
    other_class[5] = 3;
    for (records, expected) in [
        (&[&cname[..], &a[..]][..], "answers=1.2.3.4"),
        (&[&other_class[..]][..], "answers=-"),
        (&[][..], "answers=-"),
    ] {
        let packet = response(1, question, records);
        assert!(packet.error.is_none(), "{:?}", packet.error);
        assert!(packet.application.ends_with(expected), "{}", packet.application);
    }
    let two_questions = [question, question].concat();
    let packet = response(2, &two_questions, &[&a]);
    assert!(packet.application.ends_with("answers=1.2.3.4"));
    assert!(response(1, &question[..question.len() - 1], &[]).error.is_some());

    let mut short_a = a;
    short_a[11] = 3;
    let mut looped_name = a;
    looped_name[1] = (12 + question.len()) as u8;
    for record in [&a[..5], &a[..a.len() - 1], &short_a[..], &looped_name[..]] {
        assert!(response(1, question, &[record]).error.is_some(), "{record:?}");
    }
}
