//! The reading against what Coraza gives, case by case. The oracle differential (`state/body/parity.rs`) covers the
//! rest; these are the shapes `xml_test.go` of Coraza and the quirks of Go's decoder make worth a name.

use std::time::Instant;

use super::tables::{AUTO_CLOSE, HTML_ENTITY};
use super::{entity, in_character_range, is_name, proc_inst, quote, read};
use crate::deadline::{Deadline, STEPS};

fn texts(values: &[Vec<u8>]) -> Vec<String> {
    values
        .iter()
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .collect()
}

fn content(body: &str) -> Vec<String> {
    read(body.as_bytes(), false, &mut Deadline::new(None))
        .map_or_else(|_| vec!["<error>".into()], |p| texts(&p.content))
}

fn attributes(body: &str) -> Vec<String> {
    read(body.as_bytes(), false, &mut Deadline::new(None))
        .map_or_else(|_| vec!["<error>".into()], |p| texts(&p.attributes))
}

fn failure(body: &[u8]) -> String {
    match read(body, false, &mut Deadline::new(None)) {
        Ok(_) => "ok".into(),
        Err(error) => String::from_utf8_lossy(&error.message).into_owned(),
    }
}

#[test]
fn text_and_attributes_in_document_order() {
    let body = "<a x=\"1\"><b y='two'>hello</b> world <c/></a>";
    assert_eq!(content(body), ["hello", "world"]);
    assert_eq!(attributes(body), ["1", "two"]);
}

#[test]
fn white_space_around_text_is_trimmed_and_blank_text_is_dropped() {
    assert_eq!(
        content("<a>\n  <b>  x y \t</b>\n</a>"),
        ["x y"],
        "the indentation is no content"
    );
}

#[test]
fn an_attribute_with_an_empty_value_is_kept() {
    assert_eq!(attributes("<a x=\"\" y=''/>"), ["", ""]);
}

#[test]
fn an_attribute_without_a_value_is_its_name_and_one_without_quotes_is_read() {
    assert_eq!(
        attributes("<input disabled value=x-1_>"),
        ["disabled", "x-1_"]
    );
}

#[test]
fn cdata_is_content_and_comments_are_not() {
    assert_eq!(
        content("<a><![CDATA[ <script> ]]><!-- no --><?pi no?></a>"),
        ["<script>"]
    );
}

#[test]
fn references_are_decoded_and_unknown_ones_stay() {
    assert_eq!(
        content("<a>&lt;&amp;&#x41;&#66;&eacute;&nope;&#xZZ;</a>"),
        ["<&ABé&nope;&#xZZ;"]
    );
    assert_eq!(attributes("<a x=\"&quot;&apos;\"/>"), ["\"'"]);
}

#[test]
fn a_doctype_and_its_entities_are_skipped_and_never_defined() {
    let body = "<!DOCTYPE a [<!ENTITY x \"boom\">]><a>&x;</a>";
    assert_eq!(
        content(body),
        ["&x;"],
        "an entity the document defines is no entity"
    );
}

#[test]
fn billion_laughs_and_quadratic_blowup_stay_what_they_are() {
    let mut body = String::from("<!DOCTYPE lolz [<!ENTITY lol \"lol\">");
    let mut previous = "lol".to_owned();
    for level in 1..10 {
        let name = format!("lol{level}");
        let refs = format!("&{previous};").repeat(10);
        body += &["<!ENTITY ", &name, " \"", &refs, "\">"].concat();
        previous = name;
    }
    body += &["]><lolz>&", &previous, ";</lolz>"].concat();
    assert_eq!(content(&body), [format!("&{previous};")]);

    let mut body = String::from("<!DOCTYPE a [<!ENTITY x \"");
    body.push_str(&"a".repeat(50_000));
    body.push_str("\">]><a>");
    body.push_str(&"&x;".repeat(50_000));
    body.push_str("</a>");
    let parsed = read(body.as_bytes(), false, &mut Deadline::new(None)).ok();
    assert_eq!(
        parsed.map(|p| p.content.iter().map(Vec::len).sum::<usize>()),
        Some(150_000)
    );
}

#[test]
fn deep_nesting_does_not_recurse() {
    let depth = 200_000;
    let body = format!("{}x{}", "<a>".repeat(depth), "</a>".repeat(depth));
    assert_eq!(content(&body), ["x"]);
    assert_eq!(content(&"<a>".repeat(depth)), Vec::<String>::new());
}

#[test]
fn the_end_of_the_document_inside_a_token_is_tolerated() {
    assert_eq!(content("<a>one<b>two"), ["one", "two"]);
    assert_eq!(content("<a>one</a"), ["one"]);
    assert_eq!(attributes("<a x=\"1\" y=\"2"), Vec::<String>::new());
}

#[test]
fn a_mismatched_end_tag_closes_one_element_then_fails() {
    assert_eq!(
        failure(b"<a><b>x</c></b></a>"),
        "XML syntax error on line 1: unexpected end element </c>"
    );
    assert_eq!(
        failure(b"<a></a></b>"),
        "XML syntax error on line 1: unexpected end element </b>"
    );
}

#[test]
fn the_line_is_counted() {
    assert_eq!(
        failure(b"<a>\n\n</b>"),
        "XML syntax error on line 3: unexpected end element </b>"
    );
}

#[test]
fn a_declaration_is_checked() {
    assert_eq!(
        content("<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>x</a>"),
        ["x"]
    );
    assert_eq!(
        failure(b"<?xml version=\"2.0\"?><a/>"),
        "xml: unsupported version \"2.0\"; only version 1.0 is supported"
    );
    assert_eq!(
        failure(b"<?xml version=\"1.0\" encoding=\"latin1\"?><a/>"),
        "xml: encoding \"latin1\" declared but Decoder.CharsetReader is nil"
    );
}

#[test]
fn invalid_utf8_and_forbidden_characters_fail() {
    assert_eq!(
        failure(b"<a>\xff</a>"),
        "XML syntax error on line 1: invalid UTF-8"
    );
    assert_eq!(
        failure(b"<a>\x01</a>"),
        "XML syntax error on line 1: illegal character code U+0001"
    );
}

#[test]
fn a_failure_keeps_nothing_and_a_cut_ends_the_read() {
    assert!(read(b"<a>x<![CDATA[ab", false, &mut Deadline::new(None)).is_err());
    let cut = read(b"<a>x<![CDATA[ab", true, &mut Deadline::new(None)).ok();
    assert_eq!(
        cut.map(|p| texts(&p.content)),
        Some(vec!["x".to_owned()]),
        "a CDATA the cut left open ends the read"
    );
    assert!(read(b"<a>x\xe2\x82", false, &mut Deadline::new(None)).is_err());
    assert!(read(b"<a>x\xe2\x82", true, &mut Deadline::new(None)).is_ok());
    assert!(
        read(b"<a></b>", true, &mut Deadline::new(None)).is_err(),
        "a cut does not excuse a wrong end tag"
    );
}

#[test]
fn a_declared_value_that_is_cut_or_invalid_is_quoted_byte_for_byte() {
    assert_eq!(
        failure(b"<?xml version=\"1.0\xde\"?><a/>"),
        "xml: unsupported version \"1.0\\xde\"; only version 1.0 is supported"
    );
    assert_eq!(
        failure(b"<?xml version=\"1.0\xe2\x82\"?><a/>"),
        "xml: unsupported version \"1.0\\xe2\\x82\"; only version 1.0 is supported"
    );
    assert_eq!(
        failure(b"<?xml encoding=\"UTF-8\xd7\"?><a/>"),
        "xml: encoding \"UTF-8\\xd7\" declared but Decoder.CharsetReader is nil"
    );
    assert_eq!(quote(b"a\xe2\x82"), b"\"a\\xe2\\x82\"");
    assert_eq!(quote(b"\xffb"), b"\"\\xffb\"");
}

#[test]
fn html_auto_close_elements_close_themselves() {
    assert_eq!(content("<p>a<br>b</p>"), ["a", "b"]);
    assert_eq!(content("<p>a<BR>b<Img>c</p>"), ["a", "b", "c"]);
}

/// A name as long as the body must cost the walk once, not once per token: the question whether the element on
/// top closes itself is answered when it is pushed (`Frame::auto_close`). Before, 100 000 bytes of name and 50 000
/// tokens took tens of seconds in a debug build; now it is a few milliseconds, so the ceiling is far from flaky.
#[test]
fn a_long_name_costs_nothing_per_token() {
    let name = "a".repeat(100_000);
    let body = format!("<{name}>{}", "<!---->".repeat(50_000));
    let started = std::time::Instant::now();
    assert!(read(body.as_bytes(), false, &mut Deadline::new(None)).is_ok());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_tables_are_sorted_and_find_every_entry() {
    assert!(HTML_ENTITY.windows(2).all(|pair| match pair {
        [a, b] => a.0 < b.0,
        _ => true,
    }));
    for (name, character) in HTML_ENTITY {
        assert_eq!(entity(name.as_bytes()), Some(character), "{name}");
    }
    assert_eq!(entity(b"lt"), Some('<'));
    assert_eq!(entity(b"nosuch"), None);
    assert!(AUTO_CLOSE.contains(&"br"));
}

#[test]
fn names_and_characters_follow_the_xml_tables() {
    assert!(is_name("a:b-c_d.é".as_bytes()));
    assert!(!is_name(b""));
    assert!(!is_name(b"1a"));
    assert!(in_character_range('\t') && !in_character_range('\u{b}'));
    assert!(in_character_range('\u{10000}') && !in_character_range('\u{fffe}'));
}

#[test]
fn proc_inst_finds_a_quoted_parameter() {
    assert_eq!(proc_inst(b"version", b"xml version=\"1.0\" a='b'"), b"1.0");
    assert_eq!(proc_inst(b"a", b"xml version=\"1.0\" a='b'"), b"b");
    assert_eq!(proc_inst(b"a", b"xml a=b"), b"");
    assert_eq!(proc_inst(b"a", b"xml"), b"");
}

/// D85: the read reads the clock once per batch of tokens, so a deadline that passed ends it within one batch,
/// with the tokens it had read and no failure.
#[test]
fn a_passed_deadline_ends_the_read_within_one_batch_of_tokens() {
    let body = format!("<r>{}</r>", "<a>x</a>".repeat(STEPS * 4));
    let mut deadline = Deadline::new(Some(Instant::now()));
    let parsed = read(body.as_bytes(), false, &mut deadline).expect("a stop is no failure");
    assert!(deadline.passed());
    assert!(
        parsed.content.len() <= STEPS,
        "{} values",
        parsed.content.len()
    );
}

#[test]
fn quote_is_strconv_quote() {
    assert_eq!(quote(b"a\"b\\c\n\xff"), b"\"a\\\"b\\\\c\\n\\xff\"");
    assert_eq!(quote("é".as_bytes()), "\"é\"".as_bytes());
    assert_eq!(quote(b"\x01"), b"\"\\x01\"");
}
