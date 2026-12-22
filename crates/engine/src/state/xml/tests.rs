use std::num::NonZeroUsize;
use std::time::Instant;

use super::tables::{AUTO_CLOSE, HTML_ENTITY};
use super::{
    Cut, Decoder, Ending, Error, Limits, Parsed, Token, entity, in_character_range, is_name,
    proc_inst, quote, read,
};
use crate::deadline::{Deadline, STEPS};

const UNLIMITED: Limits = Limits {
    depth: NonZeroUsize::MAX,
    values: NonZeroUsize::MAX,
};

fn limited(depth: usize, values: usize) -> Limits {
    Limits {
        depth: NonZeroUsize::new(depth).expect("a depth"),
        values: NonZeroUsize::new(values).expect("a limit"),
    }
}

fn parse(body: &[u8], cut: Cut, limits: Limits) -> Result<Parsed, Error> {
    read(body, cut, limits, &mut Deadline::new(None))
}

fn texts(values: &[Vec<u8>]) -> Vec<String> {
    values
        .iter()
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .collect()
}

fn content(body: &str) -> Vec<String> {
    parse(body.as_bytes(), Cut::Whole, UNLIMITED)
        .map_or_else(|_| vec!["<error>".into()], |p| texts(&p.content))
}

fn attributes(body: &str) -> Vec<String> {
    parse(body.as_bytes(), Cut::Whole, UNLIMITED)
        .map_or_else(|_| vec!["<error>".into()], |p| texts(&p.attributes))
}

fn failure(body: &[u8]) -> String {
    match parse(body, Cut::Whole, UNLIMITED) {
        Ok(_) => "ok".into(),
        Err(error) => String::from_utf8_lossy(&error.message).into_owned(),
    }
}

fn ending(body: &[u8], cut: Cut, limits: Limits) -> Option<Ending> {
    parse(body, cut, limits).ok().map(|parsed| parsed.ending)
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
        attributes("<p><input disabled value=x-1_></p>"),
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

/// 7270216e: a text that markup cuts is also given joined, as its reader sees it.
#[test]
fn text_cut_by_markup_is_also_given_joined() {
    assert_eq!(content("<a>sel<!-- -->ect</a>"), ["sel", "ect", "select"]);
    assert_eq!(content("<a>un<b/>ion</a>"), ["un", "ion", "union"]);
    assert_eq!(content("<a>un<b>x</b>ion</a>"), ["un", "x", "ion", "union"]);
    assert_eq!(
        content("<a>one <b/> two</a>"),
        ["one", "two"],
        "white space at the cut keeps the words apart"
    );
    assert_eq!(
        content("<a>a<![CDATA[b]]>c</a>"),
        ["a", "b", "c", "abc"],
        "given joined once, though both reasons hold"
    );
}

/// ffcf51a1: a line break in front of a text can separate commands for its reader, so the text is also given with
/// it.
#[test]
fn a_leading_line_break_is_kept_in_a_second_value() {
    assert_eq!(content("<a>\n id \n</a>"), ["id", "\n id"]);
    assert_eq!(content("<a>\r\nid</a>"), ["id", "\nid"]);
    assert_eq!(content("<a> id</a>"), ["id"]);
}

/// 068897be: an attribute value is also given as an XML parser normalises its white space.
#[test]
fn an_attribute_value_with_white_space_is_also_given_normalised() {
    assert_eq!(attributes("<a x=\"1\t2\" y=\"3\"/>"), ["1\t2", "3", "1 2"]);
    assert_eq!(attributes("<a x=\"1\r\n2\"/>"), ["1\n2", "1 2"]);
    assert_eq!(attributes("<a x=\"1\n2\"/>"), ["1\n2", "1 2"]);
    assert_eq!(attributes("<a x=\"1 2\"/>"), ["1 2"]);
}

/// 97009b7e: attributes and text count together against the limit, and the body past it is not read.
#[test]
fn values_past_the_limit_are_dropped_and_the_rest_is_not_read() {
    let parsed = parse(
        b"<a x=\"1\" y=\"2\" z=\"3\">t</a>",
        Cut::Whole,
        limited(9, 2),
    );
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), texts(&p.content), p.ending)),
        Ok((vec!["1".into(), "2".into()], vec![], Ending::Truncated))
    );
    let parsed = parse(b"<a x=\"1\">t</a>", Cut::Whole, limited(9, 2));
    assert_eq!(parsed.map(|p| p.ending), Ok(Ending::Complete));
    assert_eq!(
        ending(b"<a x=\"1\">t<b>u</b></a>", Cut::Whole, limited(9, 2)),
        Some(Ending::Truncated)
    );
    assert_eq!(
        ending(b"<a x=\"1\t2\"/>", Cut::Whole, limited(9, 1)),
        Some(Ending::Truncated),
        "the normalised value counts too"
    );
    // The guard ends the input where the tag begins its third attribute: what follows would fail.
    let parsed = parse(b"<a b c d <<<", Cut::Whole, limited(9, 1));
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), p.ending)),
        Ok((vec!["b".into()], Ending::Truncated))
    );
    let parsed = parse(b"<a b c d/>", Cut::Whole, limited(9, 2));
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), p.ending)),
        Ok((vec!["b".into(), "c".into()], Ending::Truncated)),
        "one attribute past the limit, the tag is read whole"
    );
}

/// 97009b7e: the guard counts the attributes as the decoder reads them. A tag of one attribute past the limit is
/// read whole, where a guard that counted a value as an attribute would end the input inside the tag; a tag of two
/// past it is ended, and `<<<` after them is not read.
#[test]
fn the_guard_counts_attributes_as_the_decoder_reads_them() {
    for (body, value) in [
        ("<a x=12 y/>", "12"),
        ("<a x=\"1 2\" y/>", "1 2"),
        ("<a x='1 2' y/>", "1 2"),
    ] {
        assert_eq!(
            parse(body.as_bytes(), Cut::Whole, limited(9, 1))
                .map(|p| (texts(&p.attributes), p.ending)),
            Ok((vec![value.into()], Ending::Truncated)),
            "a value begins no attribute: {body}"
        );
    }
    let parsed = parse(b"<a x=1 y z <<<", Cut::Whole, limited(9, 1));
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), p.ending)),
        Ok((vec!["1".into()], Ending::Truncated)),
        "an unquoted value ends at white space"
    );
    let parsed = parse(b"<r>t<a w x y z <<<", Cut::Whole, limited(9, 2));
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), texts(&p.content), p.ending)),
        Ok((vec!["w".into()], vec!["t".into()], Ending::Truncated)),
        "a tag after text, whose `<` the decoder read ahead"
    );
}

/// 97009b7e: once the guard ended the input, the decoder reads nothing past it.
#[test]
fn the_decoder_reads_nothing_past_the_cut() {
    let mut decoder = Decoder::new(b"<a x y z>rest");
    decoder.begin(Some(0));
    assert!(matches!(
        decoder.token(),
        Ok(Token::Start { attributes, .. }) if attributes == [b"x".to_vec()]
    ));
    assert_eq!(decoder.cut, Some(5));
    decoder.begin(Some(0));
    assert!(decoder.token().is_err());
}

/// ec88d02b.
#[test]
fn nesting_is_bounded() {
    assert_eq!(
        ending(b"<a><b><c>x</c></b></a>", Cut::Whole, limited(3, 9)),
        Some(Ending::Complete)
    );
    assert_eq!(
        parse(b"<a><b><c><d/></c></b></a>", Cut::Whole, limited(3, 9))
            .err()
            .map(|error| error.message),
        Some(b"max recursion reached while reading xml object".to_vec())
    );
}

#[test]
fn deep_nesting_does_not_recurse() {
    let depth = 200_000;
    let body = format!("{}x{}", "<a>".repeat(depth), "</a>".repeat(depth));
    assert_eq!(content(&body), ["x"]);
    let open = "<a>".repeat(depth);
    assert_eq!(
        parse(open.as_bytes(), Cut::Limit, UNLIMITED).map(|p| p.content),
        Ok(vec![])
    );
}

#[test]
fn references_xml_declares_are_decoded_and_others_refused() {
    assert_eq!(content("<a>&lt;&amp;&#x41;&#66;</a>"), ["<&AB"]);
    assert_eq!(attributes("<a x=\"&quot;&apos;\"/>"), ["\"'"]);
    for body in [
        "<a>&eacute;</a>",
        "<a>&nope;</a>",
        "<a>&#xZZ;</a>",
        "<a x='&#;'/>",
        "<a><!-- x -->&nope;</a>",
    ] {
        assert_eq!(
            failure(body.as_bytes()),
            "xml: undeclared entity reference",
            "{body}"
        );
    }
    assert_eq!(
        failure(b"<a>&amp</a>"),
        "xml: unterminated entity reference"
    );
    assert_eq!(
        ending(b"<a>x</a>&amp", Cut::Limit, UNLIMITED),
        Some(Ending::Complete),
        "a cut may end in a reference, which the decoder never gives"
    );
    assert_eq!(
        content("<a><!-- &x; --><![CDATA[&y;]]><?p &z;?></a>"),
        ["&y;"],
        "a reference is looked for in text and values only"
    );
    // A body that is no document is not checked: the decoder's HTML names show.
    let parsed = parse(b"<a>&eacute;&nope;</a>x", Cut::Whole, UNLIMITED);
    assert_eq!(
        parsed.map(|p| (texts(&p.content), p.ending)),
        Ok((vec!["é&nope;".into(), "x".into()], Ending::NotDocument))
    );
}

#[test]
fn a_doctype_is_skipped_and_one_with_an_internal_subset_refused() {
    assert_eq!(content("<!DOCTYPE a><a>x</a>"), ["x"]);
    assert_eq!(
        content("<!DOCTYPE a <!-- [ -->><a>x</a>"),
        ["x"],
        "a comment in the directive is no part of it"
    );
    for body in [
        "<!DOCTYPE a [<!ENTITY x \"boom\">]><a>&x;</a>",
        "<!DOCTYPE a SYSTEM \"x[\"><a/>",
    ] {
        assert_eq!(
            parse(body.as_bytes(), Cut::Limit, UNLIMITED)
                .err()
                .map(|error| String::from_utf8_lossy(&error.message).into_owned()),
            Some("xml: DOCTYPE with an internal subset is not supported".into()),
            "{body}"
        );
    }
}

#[test]
fn billion_laughs_and_quadratic_blowup_are_refused() {
    let mut body = String::from("<!DOCTYPE lolz [<!ENTITY lol \"lol\">");
    let mut previous = "lol".to_owned();
    for level in 1..10 {
        let name = format!("lol{level}");
        let refs = format!("&{previous};").repeat(10);
        body += &["<!ENTITY ", &name, " \"", &refs, "\">"].concat();
        previous = name;
    }
    body += &["]><lolz>&", &previous, ";</lolz>"].concat();
    let subset = "xml: DOCTYPE with an internal subset is not supported";
    assert_eq!(failure(body.as_bytes()), subset);

    let mut body = String::from("<!DOCTYPE a [<!ENTITY x \"");
    body.push_str(&"a".repeat(50_000));
    body.push_str("\">]><a>");
    body.push_str(&"&x;".repeat(50_000));
    body.push_str("</a>");
    assert_eq!(failure(body.as_bytes()), subset);
}

#[test]
fn a_body_with_no_root_or_text_outside_it_is_no_document() {
    for body in ["", "text", "<!-- c -->", "<a/>tail", "x<a/>"] {
        assert_eq!(
            ending(body.as_bytes(), Cut::Whole, UNLIMITED),
            Some(Ending::NotDocument),
            "{body}"
        );
    }
    let parsed = parse(b"x<a y=\"1\"/>", Cut::Whole, UNLIMITED);
    assert_eq!(
        parsed.map(|p| (texts(&p.attributes), texts(&p.content))),
        Ok((vec!["1".into()], vec!["x".into()])),
        "what was read is kept"
    );
    for body in ["\u{feff}<a/>", "<a/><b/>", " \n<a/>\n"] {
        assert_eq!(
            ending(body.as_bytes(), Cut::Whole, UNLIMITED),
            Some(Ending::Complete),
            "{body}"
        );
    }
}

#[test]
fn the_end_of_the_document_inside_a_token_is_tolerated_only_in_a_cut_body() {
    for body in ["<a>one<b>two", "<a>one</a", "<a x=\"1\" y=\"2"] {
        assert_eq!(
            failure(body.as_bytes()),
            "XML syntax error on line 1: unexpected EOF",
            "{body}"
        );
    }
    let cut = |body: &[u8]| {
        parse(body, Cut::Limit, UNLIMITED).map(|p| (texts(&p.attributes), texts(&p.content)))
    };
    assert_eq!(
        cut(b"<a>one<b>two"),
        Ok((vec![], vec!["one".into(), "two".into()]))
    );
    assert_eq!(cut(b"<a>one</a"), Ok((vec![], vec!["one".into()])));
    assert_eq!(cut(b"<a x=\"1\" y=\"2"), Ok((vec![], vec![])));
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
        content("<?xml version=\"1.0\" encoding=\"UTF-8\" ?><a>x</a>"),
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
    // 603f158c: Coraza reads the pairs with blanks around `=`, which the decoder does not.
    assert_eq!(
        failure(b"<?xml version = \"1.0\" encoding = 'latin1'?><a/>"),
        "xml: unsupported XML encoding \"latin1\", only UTF-8 is supported"
    );
    assert_eq!(
        content("<?xml version = \"1.0\"\nencoding\t=\t'utf-8'?><a>x</a>"),
        ["x"]
    );
    for body in [
        "<?xml version?><a/>",
        "<?xml version=1.0?><a/>",
        "<?xml a b=\"1\"?><a/>",
        "<?xml version=\"1.0?><a/>",
        "<?xml =\"1\" x?><a/>",
    ] {
        assert_eq!(
            failure(body.as_bytes()),
            "xml: malformed XML declaration",
            "{body}"
        );
    }
    assert_eq!(
        content("<?xmlx a?><?XML a?><a>x</a>"),
        ["x"],
        "only the target xml is a declaration"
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
fn a_failure_keeps_nothing_and_a_cut_by_the_integration_ends_the_read() {
    for cut in [Cut::Whole, Cut::Limit] {
        assert!(parse(b"<a>x<![CDATA[ab", cut, UNLIMITED).is_err());
        assert!(parse(b"<a>x\xe2\x82", cut, UNLIMITED).is_err());
    }
    let cut = parse(b"<a>x<![CDATA[ab", Cut::Integration, UNLIMITED).ok();
    assert_eq!(
        cut.map(|p| texts(&p.content)),
        Some(vec!["x".to_owned()]),
        "a CDATA the cut left open ends the read"
    );
    assert!(parse(b"<a>x\xe2\x82", Cut::Integration, UNLIMITED).is_ok());
    assert!(
        parse(b"<a></b>", Cut::Integration, UNLIMITED).is_err(),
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
    assert_eq!(content("<p>a<br>b</p>"), ["a", "b", "ab"]);
    assert_eq!(content("<p>a<BR>b<Img>c</p>"), ["a", "b", "c", "abc"]);
}

/// A name as long as the body must cost the walk once, not once per token: the question whether the element on
/// top closes itself is answered when it is pushed (`Frame::auto_close`). Before, 100 000 bytes of name and 50 000
/// tokens took tens of seconds in a debug build; now it is a few milliseconds, so the ceiling is far from flaky.
#[test]
fn a_long_name_costs_nothing_per_token() {
    let name = "a".repeat(100_000);
    let body = format!("<{name}>{}</{name}>", "<!---->".repeat(50_000));
    let started = std::time::Instant::now();
    assert!(parse(body.as_bytes(), Cut::Whole, UNLIMITED).is_ok());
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
/// with the tokens it had read and no failure: the checks of the whole body, which would reject the reference past
/// the stop, do not run either.
#[test]
fn a_passed_deadline_ends_the_read_within_one_batch_of_tokens() {
    let body = format!("<r>{}&undeclared;</r>", "<a>x</a>".repeat(STEPS * 4));
    let mut deadline = Deadline::new(Some(Instant::now()));
    let parsed =
        read(body.as_bytes(), Cut::Whole, UNLIMITED, &mut deadline).expect("a stop is no failure");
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
