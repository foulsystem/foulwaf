// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `multipart` processor against Coraza's (D68, plan M2 item 1): the corpora of this processor.
//!
//! Documents of every shape the reader has a branch for, each cut at every byte and written in two chunks at every
//! byte; the documents under every body limit; a base document under every `Content-Type`; and a seeded random
//! corpus. What is compared is in [`super::differences`].

use super::{Case, LimitAction, Rng, compare};

/// The `Content-Type` of most documents; its boundary is `B`.
const FORM: &[u8] = b"multipart/form-data; boundary=B";

/// A document: the `Content-Type` and the body.
type Document = (&'static [u8], &'static [u8]);

const DOCUMENTS: &[Document] = &[
    // A field, and the shapes of its ending.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--   \r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\t\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\ntrailing epilogue\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\""),
    (FORM, b"--B\r\n"),
    (FORM, b"--B"),
    (FORM, b"--"),
    (FORM, b"-"),
    (FORM, b""),
    // Line ends: bare line feeds, mixed, bare carriage returns.
    (FORM, b"--B\nContent-Disposition: form-data; name=\"a\"\n\n1\n--B--\n"),
    (FORM, b"--B\nContent-Disposition: form-data; name=\"a\"\n\n1\r\n--B--\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\n\n1\r\n--B--\r\n"),
    (FORM, b"--B\rContent-Disposition: form-data; name=\"a\"\r\r1\r--B--\r"),
    (FORM, b"--B\nContent-Disposition: form-data; name=\"a\"\n\n1\n--B\nContent-Disposition: form-data; name=\"b\"\n\n2\n--B--"),
    (FORM, b"--B\nContent-Disposition: form-data; name=\"a\"\n\n1\r\n--B\nContent-Disposition: form-data; name=\"b\"\n\n2\n--B--"),
    // Several parts, names and duplicates.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"A\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: attachment; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; NAME=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: FORM-DATA; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition:form-data;name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\ncontent-disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nCONTENT-DISPOSITION: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a b\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\\\"b\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\\\\b\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\\\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\xc3\xa9\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\xff\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; \r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; ; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; x\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"unterminated\r\n\r\n1\r\n--B--\r\n"),
    // Files.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\nhello\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=a.txt\r\n\r\nhello\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.txt\"\r\n\r\nworld!\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello\r\n--B\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nfield\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename=\"b.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; FILENAME=\"b.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"..\\\\..\\\\x.php\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\\"b.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php%00.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\0.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a;b.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\" ; \r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename = \"a.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename='a.txt'\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\xc3\xa9.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\xff.txt\"\r\n\r\nx\r\n--B--\r\n"),
    // RFC 2231 and the other file name spellings.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a%20b.txt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''b.txt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''b.txt; filename=\"a.txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=utf-8''\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=utf-8''\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=iso-8859-1'en'%e9.txt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''%zz\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''%\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8'\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=nothing\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*0=\"a\"; filename*1=\".txt\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*0*=UTF-8''a; filename*1*=%2etxt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*1=\".txt\"; filename*0=\"a\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*0=\"a\"; filename*2=\"c\"\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a.txt; filename*=UTF-8''b.txt\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name*=UTF-8''a%20b\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name*=UTF-8''a%20b; name=\"c\"\r\n\r\nx\r\n--B--\r\n"),
    // The part's own headers: folding, long, repeated, malformed.
    (FORM, b"--B\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data;\r\n\tname=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: 1\r\nX-A: 2\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: 1\r\nx-a: 2\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A:\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A:   padded   \r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX A: 1\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A : 1\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n X-A: 1\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nnocolon\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n:empty-key\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-\xc3\xa9: 1\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: \xff\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: 1\0\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\n\r\n\r\n--B--\r\n"),
    (FORM, b"--B\n\n1\n--B--\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n1\r\n--B--\r\n"),
    // Content-Transfer-Encoding.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello=20world=\r\nmore\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: Quoted-Printable\r\n\r\n=3D=41=zz=\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nline\r\nbreaks  \r\n\ttabs\t\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=4\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=e9\xff=\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=41=42\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\nabc\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Transfer-Encoding: base64\r\n\r\n=41\r\n--B--\r\n"),
    // Boundaries inside content, near-boundaries, preambles and epilogues.
    (FORM, b"preamble\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"preamble\r\nmore\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"preamble without line end--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\nnot a line\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--BB\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--BB\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B-x\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B-\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B-"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--x\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--x"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B x\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B \r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\t\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--Bx\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"----B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--B\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\n\r\n2\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\n--B--\r\n"),
    (FORM, b"--B--\r\n"),
    (FORM, b"--B--"),
    (FORM, b"--B--\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\n--B--\r\n"),
    (FORM, b"--B\r\n\r\n--B--\r\n"),
    // Nested multipart: the inner boundary is only content to this reader.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"n\"\r\nContent-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\nContent-Disposition: file; filename=\"in.txt\"\r\n\r\nx\r\n--C--\r\n\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=C", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    // Other boundaries and media types.
    (b"multipart/form-data; boundary=\"B\"", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=\"B B\"", b"--B B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B B--\r\n"),
    (b"multipart/form-data; boundary=\"B;B\"", b"--B;B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B;B--\r\n"),
    (b"multipart/form-data; boundary=\"B\\\"B\"", b"--B\"B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\"B--\r\n"),
    (b"multipart/form-data; Boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"MULTIPART/FORM-DATA; BOUNDARY=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    // Go's `strings.ToLower` is Unicode: U+0130 lowers to `i`.
    (b"multi\xc4\xb0part/form-data; boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"n\"\r\nContent-Type: multi\xc4\xb0part/mixed; boundary=C\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; n\xf0\x9f=1; n\xff\xff=2\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; n\xf0\x9f=1; n\xf0=2\r\n\r\nx\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=\"us-asc\xc4\xb0\xc4\xb0''\"\r\n\r\nx\r\n--B--\r\n"),
    (b"multipart/form-data;boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data ; boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; charset=utf-8; boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B; boundary=C", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B;", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B; ", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B;;", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B x", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=\"\"", b"--\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n----\r\n"),
    (b"multipart/form-data", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data;", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/mixed; boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/byteranges; boundary=B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B\xc3\xa9", b"--B\xc3\xa9\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\xc3\xa9--\r\n"),
    (b"multipart/form-data; boundary=B; x=\"\\", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary*=UTF-8''B", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary*0=B; boundary*1=B", b"--BB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--BB--\r\n"),
    (b"multipart/form-data; boundary=B=B", b"--B=B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B=B--\r\n"),
    (b"multipart/form-data; boundary=\"B\"x", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=B\r\n", b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"),
    (b"multipart/form-data; boundary=a-very-long-boundary-that-is-over-seventy-characters-long-for-sure-yes-it-is", b"--a-very-long-boundary-that-is-over-seventy-characters-long-for-sure-yes-it-is\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--a-very-long-boundary-that-is-over-seventy-characters-long-for-sure-yes-it-is--\r\n"),
    // Binary and odd content.
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\0\x01\xff\xfe\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\r\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\n\n\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n-\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"<script>\"\r\n\r\n1\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1' OR '1'='1\r\n--B--\r\n"),
    // A name that comes again after another, and in another case: the lists group by it, at its first arrival (D141, D143).
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n3\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-1: 1\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"B\"\r\nX-2: 2\r\nX-3: 3\r\n\r\n2\r\n--B\r\nContent-Disposition: form-data; name=\"A\"\r\n\r\n3\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\nX-4: 4\r\n\r\n4\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n5\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"1.txt\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"2.txt\"\r\n\r\n2\r\n--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"3.txt\"\r\n\r\n3\r\n--B\r\nContent-Disposition: form-data; name=\"F\"; filename=\"4.txt\"\r\n\r\n4\r\n--B--\r\n"),
    (FORM, b"--B\r\nContent-Disposition: form-data; filename=\"1.txt\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n2\r\n--B\r\nContent-Disposition: form-data; filename=\"3.txt\"\r\n\r\n3\r\n--B--\r\n"),
];

/// Every document of [`DOCUMENTS`] with the head of its first part left long: a header past the 4096-byte window.
fn long_header_documents() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut documents = Vec::new();
    for length in [4000, 4090, 4094, 4095, 4096, 4097, 4200, 9000, 12000] {
        let filler = vec![b'x'; length];
        let mut line = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nX-A: ".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"\r\n\r\n1\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        // A long boundary line, content, field name and file name.
        let mut line = b"--B ".to_vec();
        line.extend_from_slice(&vec![b' '; length]);
        line.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n",
        );
        documents.push((FORM.to_vec(), line));
        let mut line = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        let mut line = b"--B\r\nContent-Disposition: form-data; name=\"".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"\"\r\n\r\n1\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        let mut line = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"\"\r\n\r\n1\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        // A quoted-printable line of this length, with and without a soft break.
        let mut line =
            b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        let mut line =
            b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n".to_vec();
        line.extend_from_slice(&filler);
        line.extend_from_slice(b"=\r\nmore\r\n--B--\r\n");
        documents.push((FORM.to_vec(), line));
        // A long preamble.
        let mut line = filler.clone();
        line.extend_from_slice(
            b"\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n",
        );
        documents.push((FORM.to_vec(), line));
    }
    // Many headers, many parts.
    let mut many = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n".to_vec();
    for index in 0..120 {
        many.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n1\r\n--B--\r\n");
    documents.push((FORM.to_vec(), many));
    let mut parts = Vec::new();
    for index in 0..1100 {
        parts.extend_from_slice(
            format!("--B\r\nContent-Disposition: form-data; name=\"k{index}\"\r\n\r\nv\r\n")
                .as_bytes(),
        );
    }
    parts.extend_from_slice(b"--B--\r\n");
    documents.push((FORM.to_vec(), parts));
    documents
}

fn case(content_type: &[u8], body: &[u8]) -> Case {
    Case::json(content_type, body)
}

/// Each document cut at every byte. A long one is cut at the bytes where the window matters instead of all of them.
fn cut_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (content_type, body) in DOCUMENTS {
        for end in 0..=body.len() {
            cases.push(case(content_type, body.get(..end).unwrap_or_default()));
        }
    }
    cases
}

/// Each document written in two chunks, cut at every byte.
fn split_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (content_type, body) in DOCUMENTS {
        for at in 1..body.len() {
            cases.push(Case {
                split: Some(at),
                ..case(content_type, body)
            });
        }
    }
    cases
}

/// Each document under each body limit and action: the integration's cut, as Coraza makes it.
fn limited_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (content_type, body) in DOCUMENTS {
        for limit in [1, 2, 3, 5, 8, 16, 24, 32, 48, 64, 100] {
            for action in [LimitAction::Reject, LimitAction::ProcessPartial] {
                cases.push(Case {
                    limit: Some(limit),
                    action,
                    ..case(content_type, body)
                });
            }
        }
    }
    cases
}

/// The long documents, whole, in two chunks around the window, and under limits around it.
fn long_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (content_type, body) in long_header_documents() {
        cases.push(case(&content_type, &body));
        for at in [1, 4095, 4096, 4097, 8192] {
            cases.push(Case {
                split: Some(at),
                ..case(&content_type, &body)
            });
        }
        for end in [
            body.len().saturating_sub(1),
            body.len() / 2,
            4095,
            4096,
            4097,
        ] {
            cases.push(case(&content_type, body.get(..end).unwrap_or_default()));
        }
        for limit in [100, 4096, 4100, 5000] {
            for action in [LimitAction::Reject, LimitAction::ProcessPartial] {
                cases.push(Case {
                    limit: Some(limit),
                    action,
                    ..case(&content_type, &body)
                });
            }
        }
    }
    cases
}

/// One document under every `Content-Type` that can reach the processor, and under headers that cannot.
fn content_type_cases() -> Vec<Case> {
    let body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n";
    let mut cases = Vec::new();
    for value in [
        &b"multipart/form-data; boundary=B"[..],
        b"  multipart/form-data; boundary=B",
        b"\xc2\xa0multipart/form-data; boundary=B",
        b"Multipart/Form-Data; Boundary=B",
        b"multipart/form-data; boundary=B\t",
        b"multipart/anything; boundary=B",
        b"multipart/form-data;boundary=\"B\"",
        b"multipart/form-data; boundary=\"B",
        b"multipart/form-data; boundary=B; boundary=C",
        b"multipart/form-data; foo=bar; boundary=B",
        b"multipart/form-data; foo=\"bar; boundary=B",
        b"multipart/form-data; foo; boundary=B",
        b"multipart/form-data; \xff=1; boundary=B",
        b"multipart/form-data; boundary=\xff",
        b"multipart/",
        b"multipart",
        b"multipart/form-data; =; boundary=B",
        b"multipart/form-data; a=1; a=2; boundary=B",
        b"multipart/form-data; boundary=B; filename*=UTF-8''x",
        b"multipart/form-data, text/plain; boundary=B",
        b"multipart/form-data (comment); boundary=B",
        b"multipart/form-data; boundary=\"B\" (comment)",
        b"multipart / form-data; boundary=B",
        b"multi part/form-data; boundary=B",
        b"multipart/form data; boundary=B",
        b"multipart/form-data; boundary=B\0",
        b"multipart/form-data; boundary=B\r\nX: y",
        b"",
    ] {
        cases.push(case(value, body));
    }
    // Two `Content-Type` headers: the first chooses the processor and is the one the processor reads.
    for (first, second) in [
        (
            &b"multipart/form-data; boundary=B"[..],
            &b"multipart/form-data; boundary=C"[..],
        ),
        (b"multipart/form-data; boundary=B", b"text/plain"),
        (b"text/plain", b"multipart/form-data; boundary=B"),
    ] {
        cases.push(Case {
            headers: vec![
                (b"Content-Type".to_vec(), first.to_vec()),
                (b"Content-Type".to_vec(), second.to_vec()),
            ],
            ..case(b"", body)
        });
    }
    cases
}

/// What the random corpus builds a body from.
const TOKENS: &[&[u8]] = &[
    b"--B",
    b"--B--",
    b"--B\r\n",
    b"\r\n--B",
    b"\r\n--B--",
    b"\r\n--B\r\n",
    b"\n--B\n",
    b"\r\n",
    b"\n",
    b"\r",
    b"Content-Disposition: form-data; name=\"a\"",
    b"Content-Disposition: form-data; name=\"f\"; filename=\"x.txt\"",
    b"Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''%41",
    b"Content-Disposition: attachment",
    b"Content-Disposition: form-data; name=\"a\"; name=\"b\"",
    b"Content-Type: text/plain",
    b"Content-Transfer-Encoding: quoted-printable",
    b"X-A: 1",
    b": ",
    b":",
    b" ",
    b"\t",
    b"=",
    b"=41",
    b"=\r\n",
    b"=zz",
    b"\"",
    b"\\",
    b";",
    b"-",
    b"--",
    b"a",
    b"1",
    b"\0",
    b"\xff",
    b"\xc3\xa9",
    b"B",
];

/// What a random `Content-Type` is made of.
const TYPES: &[&[u8]] = &[
    b"multipart/form-data; boundary=B",
    b"multipart/form-data; boundary=B",
    b"multipart/form-data; boundary=B",
    b"multipart/form-data; boundary=\"B\"",
    b"multipart/form-data; boundary=B B",
    b"multipart/form-data",
    b"multipart/form-data; boundary=",
    b"multipart/mixed; boundary=B",
    b"multipart/form-data; boundary=-",
    b"multipart/form-data; boundary=BB",
    b"text/plain",
];

/// Seeded bodies built from the tokens, some starting with a boundary and a part header so that they get past them.
fn random_cases() -> Vec<Case> {
    let mut rng = Rng(super::SEED ^ 0x4D50);
    (0..super::RANDOM_MULTIPART_REQUESTS)
        .map(|_| {
            let mut body = Vec::new();
            match rng.below(4) {
                0 => body.extend_from_slice(
                    b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n",
                ),
                1 => body.extend_from_slice(b"--B\r\n"),
                _ => {}
            }
            for _ in 0..rng.below(18) {
                if rng.below(12) < 11 {
                    body.extend_from_slice(
                        TOKENS
                            .get(rng.below(TOKENS.len()))
                            .copied()
                            .unwrap_or_default(),
                    );
                } else {
                    body.push(u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
            let content_type = TYPES
                .get(rng.below(TYPES.len()))
                .copied()
                .unwrap_or_default();
            let limit = super::LIMITS
                .get(rng.below(super::LIMITS.len()))
                .copied()
                .flatten();
            let action = if rng.below(2) == 0 {
                LimitAction::Reject
            } else {
                LimitAction::ProcessPartial
            };
            let split = (rng.below(3) == 0).then(|| rng.below(body.len().saturating_add(1)));
            Case {
                limit,
                action,
                split,
                ..case(content_type, &body)
            }
        })
        .collect()
}

#[test]
fn multipart_documents_cut_anywhere_parse_as_coraza_parses_them() {
    let count = compare(cut_cases());
    eprintln!("compared {count} cut multipart documents");
}

#[test]
fn multipart_documents_written_in_two_chunks_parse_as_coraza_parses_them() {
    let count = compare(split_cases());
    eprintln!("compared {count} split multipart documents");
}

#[test]
fn multipart_documents_under_every_body_limit_parse_as_coraza_parses_them() {
    let count = compare(limited_cases());
    eprintln!("compared {count} limited multipart documents");
}

#[test]
fn multipart_documents_around_the_reader_window_parse_as_coraza_parses_them() {
    let count = compare(long_cases());
    eprintln!("compared {count} long multipart documents");
}

#[test]
fn multipart_under_every_content_type_parses_as_coraza_parses_it() {
    let count = compare(content_type_cases());
    eprintln!("compared {count} multipart Content-Type values");
}

#[test]
fn random_multipart_parses_as_coraza_parses_it() {
    let count = compare(random_cases());
    eprintln!("compared {count} random multipart requests");
}

#[test]
fn the_multipart_corpus_has_documents_of_every_kind() {
    eprintln!("{} multipart documents", DOCUMENTS.len());
    assert!(
        DOCUMENTS.len() >= 100,
        "the plan asks for a hundred documents"
    );
}

/// `count` file parts of `lines` header lines each (the disposition and distinct others), and no closing delimiter.
fn open_file_parts(count: usize, lines: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for _ in 0..count {
        body.extend_from_slice(
            b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n",
        );
        for line in 1..lines {
            body.extend_from_slice(format!("K{line}: v\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\nx\r\n");
    }
    body
}

/// A body of [`open_file_parts`].
fn file_parts(count: usize, lines: usize) -> Vec<u8> {
    let mut body = open_file_parts(count, lines);
    body.extend_from_slice(b"--B--\r\n");
    body
}

/// A body at the caps is read as Coraza reads it (D225): 1000 fields and 100 files, and as many header lines as the
/// `SecArgumentsLimit` and `SecUploadFileLimit` of `coraza.conf-recommended` allow.
#[test]
fn a_body_at_the_caps_parses_as_coraza_parses_it() {
    let field = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";
    let mut at_parts = field.repeat(1000);
    at_parts.extend_from_slice(&file_parts(100, 1));
    // 100 file parts of 176 lines: the 17,600 lines of 1100 parts.
    let at_lines = file_parts(100, 176);
    let count = compare([case(FORM, &at_parts), case(FORM, &at_lines)]);
    eprintln!("compared {count} bodies at the caps");
}

/// D225, the first of the two differences from Coraza that are declared: a body over a cap is a body error here, and
/// Coraza reads it (`coraza v3.9.0:internal/bodyprocessors/multipart.go:99-337` has no cap, and reads parts with
/// `NextRawPart`, which Go caps by part only: `go1.26.1:mime/multipart/multipart.go:371-381`). Only the bodies over a
/// cap are checked here, and for them only that the body is a body error here and none there, that what we keep
/// stops at the cap and at `SecUploadFileLimit` where Coraza keeps it all, and that it is a strict error (in Coraza
/// it is one only for a file past the limit).
#[test]
fn a_body_over_a_cap_is_a_body_error_here_and_none_in_coraza() {
    let Some(mut oracle) = super::shared() else {
        return;
    };
    // 1101 files: 1001 past `SecUploadFileLimit` in both, and one part past the parts cap here only.
    let over_parts = (file_parts(1101, 1), 1101, 100);
    // 18 parts of 1000 lines: 18,000 lines, past 17,600; a part may have 10,000 in both.
    let over_lines = (file_parts(18, 1000), 18, 17);
    let mut programs = std::collections::BTreeMap::new();
    for (body, their_files, our_files) in [over_parts, over_lines] {
        let case = case(FORM, &body);
        let theirs = oracle.body(&case.to_request()).expect("the oracle answers");
        let ours = super::ours(&case, &mut programs);
        assert!(!theirs.reqbody_error, "Coraza reads the body");
        assert!(ours.reqbody_error, "this engine refuses it");
        assert_eq!(
            ours.reqbody_error_msg,
            b"MULTIPART: multipart: message too large"
        );
        assert!(ours.strict_error);
        assert!(ours.part_headers.len() <= 17_600);
        assert!(ours.part_headers.len() < theirs.multipart_part_headers.len());
        assert_eq!(theirs.files.len(), their_files);
        assert_eq!(ours.files.len(), our_files);
    }
}

/// D225, the second of the two differences from Coraza that are declared: a file part past `SecUploadFileLimit` is
/// stored there (`coraza v3.9.0:internal/bodyprocessors/multipart.go:153`, `:203`, `:227-233`, `:288-315`) and not
/// here. The body is the hundred files of the limit, one more that fills every collection a file part can, and a
/// field. Coraza's answer holds that part in `FILES`, `FILES_NAMES`, `MULTIPART_PART_HEADERS` and `ARGS_POST`, ours
/// holds nothing of it there, and Coraza's answer without that part is ours: every other entry, flag and error is
/// compared as for any body, `FILES_COMBINED_SIZE` included, which counts the part's bytes in both (D231).
#[test]
fn a_file_past_the_upload_file_limit_is_stored_in_coraza_and_not_here() {
    let Some(mut oracle) = super::shared() else {
        return;
    };
    let mut body = open_file_parts(100, 1);
    // Two readings of its file name, a charset, a second header line, and a content Go reads as a field too.
    body.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"past\"; filename=\"\\ab\"; filename*=utf-8''\r\nContent-Type: text/plain\r\n\r\nxyz\r\n");
    body.extend_from_slice(
        b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1\r\n--B--\r\n",
    );
    let case = case(FORM, &body);
    let mut theirs = oracle.body(&case.to_request()).expect("the oracle answers");
    let mut programs = std::collections::BTreeMap::new();
    let ours = super::ours(&case, &mut programs);
    let past = |name: &[u8]| name == b"past";
    let count = |pairs: &[(Vec<u8>, Vec<u8>)]| pairs.iter().filter(|(name, _)| past(name)).count();

    // Coraza: the hundred files, and the one past the limit.
    assert_eq!(theirs.files.len(), 102);
    assert_eq!(count(&theirs.files), 2);
    assert_eq!(theirs.files_names.len(), 101);
    assert_eq!(count(&theirs.multipart_part_headers), 2);
    assert_eq!(count(&theirs.args_post), 1);
    // A hundred files of one byte, the three bytes of the file past the limit and the byte of the field.
    assert_eq!(theirs.files_combined_size, b"104");
    assert!(theirs.multipart_strict_error);

    // Here: the hundred files.
    assert_eq!(ours.files.len(), 100);
    assert_eq!(count(&ours.files), 0);
    assert_eq!(ours.files_names.len(), 100);
    assert_eq!(count(&ours.part_headers), 0);
    assert_eq!(ours.files_combined_size, b"104");
    assert!(ours.strict_error);

    theirs.files.retain(|(name, _)| !past(name));
    theirs.files_names.retain(|name| !past(name));
    theirs
        .multipart_part_headers
        .retain(|(name, _)| !past(name));
    theirs.args_post.retain(|(name, _)| !past(name));
    let found = super::differences(&case, &theirs, &mut programs);
    assert!(found.is_empty(), "{}", found.join("\n"));
}
