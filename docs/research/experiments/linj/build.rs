// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn main() {
    cc::Build::new()
        .files(["c/libinjection_sqli.c", "c/libinjection_xss.c", "c/libinjection_html5.c"])
        .include("c")
        .define("LIBINJECTION_VERSION", "\"4.0.3\"")
        .opt_level(3)
        .compile("injection");
}
