fn main() {
    cc::Build::new()
        .files(["c/libinjection_sqli.c", "c/libinjection_xss.c", "c/libinjection_html5.c"])
        .include("c")
        .define("LIBINJECTION_VERSION", "\"4.0.3\"")
        .opt_level(3)
        .compile("injection");
}
