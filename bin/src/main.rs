#![forbid(unsafe_code)]

fn main() {
    ferric_entrypoint::init();
    ferric_entrypoint::main(ferric_entrypoint::default_profile());
}
