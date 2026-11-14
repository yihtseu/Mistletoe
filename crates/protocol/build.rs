//! Compile-time default federation organization.
const DEFAULT_ORGANIZATION: &str = "jlucraft";
const INPUT: &str = "FEDERATED_CORE_ORGANIZATION";

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed={INPUT}");
    println!("cargo:rerun-if-changed=build.rs");
    let organization = match std::env::var(INPUT) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => DEFAULT_ORGANIZATION.to_owned(),
        Err(std::env::VarError::NotUnicode(_)) => return Err(format!("{INPUT} must be UTF-8")),
    };
    if organization.contains(char::is_control) {
        return Err(format!("{INPUT} must not contain control characters"));
    }
    println!("cargo:rustc-env=FEDERATION_PROTOCOL_ORGANIZATION={organization}");
    Ok(())
}
