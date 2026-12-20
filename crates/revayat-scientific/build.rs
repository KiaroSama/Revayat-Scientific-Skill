use std::{
    env, fs,
    io::{BufWriter, Write},
    path::Path,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?;
    let output = Path::new(&output);
    let target = env::var("TARGET")?;
    let logo = "../../docs/brand/Logo.png";
    println!("cargo::rerun-if-changed={logo}");
    println!("cargo::rerun-if-changed=../../docs/brand/Logo.ico");
    println!("cargo::rerun-if-changed=logo.rc");
    match env::var("CARGO_CFG_TARGET_OS")?.as_str() {
        "windows" if target.ends_with("-msvc") => {
            let resource = output.join("revayat-logo.res");
            let status = find_msvc_tools::find(&target, "rc.exe")
                .ok_or("Windows SDK resource compiler rc.exe is required")?
                .args(["/nologo", "/fo"])
                .arg(&resource)
                .arg("logo.rc")
                .status()?;
            if !status.success() {
                return Err(format!("could not compile the Revayat icon: {status}").into());
            }
            println!("cargo::rustc-link-arg-bins={}", resource.display());
        }
        "linux" => {
            let source = output.join("revayat_brand.c");
            let mut file = BufWriter::new(fs::File::create(&source)?);
            writeln!(file, "const unsigned char revayat_brand_logo[] = {{")?;
            for row in fs::read(logo)?.chunks(24) {
                for byte in row {
                    write!(file, "0x{byte:02x},")?;
                }
                writeln!(file)?;
            }
            writeln!(file, "}};")?;
            file.flush()?;
            cc::Build::new()
                .file(source)
                .cargo_metadata(false)
                .try_compile("revayat_brand")?;
            // Retain the resource even when the linker discards unused sections.
            println!("cargo::rustc-link-arg-bins=-Wl,--undefined=revayat_brand_logo");
            println!(
                "cargo::rustc-link-arg-bins={}",
                output.join("librevayat_brand.a").display()
            );
        }
        _ => {}
    }
    Ok(())
}
