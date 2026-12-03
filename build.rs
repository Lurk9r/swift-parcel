use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=windows/app.rc");
    println!("cargo:rerun-if-changed=windows/app.manifest");
    let target = env::var("TARGET").expect("Cargo target");
    if !target.contains("windows") {
        return;
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let (output, status) = if target.ends_with("msvc") {
        let output = out_dir.join("swiftparcel.res");
        let status = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&output)
            .arg("app.rc")
            .current_dir("windows")
            .status();
        (output, status)
    } else {
        let output = out_dir.join("swiftparcel.o");
        let status = Command::new("x86_64-w64-mingw32-windres")
            .args(["-i", "app.rc", "-O", "coff", "-o"])
            .arg(&output)
            .current_dir("windows")
            .status();
        (output, status)
    };
    assert!(
        status
            .expect("start the Windows resource compiler")
            .success(),
        "compile the Windows manifest"
    );
    println!("cargo:rustc-link-arg-bin=swiftparcel={}", output.display());
}
