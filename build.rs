use std::env;

fn main() {
    let wdk_lib_dir = env::var("WDK_LIB_DIR").expect("Not found WDK_LIB_DIR env var, for example: /opt/wdk/Lib/10.0.28000.0/km/x64");

    println!("cargo:rustc-link-search=native={}", wdk_lib_dir);
    println!("cargo:rustc-link-lib=ntoskrnl");
    println!("cargo:rustc-link-lib=hal");
    println!("cargo:rustc-link-lib=wmilib");
    println!("cargo:rustc-link-lib=fltmgr");

    // Флаги линковщика MSVC/LLD для драйвера ядра Windows
    println!("cargo:rustc-link-arg=/DRIVER");
    println!("cargo:rustc-link-arg=/SUBSYSTEM:NATIVE");
    println!("cargo:rustc-link-arg=/ENTRY:DriverEntry");
    println!("cargo:rustc-link-arg=/NODEFAULTLIB");
    println!("cargo:rustc-link-arg=/MERGE:.edata=.rdata");
    println!("cargo:rustc-link-arg=/MERGE:.rustc=.data");
    println!("cargo:rustc-link-arg=/INTEGRITYCHECK");
    
    println!("cargo:rustc-link-arg=/OPT:REF");       // Удаляет неиспользуемые функции и данные
    println!("cargo:rustc-link-arg=/OPT:ICF");       // Склеивает идентичные по байтам функции (Identical COMDAT Folding)
    //println!("cargo:rustc-link-arg=/ALIGN:32");      // Уменьшает выравнивание секций в PE-файле (осторожно, проверьте загрузку в Windows, стандарт — 4096 или 512)
}