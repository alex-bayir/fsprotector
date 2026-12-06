use std::env;
use std::path::PathBuf;

#[derive(Debug)]
pub struct IoError {
    pub path: PathBuf,
    pub source: std::io::Error,
}

impl IoError {
    pub fn with_path<P: AsRef<std::path::Path>>(path: P, source: std::io::Error) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IO error at {:?}: {}", self.path, self.source)
    }
}

impl std::error::Error for IoError {}

impl From<IoError> for ConfigError {
    fn from(err: IoError) -> Self {
        ConfigError::IoError(err.source)
    }
}

#[derive(Debug)]
pub enum ConfigError {
    IoError(std::io::Error),
    Other(String),
}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        ConfigError::IoError(err)
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ApiSubset {
    Base,
    Wdf,
    Gpio,
    Hid,
    Parallel,
    Serial,
    Spb,
    Storage,
    Usb,
}

#[derive(Default, Clone, Debug)]
pub struct Config {
    pub driver_config: DriverConfig,
}

#[derive(Clone, Debug)]
pub enum DriverConfig {
    Wdm,
    Kmdf(KmdfConfig),
    Umdf(UmdfConfig),
}

impl Default for DriverConfig {
    fn default() -> Self {
        DriverConfig::Wdm
    }
}

#[derive(Default, Clone, Debug)]
pub struct KmdfConfig {
    pub kmdf_version_major: u8,
    pub target_kmdf_version_minor: u8,
    pub minimum_kmdf_version_minor: Option<u8>,
}

#[derive(Default, Clone, Debug)]
pub struct UmdfConfig {
    pub umdf_version_major: u8,
    pub target_umdf_version_minor: u8,
    pub minimum_umdf_version_minor: Option<u8>,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(Self::default())
    }

    pub fn export_config(&self) -> Result<(), ConfigError> {
        println!("cargo:rustc-check-cfg=cfg(driver_model__driver_type, values(\"WDM\", \"KMDF\", \"UMDF\"))");
        println!("cargo:rustc-cfg=driver_model__driver_type=\"WDM\"");
        Ok(())
    }

    pub fn get_include_paths(&self) -> Result<Vec<PathBuf>, ConfigError> {
        let inc_root = env::var("WDK_INC_DIR")
            .expect("Укажите WDK_INC_DIR (путь к WDK Include/<ver>)");
        let root = PathBuf::from(inc_root);
        Ok(vec![
            root.join("km"),
            root.join("shared"),
            root.join("ucrt"),
        ])
    }

    pub fn include_paths(&self) -> Result<Vec<PathBuf>, ConfigError> {
        self.get_include_paths()
    }

    pub fn get_library_paths(&self) -> Result<Vec<PathBuf>, ConfigError> {
        Ok(vec![PathBuf::from(env::var("WDK_LIB_DIR").expect("Not found WDK_LIB_DIR env var, for example: /opt/wdk/Lib/10.0.28000.0/km/x64"))])
    }

    pub fn preprocessor_definitions(
        &self,
    ) -> impl Iterator<Item = (&'static str, Option<&'static str>)> {
        vec![
            ("_WIN64", Some("1")),
            ("_AMD64_", Some("1")),
            ("AMD64", Some("1")),
            ("POOL_NX_OPTIN", Some("1")),
            ("POOL_ZERO_DOWN_LEVEL_SUPPORT", Some("1")),
            ("WINNT", Some("1")),
            ("NTDDI_VERSION", Some("0x0A00000C")),
            ("_WIN32_WINNT", Some("0x0A00")),
        ]
        .into_iter()
    }

    pub fn get_preprocessor_definitions_iter(
        &self,
    ) -> impl Iterator<Item = (&'static str, Option<&'static str>)> {
        self.preprocessor_definitions()
    }

    pub fn compute_wdffunctions_symbol_name(&self) -> Result<String, ConfigError> {
        Ok("WdfFunctions_01033".to_string())
    }

    pub fn bindgen_header_contents<I>(&self, subsets: I) -> Result<String, ConfigError>
    where
        I: IntoIterator<Item = ApiSubset>,
    {
        let mut header = String::from("#include <fltkernel.h>\n");
        for subset in subsets {
            match subset {
                ApiSubset::Storage => header.push_str("#include <ntddstor.h>\n"),
                ApiSubset::Usb => header.push_str("#include <usb.h>\n"),
                ApiSubset::Hid => header.push_str("#include <hidport.h>\n"),
                ApiSubset::Serial => header.push_str("#include <ntddser.h>\n"),
                ApiSubset::Parallel => header.push_str("#include <parallel.h>\n"),
                ApiSubset::Gpio => header.push_str("#include <gpioclx.h>\n"),
                ApiSubset::Spb => header.push_str("#include <spbcx.h>\n"),
                _ => {}
            }
        }
        Ok(header)
    }

    pub fn bindgen_library_link_raw_lines(&self, _subset: ApiSubset) -> Option<String> {
        None
    }
}

pub trait BuilderExt: Sized {
    fn wdk_default(config: &Config) -> Result<Self, ConfigError>;
}

impl BuilderExt for bindgen::Builder {
    fn wdk_default(config: &Config) -> Result<Self, ConfigError> {
        let mut builder = bindgen::Builder::default()
            .use_core()
            .derive_default(true)
            .derive_debug(true)
            .layout_tests(false)
            .clang_arg("--target=x86_64-pc-windows-msvc")
            .clang_arg("-fms-extensions")
            .clang_arg("-fms-compatibility")
            .clang_arg("-Wno-everything");

        for inc in config.get_include_paths()? {
            builder = builder.clang_arg(format!("-I{}", inc.display()));
        }

        for (key, val) in config.preprocessor_definitions() {
            match val {
                Some(v) => builder = builder.clang_arg(format!("-D{}={}", key, v)),
                None => builder = builder.clang_arg(format!("-D{}", key)),
            }
        }

        Ok(builder)
    }
}

pub fn configure_wdk_library_build() -> Result<(), ConfigError> {
    if let Ok(wdk_lib_dir) = env::var("WDK_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", wdk_lib_dir);
    }
    Ok(())
}

pub fn configure_wdk_library_build_and_then<F, E>(f: F) -> Result<(), E>
where
    F: FnOnce(&Config) -> Result<(), E>,
    E: From<ConfigError>,
{
    let config = Config::from_env()?;
    configure_wdk_library_build()?;
    f(&config)
}

pub fn configure_wdk_binary_build() -> Result<(), ConfigError> {
    let wdk_lib_dir = env::var("WDK_LIB_DIR").expect("Not found WDK_LIB_DIR env var, for example: /opt/wdk/Lib/10.0.28000.0/km/x64");

    println!("cargo:rustc-link-search=native={}", wdk_lib_dir);
    println!("cargo:rustc-link-lib=ntoskrnl");
    println!("cargo:rustc-link-lib=hal");
    println!("cargo:rustc-link-lib=wmilib");
    println!("cargo:rustc-link-lib=fltMgr");

    println!("cargo:rustc-link-arg=/DRIVER");
    println!("cargo:rustc-link-arg=/SUBSYSTEM:NATIVE");
    println!("cargo:rustc-link-arg=/ENTRY:DriverEntry");
    println!("cargo:rustc-link-arg=/NODEFAULTLIB");
    println!("cargo:rustc-link-arg=/MERGE:.edata=.rdata");
    println!("cargo:rustc-link-arg=/MERGE:.rustc=.data");
    println!("cargo:rustc-link-arg=/INTEGRITYCHECK");
    Ok(())
}
