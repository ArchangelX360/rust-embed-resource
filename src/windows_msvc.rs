use self::super::{ParameterBundle, apply_parameters};
use std::path::{PathBuf, Path, MAIN_SEPARATOR};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::AtomicBool;
use std::process::{Command, Stdio};
use vswhom::VsFindResult;
use std::borrow::Cow;
use winreg::enums::*;
use std::ffi::{OsStr, OsString};
use std::{env, fs, mem};
use winreg;

#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceCompiler {
    compiler: Result<Compiler, Cow<'static, str>>,
}

impl ResourceCompiler {
    #[inline(always)]
    pub fn new() -> ResourceCompiler {
        ResourceCompiler { compiler: Compiler::probe() }
    }

    #[inline]
    pub fn is_supported(&mut self) -> Option<Cow<'static, str>> {
        match mem::replace(&mut self.compiler, Err("".into())) {
            Ok(c) => {
                self.compiler = Ok(c);
                None
            }
            Err(e) => Some(e),
        }
    }

    pub fn compile_resource<Ms: AsRef<OsStr>, Mi: IntoIterator<Item = Ms>, Is: AsRef<OsStr>, Ii: IntoIterator<Item = Is>>(
        &self,
        out_dir: &str,
        prefix: &str,
        resource: &str,
        parameters: ParameterBundle<Ms, Mi, Is, Ii>,
    ) -> Result<String, Cow<'static, str>> {
        self.compiler
            .as_ref()
            .expect("Not supported but we got to compile_resource()?")
            .compile(out_dir, prefix, resource, parameters)
    }
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
enum CompilerType {
    MicrosoftRc,
    LlvmRc { has_no_preprocess: bool },
    WindRes,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct Compiler {
    tp: CompilerType,
    executable: PathBuf,
}

impl Compiler {
    fn probe() -> Result<Compiler, Cow<'static, str>> {
        let target = env::var("TARGET").map_err(|_| Cow::from("no $TARGET"))?;

        if let Some(executable) = resource_compiler_from_env(&target) {
            return guess_compiler_variant(Path::new(&executable));
        }

        find_windows_sdk_tool_impl("rc.exe")
            .map(Compiler::microsoft_rc)
            .or_else(|| {
                if is_runnable("rc.exe") {
                    Some(Compiler::microsoft_rc("rc.exe"))
                } else {
                    None
                }
            })
            .ok_or_else(|| "rc.exe".into())
    }

    fn microsoft_rc<P: Into<PathBuf>>(executable: P) -> Compiler {
        Compiler {
            tp: CompilerType::MicrosoftRc,
            executable: executable.into(),
        }
    }

    fn compile<Ms: AsRef<OsStr>, Mi: IntoIterator<Item = Ms>, Is: AsRef<OsStr>, Ii: IntoIterator<Item = Is>>(
        &self,
        out_dir: &str,
        prefix: &str,
        resource: &str,
        parameters: ParameterBundle<Ms, Mi, Is, Ii>,
    ) -> Result<String, Cow<'static, str>> {
        let out_file = format!("{}{}{}.lib", out_dir, MAIN_SEPARATOR, prefix);

        match self.tp {
            CompilerType::MicrosoftRc => {
                include_windows_10_kits_from_registry();
                try_command(
                    apply_parameters(Command::new(&self.executable).args(&["/fo", &out_file, "/I", out_dir]), "/D", "/I", parameters).arg(resource),
                    &self.executable,
                    "compile",
                    resource,
                    &out_file,
                )?;
            }
            CompilerType::LlvmRc { has_no_preprocess } => {
                let preprocessed_path = format!("{}{}{}-preprocessed.rc", out_dir, MAIN_SEPARATOR, prefix);
                fs::write(
                    &preprocessed_path,
                    cc_xc(apply_parameters_cc(cc::Build::new().define("RC_INVOKED", None), parameters))
                        .file(resource)
                        .cargo_metadata(false)
                        .include(out_dir)
                        .expand(),
                )
                .map_err(|e| e.to_string())?;

                try_command(
                    Command::new(&self.executable)
                        .args(&["/fo", &out_file])
                        .args(&["/C", "65001"])
                        .args(if has_no_preprocess { &["/no-preprocess"][..] } else { &[][..] })
                        .args(&["--", &preprocessed_path])
                        .stdin(Stdio::piped())
                        .current_dir(or_curdir(Path::new(resource).parent().expect("Resource parent nonexistent?"))),
                    &self.executable,
                    "compile",
                    &preprocessed_path,
                    &out_file,
                )?;
            }
            CompilerType::WindRes => {
                try_command(
                    apply_parameters(
                        Command::new(&self.executable).args(&["--input", resource, "--output-format=coff", "--output", &out_file, "--include-dir", out_dir]),
                        "-D",
                        "--include-dir",
                        parameters,
                    ),
                    &self.executable,
                    "compile",
                    resource,
                    &out_file,
                )?;
            }
        }

        Ok(out_file)
    }
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
enum Arch {
    X86,
    X64,
    AArch64,
}

pub fn find_windows_sdk_tool_impl(tool: &str) -> Option<PathBuf> {
    let arch = match env::var("HOST").expect("No HOST env var").as_bytes() {
        [b'x', b'8', b'6', b'_', b'6', b'4', ..] => Arch::X64, // "x86_64"
        [b'a', b'a', b'r', b'c', b'h', b'6', b'4', ..] => Arch::AArch64, // "aarch64"
        _ => Arch::X86,
    };

    find_windows_10_kits_tool("KitsRoot10", arch, tool)
        .or_else(|| find_windows_kits_tool("KitsRoot10", arch, tool))
        .or_else(|| find_windows_kits_tool("KitsRoot81", arch, tool))
        .or_else(|| find_windows_kits_tool("KitsRoot", arch, tool))
        .or_else(|| find_latest_windows_sdk_tool(arch, tool))
        .or_else(|| find_with_vswhom(arch, tool))
}

fn find_with_vswhom(arch: Arch, tool: &str) -> Option<PathBuf> {
    let res = VsFindResult::search();
    res.as_ref()
        .and_then(|res| res.windows_sdk_root.as_ref())
        .map(PathBuf::from)
        .and_then(|mut root| {
            let ver = root.file_name().expect("malformed vswhom-returned SDK root").to_os_string();
            root.pop();
            root.pop();
            root.push("bin");
            root.push(ver);
            try_bin_dir(root, "x86", "x64", "arm64", arch)
        })
        .and_then(|pb| try_tool(pb, tool))
        .or_else(move || {
            res.and_then(|res| res.windows_sdk_root)
                .map(PathBuf::from)
                .and_then(|mut root| {
                    root.pop();
                    root.pop();
                    try_bin_dir(root, "bin/x86", "bin/x64", "bin/arm64", arch)
                })
                .and_then(|pb| try_tool(pb, tool))
        })
}

// Windows 8 - 10
fn find_windows_kits_tool(key: &str, arch: Arch, tool: &str) -> Option<PathBuf> {
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots", KEY_QUERY_VALUE)
        .and_then(|reg_key| reg_key.get_value::<String, _>(key))
        .ok()
        .and_then(|root_dir| try_bin_dir(root_dir, "bin/x86", "bin/x64", "bin/arm64", arch))
        .and_then(|pb| try_tool(pb, tool))
}

// Windows Vista - 7
fn find_latest_windows_sdk_tool(arch: Arch, tool: &str) -> Option<PathBuf> {
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Microsoft SDKs\Windows", KEY_QUERY_VALUE)
        .and_then(|reg_key| reg_key.get_value::<String, _>("CurrentInstallFolder"))
        .ok()
        .and_then(|root_dir| try_bin_dir(root_dir, "Bin", "Bin/x64", "Bin/arm64", arch))
        .and_then(|pb| try_tool(pb, tool))
}

// Windows 10 with subdir support
fn find_windows_10_kits_tool(key: &str, arch: Arch, tool: &str) -> Option<PathBuf> {
    let kit_root = (winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots", KEY_QUERY_VALUE)
        .and_then(|reg_key| reg_key.get_value::<String, _>(key))
        .ok())?;
    include_windows_10_kits(&kit_root);
    let root_dir = kit_root + "/bin";

    for entry in fs::read_dir(&root_dir).ok()?.filter(|d| d.is_ok()).map(Result::unwrap) {
        let fname = entry.file_name().into_string();
        let ftype = entry.file_type();
        if fname.is_err() || ftype.is_err() || ftype.unwrap().is_file() {
            continue;
        }

        let fname = entry.file_name().into_string().unwrap();
        if let Some(rc) = try_bin_dir(root_dir.clone(),
                                      &format!("{}/x86", fname),
                                      &format!("{}/x64", fname),
                                      &format!("{}/arm64", fname),
                                      arch)
            .and_then(|pb| try_tool(pb, tool)) {
            return Some(rc);
        }
    }

    None
}

fn include_windows_10_kits_from_registry() {
    if let Ok(kit_root) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots", KEY_QUERY_VALUE)
        .and_then(|reg_key| reg_key.get_value::<String, _>("KitsRoot10"))
    {
        include_windows_10_kits(&kit_root);
    }
}

/// Update %INCLUDE% to contain all \Include\<version>\ folders before invoking rc.exe
/// (https://github.com/nabijaczleweli/rust-embed-resource/pull/17),
/// fixing "Unable to find windows.h" errors (https://github.com/nabijaczleweli/rust-embed-resource/issues/11)
fn include_windows_10_kits(kit_root: &str) {
    static IS_INCLUDED: AtomicBool = AtomicBool::new(false);

    if !IS_INCLUDED.swap(true, SeqCst) {
        let mut include = env::var("INCLUDE").unwrap_or_default();
        if !include.ends_with(';') {
            include.push(';');
        }

        if let Ok(include_root) = fs::read_dir(kit_root.to_string() + r"\Include\") {
            get_dirs(include_root).filter_map(|dir| fs::read_dir(dir.path()).ok()).for_each(|dir| {
                get_dirs(dir).for_each(|sub_dir| if let Some(sub_dir) = sub_dir.path().to_str() {
                    if !include.contains(sub_dir) {
                        include.push_str(sub_dir);
                        include.push(';');
                    }
                })
            });
        }

        if let Some(cl) = cc::windows_registry::find_tool(env::var("TARGET").expect("No TARGET env var").as_str(), "cl.exe") {
            if let Some((_, ipaths)) = cl.env().iter().find(|(k, _)| k == "INCLUDE") {
                include.push_str(ipaths.to_str().expect("%INCLUDE% from cc nonrepresentable"));
                include.push(';');
            }
        }

        env::set_var("INCLUDE", include);
    }
}

fn get_dirs(read_dir: fs::ReadDir) -> impl Iterator<Item = fs::DirEntry> {
    read_dir.filter_map(|dir| dir.ok()).filter(|dir| dir.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
}

fn try_bin_dir<R: Into<PathBuf>>(root_dir: R, x86_bin: &str, x64_bin: &str, aarch64_bin: &str, arch: Arch) -> Option<PathBuf> {
    try_bin_dir_impl(root_dir.into(), x86_bin, x64_bin, aarch64_bin, arch)
}

fn try_bin_dir_impl(mut root_dir: PathBuf, x86_bin: &str, x64_bin: &str, aarch64_bin: &str, arch: Arch) -> Option<PathBuf> {
    match arch {
        Arch::X86 => root_dir.push(x86_bin),
        Arch::X64 => root_dir.push(x64_bin),
        Arch::AArch64 => root_dir.push(aarch64_bin),
    }

    if root_dir.is_dir() {
        Some(root_dir)
    } else {
        None
    }
}

fn try_tool(mut pb: PathBuf, tool: &str) -> Option<PathBuf> {
    pb.push(tool);
    if pb.exists() { Some(pb) } else { None }
}

fn resource_compiler_from_env(target: &str) -> Option<OsString> {
    resource_compiler_from_env_with(target, |var| env::var_os(var))
}

fn resource_compiler_from_env_with<F>(target: &str, mut get: F) -> Option<OsString>
where
    F: FnMut(&str) -> Option<OsString>,
{
    get(&format!("RC_{}", target))
        .or_else(|| get(&format!("RC_{}", target.replace('-', "_"))))
        .or_else(|| get("RC"))
}

fn guess_compiler_variant(executable: &Path) -> Result<Compiler, Cow<'static, str>> {
    match Command::new(executable).args(&["-V", "/?"]).output() {
        Ok(out) => match compiler_type_from_output(executable, &out.stdout, &out.stderr) {
            Some(CompilerType::MicrosoftRc) => Ok(Compiler::microsoft_rc(executable.to_owned())),
            Some(tp) => Ok(Compiler {
                executable: executable.to_owned(),
                tp,
            }),
            None => Err(format!("Unknown RC compiler variant: {}", executable.display()).into()),
        },
        Err(err) => Err(format!("Couldn't execute {}: {}", executable.display(), err).into()),
    }
}

fn compiler_type_from_output(executable: &Path, stdout: &[u8], stderr: &[u8]) -> Option<CompilerType> {
    if stdout.starts_with(b"GNU windres") {
        Some(CompilerType::WindRes)
    } else if stdout.starts_with(b"OVERVIEW: Resource Converter") || stdout.starts_with(b"OVERVIEW: LLVM Resource Converter") {
        Some(CompilerType::LlvmRc {
            has_no_preprocess: output_contains(stdout, stderr, "no-preprocess"),
        })
    } else if output_contains(stdout, stderr, "microsoft") && output_contains(stdout, stderr, "resource compiler") {
        Some(CompilerType::MicrosoftRc)
    } else if executable
        .file_name()
        .and_then(OsStr::to_str)
        .map(|name| name.eq_ignore_ascii_case("rc") || name.eq_ignore_ascii_case("rc.exe"))
        .unwrap_or(false)
    {
        Some(CompilerType::MicrosoftRc)
    } else {
        None
    }
}

fn output_contains(stdout: &[u8], stderr: &[u8], needle: &str) -> bool {
    let needle = needle.to_ascii_lowercase();
    [stdout, stderr]
        .iter()
        .any(|stream| String::from_utf8_lossy(stream).to_ascii_lowercase().contains(&needle))
}

fn apply_parameters_cc<'t, Ms: AsRef<OsStr>, Mi: IntoIterator<Item = Ms>, Is: AsRef<OsStr>, Ii: IntoIterator<Item = Is>>(
    to: &'t mut cc::Build,
    parameters: ParameterBundle<Ms, Mi, Is, Ii>,
) -> &'t mut cc::Build {
    for m in parameters.macros {
        let mut m = m.as_ref().to_str().expect("macros must be UTF-8 in this configuration").splitn(2, '=');
        to.define(m.next().unwrap(), m.next());
    }
    for id in parameters.include_dirs {
        to.include(id.as_ref());
    }
    to
}

fn cc_xc(to: &mut cc::Build) -> &mut cc::Build {
    if to.get_compiler().is_like_msvc() {
        to.flag("-Xclang");
    }
    to.flag("-xc");
    to
}

fn try_command(cmd: &mut Command, exec: &Path, action: &str, whom: &str, whre: &str) -> Result<(), Cow<'static, str>> {
    match cmd.status() {
        Ok(stat) if stat.success() => Ok(()),
        Ok(stat) => Err(format!("{} failed to {} \"{}\" into \"{}\" with {}", exec.display(), action, whom, whre, stat).into()),
        Err(e) => Err(format!("Couldn't execute {} to {} \"{}\" into \"{}\": {}", exec.display(), action, whom, whre, e).into()),
    }
}

fn or_curdir(directory: &Path) -> &Path {
    if directory == Path::new("") {
        Path::new(".")
    } else {
        directory
    }
}

fn is_runnable<S: AsRef<OsStr>>(s: S) -> bool {
    Command::new(s).spawn().map(|mut c| c.kill()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::{compiler_type_from_output, resource_compiler_from_env_with, CompilerType};
    use std::ffi::OsString;
    use std::path::Path;

    #[test]
    fn env_override_prefers_exact_target_spelling() {
        let target = "x86_64-pc-windows-msvc";
        let compiler = resource_compiler_from_env_with(target, |var| match var {
            "RC_x86_64-pc-windows-msvc" => Some(OsString::from("exact")),
            "RC_x86_64_pc_windows_msvc" => Some(OsString::from("underscored")),
            "RC" => Some(OsString::from("fallback")),
            _ => None,
        });

        assert_eq!(compiler, Some(OsString::from("exact")));
    }

    #[test]
    fn env_override_falls_back_from_underscored_name_to_rc() {
        let target = "x86_64-pc-windows-msvc";
        let underscored = resource_compiler_from_env_with(target, |var| match var {
            "RC_x86_64_pc_windows_msvc" => Some(OsString::from("underscored")),
            "RC" => Some(OsString::from("fallback")),
            _ => None,
        });
        let fallback = resource_compiler_from_env_with(target, |var| match var {
            "RC" => Some(OsString::from("fallback")),
            _ => None,
        });

        assert_eq!(underscored, Some(OsString::from("underscored")));
        assert_eq!(fallback, Some(OsString::from("fallback")));
    }

    #[test]
    fn detects_windres_output() {
        assert_eq!(
            compiler_type_from_output(Path::new("windres"), b"GNU windres 2.40", b""),
            Some(CompilerType::WindRes)
        );
    }

    #[test]
    fn detects_llvm_rc_output() {
        assert_eq!(
            compiler_type_from_output(Path::new("llvm-rc"), b"OVERVIEW: LLVM Resource Converter\n  /no-preprocess", b""),
            Some(CompilerType::LlvmRc { has_no_preprocess: true })
        );
    }

    #[test]
    fn detects_microsoft_rc_output() {
        assert_eq!(
            compiler_type_from_output(
                Path::new("custom-rc-wrapper.exe"),
                b"",
                b"Microsoft (R) Windows (R) Resource Compiler Version 10.0.22621.0"
            ),
            Some(CompilerType::MicrosoftRc)
        );
    }

    #[test]
    fn detects_microsoft_rc_by_filename() {
        assert_eq!(compiler_type_from_output(Path::new("rc.exe"), b"", b""), Some(CompilerType::MicrosoftRc));
    }
}
