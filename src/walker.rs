use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::fs;
use std::path::Path;

const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    ".venv",
    "dist",
    "build",
];

const CERT_EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der", "pub"];

#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub rel_path: String,
    pub is_cert_candidate: bool,
    pub is_binary: bool,
    pub bytes: Vec<u8>,
}

pub struct WalkOptions<'a> {
    pub target: &'a Path,
    pub excludes: &'a [String],
    pub respect_gitignore: bool,
    pub include_hidden: bool,
    pub max_file_size_bytes: u64,
    pub quiet: bool,
}

fn is_cert_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| CERT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(8192);
    bytes[..check_len].contains(&0)
}

fn to_posix_rel_path(base: &Path, full: &Path) -> String {
    let rel = full.strip_prefix(base).unwrap_or(full);
    let s = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if s.is_empty() {
        full.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| full.to_string_lossy().into_owned())
    } else {
        s
    }
}

fn build_exclude_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        let glob = Glob::new(p).with_context(|| format!("invalid exclude glob pattern: '{p}'"))?;
        builder.add(glob);
    }
    Ok(builder.build()?)
}

fn has_default_excluded_component(rel_path: &Path) -> bool {
    for comp in rel_path.components() {
        if let Some(name) = comp.as_os_str().to_str() {
            if DEFAULT_EXCLUDED_DIRS.contains(&name) {
                return true;
            }
        }
    }
    false
}

pub fn collect_files(opts: &WalkOptions<'_>) -> Result<Vec<ScannedFile>> {
    if !opts.target.exists() {
        anyhow::bail!("target path does not exist: {}", opts.target.display());
    }

    let exclude_set = build_exclude_set(opts.excludes)?;

    if opts.target.is_file() {
        let rel = opts
            .target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| opts.target.to_string_lossy().into_owned());
        if let Some(sf) = read_candidate(opts.target, rel, opts.max_file_size_bytes, opts.quiet)? {
            return Ok(vec![sf]);
        }
        return Ok(Vec::new());
    }

    let mut builder = WalkBuilder::new(opts.target);
    // Do NOT hide .github/ or .gitlab-ci.yml by default; we filter .git/ and build dirs explicitly.
    builder
        .hidden(false)
        .git_ignore(opts.respect_gitignore)
        .git_global(opts.respect_gitignore)
        .git_exclude(opts.respect_gitignore)
        .ignore(opts.respect_gitignore)
        .parents(opts.respect_gitignore);

    let include_hidden = opts.include_hidden;
    let target_root = opts.target.to_path_buf();

    let mut files = Vec::new();
    for entry in builder.build() {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                if !opts.quiet {
                    eprintln!("pqc-scan: warning: walk error: {err}");
                }
                continue;
            }
        };

        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let rel_path_buf = path.strip_prefix(&target_root).unwrap_or(path);
        if has_default_excluded_component(rel_path_buf) {
            continue;
        }

        // If include_hidden is false, we still keep CI/config dotfiles (.github/, .gitlab/, .gitlab-ci.yml, .env.example)
        // while skipping other hidden dirs like .cache/ or .idea/ unless explicitly allowed.
        if !include_hidden && is_non_ci_hidden_dir(rel_path_buf) {
            continue;
        }

        let rel_posix = to_posix_rel_path(&target_root, path);
        if exclude_set.is_match(&rel_posix) || exclude_set.is_match(path) {
            continue;
        }

        if let Some(sf) = read_candidate(path, rel_posix, opts.max_file_size_bytes, opts.quiet)? {
            files.push(sf);
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

fn is_non_ci_hidden_dir(rel_path: &Path) -> bool {
    // Allow .github, .gitlab, .circleci, .pqc-rules, and root dotfiles like .gitlab-ci.yml
    const ALLOWED_HIDDEN_DIRS: &[&str] = &[".github", ".gitlab", ".circleci", ".pqc-rules"];
    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            if let Some(name) = comp.as_os_str().to_str() {
                if name.starts_with('.') && !ALLOWED_HIDDEN_DIRS.contains(&name) {
                    return true;
                }
            }
        }
    }
    false
}

fn read_candidate(
    abs_path: &Path,
    rel_path: String,
    max_file_size_bytes: u64,
    quiet: bool,
) -> Result<Option<ScannedFile>> {
    let meta = match fs::metadata(abs_path) {
        Ok(m) => m,
        Err(err) => {
            if !quiet {
                eprintln!(
                    "pqc-scan: warning: unable to stat {}: {err}",
                    abs_path.display()
                );
            }
            return Ok(None);
        }
    };

    if meta.len() > max_file_size_bytes {
        if !quiet {
            eprintln!(
                "pqc-scan: warning: skipping {} ({} bytes exceeds limit {})",
                rel_path,
                meta.len(),
                max_file_size_bytes
            );
        }
        return Ok(None);
    }

    let bytes = match fs::read(abs_path) {
        Ok(b) => b,
        Err(err) => {
            if !quiet {
                eprintln!(
                    "pqc-scan: warning: unable to read {}: {err}",
                    abs_path.display()
                );
            }
            return Ok(None);
        }
    };

    let is_cert = is_cert_extension(abs_path);
    let is_binary = is_probably_binary(&bytes);
    if is_binary && !is_cert {
        if !quiet {
            eprintln!("pqc-scan: warning: skipping binary file {rel_path}");
        }
        return Ok(None);
    }

    Ok(Some(ScannedFile {
        rel_path,
        is_cert_candidate: is_cert,
        is_binary,
        bytes,
    }))
}
