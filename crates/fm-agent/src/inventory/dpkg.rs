//! Parse `/var/lib/dpkg/status` trực tiếp, không gọi `dpkg-query`.
//!
//! File gồm các đoạn cách nhau bởi dòng trống; mỗi đoạn là các dòng
//! `Trường: giá trị`, dòng bắt đầu bằng khoảng trắng là phần tiếp của trường trước.

use std::collections::HashMap;

use fm_proto::{Package, PackageSource};

/// Các gói đang cài, sắp theo tên. Gói cài cho nhiều kiến trúc (multiarch, ví dụ
/// `libc6` cả amd64 lẫn i386) được ghi `tên:kiến-trúc` giống `dpkg -l`.
pub fn parse_status(text: &str) -> Vec<Package> {
    let mut installed: Vec<(String, String, String)> = Vec::new();
    for paragraph in paragraphs(text) {
        let mut name = None;
        let mut version = None;
        let mut arch = None;
        let mut status = None;
        for line in paragraph {
            // Dòng tiếp nối (mô tả dài, conffiles…) không chứa trường cần dùng.
            if line.starts_with([' ', '\t']) {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key {
                "Package" => name = Some(value),
                "Version" => version = Some(value),
                "Architecture" => arch = Some(value),
                "Status" => status = Some(value),
                _ => {}
            }
        }
        if let (Some(name), Some(version), Some(status)) = (name, version, status)
            && is_installed(status)
        {
            installed.push((
                name.to_owned(),
                arch.unwrap_or_default().to_owned(),
                version.to_owned(),
            ));
        }
    }

    let mut arch_count: HashMap<&str, usize> = HashMap::new();
    for (name, _, _) in &installed {
        *arch_count.entry(name.as_str()).or_default() += 1;
    }
    let mut packages: Vec<Package> = installed
        .iter()
        .map(|(name, arch, version)| {
            let multi = arch_count.get(name.as_str()).copied().unwrap_or(0) > 1;
            Package {
                name: if multi && !arch.is_empty() {
                    format!("{name}:{arch}")
                } else {
                    name.clone()
                },
                version: version.clone(),
                source: PackageSource::Deb,
            }
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    packages.dedup();
    packages
}

/// `Status: <want> <flag> <status>`; chỉ tính gói có trạng thái `installed`
/// (gói đã gỡ nhưng còn file cấu hình là `config-files`, không tính).
fn is_installed(status: &str) -> bool {
    status.split_whitespace().nth(2) == Some("installed")
}

fn paragraphs(text: &str) -> impl Iterator<Item = Vec<&str>> {
    let mut lines = text.lines().peekable();
    std::iter::from_fn(move || {
        while lines.peek().is_some_and(|l| l.trim().is_empty()) {
            lines.next();
        }
        lines.peek()?;
        let mut para = Vec::new();
        while let Some(line) = lines.next_if(|l| !l.trim().is_empty()) {
            para.push(line);
        }
        Some(para)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(pkgs: &[Package]) -> Vec<&str> {
        pkgs.iter().map(|p| p.name.as_str()).collect()
    }

    #[test]
    fn only_installed_packages_are_listed() {
        let text = "\
Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: vim
Status: install ok installed
Priority: optional
Architecture: amd64
Version: 2:9.1.0016-1ubuntu7
Description: Vi IMproved
 Vim is an almost compatible version of the UNIX editor Vi.
 .
 Status: install ok installed

Package: held
Status: hold ok installed
Version: 3
Architecture: all

Package: half
Status: install reinstreq half-installed
Version: 4
";
        let pkgs = parse_status(text);
        assert_eq!(names(&pkgs), ["held", "vim"]);
        assert_eq!(pkgs[1].version, "2:9.1.0016-1ubuntu7");
        assert!(pkgs.iter().all(|p| p.source == PackageSource::Deb));
    }

    #[test]
    fn multiarch_packages_get_an_architecture_suffix() {
        let text = "\
Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.39-0ubuntu8

Package: libc6
Status: install ok installed
Architecture: i386
Version: 2.39-0ubuntu8

Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2
";
        let pkgs = parse_status(text);
        assert_eq!(names(&pkgs), ["bash", "libc6:amd64", "libc6:i386"]);
    }

    #[test]
    fn tolerates_crlf_and_extra_blank_lines() {
        let text = "\r\n\r\nPackage: a\r\nStatus: install ok installed\r\nVersion: 1\r\n\r\n\r\n";
        let pkgs = parse_status(text);
        assert_eq!(names(&pkgs), ["a"]);
        assert_eq!(pkgs[0].version, "1");
    }

    #[test]
    fn empty_file_gives_no_packages() {
        assert!(parse_status("").is_empty());
    }
}
