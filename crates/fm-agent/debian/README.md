Thư mục `maintainer-scripts` của cargo-deb. Không có script viết tay: cargo-deb
tự sinh `postinst`/`prerm`/`postrm` cho unit `fm-agent.service` (bật unit khi
cài, dừng khi gỡ, không dừng hay khởi động lại khi nâng cấp). Xem
`[package.metadata.deb]` trong `../Cargo.toml`.
