//! fm-server: chưa có network hay DB ở bước này, chỉ là khung binary.

fn main() -> anyhow::Result<()> {
    println!(
        "fm-server {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        fm_proto::PROTO_VERSION
    );
    Ok(())
}
