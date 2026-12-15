//! fm-agent: chưa có network ở bước này, chỉ là khung binary.

fn main() -> anyhow::Result<()> {
    println!(
        "fm-agent {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        fm_proto::PROTO_VERSION
    );
    Ok(())
}
