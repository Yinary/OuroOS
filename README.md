<p align="center">
  <img src="docs/assets/ouroos-title.png" width="315" alt="OuroOS">
</p>

<p align="center">
  <a href="https://github.com/riscv/riscv-isa-manual"><img src="https://img.shields.io/badge/RISC--V-riscv64-555555?style=flat-square" alt="RISC-V riscv64"></a>
  <a href="https://loongson.github.io/LoongArch-Documentation/"><img src="https://img.shields.io/badge/LoongArch-loongarch64-555555?style=flat-square" alt="LoongArch loongarch64"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/Rust-nightly--2025--02--01-555555?style=flat-square&logo=rust" alt="Rust nightly-2025-02-01"></a>
  <img src="https://img.shields.io/badge/QEMU-10.0.2-555555?style=flat-square" alt="QEMU 10.0.2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-555555?style=flat-square" alt="MIT License"></a>
</p>

OuroOS 是一个用 Rust 编写的宏内核，支持 RISC-V64 和 LoongArch64，兼容 Linux 系统调用接口。

本文只描述已经实现的内容。

OuroOS 目前仅面向单核：QEMU 以 `-smp 1` 运行，内核不含多核机制。

## 构建与运行

需要 [rust-toolchain.toml](rust-toolchain.toml) 指定的 Rust 工具链和 QEMU 10.0.2。
QEMU 不在 `PATH` 时，可用 `QEMU_RV` / `QEMU_LA` 指定对应的可执行文件。

```bash
make all         # 构建双架构内核与辅助盘
make run-rv      # 启动 RISC-V64 内核
make run-la      # 启动 LoongArch64 内核
make test-setup  # 准备官方评测器与原盘
make test-rv     # 运行 RISC-V64 官方原盘验收
make test-la     # 运行 LoongArch64 官方原盘验收
```

无盘启动时，内核运行内嵌的用户态自检程序并关机；挂载官方原盘时，启动器
运行盘上的测例。

## 文档

- [ostd 契约与已知缺陷](docs/ostd-contracts.md)
- [官方评测说明](docs/oscomp-eval-guide.md)
- [第三方与借鉴代码登记](docs/third-party.md)
- [术语表](docs/glossary.md)
- [AI 工具使用说明](docs/ai-tools.md)

## 许可证

MIT，见 [LICENSE](LICENSE)。
