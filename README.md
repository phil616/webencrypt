# Age 工具箱

![AltasCI Production Sync](https://img.shields.io/badge/AltasCI-Production%20Sync-007ec6?style=flat&labelColor=555555) 

> AltasCI Production Sync表示这是一个生产开源项目，生产代码和开源代码保存同步，供第三方审计，但受限于CS证书的安全性，项目的部分产物（二进制，Docker镜像和编译产物等）无法提供签名和一致性保障。

一个基于 Go + WebAssembly 的纯前端 [Age](https://github.com/FiloSottile/age) 密钥生成、加密与解密工具。所有运算均在浏览器本地完成，没有后端，也不会上传任何数据。

> 本项目基于 [MarinX/agewasm](https://github.com/MarinX/agewasm) 二次开发，新增密码加解密、抗量子密钥与中文界面。

## 功能

- 生成 Age X25519 密钥，可选抗量子（hybrid）密钥
- 使用公钥、私钥或密码加密、解密文本
- 加密、解密文件（输出 `.age` 文件）
- 粘贴密文后自动识别应使用密钥还是密码
- 中文界面，响应式布局，支持生成可分享的收件人链接

## 在线体验

原项目在线版本：[agewasm.marin-basic.com](https://agewasm.marin-basic.com)（可能不包含本仓库新增功能）

预构建压缩包：[原项目 Releases](https://github.com/MarinX/agewasm/releases)

问题反馈：[GitHub Issues](https://github.com/phil616/webencrypt/issues)

## 技术栈

- [Go](https://go.dev/) + WebAssembly，核心加密库 [filippo.io/age](https://github.com/FiloSottile/age)
- [Vite](https://vitejs.dev/) + [Bootstrap 5](https://getbootstrap.com/) + Sass
- 无需后端，构建产物为纯静态文件

## 构建

环境要求：

- Go 1.25 或更高版本
- Node.js 18 或更高版本
- [pnpm](https://pnpm.io/)
- `make`（可选）

使用 Makefile：

```bash
make build
```

产物输出到 `dist/`。更多目标见 `make help`。

不使用 Make 时，可手动执行：

```bash
pnpm install

mkdir -p vendor
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" vendor/   # Go < 1.24 使用 misc/wasm

GOOS=js GOARCH=wasm go build -mod=mod -o vendor/age.wasm
pnpm run build
```

> pnpm 12 若提示 `ERR_PNPM_IGNORED_BUILDS`，请执行 `pnpm approve-builds` 并允许 `esbuild`。

## 本地开发

```bash
pnpm run dev
```

开发服务器不会自动重新编译 WASM，修改 Go 代码后需重新执行 `make build-wasm`。

提交前请格式化源码：

```bash
pnpm run format
```

## 部署

将 `dist/` 目录部署到任意静态网站服务器的根目录即可。也可以使用：

```bash
pnpm run preview   # 本地预览构建产物
make zip           # 打包为 agewasm.zip
```

## 项目结构

```
src/          前端源码（HTML / JS / SCSS）
*.go          Age WASM 核心逻辑
vendor/       构建生成的 WASM 产物（已忽略）
dist/         静态站点构建产物（已忽略）
```

## 致谢

- 原作者：[Marin Basic](https://marin-basic.com)（[MarinX/agewasm](https://github.com/MarinX/agewasm)）
- 加密实现：[filippo.io/age](https://github.com/FiloSottile/age)

## 许可证

本项目采用 [MIT License](LICENSE) 开源，原始版权归 Copyright (c) 2022 Marin Basic 所有。

## AltasCI 密码学工具箱

通过 HTTPS 或 localhost 打开页面，选择“密码学工具箱”。派生、摘要和随机字节使用浏览器 Web Crypto，X.509 使用 Go/WASM。静态站点可独立部署。

- **子密钥派生**兼容 AltasCI HKDF v1。32 字节主密钥支持 Hex、0x Hex、冒号 Hex、标准 Base64 和 Python bytes。派生域按原始 UTF-8 处理，保留大小写和空格。Salt 留空使用协议默认值，也可指定 `hex:` 或 `text:`。支持输出 16、24 或 32 字节，编码可选 Hex、Base64 或冒号 Hex。
- **口令派生**使用 PBKDF2-HMAC-SHA256、600,000 次迭代、16 字节 Salt，输出 32 字节标准 Base64。恢复时需提供同一口令及 Salt。
- **文本摘要**支持 SHA-256 和 SHA-512。**随机字节**可用于生成 Salt 或密钥。
- **X.509** 可读取 PEM 证书字段及 SHA-256 指纹，或根据指定的可信根和当前时间验证目标证书及中间证书。验证范围不含主机名匹配或吊销查询。

派生密钥和随机字节默认隐藏。浏览器无法提供桌面工具的内存锁页与防转储保障。
