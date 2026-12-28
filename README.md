# CM-EasyRust

CM-EasyRust is a remote access application for [Customer Monitor](https://customermonitor.sk). It is based on [RustDesk 1.4.9](https://github.com/rustdesk/rustdesk/tree/6c578292e8ebbbec708b76986ba8c4bc7c509747) and was modified in 2026 by Inova Logic, s.r.o. for integration with Customer Monitor. It is not an official RustDesk product.

Documentation: https://customermonitor.sk/cmeasyrust

## Source code

The `main` branch contains the latest published version. Every published version has its own tag and [release](https://github.com/Inovalogic/CMEasyRust/releases).

The easiest way to get the complete source code is to download the `source-complete` archive from the release. You can also clone the repository, for example version 1.4.9.1006:

```sh
git clone --recurse-submodules --branch v1.4.9.1006 https://github.com/Inovalogic/CMEasyRust.git
```

The source archives that GitHub generates automatically do not include the `hbb_common` submodule.

## Build

The Windows build recipes are the GitHub Actions workflows [build-flutter64.yml](.github/workflows/build-flutter64.yml) and [build-sciter32.yml](.github/workflows/build-sciter32.yml). They download the dependencies and apply [hbb_common-cmeasyrust.patch](.github/patches/hbb_common-cmeasyrust.patch) to `libs/hbb_common`.

- **Using the workflows:** run them manually in your own copy of the repository, on the `main` branch or on the release tag. GitHub Actions are disabled in this repository.
- **Building manually:** apply the patch before building. The patch and the submodule files must use the same line endings, so keep your Git line-ending settings the same for both.

The original build instructions are in the [RustDesk README](docs/README-RustDesk.md).

## License

CM-EasyRust is licensed under the [GNU Affero General Public License v3](LICENCE). Modifications Copyright © 2026 Inova Logic, s.r.o. The original RustDesk copyright notices are retained.

See [NOTICE.txt](NOTICE.txt) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). Third-party components remain subject to their respective licenses.
